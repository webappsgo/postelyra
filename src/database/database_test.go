package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
	appmetrics "github.com/webappsgo/postelyra/src/server/metrics"
)

func testStoreExec(store *Store, statement string, args ...any) (sql.Result, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var result sql.Result
	err := store.Write(ctx, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(ctx, statement, args...)
		return err
	})
	return result, err
}

type testStoreRow struct {
	store     *Store
	statement string
	args      []any
}

func testStoreQueryRow(store *Store, statement string, args ...any) testStoreRow {
	return testStoreRow{store: store, statement: statement, args: args}
}

func (row testStoreRow) Scan(dest ...any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return row.store.Read(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, row.statement, row.args...).Scan(dest...)
	})
}

func TestSnapshotServerReturnsConsistentSQLiteImage(t *testing.T) {
	serverPath := filepath.Join(t.TempDir(), "server.db")
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = serverPath
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	ctx := context.Background()
	if err := db.WriteServer(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO rate_limits (key,count,prev_count,window_start,updated_at) VALUES ('snapshot-check',1,0,1,1)`)
		return err
	}); err != nil {
		t.Fatalf("write snapshot source: %v", err)
	}
	snapshot, err := db.SnapshotServer(ctx)
	if err != nil {
		t.Fatalf("SnapshotServer: %v", err)
	}
	snapshotPath := filepath.Join(t.TempDir(), "snapshot.db")
	if err := os.WriteFile(snapshotPath, snapshot, 0o600); err != nil {
		t.Fatalf("write snapshot: %v", err)
	}
	snapshotDB, err := sql.Open("sqlite", "file:"+snapshotPath+"?mode=ro")
	if err != nil {
		t.Fatalf("open snapshot: %v", err)
	}
	t.Cleanup(func() { _ = snapshotDB.Close() })
	var count int
	if err := snapshotDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM rate_limits WHERE key='snapshot-check'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("snapshot row count = %d, err=%v", count, err)
	}
}

func TestMirrorAuditRecordStoresCanonicalDetails(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	record := logger.AuditRecord{ID: "01JHZZZZZZZZZZZZZZZZZZZZZZ", Time: time.Date(2026, 12, 14, 15, 16, 17, 123_000_000, time.UTC), Event: "admin.login", Category: "authentication", Severity: "info", Result: "success", ActorType: "admin", ActorID: "steward", ActorIP: "192.0.2.3", TargetType: "session", TargetID: "session-1", Details: map[string]any{"audit_id": "01JHZZZZZZZZZZZZZZZZZZZZZZ", "mfa_used": true}}
	if err := db.MirrorAuditRecord(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	var action, category, actorType, actorID, actorIP, targetType, targetID, details string
	var success int
	if err := db.ReadServer(context.Background(), func(query ReadQuerier) error {
		return query.QueryRowContext(context.Background(), `SELECT action,category,actor_type,actor_id,actor_ip,target_type,target_id,details,success FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&action, &category, &actorType, &actorID, &actorIP, &targetType, &targetID, &details, &success)
	}); err != nil {
		t.Fatal(err)
	}
	if action != record.Event || category != record.Category || actorType != record.ActorType || actorID != record.ActorID || actorIP != record.ActorIP || targetType != record.TargetType || targetID != record.TargetID || success != 1 {
		t.Fatalf("unexpected audit mirror fields: %q %q %q %q %q %q %q %d", action, category, actorType, actorID, actorIP, targetType, targetID, success)
	}
	var detailValues map[string]any
	if err := json.Unmarshal([]byte(details), &detailValues); err != nil {
		t.Fatal(err)
	}
	if detailValues["audit_id"] != record.ID || detailValues["mfa_used"] != true {
		t.Fatalf("unexpected mirrored audit details: %#v", detailValues)
	}
}

func TestSchemaFailureNamesTableAndStatement(t *testing.T) {
	for statement, want := range map[string]string{
		`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY)`:   "users",
		`CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)`:  "users",
		`INSERT INTO users(email) VALUES('x') ON CONFLICT DO NOTHING`: "users",
		`ALTER TABLE IF EXISTS users ADD COLUMN display_name TEXT`:    "users",
	} {
		if got := schemaStatementTable(statement); got != want {
			t.Errorf("schemaStatementTable(%q) = %q, want %q", statement, got, want)
		}
	}
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "schema-error.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	statement := `CREATE TABLE IF NOT EXISTS schema_error_test (`
	err = db.execSchema(db.serverStore, statement)
	if err == nil {
		t.Fatal("execSchema succeeded for malformed statement")
	}
	if !strings.Contains(err.Error(), `table "schema_error_test"`) || !strings.Contains(err.Error(), statement) {
		t.Fatalf("schema error does not identify table and statement: %v", err)
	}
}

func TestSQLiteSchemaIsIdempotentAndUsesSeparateUserStore(t *testing.T) {
	serverPath := filepath.Join(t.TempDir(), "server.db")
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = serverPath
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if db.serverStore == db.usersStore {
		t.Fatal("SQLite server and user databases must be separate")
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("first EnsureSchema: %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("second EnsureSchema should be idempotent: %v", err)
	}
	var obsoleteLanguageColumns int
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM pragma_table_info('users') WHERE name='language'`).Scan(&obsoleteLanguageColumns); err != nil || obsoleteLanguageColumns != 0 {
		t.Fatalf("users.language column count = %d, err=%v", obsoleteLanguageColumns, err)
	}
	if _, err := testStoreExec(db.serverStore, `INSERT INTO rate_limits (key,count,prev_count,window_start,updated_at) VALUES ('schema-test',1,0,1,1)`); err != nil {
		t.Fatalf("rate_limits sliding-window schema is unavailable: %v", err)
	}
	var tableCount int
	if err := testStoreQueryRow(db.usersStore, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='admins'").Scan(&tableCount); err != nil || tableCount != 1 {
		t.Fatalf("admins schema count = %d, err=%v", tableCount, err)
	}
	for _, table := range []string{"custom_domains", "custom_domain_audit", "custom_domain_audit_archive"} {
		if err := testStoreQueryRow(db.usersStore, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&tableCount); err != nil || tableCount != 1 {
			t.Fatalf("%s schema count = %d, err=%v", table, tableCount, err)
		}
	}
	for _, table := range []string{"security_ip_blocks", "security_ip_offenses"} {
		if err := testStoreQueryRow(db.serverStore, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&tableCount); err != nil || tableCount != 1 {
			t.Fatalf("%s schema count = %d, err=%v", table, tableCount, err)
		}
	}
	if err := testStoreQueryRow(db.usersStore, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='account_login_failures'").Scan(&tableCount); err != nil || tableCount != 1 {
		t.Fatalf("account_login_failures schema count = %d, err=%v", tableCount, err)
	}
	for _, table := range []string{"mail_messages", "mail_delivery_events", "mail_event_webhooks", "mail_webhook_deliveries", "mail_suppressions", "privacy_relay_domains", "privacy_aliases", "privacy_alias_reply_routes"} {
		if err := testStoreQueryRow(db.usersStore, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&tableCount); err != nil || tableCount != 1 {
			t.Fatalf("%s schema count = %d, err=%v", table, tableCount, err)
		}
	}
}

func TestOrganizationCreationInviteSchemaMigrationAddsLabelAndExpiry(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "invite-migration.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := testStoreExec(db.usersStore, `CREATE TABLE org_creation_invites (id INTEGER PRIMARY KEY AUTOINCREMENT,token_hash TEXT NOT NULL UNIQUE,created_by INTEGER NOT NULL,created_at INTEGER NOT NULL,consumed_at INTEGER,consumed_by INTEGER,revoked_at INTEGER)`); err != nil {
		t.Fatalf("create legacy invite table: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO org_creation_invites(token_hash,created_by,created_at) VALUES('legacy-hash',1,10)`); err != nil {
		t.Fatalf("insert legacy invite: %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema migration: %v", err)
	}
	var label string
	var expires sql.NullInt64
	if err := testStoreQueryRow(db.usersStore, `SELECT label,expires_at FROM org_creation_invites WHERE token_hash='legacy-hash'`).Scan(&label, &expires); err != nil || label != "" || !expires.Valid || expires.Int64 != 604810 {
		t.Fatalf("migrated invite label=%q expires=%v err=%v", label, expires, err)
	}
}

func TestLegacyTOTPColumnsMigrateAtomicallyAndEmptyLegacyValues(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "legacy-totp.db")
	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	for _, table := range []string{"admins", "users"} {
		for _, definition := range []string{
			`totp_secret TEXT`,
			`totp_enabled INTEGER`,
			`totp_created_at INTEGER`,
			`totp_last_used INTEGER`,
		} {
			if _, err := testStoreExec(db.usersStore, `ALTER TABLE `+table+` ADD COLUMN `+definition); err != nil {
				t.Fatalf("add legacy column to %s: %v", table, err)
			}
		}
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO admins(username,password,totp_secret,totp_enabled,totp_created_at,totp_last_used) VALUES('legacy-admin','hash','enc:v1:admin',1,101,102)`); err != nil {
		t.Fatalf("insert legacy admin: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO users(username,password,totp_secret,totp_enabled,totp_created_at,totp_last_used) VALUES('legacy-user','hash','enc:v1:user',0,201,202)`); err != nil {
		t.Fatalf("insert legacy user: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO admins(username,password,totp_secret,totp_enabled) VALUES('existing-admin','hash','enc:v1:stale',1)`); err != nil {
		t.Fatalf("insert admin with existing destination: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO admins(username,password,totp_secret,totp_enabled,totp_created_at,totp_last_used) VALUES('plaintext-admin','hash','plaintext-totp',1,301,302)`); err != nil {
		t.Fatalf("insert plaintext admin: %v", err)
	}
	var existingID int64
	if err := testStoreQueryRow(db.usersStore, `SELECT id FROM admins WHERE username='existing-admin'`).Scan(&existingID); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO totp_secrets(user_type,user_id,secret,state) VALUES('admin',?,'enc:v1:current','active')`, existingID); err != nil {
		t.Fatalf("insert existing destination: %v", err)
	}
	if err := db.migrateLegacyTOTPColumns(); err != nil {
		t.Fatalf("migrate legacy TOTP columns: %v", err)
	}
	for _, want := range []struct {
		kind, username, secret, state string
		created, lastUsed             int64
	}{
		{"admin", "legacy-admin", "enc:v1:admin", "active", 101, 102},
		{"admin", "existing-admin", "enc:v1:current", "active", 0, 0},
	} {
		table := "users"
		if want.kind == "admin" {
			table = "admins"
		}
		var userID int64
		if err := testStoreQueryRow(db.usersStore, `SELECT id FROM `+table+` WHERE username=?`, want.username).Scan(&userID); err != nil {
			t.Fatalf("read %s identity: %v", want.username, err)
		}
		var secret, state string
		var created, lastUsed sql.NullInt64
		if err := testStoreQueryRow(db.usersStore, `SELECT secret,state,created_at,last_used FROM totp_secrets WHERE user_type=? AND user_id=?`, want.kind, userID).Scan(&secret, &state, &created, &lastUsed); err != nil {
			t.Fatalf("read migrated %s TOTP: %v", want.username, err)
		}
		if secret != want.secret || state != want.state || (want.created != 0 && (!created.Valid || created.Int64 != want.created)) || (want.lastUsed != 0 && (!lastUsed.Valid || lastUsed.Int64 != want.lastUsed)) {
			t.Fatalf("migrated %s TOTP did not preserve its expected values", want.username)
		}
		var remaining int
		if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM `+table+` WHERE id=? AND (totp_secret IS NOT NULL OR totp_enabled<>0 OR totp_created_at IS NOT NULL OR totp_last_used IS NOT NULL)`, userID).Scan(&remaining); err != nil || remaining != 0 {
			t.Fatalf("legacy TOTP values remain for %s: count=%d err=%v", want.username, remaining, err)
		}
	}
	var plaintextID int64
	if err := testStoreQueryRow(db.usersStore, `SELECT id FROM admins WHERE username='plaintext-admin'`).Scan(&plaintextID); err != nil {
		t.Fatal(err)
	}
	var encrypted string
	if err := testStoreQueryRow(db.usersStore, `SELECT secret FROM totp_secrets WHERE user_type='admin' AND user_id=?`, plaintextID).Scan(&encrypted); err != nil {
		t.Fatalf("read encrypted plaintext TOTP: %v", err)
	}
	if !strings.HasPrefix(encrypted, "enc:v1:") {
		t.Fatalf("plaintext TOTP was not encrypted: %q", encrypted)
	}
	decrypted, err := config.DecryptSecret(cfg.Server.Security.EncryptionKey, encrypted)
	if err != nil || decrypted != "plaintext-totp" {
		t.Fatalf("decrypt migrated TOTP = %q, %v", decrypted, err)
	}
	var disabledID int64
	if err := testStoreQueryRow(db.usersStore, `SELECT id FROM users WHERE username='legacy-user'`).Scan(&disabledID); err != nil {
		t.Fatal(err)
	}
	var disabledCount int
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=?`, disabledID).Scan(&disabledCount); err != nil || disabledCount != 0 {
		t.Fatalf("disabled TOTP was migrated: count=%d err=%v", disabledCount, err)
	}
	if err := db.migrateLegacyTOTPColumns(); err != nil {
		t.Fatalf("repeat migration: %v", err)
	}
	var retainedColumns int
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM pragma_table_info('admins') WHERE name LIKE 'totp_%'`).Scan(&retainedColumns); err != nil || retainedColumns != 4 {
		t.Fatalf("legacy columns were not retained: count=%d err=%v", retainedColumns, err)
	}
}

func TestLegacyTwoFactorColumnsMigrateAndClear(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "legacy-two-factor.db")
	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	for _, table := range []string{"admins", "users"} {
		for _, definition := range []string{`two_factor_secret TEXT NOT NULL DEFAULT ''`, `two_factor_enabled INTEGER NOT NULL DEFAULT 0`} {
			if _, err := testStoreExec(db.usersStore, `ALTER TABLE `+table+` ADD COLUMN `+definition); err != nil {
				t.Fatalf("add legacy alias to %s: %v", table, err)
			}
		}
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO users(username,password,two_factor_secret,two_factor_enabled) VALUES('alias-user','hash','enc:v1:alias',1)`); err != nil {
		t.Fatalf("insert alias user: %v", err)
	}
	if err := db.migrateLegacyTOTPColumns(); err != nil {
		t.Fatalf("migrate alias columns: %v", err)
	}
	var userID int64
	if err := testStoreQueryRow(db.usersStore, `SELECT id FROM users WHERE username='alias-user'`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	var secret, state string
	var createdAt int64
	if err := testStoreQueryRow(db.usersStore, `SELECT secret,state,created_at FROM totp_secrets WHERE user_type='user' AND user_id=?`, userID).Scan(&secret, &state, &createdAt); err != nil {
		t.Fatalf("read migrated alias TOTP: %v", err)
	}
	if secret != "enc:v1:alias" || state != "active" {
		t.Fatalf("migrated alias secret/state = %q/%q", secret, state)
	}
	if createdAt <= 0 {
		t.Fatalf("missing or invalid required TOTP created_at: %d", createdAt)
	}
	var enabled int64
	var legacySecret string
	if err := testStoreQueryRow(db.usersStore, `SELECT two_factor_enabled,two_factor_secret FROM users WHERE id=?`, userID).Scan(&enabled, &legacySecret); err != nil {
		t.Fatalf("read cleared legacy alias values: %v", err)
	}
	if enabled != 0 || legacySecret != "" {
		t.Fatalf("legacy alias values remain enabled=%d secret=%q", enabled, legacySecret)
	}
}

func TestLegacyTOTPMigrationFailureRollsBackAndNamesStatement(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "legacy-totp-failure.db")
	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	for _, definition := range []string{`totp_secret TEXT`, `totp_enabled INTEGER`} {
		if _, err := testStoreExec(db.usersStore, `ALTER TABLE users ADD COLUMN `+definition); err != nil {
			t.Fatalf("add legacy column: %v", err)
		}
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO users(username,password,totp_secret,totp_enabled) VALUES('failure-user','hash','enc:v1:preserve',1)`); err != nil {
		t.Fatalf("insert legacy user: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `CREATE TRIGGER reject_legacy_totp_cleanup BEFORE UPDATE ON users BEGIN SELECT RAISE(FAIL,'blocked'); END`); err != nil {
		t.Fatalf("create migration failure trigger: %v", err)
	}
	err = db.migrateLegacyTOTPColumns()
	if err == nil || !strings.Contains(err.Error(), `table users statement "UPDATE users SET`) || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("migration failure lacks table and statement context: %v", err)
	}
	var secret string
	var enabled int64
	if err := testStoreQueryRow(db.usersStore, `SELECT totp_secret,totp_enabled FROM users WHERE username='failure-user'`).Scan(&secret, &enabled); err != nil {
		t.Fatalf("read source after rollback: %v", err)
	}
	if secret != "enc:v1:preserve" || enabled != 1 {
		t.Fatalf("migration failure changed source values: secret=%q enabled=%d", secret, enabled)
	}
	var destinationCount int
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM totp_secrets t JOIN users u ON t.user_id=u.id WHERE t.user_type='user' AND u.username='failure-user'`).Scan(&destinationCount); err != nil || destinationCount != 0 {
		t.Fatalf("migration failure left destination rows: count=%d err=%v", destinationCount, err)
	}
}

func TestSQLiteFileURLAndAbsolutePathOpenSameFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "database space.db")
	urlConfig := &config.Config{}
	urlConfig.Server.Database.Driver = "sqlite"
	urlConfig.Server.Database.DBDir = filepath.Dir(path)
	urlConfig.Server.Database.URL = (&url.URL{Scheme: "file", Path: filepath.ToSlash(path)}).String()
	urlDB, err := Connect(urlConfig)
	if err != nil {
		t.Fatalf("Connect with file URL: %v", err)
	}
	if err := urlDB.WriteServer(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`CREATE TABLE path_check(value TEXT NOT NULL)`); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO path_check(value) VALUES(?)`, "same file")
		return err
	}); err != nil {
		_ = urlDB.Close()
		t.Fatal(err)
	}
	if err := urlDB.Close(); err != nil {
		t.Fatal(err)
	}
	pathConfig := &config.Config{}
	pathConfig.Server.Database.Driver = "sqlite"
	pathConfig.Server.Database.Name = path
	pathDB, err := Connect(pathConfig)
	if err != nil {
		t.Fatalf("Connect with absolute path: %v", err)
	}
	defer func() { _ = pathDB.Close() }()
	var value string
	if err := pathDB.ReadServer(context.Background(), func(query ReadQuerier) error {
		return query.QueryRowContext(context.Background(), `SELECT value FROM path_check`).Scan(&value)
	}); err != nil || value != "same file" {
		t.Fatalf("database opened from absolute path returned %q, err=%v", value, err)
	}
}

func TestSQLiteConcurrentReadersAndWritersAvoidLockedErrors(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "concurrent.db"), 20)
	if err != nil {
		t.Fatalf("open SQLite store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close SQLite store: %v", err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE concurrent_writes(id INTEGER PRIMARY KEY, count INTEGER NOT NULL)`)
		return err
	}); err != nil {
		t.Fatalf("create concurrency table: %v", err)
	}

	var lockedErrors atomic.Int64
	var otherErrors atomic.Int64
	var firstOtherError error
	var otherErrorMu sync.Mutex
	var workers sync.WaitGroup
	start := make(chan struct{})
	recordError := func(err error) {
		if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return
		}
		if isSQLiteBusy(err) {
			lockedErrors.Add(1)
			return
		}
		if otherErrors.Add(1) == 1 {
			otherErrorMu.Lock()
			firstOtherError = err
			otherErrorMu.Unlock()
		}
	}
	for worker := 0; worker < 20; worker++ {
		workers.Add(2)
		go func(id int) {
			defer workers.Done()
			<-start
			for ctx.Err() == nil {
				err := store.Write(ctx, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx, `INSERT INTO concurrent_writes(id,count) VALUES(?,1) ON CONFLICT(id) DO UPDATE SET count=count+1`, id)
					return err
				})
				recordError(err)
			}
		}(worker)
		go func() {
			defer workers.Done()
			<-start
			for ctx.Err() == nil {
				err := store.Read(ctx, func(query ReadQuerier) error {
					var rows int64
					return query.QueryRowContext(ctx, `SELECT COUNT(*) FROM concurrent_writes`).Scan(&rows)
				})
				recordError(err)
			}
		}()
	}
	close(start)
	<-ctx.Done()
	done := make(chan struct{})
	go func() {
		workers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SQLite concurrency workers did not stop after the deadline")
	}
	if got := lockedErrors.Load(); got != 0 {
		t.Fatalf("SQLite concurrency workload returned %d locked-database errors", got)
	}
	if got := otherErrors.Load(); got != 0 {
		otherErrorMu.Lock()
		first := firstOtherError
		otherErrorMu.Unlock()
		t.Fatalf("SQLite concurrency workload returned %d unexpected errors; first: %v", got, first)
	}
}

func TestMFASchemaMigrationPreservesFactorsAndLegacyStorage(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "mfa-migration.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("initial EnsureSchema: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `ALTER TABLE passkeys ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1`); err != nil {
		t.Fatalf("restore legacy passkey column: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `ALTER TABLE totp_secrets ADD COLUMN enabled INTEGER NOT NULL DEFAULT 0`); err != nil {
		t.Fatalf("restore legacy TOTP enabled column: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `ALTER TABLE totp_secrets ADD COLUMN backup_codes TEXT`); err != nil {
		t.Fatalf("restore legacy TOTP recovery column: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO totp_secrets(user_type,user_id,secret,state,pending_expires_at,enabled,backup_codes,created_at) VALUES('user',41,'encrypted-totp','active',NULL,1,'["totp-recovery-hash"]',1)`); err != nil {
		t.Fatalf("insert legacy TOTP recovery hashes: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO passkeys (id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,enabled,created_at) VALUES ('active-key','credential-active-key','user',42,'Laptop','cHVibGlj','mail.example.test','{}',1,1)`); err != nil {
		t.Fatalf("insert active passkey: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `CREATE TABLE mfa_recovery_codes (user_type TEXT NOT NULL,user_id INTEGER NOT NULL,code_hash TEXT NOT NULL,enabled INTEGER NOT NULL,created_at INTEGER NOT NULL,PRIMARY KEY(user_type,user_id,code_hash))`); err != nil {
		t.Fatalf("create legacy recovery-key table: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO mfa_recovery_codes (user_type,user_id,code_hash,enabled,created_at) VALUES ('user',42,'recovery-hash',1,1)`); err != nil {
		t.Fatalf("insert active recovery code: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `CREATE TABLE passkey_ceremonies (id TEXT PRIMARY KEY, state TEXT NOT NULL, expires_at INTEGER NOT NULL)`); err != nil {
		t.Fatalf("create legacy ceremony table: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO passkey_ceremonies (id,state,expires_at) VALUES ('pending','legacy-state',?)`, time.Now().Add(time.Minute).Unix()); err != nil {
		t.Fatalf("insert legacy pending ceremony: %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("upgrade EnsureSchema: %v", err)
	}
	var count int
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM passkeys WHERE id='active-key' AND state='active'`).Scan(&count); err != nil || count != 1 {
		t.Errorf("preserved active passkey rows = %d, err=%v", count, err)
	}
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM recovery_keys WHERE user_type='user' AND user_id=42 AND key_hash='recovery-hash' AND state='active'`).Scan(&count); err != nil || count != 1 {
		t.Errorf("migrated active recovery-key rows = %d, err=%v", count, err)
	}
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM recovery_keys WHERE user_type='user' AND user_id=41 AND key_hash='totp-recovery-hash' AND state='active'`).Scan(&count); err != nil || count != 1 {
		t.Errorf("migrated TOTP recovery-key rows = %d, err=%v", count, err)
	}
	var backupCodes sql.NullString
	if err := testStoreQueryRow(db.usersStore, `SELECT backup_codes FROM totp_secrets WHERE user_type='user' AND user_id=41`).Scan(&backupCodes); err != nil || backupCodes.Valid {
		t.Errorf("legacy recovery value was not cleared after migration: valid=%v err=%v", backupCodes.Valid, err)
	}
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='mfa_recovery_codes'`).Scan(&count); err != nil || count != 1 {
		t.Errorf("legacy recovery-key table was not retained: count=%d err=%v", count, err)
	}
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM mfa_recovery_codes WHERE code_hash='recovery-hash'`).Scan(&count); err != nil || count != 1 {
		t.Errorf("legacy recovery-key row was not retained: count=%d err=%v", count, err)
	}
	var legacyTableCount int
	if err := testStoreQueryRow(db.usersStore, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='passkey_ceremonies'`).Scan(&legacyTableCount); err != nil || legacyTableCount != 1 {
		t.Fatalf("legacy passkey ceremony table was not retained: count=%d err=%v", legacyTableCount, err)
	}
}

func TestLegacyUserLanguageColumnRemainsOnExistingSQLiteSchema(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "legacy-users.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("initial EnsureSchema: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `ALTER TABLE users ADD COLUMN language TEXT`); err != nil {
		t.Fatalf("add legacy language column: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO users(username,password,language) VALUES('language-legacy','hash','fr')`); err != nil {
		t.Fatalf("insert legacy language value: %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("repeat EnsureSchema: %v", err)
	}
	var language string
	if err := testStoreQueryRow(db.usersStore, `SELECT language FROM users WHERE username='language-legacy'`).Scan(&language); err != nil || language != "fr" {
		t.Fatalf("legacy language value = %q, err=%v", language, err)
	}
}

func TestDatabaseDriverRecordsExecAndQueryMetrics(t *testing.T) {
	metrics, err := appmetrics.New(appmetrics.Options{ProjectName: "postelyra"})
	if err != nil {
		t.Fatal(err)
	}
	SetMetrics(metrics)
	t.Cleanup(func() { SetMetrics(nil) })
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "metrics.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := testStoreExec(db.serverStore, `CREATE TABLE metrics_probe (id INTEGER PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(db.serverStore, `INSERT INTO metrics_probe (value) VALUES (?)`, "sample"); err != nil {
		t.Fatal(err)
	}
	var value string
	if err := testStoreQueryRow(db.serverStore, `SELECT value FROM metrics_probe WHERE id = ?`, 1).Scan(&value); err != nil || value != "sample" {
		t.Fatalf("instrumented QueryRow = %q, %v", value, err)
	}
	if got := testutil.ToFloat64(metrics.DBQueries.WithLabelValues("insert", "metrics_probe")); got != 1 {
		t.Errorf("recorded insert queries = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.DBQueries.WithLabelValues("select", "metrics_probe")); got != 1 {
		t.Errorf("recorded select queries = %v, want 1", got)
	}
}

func TestSecurityThanksSchemaUpdatesExistingTableIdempotently(t *testing.T) {
	serverPath := filepath.Join(t.TempDir(), "server.db")
	legacy, err := sql.Open("sqlite", serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`CREATE TABLE security_thanks (tracking_id VARCHAR(32) PRIMARY KEY, credit VARCHAR(120) NOT NULL, severity VARCHAR(16) NOT NULL, disclosed_on DATE NOT NULL)`); err != nil {
		_ = legacy.Close()
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO security_thanks(tracking_id,credit,severity,disclosed_on) VALUES('sec_0123456789abcdef','Researcher','high','2026-01-01')`); err != nil {
		_ = legacy.Close()
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = serverPath
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for run := 0; run < 2; run++ {
		if err := db.EnsureSchema(); err != nil {
			t.Fatalf("EnsureSchema run %d: %v", run+1, err)
		}
	}
	var visible bool
	var order int
	if err := testStoreQueryRow(db.serverStore, `SELECT visible,sort_order FROM security_thanks WHERE tracking_id='sec_0123456789abcdef'`).Scan(&visible, &order); err != nil {
		t.Fatal(err)
	}
	if !visible || order != 0 {
		t.Fatalf("migrated acknowledgment defaults = visible %t, order %d", visible, order)
	}
}

func TestCloseHandlesNilAndSharedConnections(t *testing.T) {
	if err := (&DB{}).Close(); err != nil {
		t.Fatalf("Close nil db: %v", err)
	}
	conn, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "shared.db"))
	if err != nil {
		t.Fatal(err)
	}
	sharedStore := &Store{writeDB: conn, readDB: conn}
	if err := (&DB{serverStore: sharedStore, usersStore: sharedStore}).Close(); err != nil {
		t.Fatalf("Close shared connection: %v", err)
	}
}

func TestSharedUserOrganizationNamespaceMigration(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO users (username,password) VALUES ('LegacyUser','hash')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO orgs (slug,name,owner_id) VALUES ('legacy-org','Legacy Org',1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("namespace migration: %v", err)
	}
	for name, kind := range map[string]string{"legacyuser": "user", "legacy-org": "org"} {
		var stored string
		if err := testStoreQueryRow(db.usersStore, `SELECT identity_type FROM user_org_names WHERE name=?`, name).Scan(&stored); err != nil || stored != kind {
			t.Errorf("namespace entry %q = %q, err=%v; want %q", name, stored, err, kind)
		}
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("repeated namespace migration: %v", err)
	}
}

func TestSharedUserOrganizationNamespaceRejectsLegacyCollision(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO users (username,password) VALUES ('collision','hash')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO orgs (slug,name,owner_id) VALUES ('Collision','Collision',1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(); err == nil || !strings.Contains(err.Error(), "conflicts with organization slug") {
		t.Fatalf("legacy identity collision error = %v", err)
	}
}

func TestReservedAdminUsernameMigrationRenamesAndAudits(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("initial EnsureSchema: %v", err)
	}
	if err := logger.Init(logger.Config{LogDir: t.TempDir()}); err != nil {
		t.Fatalf("initialize test logger: %v", err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO admins (username,password,email,enabled) VALUES ('settings-2','hash','other@example.test',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := testStoreExec(db.usersStore, `INSERT INTO admins (username,password,email,enabled) VALUES ('settings','hash','admin@example.test',1)`); err != nil {
		t.Fatal(err)
	}
	logger.ConfigureAuditMirror(func(record logger.AuditRecord) error {
		return db.MirrorAuditRecord(context.Background(), record)
	})
	t.Cleanup(func() {
		logger.ConfigureAuditMirror(func(logger.AuditRecord) error { return nil })
	})
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("migration EnsureSchema: %v", err)
	}
	var username string
	if err := testStoreQueryRow(db.usersStore, `SELECT username FROM admins WHERE email='admin@example.test'`).Scan(&username); err != nil {
		t.Fatal(err)
	}
	if username != "settings-3" {
		t.Fatalf("renamed admin username = %q, want settings-3", username)
	}
	var audits int
	if err := testStoreQueryRow(db.serverStore, `SELECT COUNT(*) FROM audit_log WHERE action='admin.username_renamed'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("username migration audit count = %d, err=%v", audits, err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("repeated EnsureSchema: %v", err)
	}
	if err := testStoreQueryRow(db.serverStore, `SELECT COUNT(*) FROM audit_log WHERE action='admin.username_renamed'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("repeated migration audit count = %d, err=%v", audits, err)
	}
}

func TestSchemaErrorClassifiers(t *testing.T) {
	for _, value := range []string{"duplicate column name", "column already exists", "Duplicate column name", "Column names in each table must be unique"} {
		if !isColumnExistsError(errString(value)) {
			t.Errorf("isColumnExistsError(%q) = false", value)
		}
	}
	if isColumnExistsError(nil) || isColumnExistsError(errString("database locked")) {
		t.Fatal("isColumnExistsError accepted a non-duplicate error")
	}
	for _, value := range []string{"SQLSTATE 40001", "1213 deadlock"} {
		if !isSerializationError(errString(value)) {
			t.Errorf("isSerializationError(%q) = false", value)
		}
	}
	if isSerializationError(nil) || isSerializationError(errString("syntax error")) {
		t.Fatal("isSerializationError accepted a non-serialization error")
	}
}

func TestRemoteSchemaUses64BitAndYear2038SafeTypes(t *testing.T) {
	statement := "CREATE TABLE sample (id INTEGER PRIMARY KEY AUTOINCREMENT, epoch INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, raw_timestamp TEXT NOT NULL)"
	for driver, required := range map[string][]string{
		"pgx":       {"BIGINT", "TIMESTAMPTZ", "EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)"},
		"mysql":     {"BIGINT", "DATETIME", "UNIX_TIMESTAMP()"},
		"sqlserver": {"BIGINT", "DATETIME2", "NVARCHAR(MAX)", "DATEDIFF_BIG(SECOND"},
	} {
		adapted := adaptSchemaStatement(driver, statement)
		for _, fragment := range required {
			if !strings.Contains(adapted, fragment) {
				t.Errorf("%s schema %q missing %q", driver, adapted, fragment)
			}
		}
		if strings.Contains(adapted, " INTEGER ") || strings.Contains(adapted, " INT ") {
			t.Errorf("%s schema retains a 32-bit integer type: %q", driver, adapted)
		}
	}
	indexed := adaptSchemaStatement("mysql", "CREATE TABLE sample (key TEXT PRIMARY KEY, unique_key TEXT NOT NULL UNIQUE)")
	for _, fragment := range []string{"`key` VARCHAR(255) PRIMARY KEY", "unique_key VARCHAR(255) NOT NULL UNIQUE"} {
		if !strings.Contains(indexed, fragment) {
			t.Errorf("mysql indexed text schema %q missing %q", indexed, fragment)
		}
	}
	identity := adaptSchemaStatement("mysql", "CREATE TABLE admins (source TEXT NOT NULL DEFAULT 'local', external_id TEXT)")
	for _, fragment := range []string{"source VARCHAR(255) NOT NULL DEFAULT 'local'", "external_id VARCHAR(255)"} {
		if !strings.Contains(identity, fragment) {
			t.Errorf("mysql identity schema %q missing %q", identity, fragment)
		}
	}
	composite := adaptSchemaStatement("mysql", "CREATE TABLE daily_counts (user_id BIGINT NOT NULL, day TEXT NOT NULL, PRIMARY KEY(user_id,day))")
	if !strings.Contains(composite, "day VARCHAR(255) NOT NULL") {
		t.Errorf("mysql composite text key schema = %q", composite)
	}
	pendingEmail := adaptSchemaStatement("mysql", "CREATE TABLE invites (pending_email TEXT)")
	if !strings.Contains(pendingEmail, "pending_email VARCHAR(255)") {
		t.Errorf("mysql pending email schema = %q", pendingEmail)
	}
	ownerType := adaptSchemaStatement("mysql", "CREATE TABLE credentials (user_type TEXT NOT NULL, user_id BIGINT NOT NULL, UNIQUE(user_type,user_id))")
	if !strings.Contains(ownerType, "user_type VARCHAR(255) NOT NULL") {
		t.Errorf("mysql polymorphic key schema = %q", ownerType)
	}
	foreignKey := adaptSchemaStatement("mysql", "CREATE TABLE agent_metrics (agent_id TEXT NOT NULL REFERENCES agents(id))")
	if !strings.Contains(foreignKey, "agent_id VARCHAR(255) NOT NULL REFERENCES agents(id)") {
		t.Errorf("mysql referenced text key schema = %q", foreignKey)
	}
	researcherComment := adaptSchemaStatement("mysql", "CREATE TABLE reports (researcher_comment TEXT NOT NULL DEFAULT '')")
	if !strings.Contains(researcherComment, "researcher_comment VARCHAR(2000) NOT NULL DEFAULT ''") {
		t.Errorf("mysql researcher comment schema = %q", researcherComment)
	}
	keyserverPublication := adaptSchemaStatement("mysql", "CREATE TABLE key_metadata (keyservers_published TEXT NOT NULL DEFAULT '[]')")
	if !strings.Contains(keyserverPublication, "keyservers_published TEXT NOT NULL") || strings.Contains(keyserverPublication, "keyservers_published TEXT NOT NULL DEFAULT") {
		t.Errorf("mysql keyserver publication schema = %q", keyserverPublication)
	}
	authMethod := adaptSchemaStatement("mysql", "CREATE TABLE sessions (auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password','token')))")
	if !strings.Contains(authMethod, "auth_method VARCHAR(255) NOT NULL DEFAULT 'password'") {
		t.Errorf("mysql checked text default schema = %q", authMethod)
	}
	samlID := adaptSchemaStatement("mysql", "ALTER TABLE admin_sessions ADD COLUMN saml_name_id TEXT NOT NULL DEFAULT ''")
	if samlID != "ALTER TABLE admin_sessions ADD COLUMN saml_name_id TEXT NOT NULL" {
		t.Errorf("mysql SAML identifier schema = %q", samlID)
	}
	snapshot := adaptSchemaStatement("mysql", "CREATE TABLE compliance_reports (snapshot TEXT NOT NULL DEFAULT '')")
	if snapshot != "CREATE TABLE compliance_reports (snapshot TEXT NOT NULL)" {
		t.Errorf("mysql compliance snapshot schema = %q", snapshot)
	}
	standard := adaptSchemaStatement("mysql", "CREATE TABLE compliance_reports (standard TEXT NOT NULL DEFAULT '')")
	if standard != "CREATE TABLE compliance_reports (standard VARCHAR(255) NOT NULL DEFAULT '')" {
		t.Errorf("mysql compliance standard schema = %q", standard)
	}
	containment := adaptSchemaStatement("mysql", "CREATE TABLE compliance_breaches (containment TEXT NOT NULL DEFAULT '')")
	if containment != "CREATE TABLE compliance_breaches (containment VARCHAR(255) NOT NULL DEFAULT '')" {
		t.Errorf("mysql text default schema = %q", containment)
	}
	status := adaptSchemaStatement("mysql", "CREATE TABLE mail_servers (status TEXT DEFAULT 'unknown')")
	if status != "CREATE TABLE mail_servers (status VARCHAR(255) DEFAULT 'unknown')" {
		t.Errorf("mysql nullable text default schema = %q", status)
	}
	sqlServerIndexed := adaptSchemaStatement("sqlserver", "CREATE TABLE nodes (id TEXT PRIMARY KEY, owner TEXT NOT NULL, PRIMARY KEY(owner,id))")
	for _, fragment := range []string{"id VARCHAR(255) PRIMARY KEY", "owner VARCHAR(255) NOT NULL"} {
		if !strings.Contains(sqlServerIndexed, fragment) {
			t.Errorf("SQL Server indexed text schema %q missing %q", sqlServerIndexed, fragment)
		}
	}
	sqlServerBoolean := adaptSchemaStatement("sqlserver", "CREATE TABLE routes (enabled BOOLEAN NOT NULL DEFAULT TRUE, disabled BOOLEAN DEFAULT FALSE)")
	if sqlServerBoolean != "CREATE TABLE routes (enabled BIT NOT NULL DEFAULT 1, disabled BIT DEFAULT 0)" {
		t.Errorf("SQL Server boolean defaults = %q", sqlServerBoolean)
	}
	sqlServerBlob := adaptSchemaStatement("sqlserver", "CREATE TABLE reports (body_enc BLOB NOT NULL)")
	if sqlServerBlob != "CREATE TABLE reports (body_enc VARBINARY(MAX) NOT NULL)" {
		t.Errorf("SQL Server blob schema = %q", sqlServerBlob)
	}
	sqlServerAdd := adaptSchemaStatement("sqlserver", "ALTER TABLE reports ADD COLUMN state TEXT NOT NULL DEFAULT 'new'")
	if sqlServerAdd != "ALTER TABLE reports ADD state NVARCHAR(MAX) NOT NULL DEFAULT 'new'" {
		t.Errorf("SQL Server add column schema = %q", sqlServerAdd)
	}
	sqlServerLength := adaptSchemaStatement("sqlserver", "CREATE TABLE cleanup (target TEXT CHECK(length(target)<=255))")
	if sqlServerLength != "CREATE TABLE cleanup (target NVARCHAR(MAX) CHECK(LEN(target)<=255))" {
		t.Errorf("SQL Server length check = %q", sqlServerLength)
	}
	indexedColumns := sqlServerIndexedColumns("audit_log", nil, []string{"CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category)"})
	sqlServerAudit := adaptSQLServerIndexedColumns("CREATE TABLE audit_log (category NVARCHAR(MAX) NOT NULL, details NVARCHAR(MAX))", indexedColumns)
	if !strings.Contains(sqlServerAudit, "category VARCHAR(255) NOT NULL") || !strings.Contains(sqlServerAudit, "details NVARCHAR(MAX)") {
		t.Errorf("SQL Server indexed audit columns = %q", sqlServerAudit)
	}
	sqlServerKey := (&DB{driver: "sqlserver"}).bind(`SELECT key FROM srv_cluster_state WHERE key=?`)
	if sqlServerKey != "SELECT [key] FROM srv_cluster_state WHERE [key]=@p1" {
		t.Errorf("SQL Server reserved key query = %q", sqlServerKey)
	}
	sqlServerIndex := adaptSQLServerIndexStatement("CREATE INDEX IF NOT EXISTS idx_sample_owner ON sample(owner)")
	if sqlServerIndex != "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'idx_sample_owner' AND object_id = OBJECT_ID(N'sample')) CREATE INDEX [idx_sample_owner] ON sample(owner)" {
		t.Errorf("SQL Server idempotent index schema = %q", sqlServerIndex)
	}
	sqlServerInsert := adaptSQLServerInsertIgnore("INSERT OR IGNORE INTO srv_config_meta (id, version) VALUES (1, 1)")
	if sqlServerInsert != "IF NOT EXISTS (SELECT 1 FROM srv_config_meta WHERE id=1) INSERT INTO srv_config_meta (id, version) VALUES (1, 1)" {
		t.Errorf("SQL Server idempotent insert = %q", sqlServerInsert)
	}
	textDefault := adaptSchemaStatement("mysql", "CREATE TABLE audit_log (level TEXT NOT NULL DEFAULT 'info')")
	if !strings.Contains(textDefault, "level VARCHAR(255) NOT NULL DEFAULT 'info'") {
		t.Errorf("mysql nonempty text default schema = %q", textDefault)
	}
	query := (&DB{driver: "mysql"}).bind(`SELECT key FROM srv_cluster_state WHERE key=?`)
	if query != "SELECT `key` FROM srv_cluster_state WHERE `key`=?" {
		t.Errorf("mysql reserved key query = %q", query)
	}
	groups := adaptSchemaStatement("mysql", "CREATE TABLE admins (groups TEXT)")
	if groups != "CREATE TABLE admins (`groups` TEXT)" {
		t.Errorf("mysql reserved groups column = %q", groups)
	}
	groupsDefault := adaptSchemaStatement("mysql", "CREATE TABLE auth (groups TEXT NOT NULL DEFAULT '[]')")
	if groupsDefault != "CREATE TABLE auth (`groups` VARCHAR(255) NOT NULL DEFAULT '[]')" {
		t.Errorf("mysql reserved groups default = %q", groupsDefault)
	}
	insert := adaptSchemaStatement("mysql", "INSERT OR IGNORE INTO sample (id) VALUES (1)")
	if insert != "INSERT IGNORE INTO sample (id) VALUES (1)" {
		t.Errorf("mysql ignore insert = %q", insert)
	}
}

func TestEnsureAppSecretPersistsRandomSecretAndRejectsCorruption(t *testing.T) {
	conn, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "secrets.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Exec(`CREATE TABLE app_secrets(name TEXT PRIMARY KEY,value TEXT NOT NULL,updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	db := &DB{serverStore: &Store{writeDB: conn, readDB: conn, sqlite: true}}
	first, err := db.EnsureAppSecret("cookie_signing_key")
	if err != nil || len(first) != 32 {
		t.Fatalf("EnsureAppSecret = %d bytes, %v", len(first), err)
	}
	second, err := db.EnsureAppSecret("cookie_signing_key")
	if err != nil || string(first) != string(second) {
		t.Fatalf("secret was not stable after reload: %v", err)
	}
	if _, err := conn.Exec(`UPDATE app_secrets SET value='bad' WHERE name='cookie_signing_key'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnsureAppSecret("cookie_signing_key"); err == nil {
		t.Fatal("EnsureAppSecret accepted corrupted persisted data")
	}
}

func TestMigrateTOTPConstraintScopesIDsByIdentityType(t *testing.T) {
	conn, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "totp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_, err = conn.Exec(`CREATE TABLE totp_secrets (id INTEGER PRIMARY KEY AUTOINCREMENT, user_type TEXT NOT NULL, user_id INTEGER NOT NULL UNIQUE, secret TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending_setup', pending_expires_at INTEGER, created_at INTEGER NOT NULL DEFAULT 0, last_used INTEGER)`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`INSERT INTO totp_secrets (user_type, user_id, secret) VALUES ('admin', 7, 'encrypted')`); err != nil {
		t.Fatal(err)
	}
	db := &DB{usersStore: &Store{writeDB: conn, readDB: conn, sqlite: true}, driver: "sqlite"}
	if err := db.migrateTOTPUserScopeUnique(); err != nil {
		t.Fatalf("migrateTOTPUserScopeUnique: %v", err)
	}
	if _, err := conn.Exec(`INSERT INTO totp_secrets (user_type, user_id, secret) VALUES ('user', 7, 'encrypted')`); err != nil {
		t.Fatalf("same numeric ID for a different identity type should be allowed: %v", err)
	}
	if _, err := conn.Exec(`INSERT INTO totp_secrets (user_type, user_id, secret) VALUES ('admin', 7, 'duplicate')`); err == nil {
		t.Fatal("duplicate identity scoped TOTP record should be rejected")
	}
}

type testError string

func (e testError) Error() string { return string(e) }

func errString(value string) error { return testError(strings.TrimSpace(value)) }

func TestSQLiteUsersDSNUsesSiblingUsersDatabase(t *testing.T) {
	for _, test := range []struct {
		name  string
		input string
		want  string
	}{
		{name: "custom filename", input: "/var/lib/webappsgo/postelyra/remote.db", want: "/var/lib/webappsgo/postelyra/users.db"},
		{name: "query options", input: "/var/lib/webappsgo/postelyra/server.db?_pragma=journal_mode(WAL)", want: "/var/lib/webappsgo/postelyra/users.db?_pragma=journal_mode(WAL)"},
		{name: "file URL", input: "file:///var/lib/webappsgo/postelyra/server.db?mode=rwc", want: "file:///var/lib/webappsgo/postelyra/users.db?mode=rwc"},
		{name: "memory", input: ":memory:", want: ":memory:"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := sqliteUsersDSN(test.input); got != test.want {
				t.Fatalf("sqliteUsersDSN(%q) = %q, want %q", test.input, got, test.want)
			}
		})
	}
}

func TestConnectRejectsInvalidDatabaseURLWithoutSQLiteFallback(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "must-not-create.db")
	cfg.Server.Database.URL = "jdbc:postgresql://db.example.test/postelyra"
	cfg.Server.Database.URLInvalid = true
	db, err := Connect(cfg)
	if err == nil || db != nil || !strings.Contains(err.Error(), "database URL is invalid") {
		t.Fatalf("invalid URL connection = %#v, %v", db, err)
	}
	if _, err := os.Stat(cfg.Server.Database.Name); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid URL created a fallback SQLite database: stat error %v", err)
	}
}
