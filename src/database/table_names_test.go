package database

import (
	"context"
	"database/sql"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
)

func TestRewriteTableNamesCoversSQLContextsAndPreservesValues(t *testing.T) {
	mapping := map[string]string{
		"app_secrets":          "srv_app_secrets",
		"admins":               "usr_admins",
		"mail_delivery_events": "usr_mail_delivery_events",
		"mail_messages":        "usr_mail_messages",
		"users":                "usr_users",
	}
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "create table",
			in:   `CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY)`,
			want: `CREATE TABLE IF NOT EXISTS srv_app_secrets (name TEXT PRIMARY KEY)`,
		},
		{
			name: "insert and select",
			in:   `INSERT INTO admins(id,name) VALUES(?, 'FROM app_secrets'); SELECT name FROM app_secrets`,
			want: `INSERT INTO usr_admins(id,name) VALUES(?, 'FROM app_secrets'); SELECT name FROM srv_app_secrets`,
		},
		{
			name: "alter and index",
			in:   `ALTER TABLE IF EXISTS app_secrets ADD COLUMN version INTEGER; CREATE INDEX idx_secret_name ON app_secrets(name)`,
			want: `ALTER TABLE IF EXISTS srv_app_secrets ADD COLUMN version INTEGER; CREATE INDEX idx_secret_name ON srv_app_secrets(name)`,
		},
		{
			name: "migration quoted identifier escape",
			in:   `ALTER TABLE "admins" RENAME TO "usr_admins"`,
			want: `ALTER TABLE "admins" RENAME TO "usr_admins"`,
		},
		{
			name: "comment and string are preserved",
			in:   "-- FROM app_secrets\nSELECT 'UPDATE admins' AS note FROM app_secrets",
			want: "-- FROM app_secrets\nSELECT 'UPDATE admins' AS note FROM srv_app_secrets",
		},
		{
			name: "correlated table qualifiers",
			in:   `UPDATE mail_delivery_events SET envelope_from=(SELECT sender FROM mail_messages WHERE mail_messages.id=mail_delivery_events.message_id AND mail_messages.org_id=mail_delivery_events.org_id) WHERE envelope_from=''`,
			want: `UPDATE usr_mail_delivery_events SET envelope_from=(SELECT sender FROM usr_mail_messages WHERE usr_mail_messages.id=usr_mail_delivery_events.message_id AND usr_mail_messages.org_id=usr_mail_delivery_events.org_id) WHERE envelope_from=''`,
		},
		{
			name: "aliased table qualifiers remain aliases",
			in:   `SELECT admins.id FROM users AS admins WHERE admins.id=?`,
			want: `SELECT admins.id FROM usr_users AS admins WHERE admins.id=?`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := rewriteTableNames(test.in, mapping); got != test.want {
				t.Fatalf("rewriteTableNames() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRewriteTableNamesMapsRealMailSchemaCorrelation(t *testing.T) {
	statement := `UPDATE mail_delivery_events SET envelope_from=COALESCE(NULLIF((SELECT sender FROM mail_messages WHERE mail_messages.id=mail_delivery_events.message_id AND mail_messages.org_id=mail_delivery_events.org_id),''),NULLIF((SELECT envelope_from FROM mail_native_queue WHERE mail_native_queue.id=mail_delivery_events.message_id AND mail_native_queue.org_id=mail_delivery_events.org_id),''),'') WHERE envelope_from=''`
	got := rewriteTableNames(statement, remoteTableNames("pgx"))
	for _, identifier := range []string{
		"UPDATE usr_mail_delivery_events",
		"FROM usr_mail_messages WHERE usr_mail_messages.id=usr_mail_delivery_events.message_id",
		"usr_mail_messages.org_id=usr_mail_delivery_events.org_id",
		"FROM usr_mail_native_queue WHERE usr_mail_native_queue.id=usr_mail_delivery_events.message_id",
	} {
		if !strings.Contains(got, identifier) {
			t.Errorf("rewritten schema update lacks %q: %s", identifier, got)
		}
	}
}

func TestRemoteTableNamesMatchAIMDSharedDatabaseInventory(t *testing.T) {
	expected := map[string]string{
		"config": "srv_config", "config_meta": "srv_config_meta", "admin_sessions": "srv_admin_sessions",
		"rate_limits": "srv_rate_limits", "audit_log": "srv_audit_log", "scheduler_tasks": "srv_scheduler_tasks",
		"scheduler_history": "srv_scheduler_history", "backups": "srv_backups", "cluster_state": "srv_cluster_state",
		"app_secrets": "srv_app_secrets", "nodes": "srv_nodes", "cluster_join_tokens": "srv_cluster_join_tokens",
		"outbox": "srv_outbox", "replica_acks": "srv_replica_acks", "security_key_metadata": "srv_security_pgp_key_metadata",
		"admins": "usr_admins", "users": "usr_users", "tokens": "usr_tokens", "invites": "usr_invites",
		"password_resets": "usr_password_resets", "password_history": "usr_password_history",
		"email_verifications": "usr_email_verifications", "totp_secrets": "usr_totp_secrets", "passkeys": "usr_passkeys",
		"webauthn_users": "usr_webauthn_users", "webauthn_challenges": "usr_webauthn_challenges",
		"reauth_proofs": "usr_reauth_proofs", "partial_sessions": "usr_partial_sessions",
		"recovery_keys": "usr_recovery_keys", "recovery_acknowledgements": "usr_recovery_acknowledgements",
		"trusted_devices": "usr_trusted_devices", "user_sessions": "usr_user_sessions",
	}
	for _, driver := range []string{"pgx", "postgres", "mysql", "mariadb", "sqlserver", "mssql"} {
		names := remoteTableNames(driver)
		for logical, physical := range expected {
			if names[logical] != physical {
				t.Errorf("%s mapping for %s = %q, want %q", driver, logical, names[logical], physical)
			}
		}
	}
	for _, driver := range []string{"libsql", "turso"} {
		names := remoteTableNames(driver)
		wantCount := 0
		for logical, physical := range sharedTableNames {
			if clusterOnlyServerTable(logical) {
				if _, ok := names[logical]; ok {
					t.Errorf("%s unexpectedly maps cluster-only table %s", driver, logical)
				}
				continue
			}
			wantCount++
			if names[logical] != physical {
				t.Errorf("%s mapping for %s = %q, want %q", driver, logical, names[logical], physical)
			}
		}
		if len(names) != wantCount {
			t.Errorf("%s mapping count = %d, want %d non-cluster tables", driver, len(names), wantCount)
		}
	}
	if names := remoteTableNames("sqlite"); len(names) != 0 {
		t.Fatalf("SQLite primary unexpectedly has remote table mappings: %v", names)
	}
}

func TestRemoteTableNamesCoverEveryDeclaredSchemaTable(t *testing.T) {
	names := remoteTableNames("pgx")
	for _, statement := range serverCreateStatements {
		logical := schemaStatementTable(statement)
		if logical == "" || logical == "maintenance_probe" || strings.HasPrefix(logical, "srv_") {
			continue
		}
		if _, ok := names[logical]; !ok {
			t.Errorf("server schema table %q has no remote mapping", logical)
		}
	}
	userStatements := [][]string{usersCreateStatements, mailCreateStatements, caldavCreateStatements, carddavCreateStatements, mailingListCreateStatements, securityUsersCreateStatements}
	for _, statements := range userStatements {
		for _, statement := range statements {
			logical := schemaStatementTable(statement)
			if logical == "" || logical == "maintenance_probe" || strings.HasPrefix(logical, "srv_") {
				continue
			}
			if _, ok := names[logical]; !ok {
				t.Errorf("user schema table %q has no remote mapping", logical)
			}
		}
	}
	if names["security_key_metadata"] != "srv_security_pgp_key_metadata" {
		t.Fatalf("security key metadata mapping = %q", names["security_key_metadata"])
	}
}

func TestMFAChallengeAndReauthenticationSchemasMatchAIMDColumnContracts(t *testing.T) {
	expected := map[string][]string{
		"webauthn_challenges": {"id", "purpose", "user_type", "user_id", "binding", "challenge", "rp_id", "origin", "session_data", "expires_at", "used_at"},
		"reauth_proofs":       {"id", "user_id", "binding", "expires_at", "used_at"},
	}
	found := make(map[string]bool, len(expected))
	for _, statement := range usersCreateStatements {
		table := schemaStatementTable(statement)
		want, ok := expected[table]
		if !ok {
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(statement), "CREATE TABLE IF NOT EXISTS "+table+" ") {
			continue
		}
		open := strings.Index(statement, "(")
		close := strings.LastIndex(statement, ")")
		if open < 0 || close <= open {
			t.Fatalf("schema statement for %s has no column list: %q", table, statement)
		}
		var got []string
		for _, line := range strings.Split(statement[open+1:close], "\n") {
			fields := strings.Fields(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), ",")))
			if len(fields) != 0 {
				got = append(got, fields[0])
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s columns = %v, want %v", table, got, want)
		} else {
			for index := range want {
				if got[index] != want[index] {
					t.Errorf("%s column %d = %q, want %q (full columns %v)", table, index, got[index], want[index], got)
					break
				}
			}
		}
		found[table] = true
	}
	for table := range expected {
		if !found[table] {
			t.Errorf("no CREATE TABLE statement found for %s", table)
		}
	}
}

func TestSQLiteTableMappingAppliesToDDLAndRawTransactions(t *testing.T) {
	store, err := OpenSQLiteWithTableNames(filepath.Join(t.TempDir(), "mapped.db"), 1, map[string]string{"app_secrets": "srv_app_secrets"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value) VALUES(?,?)`, "marker", "srv_app_secrets")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var value string
	if err := store.Read(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name=?`, "marker").Scan(&value)
	}); err != nil {
		t.Fatal(err)
	}
	if value != "srv_app_secrets" {
		t.Fatalf("stored value = %q, want literal value preserved", value)
	}
	var physicalCount, logicalCount int
	if err := store.Read(ctx, func(query ReadQuerier) error {
		if err := query.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, "srv_app_secrets").Scan(&physicalCount); err != nil {
			return err
		}
		return query.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, "app_secrets").Scan(&logicalCount)
	}); err != nil {
		t.Fatal(err)
	}
	if physicalCount != 1 || logicalCount != 0 {
		t.Fatalf("physical table count=%d logical table count=%d", physicalCount, logicalCount)
	}
}

func TestLibSQLServerSchemaOmitsClusterOnlyTables(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "libsql-schema.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	db := &DB{serverStore: store, usersStore: store, driver: "libsql"}
	if err := db.ensureServerSchema(); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"nodes", "cluster_join_tokens", "srv_cluster_state", "srv_secrets"} {
		var count int
		if err := store.Read(context.Background(), func(query ReadQuerier) error {
			return query.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count)
		}); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("libSQL schema created cluster-only table %q", table)
		}
	}
}

func TestMirrorTableNameMigrationPreservesJournalMetadataAndRebuildsTriggers(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "cache.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	for _, statement := range []string{
		`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`CREATE TABLE cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark INTEGER NOT NULL)`,
		`CREATE TABLE mirror_journal (seq INTEGER PRIMARY KEY, table_name TEXT NOT NULL)`,
		`CREATE TRIGGER mirror_app_secrets_insert AFTER INSERT ON app_secrets BEGIN SELECT 1; END`,
		`INSERT INTO cache_meta(table_name,synced_at,watermark) VALUES('app_secrets','2026-01-01T00:00:00Z',1)`,
		`INSERT INTO mirror_journal(seq,table_name) VALUES(1,'app_secrets')`,
	} {
		if _, err := testStoreExec(store, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrateSQLiteMirrorTableNames(store, map[string]string{"app_secrets": "srv_app_secrets"}); err != nil {
		t.Fatal(err)
	}
	var physicalCount, legacyCount, triggerCount int
	var metaName, journalName string
	if err := store.Read(ctx, func(query ReadQuerier) error {
		if err := query.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='srv_app_secrets'`).Scan(&physicalCount); err != nil {
			return err
		}
		if err := query.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='app_secrets'`).Scan(&legacyCount); err != nil {
			return err
		}
		if err := query.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name LIKE 'mirror_%'`).Scan(&triggerCount); err != nil {
			return err
		}
		if err := query.QueryRowContext(ctx, `SELECT table_name FROM cache_meta`).Scan(&metaName); err != nil {
			return err
		}
		return query.QueryRowContext(ctx, `SELECT table_name FROM mirror_journal`).Scan(&journalName)
	}); err != nil {
		t.Fatal(err)
	}
	if physicalCount != 1 || legacyCount != 0 || triggerCount != 0 || metaName != "srv_app_secrets" || journalName != "srv_app_secrets" {
		t.Fatalf("migration state physical=%d legacy=%d triggers=%d cache_meta=%q journal=%q", physicalCount, legacyCount, triggerCount, metaName, journalName)
	}
}

func TestMirrorSyncUsesPrefixedRemoteSecretTable(t *testing.T) {
	ctx := context.Background()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	tableNames := remoteTableNames("libsql")
	remote, err := OpenSQLiteWithTableNames(filepath.Join(t.TempDir(), "remote.db"), 1, tableNames)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = remote.Close() })
	for _, statement := range []string{
		`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL, updated_at TEXT NOT NULL)`,
		`INSERT INTO app_secrets(name,value,version,updated_at) VALUES('cookie_signing_key','logical-secret',1,'2026-01-01T00:00:00Z')`,
	} {
		if _, err := testStoreExec(remote, statement); err != nil {
			t.Fatal(err)
		}
	}
	mirror, err := openMirror(remote, "libsql", filepath.Join(t.TempDir(), "cache.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mirror.close() })
	if _, err := testStoreExec(mirror.local, `CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := mirror.createJournalTriggers(ctx, mirror.appSecretTableName()); err != nil {
		t.Fatal(err)
	}
	if err := mirror.syncAll(ctx); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := mirror.local.Read(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='cookie_signing_key'`).Scan(&stored)
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatal("prefixed local mirror did not encrypt the remote application secret")
	}
}
