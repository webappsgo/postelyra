package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

const (
	defaultMirrorSyncInterval = 30 * time.Second
	defaultMirrorMaxAge       = time.Hour
)

var mirrorIdentifierPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type mirrorState struct {
	mu              sync.RWMutex
	encryptionKeyMu sync.RWMutex
	syncMu          sync.Mutex
	remoteMu        sync.RWMutex
	remote          *Store
	initialRemote   *Store
	retiredRemote   []*Store
	connect         func() (*Store, error)
	setupRemote     func(*Store) error
	local           *Store
	driver          string
	appSecretsTable string
	encryptionKey   string
	maxAge          time.Duration
	interval        time.Duration
	degraded        bool
	dirty           bool
	recovering      bool
	lastError       error
	lastAlert       time.Time
	degradedSince   time.Time
	eventSink       func(MirrorEvent)
	stop            chan struct{}
	stopped         chan struct{}
	closeOnce       sync.Once
	initialized     bool
	started         bool
}

func (m *mirrorState) encryptionKeySnapshot() string {
	if m == nil {
		return ""
	}
	m.encryptionKeyMu.RLock()
	defer m.encryptionKeyMu.RUnlock()
	return m.encryptionKey
}

// MirrorEvent reports state transitions to the server's audit and notification layers.
type MirrorEvent struct {
	Name      string
	Reason    string
	Table     string
	RowKey    string
	Since     time.Time
	Duration  time.Duration
	Replayed  int64
	Conflicts int64
}

type mirrorColumn struct {
	name       string
	primaryKey int
}

type mirrorJournalEntry struct {
	seq           int64
	table         string
	rowKey        string
	op            string
	rowData       string
	baseUpdatedAt sql.NullInt64
	baseRow       sql.NullString
	writtenAt     string
}

func openMirror(remote *Store, driver, path, encryptionKey string) (*mirrorState, error) {
	if strings.TrimSpace(driver) == "" || strings.TrimSpace(path) == "" {
		return nil, errors.New("remote database mirror requires a driver and local path")
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("remote database mirror path must be absolute")
	}
	cleanPath := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o700); err != nil {
		return nil, fmt.Errorf("create remote database mirror directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(cleanPath), 0o700); err != nil {
		return nil, fmt.Errorf("secure remote database mirror directory: %w", err)
	}
	tableNames := remoteTableNames(driver)
	local, err := OpenSQLite(cleanPath, 25)
	if err != nil {
		return nil, fmt.Errorf("open remote database SQLite mirror: %w", err)
	}
	if err := os.Chmod(cleanPath, 0o600); err != nil {
		_ = local.Close()
		return nil, fmt.Errorf("secure remote database mirror file before table migration: %w", err)
	}
	if err := migrateSQLiteMirrorTableNames(local, tableNames); err != nil {
		_ = local.Close()
		return nil, fmt.Errorf("migrate remote database mirror table names: %w", err)
	}
	if err := local.Close(); err != nil {
		return nil, fmt.Errorf("close remote database SQLite mirror before table mapping: %w", err)
	}
	local, err = OpenSQLiteWithTableNames(cleanPath, 25, tableNames)
	if err != nil {
		return nil, fmt.Errorf("reopen remote database SQLite mirror with table mapping: %w", err)
	}
	if err := os.Chmod(cleanPath, 0o600); err != nil {
		_ = local.Close()
		return nil, fmt.Errorf("secure remote database mirror file: %w", err)
	}
	state := &mirrorState{
		remote: remote, initialRemote: remote, local: local, driver: driver,
		appSecretsTable: tableNames["app_secrets"],
		encryptionKey:   encryptionKey,
		maxAge:          defaultMirrorMaxAge, interval: defaultMirrorSyncInterval,
		stop: make(chan struct{}), stopped: make(chan struct{}),
	}
	if state.appSecretsTable == "" {
		state.appSecretsTable = "app_secrets"
	}
	state.degraded = remote == nil
	if err := state.ensureMetadata(context.Background()); err != nil {
		_ = local.Close()
		return nil, err
	}
	return state, nil
}

func (m *mirrorState) appSecretTableName() string {
	if m == nil || m.appSecretsTable == "" {
		return "app_secrets"
	}
	return m.appSecretsTable
}

func migrateSQLiteMirrorTableNames(store *Store, tableNames map[string]string) error {
	if store == nil || len(tableNames) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	logicalNames := make([]string, 0, len(tableNames))
	for logical := range tableNames {
		logicalNames = append(logicalNames, logical)
	}
	sort.Strings(logicalNames)
	for _, logical := range logicalNames {
		physical := tableNames[logical]
		var logicalCount, physicalCount int
		if err := store.Read(ctx, func(query ReadQuerier) error {
			if err := query.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, logical).Scan(&logicalCount); err != nil {
				return err
			}
			return query.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, physical).Scan(&physicalCount)
		}); err != nil {
			return err
		}
		if logicalCount == 0 {
			continue
		}
		if physicalCount != 0 {
			return fmt.Errorf("both legacy table %q and prefixed table %q exist in the mirror", logical, physical)
		}
		if err := store.Write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE "`+logical+`" RENAME TO "`+physical+`"`); err != nil {
				return err
			}
			for _, metadataTable := range []string{"cache_meta", "mirror_journal"} {
				var count int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, metadataTable).Scan(&count); err != nil {
					return err
				}
				if count == 0 {
					continue
				}
				if _, err := tx.ExecContext(ctx, `UPDATE "`+metadataTable+`" SET table_name=? WHERE table_name=?`, physical, logical); err != nil {
					return err
				}
			}
			rows, err := tx.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'mirror_%'`)
			if err != nil {
				return err
			}
			var triggerNames []string
			for rows.Next() {
				var name string
				if err := rows.Scan(&name); err != nil {
					_ = rows.Close()
					return err
				}
				triggerNames = append(triggerNames, name)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			for _, name := range triggerNames {
				if _, err := tx.ExecContext(ctx, `DROP TRIGGER IF EXISTS "`+strings.ReplaceAll(name, `"`, `""`)+`"`); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return fmt.Errorf("rename legacy mirror table %q to %q: %w", logical, physical, err)
		}
	}
	return nil
}

func (m *mirrorState) ensureMetadata(ctx context.Context) error {
	for _, statement := range []string{
		`CREATE TABLE IF NOT EXISTS cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS mirror_journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, table_name TEXT NOT NULL, row_key TEXT NOT NULL, op TEXT NOT NULL CHECK(op IN ('insert','update','delete')), row_data TEXT, base_updated_at INTEGER, base_row TEXT, written_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS mirror_state (id INTEGER PRIMARY KEY CHECK(id=1), dirty INTEGER NOT NULL DEFAULT 0, recovering INTEGER NOT NULL DEFAULT 0, app_secrets_encrypted INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO mirror_state(id,dirty,recovering) VALUES(1,0,0) ON CONFLICT(id) DO NOTHING`,
	} {
		writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := m.local.exec(writeCtx, statement)
		cancel()
		if err != nil {
			return fmt.Errorf("initialize remote database mirror metadata: %w", err)
		}
	}
	columns, err := m.columns(ctx, "mirror_state")
	if err != nil {
		return fmt.Errorf("read remote database mirror state columns: %w", err)
	}
	hasSecretMarker := false
	for _, column := range columns {
		if column.name == "app_secrets_encrypted" {
			hasSecretMarker = true
			break
		}
	}
	if !hasSecretMarker {
		if _, err := m.local.exec(ctx, `ALTER TABLE mirror_state ADD COLUMN app_secrets_encrypted INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("add remote database mirror secret state: %w", err)
		}
	}
	var dirty int
	if err := m.local.scan(ctx, `SELECT dirty FROM mirror_state WHERE id=1`, nil, &dirty); err != nil {
		return fmt.Errorf("read remote database mirror state: %w", err)
	}
	m.dirty = dirty != 0
	return nil
}

func (m *mirrorState) initializeSchema(ctx context.Context) error {
	localDB := &DB{
		serverStore: m.local, usersStore: m.local, driver: "sqlite",
		tableNames: remoteTableNames(m.driver), includeClusterTables: clusterDatabaseDriver(m.driver),
	}
	if err := localDB.ensureServerSchema(); err != nil {
		return fmt.Errorf("initialize server schema in local mirror: %w", err)
	}
	if clusterDatabaseDriver(m.driver) {
		if err := localDB.ensureClusterSecretsSchema(); err != nil {
			return fmt.Errorf("initialize cluster secrets schema in local mirror: %w", err)
		}
	}
	if err := localDB.ensureUsersSchema(); err != nil {
		return fmt.Errorf("initialize user schema in local mirror: %w", err)
	}
	if err := localDB.EnsureSecuritySchema(); err != nil {
		return fmt.Errorf("initialize security schema in local mirror: %w", err)
	}
	if err := m.migrateAppSecretsMirror(ctx); err != nil {
		return err
	}
	tables, err := m.tableNames(ctx)
	if err != nil {
		return err
	}
	for _, table := range tables {
		if err := m.createJournalTriggers(ctx, table); err != nil {
			return fmt.Errorf("create mirror journal trigger for %s: %w", table, err)
		}
	}
	return nil
}

func (m *mirrorState) migrateAppSecretsMirror(ctx context.Context) error {
	key := m.encryptionKeySnapshot()
	if strings.TrimSpace(key) == "" {
		return errors.New("database mirror encryption key is unavailable")
	}
	var encrypted int
	if err := m.local.scan(ctx, `SELECT app_secrets_encrypted FROM mirror_state WHERE id=1`, nil, &encrypted); err != nil {
		return fmt.Errorf("read database mirror secret state: %w", err)
	}
	if encrypted != 0 {
		return nil
	}
	return m.local.Write(ctx, func(tx *sql.Tx) error {
		if err := m.dropTriggers(ctx, tx); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT name,value FROM app_secrets`)
		if err != nil {
			return err
		}
		values := make(map[string]string)
		for rows.Next() {
			var name, value string
			if err := rows.Scan(&name, &value); err != nil {
				_ = rows.Close()
				return err
			}
			values[name] = value
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for name, value := range values {
			ciphertext, err := config.EncryptSecret(key, value)
			if err != nil {
				return errors.New("encrypt legacy database mirror secret")
			}
			if _, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value=? WHERE name=?`, ciphertext, name); err != nil {
				return fmt.Errorf("migrate legacy database mirror secret %q: %w", name, err)
			}
		}
		if err := m.encryptLegacySecretJournal(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE mirror_state SET app_secrets_encrypted=1 WHERE id=1`); err != nil {
			return err
		}
		return m.restoreTriggers(ctx, tx)
	})
}

func (m *mirrorState) encryptLegacySecretJournal(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT seq,row_data,base_row FROM mirror_journal WHERE table_name=?`, m.appSecretTableName())
	if err != nil {
		return err
	}
	type journalRows struct {
		seq     int64
		rowData sql.NullString
		baseRow sql.NullString
	}
	entries := make([]journalRows, 0)
	for rows.Next() {
		var entry journalRows
		if err := rows.Scan(&entry.seq, &entry.rowData, &entry.baseRow); err != nil {
			_ = rows.Close()
			return err
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, entry := range entries {
		rowData, err := m.encryptSecretJournalRow(entry.rowData)
		if err != nil {
			return err
		}
		baseRow, err := m.encryptSecretJournalRow(entry.baseRow)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE mirror_journal SET row_data=?,base_row=? WHERE seq=?`, rowData, baseRow, entry.seq); err != nil {
			return fmt.Errorf("migrate legacy app secret journal entry %d: %w", entry.seq, err)
		}
	}
	return nil
}

func (m *mirrorState) encryptSecretJournalRow(raw sql.NullString) (any, error) {
	if !raw.Valid || raw.String == "" {
		return nil, nil
	}
	key := m.encryptionKeySnapshot()
	values, err := decodeMirrorJSON(raw.String)
	if err != nil {
		return nil, errors.New("decode legacy app secret journal data")
	}
	value, ok := values["value"].(string)
	if ok {
		ciphertext, err := config.EncryptSecret(key, value)
		if err != nil {
			return nil, errors.New("encrypt legacy app secret journal data")
		}
		values["value"] = ciphertext
	}
	encoded, err := json.Marshal(values)
	if err != nil {
		return nil, errors.New("encode migrated app secret journal data")
	}
	return string(encoded), nil
}

func (m *mirrorState) tableNames(ctx context.Context) ([]string, error) {
	var names []string
	err := m.local.Read(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('cache_meta','mirror_journal','mirror_state','rate_limits','srv_rate_limits') ORDER BY name`)
		if err != nil {
			return err
		}
		defer closeMirrorRows(rows, "list mirror tables")
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			if !mirrorIdentifierPattern.MatchString(name) {
				return fmt.Errorf("unsafe mirrored table name %q", name)
			}
			names = append(names, name)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return names, nil
}

func (m *mirrorState) columns(ctx context.Context, table string) ([]mirrorColumn, error) {
	if !mirrorIdentifierPattern.MatchString(table) {
		return nil, fmt.Errorf("unsafe mirrored table name %q", table)
	}
	var columns []mirrorColumn
	err := m.local.Read(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, `PRAGMA table_info("`+table+`")`)
		if err != nil {
			return err
		}
		defer closeMirrorRows(rows, "read mirror table columns")
		for rows.Next() {
			var cid, primaryKey int
			var name, dataType string
			var notNull int
			var defaultValue any
			if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				return err
			}
			if !mirrorIdentifierPattern.MatchString(name) {
				return fmt.Errorf("unsafe mirrored column name %q in %s", name, table)
			}
			columns = append(columns, mirrorColumn{name: name, primaryKey: primaryKey})
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(columns, func(i, j int) bool { return columns[i].primaryKey < columns[j].primaryKey })
	return columns, nil
}

func (m *mirrorState) createJournalTriggers(ctx context.Context, table string) error {
	columns, err := m.columns(ctx, table)
	if err != nil {
		return err
	}
	if len(columns) == 0 {
		return fmt.Errorf("table %s has no columns", table)
	}
	keys := make([]string, 0, len(columns))
	for _, column := range columns {
		if column.primaryKey != 0 {
			keys = append(keys, column.name)
		}
	}
	if len(keys) == 0 {
		return fmt.Errorf("table %s has no primary key for journal replay", table)
	}
	oldJSON, newJSON := mirrorJSON(columns, "OLD"), mirrorJSON(columns, "NEW")
	oldKey, newKey := mirrorKeyJSON(keys, "OLD"), mirrorKeyJSON(keys, "NEW")
	updatedColumn := "NULL"
	for _, column := range columns {
		if strings.EqualFold(column.name, "updated_at") {
			updatedColumn = `OLD."` + column.name + `"`
			break
		}
	}
	statements := []string{
		`CREATE TRIGGER IF NOT EXISTS "mirror_journal_` + table + `_insert" AFTER INSERT ON "` + table + `" BEGIN INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES('` + table + `',` + newKey + `,'insert',` + newJSON + `,NULL,NULL,strftime('%Y-%m-%dT%H:%M:%fZ','now')); END`,
		`CREATE TRIGGER IF NOT EXISTS "mirror_journal_` + table + `_update" AFTER UPDATE ON "` + table + `" BEGIN INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES('` + table + `',` + newKey + `,'update',` + newJSON + `,` + updatedColumn + `,` + oldJSON + `,strftime('%Y-%m-%dT%H:%M:%fZ','now')); END`,
		`CREATE TRIGGER IF NOT EXISTS "mirror_journal_` + table + `_delete" AFTER DELETE ON "` + table + `" BEGIN INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES('` + table + `',` + oldKey + `,'delete',NULL,` + updatedColumn + `,` + oldJSON + `,strftime('%Y-%m-%dT%H:%M:%fZ','now')); END`,
	}
	for _, statement := range statements {
		if _, err := m.local.exec(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

func mirrorJSON(columns []mirrorColumn, alias string) string {
	parts := make([]string, 0, len(columns)*2)
	for _, column := range columns {
		parts = append(parts, `'`+strings.ReplaceAll(column.name, `'`, `''`)+`'`)
		value := alias + `."` + column.name + `"`
		parts = append(parts, `CASE WHEN typeof(`+value+`)='blob' THEN json_object('$blob',hex(`+value+`)) ELSE `+value+` END`)
	}
	return `json_object(` + strings.Join(parts, `,`) + `)`
}

func mirrorKeyJSON(keys []string, alias string) string {
	parts := make([]string, 0, len(keys)*2)
	for _, key := range keys {
		parts = append(parts, `'`+strings.ReplaceAll(key, `'`, `''`)+`'`, alias+`."`+key+`"`)
	}
	return `json_object(` + strings.Join(parts, `,`) + `)`
}

func (m *mirrorState) markDirty(ctx context.Context, dirty bool) error {
	value := 0
	if dirty {
		value = 1
	}
	if _, err := m.local.exec(ctx, `UPDATE mirror_state SET dirty=? WHERE id=1`, value); err != nil {
		return err
	}
	m.mu.Lock()
	m.dirty = dirty
	m.mu.Unlock()
	return nil
}

func (m *mirrorState) isUsable(ctx context.Context) bool {
	m.mu.RLock()
	degraded, dirty := m.degraded, m.dirty
	m.mu.RUnlock()
	if dirty {
		return false
	}
	if degraded {
		var count, fresh int
		if err := m.local.scan(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('cache_meta','mirror_journal','mirror_state','rate_limits','srv_rate_limits')`, nil, &count); err != nil {
			return false
		}
		if err := m.local.scan(ctx, `SELECT COUNT(*) FROM cache_meta`, nil, &fresh); err != nil {
			return false
		}
		return count > 0 && count == fresh
	}
	var stale int
	cutoff := time.Now().UTC().Add(-m.maxAge).Format(time.RFC3339Nano)
	if err := m.local.scan(ctx, `SELECT COUNT(*) FROM cache_meta WHERE synced_at < ?`, []any{cutoff}, &stale); err != nil {
		return false
	}
	var tableCount, metaCount int
	if err := m.local.scan(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('cache_meta','mirror_journal','mirror_state','rate_limits','srv_rate_limits')`, nil, &tableCount); err != nil {
		return false
	}
	if err := m.local.scan(ctx, `SELECT COUNT(*) FROM cache_meta`, nil, &metaCount); err != nil {
		return false
	}
	return tableCount > 0 && tableCount == metaCount && stale == 0
}

func (m *mirrorState) read(ctx context.Context, fn func(ReadQuerier) error) error {
	m.mu.RLock()
	degraded := m.degraded
	recovering := m.recovering
	m.mu.RUnlock()
	if recovering {
		return errors.New("database is synchronizing from the remote primary")
	}
	if m.isUsable(ctx) {
		return m.local.Read(ctx, fn)
	}
	if degraded {
		return errors.New("database mirror is unavailable or stale while the remote database is degraded")
	}
	remote := m.currentRemote()
	if remote == nil {
		return errors.New("remote database is unavailable and no synced local mirror can be served")
	}
	return remote.Read(ctx, fn)
}

func (m *mirrorState) write(ctx context.Context, options *sql.TxOptions, callback func(*sql.Tx) error, bind func(string) string) error {
	m.mu.RLock()
	recovering := m.recovering
	m.mu.RUnlock()
	if recovering {
		return errors.New("database is synchronizing from the remote primary")
	}
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	m.mu.RLock()
	degraded := m.degraded
	recovering = m.recovering
	m.mu.RUnlock()
	if recovering {
		return errors.New("database is synchronizing from the remote primary")
	}
	remote := m.currentRemote()
	if degraded || remote == nil {
		if !m.isUsable(ctx) {
			return errors.New("database mirror is unavailable while the remote database is degraded")
		}
		return m.writeDegraded(ctx, options, callback, bind)
	}
	err := remote.WriteWithOptions(ctx, options, callback)
	if err != nil {
		if isDatabaseConnectionError(err) {
			m.mu.Lock()
			firstFailure := !m.degraded
			m.degraded, m.lastError = true, err
			m.mu.Unlock()
			if firstFailure {
				m.reportDegraded(err)
			}
			if !m.isUsable(ctx) {
				return err
			}
			return m.writeDegraded(ctx, options, callback, bind)
		}
		return err
	}
	var secretColumns []string
	var secretRows [][]any
	var secretErr error
	hasSecretTable, tableErr := m.hasLocalAppSecrets(ctx)
	if tableErr != nil {
		secretErr = tableErr
	} else if hasSecretTable {
		secretColumns, secretRows, secretErr = mirrorRows(ctx, remote, `SELECT name,value,version,updated_at FROM app_secrets`)
		if secretErr == nil {
			secretRows, secretErr = m.encryptAppSecretRows(secretColumns, secretRows)
		}
	}
	localErr := secretErr
	if localErr == nil {
		localErr = m.writeWithoutJournal(ctx, options, callback, bind, secretColumns, secretRows)
	}
	if localErr != nil {
		_ = m.markDirty(context.Background(), true)
		slog.Warn("remote database write succeeded but local mirror update failed; mirror reads are bypassed until sync", "error", localErr)
	}
	return nil
}

func (m *mirrorState) writeDegraded(ctx context.Context, options *sql.TxOptions, callback func(*sql.Tx) error, bind func(string) string) error {
	return m.local.WriteWithOptions(ctx, options, func(tx *sql.Tx) error {
		if err := installAppSecretWriteGuards(ctx, tx, m.appSecretTableName()); err != nil {
			return err
		}
		if err := callbackTxWithBinding(tx, callback, bind); err != nil {
			return err
		}
		return removeAppSecretWriteGuards(ctx, tx)
	})
}

func callbackTxWithBinding(tx *sql.Tx, callback func(*sql.Tx) error, bind func(string) string) error {
	return callback(tx)
}

func (m *mirrorState) writeWithoutJournal(ctx context.Context, options *sql.TxOptions, callback func(*sql.Tx) error, bind func(string) string, secretColumns []string, secretRows [][]any) error {
	return m.local.WriteWithOptions(ctx, options, func(tx *sql.Tx) error {
		if err := m.dropTriggers(ctx, tx); err != nil {
			return err
		}
		if err := callbackTxWithBinding(tx, callback, bind); err != nil {
			return err
		}
		if len(secretColumns) > 0 {
			if err := replaceAppSecretMirrorRows(ctx, tx, secretRows); err != nil {
				return err
			}
		}
		return m.restoreTriggers(ctx, tx)
	})
}

func replaceAppSecretMirrorRows(ctx context.Context, tx *sql.Tx, rows [][]any) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM app_secrets`); err != nil {
		return err
	}
	for _, row := range rows {
		if len(row) != 4 {
			return errors.New("remote application secret snapshot has an invalid row")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, row...); err != nil {
			return fmt.Errorf("update encrypted application secret mirror: %w", err)
		}
	}
	return nil
}

func (m *mirrorState) hasLocalAppSecrets(ctx context.Context) (bool, error) {
	var count int
	if err := m.local.scan(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, []any{m.appSecretTableName()}, &count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func installAppSecretWriteGuards(ctx context.Context, tx *sql.Tx, secretTable string) error {
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, secretTable).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		return nil
	}
	for _, operation := range []string{"INSERT", "UPDATE", "DELETE"} {
		name := "mirror_secret_guard_" + strings.ToLower(operation)
		statement := `CREATE TEMP TRIGGER "` + name + `" BEFORE ` + operation + ` ON main."` + secretTable + `" BEGIN SELECT RAISE(ABORT,'application secrets unavailable while database degraded'); END`
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("protect degraded application secret writes: %w", err)
		}
	}
	return nil
}

func removeAppSecretWriteGuards(ctx context.Context, tx *sql.Tx) error {
	for _, operation := range []string{"insert", "update", "delete"} {
		if _, err := tx.ExecContext(ctx, `DROP TRIGGER IF EXISTS temp."mirror_secret_guard_`+operation+`"`); err != nil {
			return fmt.Errorf("remove degraded application secret write guard: %w", err)
		}
	}
	return nil
}

func isDatabaseConnectionError(err error) bool {
	if err == nil {
		return false
	}
	var networkError net.Error
	if errors.As(err, &networkError) || errors.Is(err, driver.ErrBadConn) {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{"connection refused", "connection reset", "connection closed", "server closed the connection", "broken pipe", "network is unreachable", "no route to host", "dial tcp", "i/o timeout", "unexpected eof", "transport is closing"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func (m *mirrorState) dropTriggers(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'mirror_journal_%'`)
	if err != nil {
		return err
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return err
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, name := range names {
		if _, err := tx.ExecContext(ctx, `DROP TRIGGER IF EXISTS "`+strings.ReplaceAll(name, `"`, `""`)+`"`); err != nil {
			return err
		}
	}
	return nil
}

func (m *mirrorState) restoreTriggers(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('cache_meta','mirror_journal','mirror_state','rate_limits','srv_rate_limits') ORDER BY name`)
	if err != nil {
		return err
	}
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			_ = rows.Close()
			return err
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, table := range tables {
		if err := m.createJournalTriggersTx(ctx, tx, table); err != nil {
			return err
		}
	}
	return nil
}

func (m *mirrorState) createJournalTriggersTx(ctx context.Context, tx *sql.Tx, table string) error {
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info("`+table+`")`)
	if err != nil {
		return err
	}
	var columns []mirrorColumn
	for rows.Next() {
		var cid, primaryKey int
		var name, dataType string
		var notNull int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns = append(columns, mirrorColumn{name: name, primaryKey: primaryKey})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	return m.createJournalTriggersForColumns(ctx, tx, table, columns)
}

func (m *mirrorState) createJournalTriggersForColumns(ctx context.Context, tx *sql.Tx, table string, columns []mirrorColumn) error {
	keys := make([]string, 0, len(columns))
	for _, column := range columns {
		if column.primaryKey != 0 {
			keys = append(keys, column.name)
		}
	}
	if len(keys) == 0 {
		return fmt.Errorf("table %s has no primary key for journal replay", table)
	}
	oldJSON, newJSON := mirrorJSON(columns, "OLD"), mirrorJSON(columns, "NEW")
	oldKey, newKey := mirrorKeyJSON(keys, "OLD"), mirrorKeyJSON(keys, "NEW")
	updatedColumn := "NULL"
	for _, column := range columns {
		if strings.EqualFold(column.name, "updated_at") {
			updatedColumn = `OLD."` + column.name + `"`
			break
		}
	}
	statements := []string{
		`CREATE TRIGGER IF NOT EXISTS "mirror_journal_` + table + `_insert" AFTER INSERT ON "` + table + `" BEGIN INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES('` + table + `',` + newKey + `,'insert',` + newJSON + `,NULL,NULL,strftime('%Y-%m-%dT%H:%M:%fZ','now')); END`,
		`CREATE TRIGGER IF NOT EXISTS "mirror_journal_` + table + `_update" AFTER UPDATE ON "` + table + `" BEGIN INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES('` + table + `',` + newKey + `,'update',` + newJSON + `,` + updatedColumn + `,` + oldJSON + `,strftime('%Y-%m-%dT%H:%M:%fZ','now')); END`,
		`CREATE TRIGGER IF NOT EXISTS "mirror_journal_` + table + `_delete" AFTER DELETE ON "` + table + `" BEGIN INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES('` + table + `',` + oldKey + `,'delete',NULL,` + updatedColumn + `,` + oldJSON + `,strftime('%Y-%m-%dT%H:%M:%fZ','now')); END`,
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

func decodeMirrorJSON(raw string) (map[string]any, error) {
	var values map[string]any
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil, err
	}
	for key, value := range values {
		wrapped, ok := value.(map[string]any)
		if !ok || len(wrapped) != 1 {
			continue
		}
		hexValue, ok := wrapped["$blob"].(string)
		if !ok {
			continue
		}
		decoded, err := hex.DecodeString(hexValue)
		if err != nil {
			return nil, fmt.Errorf("decode binary mirror value %s: %w", key, err)
		}
		values[key] = decoded
	}
	return values, nil
}

func mirrorRows(ctx context.Context, store *Store, query string, args ...any) ([]string, [][]any, error) {
	var columns []string
	var data [][]any
	err := store.ReadWithTimeout(ctx, 60*time.Second, func(queryer ReadQuerier) error {
		var err error
		columns, data, err = mirrorRowsFromQuerier(ctx, queryer, query, args...)
		return err
	})
	return columns, data, err
}

func mirrorRowsFromQuerier(ctx context.Context, queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, query string, args ...any) ([]string, [][]any, error) {
	rows, err := queryer.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, nil, err
	}
	defer closeMirrorRows(rows, "read mirrored rows")
	columns, err := rows.Columns()
	if err != nil {
		return nil, nil, err
	}
	var data [][]any
	for rows.Next() {
		values := make([]any, len(columns))
		destinations := make([]any, len(columns))
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, nil, err
		}
		for index, value := range values {
			if bytes, ok := value.([]byte); ok {
				values[index] = append([]byte(nil), bytes...)
			}
		}
		data = append(data, values)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return columns, data, nil
}

func (m *mirrorState) syncAll(ctx context.Context) error {
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	m.mu.Lock()
	if m.recovering {
		m.mu.Unlock()
		return errors.New("database mirror synchronization is already running")
	}
	m.recovering = true
	m.dirty = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.recovering = false
		m.mu.Unlock()
	}()
	remote := m.currentRemote()
	if remote == nil {
		return errors.New("remote database is unavailable for mirror synchronization")
	}
	var journalCount int
	if err := m.local.scan(ctx, `SELECT COUNT(*) FROM mirror_journal`, nil, &journalCount); err != nil {
		return err
	}
	if journalCount != 0 {
		return errors.New("remote database mirror cannot be rebuilt while its journal is not empty")
	}
	if _, err := m.local.exec(ctx, `UPDATE mirror_state SET dirty=1,recovering=1 WHERE id=1`); err != nil {
		return err
	}
	tables, err := m.tableNames(ctx)
	if err != nil {
		return err
	}
	for _, table := range tables {
		tableCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		columns, rows, queryErr := mirrorRows(tableCtx, remote, `SELECT * FROM `+m.quoteIdentifier(table))
		if queryErr != nil {
			cancel()
			return fmt.Errorf("read remote mirror table %s: %w", table, queryErr)
		}
		if len(columns) == 0 {
			cancel()
			return fmt.Errorf("remote mirror table %s has no columns", table)
		}
		if table == m.appSecretTableName() {
			encryptedRows, encryptErr := m.encryptAppSecretRows(columns, rows)
			if encryptErr != nil {
				cancel()
				return encryptErr
			}
			rows = encryptedRows
		}
		watermark := mirrorWatermark(columns, rows)
		err := m.local.Write(tableCtx, func(tx *sql.Tx) error {
			if err := m.dropTriggers(tableCtx, tx); err != nil {
				return err
			}
			if _, err := tx.ExecContext(tableCtx, `DELETE FROM "`+table+`"`); err != nil {
				return err
			}
			placeholders := make([]string, len(columns))
			quotedColumns := make([]string, len(columns))
			for index, column := range columns {
				if !mirrorIdentifierPattern.MatchString(column) {
					return fmt.Errorf("unsafe column %q returned for mirrored table %s", column, table)
				}
				placeholders[index] = "?"
				quotedColumns[index] = `"` + column + `"`
			}
			insert := `INSERT INTO "` + table + `" (` + strings.Join(quotedColumns, ",") + `) VALUES (` + strings.Join(placeholders, ",") + `)`
			for _, row := range rows {
				if _, err := tx.ExecContext(tableCtx, insert, row...); err != nil {
					return fmt.Errorf("copy row into mirror table %s: %w", table, err)
				}
			}
			syncedAt := time.Now().UTC().Format(time.RFC3339Nano)
			if _, err := tx.ExecContext(tableCtx, `INSERT INTO cache_meta(table_name,synced_at,watermark) VALUES(?,?,?) ON CONFLICT(table_name) DO UPDATE SET synced_at=excluded.synced_at,watermark=excluded.watermark`, table, syncedAt, watermark); err != nil {
				return err
			}
			return m.restoreTriggers(tableCtx, tx)
		})
		cancel()
		if err != nil {
			return fmt.Errorf("replace remote mirror table %s: %w", table, err)
		}
	}
	if _, err := m.local.exec(ctx, `UPDATE mirror_state SET dirty=0,recovering=0 WHERE id=1`); err != nil {
		return err
	}
	m.mu.Lock()
	m.dirty = false
	m.mu.Unlock()
	return nil
}

func (m *mirrorState) syncIncremental(ctx context.Context) error {
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	remote := m.currentRemote()
	if remote == nil {
		return errors.New("remote database is unavailable for mirror synchronization")
	}
	tables, err := m.tableNames(ctx)
	if err != nil {
		return err
	}
	type tableSnapshot struct {
		name      string
		columns   []string
		rows      [][]any
		watermark int64
	}
	snapshots := make([]tableSnapshot, 0, len(tables))
	for _, table := range tables {
		queryCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		columns, rows, queryErr := mirrorRows(queryCtx, remote, `SELECT * FROM `+m.quoteIdentifier(table))
		cancel()
		if queryErr != nil {
			return fmt.Errorf("read remote mirror table %s: %w", table, queryErr)
		}
		if len(columns) == 0 {
			return fmt.Errorf("remote mirror table %s has no columns", table)
		}
		if table == m.appSecretTableName() {
			rows, queryErr = m.encryptAppSecretRows(columns, rows)
			if queryErr != nil {
				return queryErr
			}
		}
		snapshots = append(snapshots, tableSnapshot{name: table, columns: columns, rows: rows, watermark: mirrorWatermark(columns, rows)})
	}
	return m.local.Write(ctx, func(tx *sql.Tx) error {
		if err := m.dropTriggers(ctx, tx); err != nil {
			return err
		}
		syncedAt := time.Now().UTC().Format(time.RFC3339Nano)
		for _, snapshot := range snapshots {
			if _, err := tx.ExecContext(ctx, `DELETE FROM "`+snapshot.name+`"`); err != nil {
				return err
			}
			quotedColumns := make([]string, len(snapshot.columns))
			placeholders := make([]string, len(snapshot.columns))
			for index, column := range snapshot.columns {
				if !mirrorIdentifierPattern.MatchString(column) {
					return fmt.Errorf("unsafe column %q returned for mirrored table %s", column, snapshot.name)
				}
				quotedColumns[index], placeholders[index] = `"`+column+`"`, "?"
			}
			insert := `INSERT INTO "` + snapshot.name + `" (` + strings.Join(quotedColumns, ",") + `) VALUES (` + strings.Join(placeholders, ",") + `)`
			for _, row := range snapshot.rows {
				if _, err := tx.ExecContext(ctx, insert, row...); err != nil {
					return fmt.Errorf("copy row into mirror table %s: %w", snapshot.name, err)
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO cache_meta(table_name,synced_at,watermark) VALUES(?,?,?) ON CONFLICT(table_name) DO UPDATE SET synced_at=excluded.synced_at,watermark=excluded.watermark`, snapshot.name, syncedAt, snapshot.watermark); err != nil {
				return err
			}
		}
		return m.restoreTriggers(ctx, tx)
	})
}

func (m *mirrorState) encryptAppSecretRows(columns []string, rows [][]any) ([][]any, error) {
	key := m.encryptionKeySnapshot()
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("database mirror encryption key is unavailable")
	}
	valueIndex := -1
	for index, column := range columns {
		if strings.EqualFold(column, "value") {
			valueIndex = index
			break
		}
	}
	if valueIndex < 0 {
		return nil, errors.New("application secret mirror table has no value column")
	}
	result := make([][]any, len(rows))
	for rowIndex, row := range rows {
		if valueIndex >= len(row) {
			return nil, errors.New("application secret mirror row has no value")
		}
		result[rowIndex] = append([]any(nil), row...)
		value, ok := row[valueIndex].(string)
		if !ok {
			if bytes, isBytes := row[valueIndex].([]byte); isBytes {
				value, ok = string(bytes), true
			}
		}
		if !ok {
			return nil, errors.New("application secret mirror value has an invalid type")
		}
		ciphertext, err := config.EncryptSecret(key, value)
		if err != nil {
			return nil, errors.New("encrypt application secret for local mirror")
		}
		result[rowIndex][valueIndex] = ciphertext
	}
	return result, nil
}

func mirrorWatermark(columns []string, rows [][]any) int64 {
	index := -1
	for current, column := range columns {
		if strings.EqualFold(column, "updated_at") {
			index = current
			break
		}
	}
	if index < 0 {
		return 0
	}
	var watermark int64
	for _, row := range rows {
		if index >= len(row) {
			continue
		}
		if value := mirrorInt64(row[index]); value > watermark {
			watermark = value
		}
	}
	return watermark
}

func mirrorInt64(value any) int64 {
	switch typed := value.(type) {
	case int64:
		return typed
	case int:
		return int64(typed)
	case float64:
		return int64(typed)
	case []byte:
		if parsed, err := time.Parse(time.RFC3339Nano, string(typed)); err == nil {
			return parsed.UnixNano()
		}
		var parsed int64
		_, _ = fmt.Sscan(string(typed), &parsed)
		return parsed
	case string:
		if parsed, err := time.Parse(time.RFC3339Nano, typed); err == nil {
			return parsed.UnixNano()
		}
		var parsed int64
		_, _ = fmt.Sscan(typed, &parsed)
		return parsed
	default:
		return 0
	}
}

func (m *mirrorState) replayJournal(ctx context.Context, bind func(string) string) (int64, int64, error) {
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	if m.currentRemote() == nil {
		return 0, 0, errors.New("remote database is unavailable for mirror replay")
	}
	m.mu.Lock()
	if m.recovering {
		m.mu.Unlock()
		return 0, 0, errors.New("database mirror synchronization is already running")
	}
	m.recovering = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.recovering = false
		m.mu.Unlock()
	}()
	var replayed, conflicts int64
	for {
		entry, err := m.nextJournalEntry(ctx)
		if err != nil || entry == nil {
			return replayed, conflicts, err
		}
		conflict, localUpdated, remoteUpdated, applyErr := m.applyJournalEntry(ctx, *entry, bind)
		if applyErr != nil {
			return replayed, conflicts, applyErr
		}
		if conflict {
			conflicts++
			slog.Warn("db.sync_conflict", "table", entry.table, "row_key", entry.rowKey, "local_updated_at", localUpdated, "remote_updated_at", remoteUpdated)
			if err := m.recordRemoteAudit(ctx, "db.sync_conflict", map[string]any{"table": entry.table, "row_key": entry.rowKey, "local_updated_at": localUpdated, "remote_updated_at": remoteUpdated}); err != nil {
				return replayed, conflicts, fmt.Errorf("record remote mirror conflict audit: %w", err)
			}
		} else {
			replayed++
		}
		if _, err := m.local.exec(ctx, `DELETE FROM mirror_journal WHERE seq=?`, entry.seq); err != nil {
			return replayed, conflicts, fmt.Errorf("remove committed mirror journal entry %d: %w", entry.seq, err)
		}
	}
}

func (m *mirrorState) nextJournalEntry(ctx context.Context) (*mirrorJournalEntry, error) {
	entry := &mirrorJournalEntry{}
	var baseUpdated any
	var baseRow sql.NullString
	err := m.local.scan(ctx, `SELECT seq,table_name,row_key,op,row_data,base_updated_at,base_row,written_at FROM mirror_journal ORDER BY seq LIMIT 1`, nil,
		&entry.seq, &entry.table, &entry.rowKey, &entry.op, &entry.rowData, &baseUpdated, &baseRow, &entry.writtenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	entry.baseUpdatedAt = mirrorNullableInt64(baseUpdated)
	entry.baseRow = baseRow
	return entry, nil
}

func mirrorNullableInt64(value any) sql.NullInt64 {
	if value == nil {
		return sql.NullInt64{}
	}
	if timestamp, ok := value.(string); ok {
		if parsed, err := time.Parse(time.RFC3339Nano, timestamp); err == nil {
			return sql.NullInt64{Int64: parsed.UnixNano(), Valid: true}
		}
	}
	if timestamp, ok := value.([]byte); ok {
		if parsed, err := time.Parse(time.RFC3339Nano, string(timestamp)); err == nil {
			return sql.NullInt64{Int64: parsed.UnixNano(), Valid: true}
		}
	}
	return sql.NullInt64{Int64: mirrorInt64(value), Valid: true}
}

func (m *mirrorState) applyJournalEntry(ctx context.Context, entry mirrorJournalEntry, bind func(string) string) (bool, int64, int64, error) {
	if !mirrorIdentifierPattern.MatchString(entry.table) {
		return false, 0, 0, fmt.Errorf("unsafe table name in mirror journal: %q", entry.table)
	}
	columns, err := m.columns(ctx, entry.table)
	if err != nil {
		return false, 0, 0, err
	}
	keys := make([]string, 0, len(columns))
	columnNames := make([]string, 0, len(columns))
	for _, column := range columns {
		columnNames = append(columnNames, column.name)
		if column.primaryKey != 0 {
			keys = append(keys, column.name)
		}
	}
	keyValues, err := decodeMirrorJSON(entry.rowKey)
	if err != nil {
		return false, 0, 0, fmt.Errorf("decode mirror row key: %w", err)
	}
	where := make([]string, len(keys))
	for index, key := range keys {
		where[index] = m.quoteIdentifier(key) + "=?"
	}
	remote := m.currentRemote()
	if remote == nil {
		return false, 0, 0, errors.New("remote database is unavailable for journal replay")
	}
	query := `SELECT * FROM ` + m.quoteIdentifier(entry.table) + ` WHERE ` + strings.Join(where, " AND ")
	switch m.driver {
	case "sqlserver":
		query = `SELECT * FROM ` + m.quoteIdentifier(entry.table) + ` WITH (UPDLOCK,HOLDLOCK) WHERE ` + strings.Join(where, " AND ")
	case "pgx", "postgres", "postgresql", "mysql":
		query += " FOR UPDATE"
	}
	var rowData map[string]any
	if entry.rowData != "" {
		rowData, err = decodeMirrorJSON(entry.rowData)
		if err != nil {
			return false, 0, 0, fmt.Errorf("decode mirror journal row data: %w", err)
		}
		if entry.table == m.appSecretTableName() {
			if err := m.decryptSecretJournalRow(rowData); err != nil {
				return false, 0, 0, err
			}
		}
	}
	localUpdated := int64(0)
	if entry.baseUpdatedAt.Valid {
		localUpdated = entry.baseUpdatedAt.Int64
	}
	var conflict bool
	var remoteUpdated int64
	statement, args, err := m.journalStatement(entry.op, entry.table, keys, columnNames, keyValues, rowData)
	if err != nil {
		return false, localUpdated, remoteUpdated, err
	}
	if bind != nil {
		statement = bind(statement)
	}
	err = remote.WriteWithTimeout(ctx, 30*time.Second, nil, func(tx *sql.Tx) error {
		remoteColumns, remoteRows, err := mirrorRowsFromQuerier(ctx, tx, query, mirrorValues(keys, keyValues)...)
		if err != nil {
			return err
		}
		var remoteRow map[string]any
		if len(remoteRows) > 0 {
			remoteRow = make(map[string]any, len(remoteColumns))
			for index, name := range remoteColumns {
				remoteRow[name] = remoteRows[0][index]
			}
		}
		versioned := entry.baseUpdatedAt.Valid
		for _, column := range columns {
			if strings.EqualFold(column.name, "updated_at") && remoteRow != nil {
				remoteUpdated = mirrorInt64(remoteRow[column.name])
			}
		}
		alreadyApplied := false
		if entry.op == "insert" {
			alreadyApplied = remoteRow != nil && mirrorRowsEqual(remoteRow, rowData, columnNames)
			conflict = remoteRow != nil && !alreadyApplied
		} else if remoteRow == nil {
			alreadyApplied = entry.op == "delete"
			conflict = !alreadyApplied
		} else if versioned {
			alreadyApplied = entry.op == "update" && mirrorRowsEqual(remoteRow, rowData, columnNames)
			conflict = remoteUpdated != localUpdated && !alreadyApplied
		} else {
			base, decodeErr := decodeMirrorJSON(entry.baseRow.String)
			if decodeErr != nil {
				return fmt.Errorf("decode mirror journal base row: %w", decodeErr)
			}
			if entry.table == m.appSecretTableName() {
				if err := m.decryptSecretJournalRow(base); err != nil {
					return err
				}
			}
			alreadyApplied = entry.op == "update" && mirrorRowsEqual(remoteRow, rowData, columnNames)
			conflict = !mirrorRowsEqual(remoteRow, base, columnNames) && !alreadyApplied
		}
		if conflict || alreadyApplied {
			return nil
		}
		_, err = tx.ExecContext(ctx, statement, args...)
		return err
	})
	if err != nil {
		return false, localUpdated, remoteUpdated, err
	}
	return conflict, localUpdated, remoteUpdated, nil
}

func (m *mirrorState) decryptSecretJournalRow(row map[string]any) error {
	key := m.encryptionKeySnapshot()
	if strings.TrimSpace(key) == "" {
		return errors.New("database mirror encryption key is unavailable for secret journal replay")
	}
	value, ok := row["value"].(string)
	if !ok {
		return errors.New("application secret journal value is invalid")
	}
	plaintext, err := config.DecryptSecret(key, value)
	if err != nil {
		return errors.New("application secret journal value cannot be decrypted")
	}
	row["value"] = plaintext
	return nil
}

func closeMirrorRows(rows *sql.Rows, operation string) {
	if err := rows.Close(); err != nil {
		slog.Error("failed to close database mirror rows", "operation", operation, "error", err)
	}
}

func (m *mirrorState) journalStatement(op, table string, keys, columns []string, keyValues, rowData map[string]any) (string, []any, error) {
	quotedKeys := make([]string, len(keys))
	where := make([]string, len(keys))
	keyArgs := make([]any, len(keys))
	for index, key := range keys {
		if !mirrorIdentifierPattern.MatchString(key) {
			return "", nil, fmt.Errorf("unsafe key column %q", key)
		}
		quotedKeys[index] = m.quoteIdentifier(key)
		where[index] = quotedKeys[index] + "=?"
		keyArgs[index] = keyValues[key]
	}
	quotedColumns := make([]string, 0, len(columns))
	placeholders := make([]string, 0, len(columns))
	rowArgs := make([]any, 0, len(columns))
	for _, column := range columns {
		if !mirrorIdentifierPattern.MatchString(column) {
			return "", nil, fmt.Errorf("unsafe column %q", column)
		}
		quotedColumns = append(quotedColumns, m.quoteIdentifier(column))
		placeholders = append(placeholders, "?")
		rowArgs = append(rowArgs, rowData[column])
	}
	tableRef := m.quoteIdentifier(table)
	switch op {
	case "insert":
		return `INSERT INTO ` + tableRef + ` (` + strings.Join(quotedColumns, ",") + `) VALUES (` + strings.Join(placeholders, ",") + `)`, rowArgs, nil
	case "update":
		sets := make([]string, 0, len(columns))
		args := make([]any, 0, len(columns)+len(keys))
		keySet := make(map[string]bool, len(keys))
		for _, key := range keys {
			keySet[key] = true
		}
		for index, column := range columns {
			if keySet[column] {
				continue
			}
			sets = append(sets, quotedColumns[index]+"=?")
			args = append(args, rowData[column])
		}
		args = append(args, keyArgs...)
		if len(sets) == 0 {
			return "", nil, errors.New("mirror journal update has no mutable columns")
		}
		return `UPDATE ` + tableRef + ` SET ` + strings.Join(sets, ",") + ` WHERE ` + strings.Join(where, " AND "), args, nil
	case "delete":
		return `DELETE FROM ` + tableRef + ` WHERE ` + strings.Join(where, " AND "), keyArgs, nil
	default:
		return "", nil, fmt.Errorf("unknown mirror journal operation %q", op)
	}
}

func (m *mirrorState) quoteIdentifier(value string) string {
	if !mirrorIdentifierPattern.MatchString(value) {
		return `"invalid_identifier"`
	}
	switch m.driver {
	case "mysql":
		return "`" + value + "`"
	case "sqlserver":
		return "[" + value + "]"
	default:
		return `"` + value + `"`
	}
}

func (m *mirrorState) bind(statement string) string {
	switch m.driver {
	case "pgx", "postgres", "postgresql":
		for index := 1; strings.Contains(statement, "?"); index++ {
			statement = strings.Replace(statement, "?", fmt.Sprintf("$%d", index), 1)
		}
	case "sqlserver":
		for index := 1; strings.Contains(statement, "?"); index++ {
			statement = strings.Replace(statement, "?", fmt.Sprintf("@p%d", index), 1)
		}
	}
	return statement
}

func mirrorValues(keys []string, values map[string]any) []any {
	args := make([]any, len(keys))
	for index, key := range keys {
		args[index] = values[key]
	}
	return args
}

func mirrorRowsEqual(remote, base map[string]any, columns []string) bool {
	if len(remote) != len(base) {
		return false
	}
	for _, column := range columns {
		if !mirrorValueEqual(remote[column], base[column]) {
			return false
		}
	}
	return true
}

func mirrorValueEqual(left, right any) bool {
	if a, ok := left.([]byte); ok {
		if b, ok := right.([]byte); ok {
			return string(a) == string(b)
		}
	}
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return fmt.Sprint(left) == fmt.Sprint(right)
}

func (m *mirrorState) start() {
	m.mu.Lock()
	m.started = true
	m.mu.Unlock()
	go func() {
		defer close(m.stopped)
		ticker := time.NewTicker(m.interval)
		defer ticker.Stop()
		for {
			select {
			case <-m.stop:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), m.interval)
				err := m.syncTick(ctx)
				cancel()
				if err != nil {
					slog.Warn("remote database mirror synchronization failed", "error", redactDatabaseConnectionError(err))
				}
			}
		}
	}()
}

func (m *mirrorState) syncTick(ctx context.Context) error {
	remote := m.currentRemote()
	if remote == nil {
		if m.connect == nil {
			return errors.New("remote database connection is unavailable")
		}
		remote, err := m.connect()
		if err != nil {
			m.repeatDegradedAlert(err)
			return err
		}
		if m.setupRemote != nil {
			if err := m.setupRemote(remote); err != nil {
				_ = remote.Close()
				return fmt.Errorf("initialize reconnected remote database: %w", err)
			}
		}
		m.remoteMu.Lock()
		m.remote = remote
		m.remoteMu.Unlock()
	}
	remote = m.currentRemote()
	if remote == nil {
		return errors.New("remote database connection is unavailable")
	}
	if err := remote.ping(ctx); err != nil {
		m.mu.Lock()
		firstFailure := !m.degraded
		m.degraded, m.lastError = true, err
		m.mu.Unlock()
		m.remoteMu.Lock()
		failedRemote := m.remote
		m.remote = nil
		m.remoteMu.Unlock()
		if failedRemote != nil && failedRemote != m.initialRemote {
			m.mu.Lock()
			m.retiredRemote = append(m.retiredRemote, failedRemote)
			m.mu.Unlock()
		}
		if firstFailure {
			m.reportDegraded(err)
		} else {
			m.repeatDegradedAlert(err)
		}
		return err
	}
	m.mu.RLock()
	degraded := m.degraded
	m.mu.RUnlock()
	if degraded {
		replayed, conflicts, err := m.replayJournal(ctx, m.bind)
		if err != nil {
			return err
		}
		if err := m.syncAll(ctx); err != nil {
			return err
		}
		if err := m.recordRemoteAudit(ctx, "db.recovered", map[string]any{"journal_pending": 0}); err != nil {
			return fmt.Errorf("record remote database recovery audit: %w", err)
		}
		m.mu.Lock()
		since := m.degradedSince
		duration := time.Duration(0)
		if !since.IsZero() {
			duration = time.Since(since)
		}
		m.degraded, m.lastError = false, nil
		m.degradedSince = time.Time{}
		m.mu.Unlock()
		slog.Info("Database connection recovered, mirror synced", "duration", duration.Round(time.Second), "replayed", replayed, "conflicts", conflicts)
		m.emit(MirrorEvent{Name: "database_recovered", Since: since, Duration: duration, Replayed: replayed, Conflicts: conflicts})
		return nil
	}
	return m.syncIncremental(ctx)
}

func (m *mirrorState) close() error {
	m.closeOnce.Do(func() { close(m.stop) })
	m.mu.RLock()
	started := m.started
	m.mu.RUnlock()
	if started {
		<-m.stopped
	}
	var closeErr error
	m.remoteMu.Lock()
	currentRemote := m.remote
	m.remote = nil
	m.remoteMu.Unlock()
	m.mu.Lock()
	retired := append([]*Store(nil), m.retiredRemote...)
	if currentRemote != nil && currentRemote != m.initialRemote {
		retired = append(retired, currentRemote)
	}
	m.retiredRemote = nil
	m.mu.Unlock()
	closed := make(map[*Store]struct{}, len(retired))
	for _, remote := range retired {
		if remote != nil && remote != m.initialRemote {
			if _, exists := closed[remote]; exists {
				continue
			}
			closed[remote] = struct{}{}
			if err := remote.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
	}
	if err := m.local.Close(); err != nil && closeErr == nil {
		closeErr = err
	}
	return closeErr
}

func (m *mirrorState) healthCheck(ctx context.Context) error {
	remote := m.currentRemote()
	if remote == nil {
		if err := m.syncTick(ctx); err != nil {
			return errors.New("remote database is unreachable; the local SQLite mirror is active")
		}
		return nil
	}
	if err := remote.ping(ctx); err != nil {
		m.mu.Lock()
		firstFailure := !m.degraded
		m.degraded, m.lastError = true, err
		m.mu.Unlock()
		if firstFailure {
			m.reportDegraded(err)
		} else {
			m.repeatDegradedAlert(err)
		}
		return errors.New("remote database is unreachable; the local SQLite mirror is active")
	}
	m.mu.RLock()
	degraded := m.degraded
	m.mu.RUnlock()
	if degraded {
		return m.syncTick(ctx)
	}
	return nil
}

func (m *mirrorState) setEventSink(sink func(MirrorEvent)) {
	m.mu.Lock()
	m.eventSink = sink
	m.mu.Unlock()
}

func (m *mirrorState) emit(event MirrorEvent) {
	m.mu.RLock()
	sink := m.eventSink
	m.mu.RUnlock()
	if sink != nil {
		sink(event)
	}
}

func (m *mirrorState) reportDegraded(err error) {
	message := "Database degraded: the remote database is unreachable; running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns."
	slog.Error(message, "error", redactDatabaseConnectionError(err))
	_, _ = fmt.Fprintln(os.Stderr, message)
	_ = m.recordLocalAudit(context.Background(), "db.degraded", map[string]any{"reason": "remote database unreachable"})
	m.mu.Lock()
	m.lastAlert = time.Now().UTC()
	if m.degradedSince.IsZero() {
		m.degradedSince = m.lastAlert
	}
	since := m.degradedSince
	m.mu.Unlock()
	m.emit(MirrorEvent{Name: "database_error", Reason: redactDatabaseConnectionError(err), Since: since})
}

func (m *mirrorState) repeatDegradedAlert(err error) {
	m.mu.Lock()
	if time.Since(m.lastAlert) < 15*time.Minute {
		m.mu.Unlock()
		return
	}
	m.lastAlert = time.Now().UTC()
	m.mu.Unlock()
	message := "Database degraded: the remote database is unreachable; running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns."
	slog.Error(message, "error", redactDatabaseConnectionError(err))
	_, _ = fmt.Fprintln(os.Stderr, message)
}

func redactDatabaseConnectionError(err error) string {
	return "remote database connection failed"
}

func (m *mirrorState) recordLocalAudit(ctx context.Context, action string, details map[string]any) error {
	if details == nil {
		details = map[string]any{}
	}
	details["source"] = "scheduler"
	details["category"] = "database"
	details["target_type"] = "database"
	details["target_id"] = "primary"
	details["result"] = "failure"
	details["severity"] = "error"
	logger.Audit(action, "system", details)
	return nil
}

func (m *mirrorState) recordRemoteAudit(ctx context.Context, action string, details map[string]any) error {
	if details == nil {
		details = map[string]any{}
	}
	details["source"] = "scheduler"
	details["category"] = "database"
	details["target_type"] = "database"
	details["target_id"] = "primary"
	details["severity"] = "warn"
	logger.Audit(action, "system", details)
	return nil
}

func (m *mirrorState) currentRemote() *Store {
	m.remoteMu.RLock()
	defer m.remoteMu.RUnlock()
	return m.remote
}

func (m *mirrorState) status() (degraded, dirty, recovering bool, lastError error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.lastError != nil {
		lastError = errors.New("remote database connection failed")
	}
	return m.degraded, m.dirty, m.recovering, lastError
}
