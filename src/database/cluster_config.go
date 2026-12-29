package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
)

var (
	// ErrClusterConfigUnavailable means shared configuration is not available for
	// this database driver or the database connection is not ready.
	ErrClusterConfigUnavailable = errors.New("cluster configuration is unavailable")
	// ErrClusterConfigConflict means a compare-and-swap write observed a newer row.
	ErrClusterConfigConflict = errors.New("cluster configuration changed; reload and retry")
)

// ClusterConfigEntry is one shared setting and its database conflict metadata.
type ClusterConfigEntry struct {
	Key       string
	Value     string
	Revision  int64
	UpdatedBy string
	UpdatedAt time.Time
}

// ClusterConfigUpdate is one compare-and-swap operation in an atomic batch.
// ExpectedRevision zero inserts a missing key; positive values update a row.
type ClusterConfigUpdate struct {
	Value            string
	ExpectedRevision int64
}

// ClusterConfigEnabled reports whether the active driver supports server
// cluster configuration. SQLite and libSQL are single-instance databases.
func (db *DB) ClusterConfigEnabled() bool {
	return db != nil && clusterDatabaseDriver(db.driver)
}

// EnsureClusterConfigSchema creates the shared configuration tables on a
// cluster-capable remote database. The caller invokes this from EnsureSchema.
func (db *DB) EnsureClusterConfigSchema() error {
	if !db.ClusterConfigEnabled() {
		return nil
	}
	if db.serverStore == nil {
		return ErrClusterConfigUnavailable
	}
	for _, statement := range clusterConfigSchemaStatements(db.driver) {
		if err := db.execSchema(db.serverStore, statement); err != nil {
			return fmt.Errorf("cluster config schema: %w", err)
		}
	}
	if err := db.ensureClusterConfigMetaRow(); err != nil {
		return fmt.Errorf("initialize cluster config metadata: %w", err)
	}
	return nil
}

func clusterConfigSchemaStatements(driver string) []string {
	updatedAt := "TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP"
	valueType := "TEXT"
	keyColumn := "key"
	switch driver {
	case "pgx", "postgres", "postgresql":
		updatedAt = "TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP"
		keyColumn = `"key"`
	case "mysql":
		updatedAt = "DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)"
		keyColumn = "`key`"
	case "mssql", "sqlserver":
		updatedAt = "DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()"
		valueType = "NVARCHAR(MAX)"
		keyColumn = "[key]"
	}
	statements := []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS srv_config (
			%s         VARCHAR(255) PRIMARY KEY,
			value      %s NOT NULL,
			revision   BIGINT NOT NULL DEFAULT 1,
			updated_by VARCHAR(255) NOT NULL DEFAULT 'admin',
			updated_at %s
		)`, keyColumn, valueType, updatedAt),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS srv_config_meta (
			id         INTEGER PRIMARY KEY,
			version    BIGINT NOT NULL DEFAULT 0,
			updated_at %s
		)`, updatedAt),
	}
	if driver == "mssql" || driver == "sqlserver" {
		statements[0] = strings.Replace(statements[0], "CREATE TABLE IF NOT EXISTS", "IF OBJECT_ID(N'srv_config', N'U') IS NULL CREATE TABLE", 1)
		statements[1] = strings.Replace(statements[1], "CREATE TABLE IF NOT EXISTS", "IF OBJECT_ID(N'srv_config_meta', N'U') IS NULL CREATE TABLE", 1)
	}
	return statements
}

func (db *DB) ensureClusterConfigMetaRow() error {
	ctx := context.Background()
	var statement string
	switch db.driver {
	case "mysql":
		statement = `INSERT IGNORE INTO srv_config_meta(id,version) VALUES(1,0)`
	case "mssql", "sqlserver":
		statement = `MERGE srv_config_meta WITH (HOLDLOCK) AS target USING (SELECT CAST(1 AS INTEGER) AS id) AS source ON target.id=source.id WHEN NOT MATCHED THEN INSERT (id,version) VALUES(source.id,0);`
	default:
		statement = `INSERT INTO srv_config_meta(id,version) VALUES(1,0) ON CONFLICT (id) DO NOTHING`
	}
	if err := db.WriteServer(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, statement)
		return err
	}); err != nil {
		return err
	}
	return nil
}

func (db *DB) clusterConfigKeyColumn() string {
	switch db.driver {
	case "mysql":
		return "`key`"
	case "mssql", "sqlserver":
		return "[key]"
	case "pgx", "postgres", "postgresql":
		return `"key"`
	default:
		return "key"
	}
}

// InitializeClusterConfig seeds an empty shared configuration table once.
// nodeID is recorded as node:{id}; an existing table is never overwritten.
func (db *DB) InitializeClusterConfig(ctx context.Context, seed map[string]string, nodeID string) (initialized bool, err error) {
	if !db.ClusterConfigEnabled() || db.serverStore == nil {
		return false, ErrClusterConfigUnavailable
	}
	if ctx == nil {
		return false, errors.New("cluster configuration context is required")
	}
	if strings.TrimSpace(nodeID) == "" || len(nodeID) > 250 {
		return false, errors.New("cluster configuration node ID is invalid")
	}
	if err := validateClusterConfigEntries(seed, "node:"+nodeID); err != nil {
		return false, err
	}
	keys := make([]string, 0, len(seed))
	for key := range seed {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return false, nil
	}
	if db.driver == "mysql" {
		return db.initializeMySQLClusterConfig(ctx, seed, keys, nodeID)
	}
	err = db.serverStore.Write(ctx, func(tx *sql.Tx) (txErr error) {
		if err := db.acquireClusterConfigInitLock(ctx, tx); err != nil {
			return err
		}
		return db.seedClusterConfigTx(ctx, tx, seed, keys, nodeID, &initialized)
	})
	if err != nil {
		return false, fmt.Errorf("initialize cluster configuration: %w", err)
	}
	return initialized, nil
}

func (db *DB) initializeMySQLClusterConfig(ctx context.Context, seed map[string]string, keys []string, nodeID string) (initialized bool, err error) {
	lockCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err = db.serverStore.withMySQLAdvisoryLock(lockCtx, "postelyra:srv_config:init", func(tx *sql.Tx) error {
		return db.seedClusterConfigTx(lockCtx, tx, seed, keys, nodeID, &initialized)
	})
	if err != nil {
		return false, err
	}
	return initialized, nil
}

func (db *DB) seedClusterConfigTx(ctx context.Context, tx *sql.Tx, seed map[string]string, keys []string, nodeID string, initialized *bool) error {
	var count int64
	if err := tx.QueryRowContext(ctx, db.bind(`SELECT COUNT(*) FROM srv_config`)).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return nil
	}
	keyColumn := db.clusterConfigKeyColumn()
	for _, key := range keys {
		statement := fmt.Sprintf(`INSERT INTO srv_config(%s,value,revision,updated_by,updated_at) VALUES(?,?,1,?,CURRENT_TIMESTAMP)`, keyColumn)
		if _, err := tx.ExecContext(ctx, db.bind(statement), key, seed[key], "node:"+nodeID); err != nil {
			return fmt.Errorf("seed shared setting %q: %w", key, err)
		}
		if _, err := tx.ExecContext(ctx, db.bind(`UPDATE srv_config_meta SET version=version+1,updated_at=CURRENT_TIMESTAMP WHERE id=1`)); err != nil {
			return fmt.Errorf("advance shared configuration version: %w", err)
		}
	}
	*initialized = true
	return nil
}

func (db *DB) acquireClusterConfigInitLock(ctx context.Context, tx *sql.Tx) error {
	switch db.driver {
	case "pgx", "postgres", "postgresql":
		_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(731948257661)`)
		return err
	case "mssql", "sqlserver":
		var result int
		if err := tx.QueryRowContext(ctx, `DECLARE @lock_result int; EXEC @lock_result = sp_getapplock @Resource = 'postelyra:srv_config:init', @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 30000; SELECT @lock_result`).Scan(&result); err != nil {
			return err
		}
		if result < 0 {
			return fmt.Errorf("SQL Server cluster configuration lock failed with result %d", result)
		}
		return nil
	default:
		return ErrClusterConfigUnavailable
	}
}

// ReadClusterConfig returns a transactionally consistent shared setting list
// and its database-wide version.
func (db *DB) ReadClusterConfig(ctx context.Context) (entries []ClusterConfigEntry, version int64, err error) {
	if !db.ClusterConfigEnabled() || db.serverStore == nil {
		return nil, 0, ErrClusterConfigUnavailable
	}
	if ctx == nil {
		return nil, 0, errors.New("cluster configuration context is required")
	}
	keyColumn := db.clusterConfigKeyColumn()
	keyExpr := "shared_config." + keyColumn
	statement := fmt.Sprintf(`SELECT meta.version,%s,shared_config.value,shared_config.revision,shared_config.updated_by,shared_config.updated_at FROM srv_config_meta AS meta LEFT JOIN srv_config AS shared_config ON 1=1 ORDER BY %s`, keyExpr, keyExpr)
	metadataFound := false
	err = db.ReadServer(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, db.bind(statement))
		if err != nil {
			return err
		}
		defer common.CloseOnReturn(rows, "close cluster configuration read rows")
		for rows.Next() {
			var rowVersion int64
			var key, value, updatedBy sql.NullString
			var revision sql.NullInt64
			var updatedAt any
			if err := rows.Scan(&rowVersion, &key, &value, &revision, &updatedBy, &updatedAt); err != nil {
				return err
			}
			metadataFound = true
			version = rowVersion
			if !key.Valid {
				continue
			}
			entry := ClusterConfigEntry{Key: key.String, Value: value.String, Revision: revision.Int64, UpdatedBy: updatedBy.String}
			entry.UpdatedAt, err = clusterConfigTimestamp(updatedAt)
			if err != nil {
				return err
			}
			entries = append(entries, entry)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, 0, err
	}
	if !metadataFound {
		return nil, 0, errors.New("cluster configuration metadata row is missing")
	}
	return entries, version, nil
}

func clusterConfigTimestamp(value any) (time.Time, error) {
	if timestamp, ok := value.(time.Time); ok {
		return timestamp, nil
	}
	var raw string
	switch typed := value.(type) {
	case string:
		raw = typed
	case []byte:
		raw = string(typed)
	default:
		return time.Time{}, errors.New("unsupported cluster configuration timestamp type")
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
		if parsed, err := time.Parse(layout, raw); err == nil {
			return parsed, nil
		}
	}
	return time.Time{}, fmt.Errorf("parse cluster configuration timestamp")
}

// PutClusterConfig inserts a new setting when expectedRevision is zero, or
// compare-and-swaps an existing row when expectedRevision is greater than zero.
func (db *DB) PutClusterConfig(ctx context.Context, key, value, updatedBy string, expectedRevision int64) (revision, version int64, err error) {
	if !db.ClusterConfigEnabled() || db.serverStore == nil {
		return 0, 0, ErrClusterConfigUnavailable
	}
	if ctx == nil {
		return 0, 0, errors.New("cluster configuration context is required")
	}
	if err := validateClusterConfigEntry(key, value, updatedBy); err != nil {
		return 0, 0, err
	}
	if expectedRevision < 0 {
		return 0, 0, errors.New("cluster configuration revision cannot be negative")
	}
	revision = 1
	err = db.serverStore.Write(ctx, func(tx *sql.Tx) error {
		keyColumn := db.clusterConfigKeyColumn()
		if expectedRevision == 0 {
			statement := fmt.Sprintf(`INSERT INTO srv_config(%s,value,revision,updated_by,updated_at) VALUES(?,?,1,?,CURRENT_TIMESTAMP)`, keyColumn)
			if _, insertErr := tx.ExecContext(ctx, db.bind(statement), key, value, updatedBy); insertErr != nil {
				if isUniqueConstraintError(insertErr) {
					return ErrClusterConfigConflict
				}
				return insertErr
			}
		} else {
			statement := fmt.Sprintf(`UPDATE srv_config SET value=?,revision=revision+1,updated_by=?,updated_at=CURRENT_TIMESTAMP WHERE %s=? AND revision=?`, keyColumn)
			result, updateErr := tx.ExecContext(ctx, db.bind(statement), value, updatedBy, key, expectedRevision)
			if updateErr != nil {
				return updateErr
			}
			updated, rowsErr := result.RowsAffected()
			if rowsErr != nil {
				return rowsErr
			}
			if updated != 1 {
				return ErrClusterConfigConflict
			}
			revision = expectedRevision + 1
		}
		result, updateErr := tx.ExecContext(ctx, db.bind(`UPDATE srv_config_meta SET version=version+1,updated_at=CURRENT_TIMESTAMP WHERE id=1`))
		if updateErr != nil {
			return updateErr
		}
		updated, rowsErr := result.RowsAffected()
		if rowsErr != nil {
			return rowsErr
		}
		if updated != 1 {
			return errors.New("cluster configuration version metadata is missing")
		}
		return tx.QueryRowContext(ctx, db.bind(`SELECT version FROM srv_config_meta WHERE id=1`)).Scan(&version)
	})
	if err != nil {
		return 0, 0, err
	}
	return revision, version, nil
}

// PutClusterConfigBatch applies multiple compare-and-swap updates atomically.
// The shared version advances once for each row that is successfully changed.
func (db *DB) PutClusterConfigBatch(ctx context.Context, updates map[string]ClusterConfigUpdate, updatedBy string) (version int64, err error) {
	if !db.ClusterConfigEnabled() || db.serverStore == nil {
		return 0, ErrClusterConfigUnavailable
	}
	if ctx == nil {
		return 0, errors.New("cluster configuration context is required")
	}
	if len(updates) == 0 {
		return 0, errors.New("cluster configuration batch must include at least one setting")
	}
	keys := make([]string, 0, len(updates))
	for key, update := range updates {
		if err := validateClusterConfigEntry(key, update.Value, updatedBy); err != nil {
			return 0, err
		}
		if update.ExpectedRevision < 0 {
			return 0, errors.New("cluster configuration revision cannot be negative")
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	err = db.serverStore.Write(ctx, func(tx *sql.Tx) error {
		keyColumn := db.clusterConfigKeyColumn()
		for _, key := range keys {
			update := updates[key]
			if update.ExpectedRevision == 0 {
				statement := fmt.Sprintf(`INSERT INTO srv_config(%s,value,revision,updated_by,updated_at) VALUES(?,?,1,?,CURRENT_TIMESTAMP)`, keyColumn)
				if _, err := tx.ExecContext(ctx, db.bind(statement), key, update.Value, updatedBy); err != nil {
					if isUniqueConstraintError(err) {
						return ErrClusterConfigConflict
					}
					return err
				}
			} else {
				statement := fmt.Sprintf(`UPDATE srv_config SET value=?,revision=revision+1,updated_by=?,updated_at=CURRENT_TIMESTAMP WHERE %s=? AND revision=?`, keyColumn)
				result, err := tx.ExecContext(ctx, db.bind(statement), update.Value, updatedBy, key, update.ExpectedRevision)
				if err != nil {
					return err
				}
				changed, err := result.RowsAffected()
				if err != nil {
					return err
				}
				if changed != 1 {
					return ErrClusterConfigConflict
				}
			}
			result, err := tx.ExecContext(ctx, db.bind(`UPDATE srv_config_meta SET version=version+1,updated_at=CURRENT_TIMESTAMP WHERE id=1`))
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if changed != 1 {
				return errors.New("cluster configuration version metadata is missing")
			}
		}
		return tx.QueryRowContext(ctx, db.bind(`SELECT version FROM srv_config_meta WHERE id=1`)).Scan(&version)
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}

func validateClusterConfigEntries(entries map[string]string, updatedBy string) error {
	for key, value := range entries {
		if err := validateClusterConfigEntry(key, value, updatedBy); err != nil {
			return err
		}
	}
	return nil
}

func validateClusterConfigEntry(key, value, updatedBy string) error {
	if strings.TrimSpace(key) == "" || len(key) > 255 || strings.ContainsRune(key, '\x00') {
		return errors.New("cluster configuration key is invalid")
	}
	if strings.TrimSpace(updatedBy) == "" || len(updatedBy) > 255 || strings.ContainsRune(updatedBy, '\x00') {
		return errors.New("cluster configuration updater is invalid")
	}
	if strings.ContainsRune(value, '\x00') {
		return errors.New("cluster configuration value is invalid")
	}
	return nil
}
