package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"
	libsql "github.com/tursodatabase/libsql-client-go/libsql"
	"github.com/webappsgo/postelyra/src/common"
	_ "modernc.org/sqlite"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
	"github.com/webappsgo/postelyra/src/paths"
)

// DB wraps database connections per AI.md PART 10
// Single instance: server.db + users.db (SQLite)
// Cluster mode: shared PostgreSQL/MySQL connection
type DB struct {
	encryptionKeyMu       sync.RWMutex
	serverStore           *Store
	usersStore            *Store
	mirror                *mirrorState
	driver                string
	tableNames            map[string]string
	premigrationBackupDir string
	encryptionKey         string
	startupRPID           string
	includeClusterTables  bool
}

// encryptionKeySnapshot returns the current key without exposing a concurrent
// rotation update to database operations.
func (db *DB) encryptionKeySnapshot() string {
	if db == nil {
		return ""
	}
	db.encryptionKeyMu.RLock()
	defer db.encryptionKeyMu.RUnlock()
	return db.encryptionKey
}

// MirrorAuditRecord writes a canonical file event to the queryable audit table.
func (db *DB) MirrorAuditRecord(ctx context.Context, record logger.AuditRecord) error {
	if db == nil || db.serverStore == nil {
		return errors.New("server database store is unavailable")
	}
	detailValues := make(map[string]any, len(record.Details)+4)
	for key, value := range record.Details {
		detailValues[key] = value
	}
	detailValues["audit_id"] = record.ID
	if record.Source != "" {
		detailValues["source"] = record.Source
	}
	if record.NodeID != "" {
		detailValues["node_id"] = record.NodeID
	}
	if record.Reason != "" {
		detailValues["reason"] = record.Reason
	}
	if record.UserAgent != "" {
		detailValues["user_agent"] = record.UserAgent
	}
	details, err := json.Marshal(detailValues)
	if err != nil {
		return err
	}
	timestamp := record.Time.UTC().Unix()
	success := 1
	if record.Result == "failure" {
		success = 0
	}
	level := record.Severity
	if level == "warn" {
		level = "warning"
	}
	_, err = db.WriteServerExec(ctx, `INSERT INTO audit_log(timestamp,level,category,action,actor_type,actor_id,actor_ip,target_type,target_id,details,success) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, timestamp, level, record.Category, record.Event, record.ActorType, nullableAuditString(record.ActorID), nullableAuditString(record.ActorIP), nullableAuditString(record.TargetType), nullableAuditString(record.TargetID), string(details), success)
	return err
}

func nullableAuditString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

// Driver returns the normalized SQL driver name.
func (db *DB) Driver() string {
	return db.driver
}

// Ready reports whether the database stores are initialized.
func (db *DB) Ready() bool {
	return db != nil && db.serverStore != nil && db.usersStore != nil
}

// HasServerStore reports whether server database operations are available.
func (db *DB) HasServerStore() bool {
	return db != nil && db.serverStore != nil
}

// HasUsersStore reports whether users database operations are available.
func (db *DB) HasUsersStore() bool {
	return db != nil && db.usersStore != nil
}

// StoresShared reports whether both namespaces use one underlying store.
func (db *DB) StoresShared() bool {
	return db != nil && db.serverStore != nil && db.serverStore == db.usersStore
}

// ServerStats returns pool statistics without exposing the SQL handle.
func (db *DB) ServerStats() sql.DBStats {
	if db == nil {
		return sql.DBStats{}
	}
	return db.serverStore.stats()
}

// UsersStats returns pool statistics without exposing the SQL handle.
func (db *DB) UsersStats() sql.DBStats {
	if db == nil {
		return sql.DBStats{}
	}
	return db.usersStore.stats()
}

// PingServer verifies that the server store accepts a connection.
func (db *DB) PingServer(ctx context.Context) error {
	if db == nil {
		return errors.New("server database store is unavailable")
	}
	return db.serverStore.ping(ctx)
}

// PingUsers verifies that the users store accepts a connection.
func (db *DB) PingUsers(ctx context.Context) error {
	if db == nil {
		return errors.New("users database store is unavailable")
	}
	return db.usersStore.ping(ctx)
}

// CloseUsers closes connections owned by the users store.
func (db *DB) CloseUsers() error {
	if db == nil || db.usersStore == nil {
		return errors.New("users database store is unavailable")
	}
	if db.StoresShared() {
		return errors.New("shared server and users store cannot be closed independently")
	}
	return db.usersStore.Close()
}

// SnapshotServer returns a consistent SQLite image of the server store. Remote
// databases are not embedded in local backup archives and return nil bytes.
func (db *DB) SnapshotServer(ctx context.Context) ([]byte, error) {
	if !db.HasServerStore() {
		return nil, errors.New("server database store is unavailable")
	}
	if db.driver != "sqlite" {
		return nil, nil
	}
	return db.serverStore.snapshotSQLite(ctx)
}

// SnapshotUsers returns a consistent SQLite image of the users store. Remote
// databases are not embedded in local backup archives and return nil bytes.
func (db *DB) SnapshotUsers(ctx context.Context) ([]byte, error) {
	if !db.HasUsersStore() {
		return nil, errors.New("users database store is unavailable")
	}
	if db.driver != "sqlite" {
		return nil, nil
	}
	return db.usersStore.snapshotSQLite(ctx)
}

// MirrorStatus reports remote database fallback state when a mirror is active.
func (db *DB) MirrorStatus() (degraded, dirty, recovering bool, lastError error) {
	if db == nil || db.mirror == nil {
		return false, false, false, nil
	}
	return db.mirror.status()
}

// SetMirrorEventHandler connects mirror transitions to notification delivery.
func (db *DB) SetMirrorEventHandler(handler func(MirrorEvent)) {
	if db != nil && db.mirror != nil {
		db.mirror.setEventSink(handler)
	}
}

// Bind converts portable SQL placeholders to the selected driver's syntax.
func (db *DB) Bind(statement string) string {
	return db.bind(statement)
}

// ReadServer runs fn against the server database's read-only query surface.
func (db *DB) ReadServer(ctx context.Context, fn func(ReadQuerier) error) error {
	if db == nil || db.serverStore == nil {
		return errors.New("server database store is unavailable")
	}
	if db.mirror != nil && db.mirror.initialized {
		return db.mirror.read(ctx, fn)
	}
	return db.serverStore.Read(ctx, fn)
}

// WriteServer runs fn in one server database write transaction.
func (db *DB) WriteServer(ctx context.Context, fn func(*sql.Tx) error) error {
	return db.WriteServerWithOptions(ctx, nil, fn)
}

// WriteServerWithOptions runs fn in one server database write transaction with
// the requested isolation level.
func (db *DB) WriteServerWithOptions(ctx context.Context, options *sql.TxOptions, fn func(*sql.Tx) error) error {
	if db == nil || db.serverStore == nil {
		return errors.New("server database store is unavailable")
	}
	if db.mirror != nil && db.mirror.initialized {
		return db.mirror.write(ctx, options, fn, db.bind)
	}
	return db.serverStore.WriteWithOptions(ctx, options, fn)
}

// ReadUsers runs fn against the users database's read-only query surface.
func (db *DB) ReadUsers(ctx context.Context, fn func(ReadQuerier) error) error {
	if db == nil || db.usersStore == nil {
		return errors.New("users database store is unavailable")
	}
	if db.mirror != nil && db.mirror.initialized {
		return db.mirror.read(ctx, fn)
	}
	return db.usersStore.Read(ctx, fn)
}

// WriteUsers runs fn in one users database write transaction.
func (db *DB) WriteUsers(ctx context.Context, fn func(*sql.Tx) error) error {
	return db.WriteUsersWithOptions(ctx, nil, fn)
}

// WriteUsersWithOptions runs fn in one users database write transaction with
// the requested isolation level.
func (db *DB) WriteUsersWithOptions(ctx context.Context, options *sql.TxOptions, fn func(*sql.Tx) error) error {
	if db == nil || db.usersStore == nil {
		return errors.New("users database store is unavailable")
	}
	if db.mirror != nil && db.mirror.initialized {
		return db.mirror.write(ctx, options, fn, db.bind)
	}
	return db.usersStore.WriteWithOptions(ctx, options, fn)
}

// ReadUsersScan applies the users-store read timeout while scanning one row.
func (db *DB) ReadUsersScan(ctx context.Context, statement string, args []any, scan func(RowScanner) error) error {
	if scan == nil {
		return errors.New("database row scanner is required")
	}
	return db.ReadUsers(ctx, func(queryer ReadQuerier) error {
		return scan(queryer.QueryRowContext(ctx, db.bind(statement), args...))
	})
}

type encryptedAppSecretRow struct {
	row        RowScanner
	key        string
	valueIndex int
}

func (r encryptedAppSecretRow) Scan(dest ...any) error {
	if r.valueIndex < 0 || r.valueIndex >= len(dest) {
		return errors.New("application secret value column is not available")
	}
	var stringValue string
	var bytesValue []byte
	var nullValue sql.NullString
	var anyValue any
	var replacement any
	switch dest[r.valueIndex].(type) {
	case *string:
		replacement = &stringValue
	case *[]byte:
		replacement = &bytesValue
	case *sql.NullString:
		replacement = &nullValue
	case *any:
		replacement = &anyValue
	default:
		return errors.New("application secret value destination must be a string")
	}
	actual := append([]any(nil), dest...)
	actual[r.valueIndex] = replacement
	if err := r.row.Scan(actual...); err != nil {
		return err
	}
	var value string
	switch target := replacement.(type) {
	case *string:
		value = *target
	case *[]byte:
		value = string(*target)
	case *sql.NullString:
		if !target.Valid {
			return nil
		}
		value = target.String
	case *any:
		if target == nil || *target == nil {
			return nil
		}
		switch typed := (*target).(type) {
		case string:
			value = typed
		case []byte:
			value = string(typed)
		default:
			return errors.New("application secret value has an invalid type")
		}
	}
	plaintext, err := config.DecryptSecret(r.key, value)
	if err != nil {
		return errors.New("application secret mirror value cannot be decrypted")
	}
	switch target := dest[r.valueIndex].(type) {
	case *string:
		*target = plaintext
	case *[]byte:
		*target = []byte(plaintext)
	case *sql.NullString:
		*target = sql.NullString{String: plaintext, Valid: true}
	case *any:
		*target = plaintext
	}
	return nil
}

func appSecretValueColumn(statement string) int {
	lower := strings.ToLower(statement)
	from := strings.Index(lower, " from ")
	if from < 0 {
		return -1
	}
	table := strings.TrimSpace(lower[from+len(" from "):])
	table = strings.TrimLeft(table, "`\"[")
	if !strings.HasPrefix(table, "app_secrets") {
		return -1
	}
	selectIndex := strings.Index(lower[:from], "select ")
	if selectIndex < 0 {
		return -1
	}
	columns := strings.Split(lower[selectIndex+len("select "):from], ",")
	for index, column := range columns {
		column = strings.TrimSpace(column)
		if dot := strings.LastIndexByte(column, '.'); dot >= 0 {
			column = column[dot+1:]
		}
		column = strings.Trim(column, " \t\r\n\"`[]")
		if strings.HasPrefix(column, "value ") {
			column = "value"
		}
		if column == "value" {
			return index
		}
	}
	return -1
}

// ReadServerScan applies the server-store read timeout while scanning one row.
func (db *DB) ReadServerScan(ctx context.Context, statement string, args []any, scan func(RowScanner) error) error {
	if scan == nil {
		return errors.New("database row scanner is required")
	}
	return db.ReadServer(ctx, func(queryer ReadQuerier) error {
		row := queryer.QueryRowContext(ctx, db.bind(statement), args...)
		if db.mirror != nil && db.mirror.isUsable(ctx) && appSecretValueColumn(statement) >= 0 {
			row = encryptedAppSecretRow{row: row, key: db.encryptionKeySnapshot(), valueIndex: appSecretValueColumn(statement)}
		}
		return scan(row)
	})
}

// HealthCheck probes the write and read handles owned by each unique store.
func (db *DB) HealthCheck(ctx context.Context) error {
	if db == nil || db.serverStore == nil {
		return errors.New("server database store is unavailable")
	}
	if db.mirror != nil {
		if err := db.mirror.healthCheck(ctx); err != nil {
			return err
		}
	}
	stores := []*Store{db.serverStore}
	if db.usersStore != nil && db.usersStore != db.serverStore {
		stores = append(stores, db.usersStore)
	}
	for _, store := range stores {
		if err := store.healthCheck(ctx); err != nil {
			return err
		}
	}
	return nil
}

// Connect establishes database connections based on configuration
// Per AI.md PART 10: Connection pooling with timeouts
func Connect(cfg *config.Config) (*DB, error) {
	if cfg.Server.Database.URLInvalid {
		return nil, errors.New("database URL is invalid; correct db.url and restart")
	}
	db := &DB{driver: cfg.Server.Database.Driver, tableNames: remoteTableNames(cfg.Server.Database.Driver), premigrationBackupDir: cfg.Paths.Backup, encryptionKey: cfg.Server.Security.EncryptionKey}

	// SQLite owns a write handle and a read handle for each database file.
	if cfg.Server.Database.Driver == "sqlite" {
		dbDir := cfg.Server.Database.DBDir
		if dbDir == "" {
			dbDir = filepath.Dir(cfg.Server.Database.Name)
			if !filepath.IsAbs(dbDir) {
				dbDir = paths.GetDefaultPaths().DBDir
			}
		}
		rawPath := cfg.Server.Database.Name
		if cfg.Server.Database.URL != "" {
			rawPath = cfg.Server.Database.URL
		}
		if rawPath == "" {
			rawPath = filepath.Join(dbDir, "server.db")
		}
		serverPath, err := config.ResolveSQLitePath(rawPath, dbDir)
		if err != nil {
			return nil, err
		}
		cfg.Server.Database.Name = serverPath
		cfg.Server.Database.URL = ""
		serverStore, err := OpenSQLite(serverPath, cfg.Server.Database.Pool.MaxOpen)
		if err != nil {
			return nil, fmt.Errorf("server database connection failed: %w", err)
		}
		db.serverStore = serverStore

		// Use separate users.db file for SQLite
		usersPath := sqliteUsersDSN(serverPath)
		usersStore, err := OpenSQLite(usersPath, cfg.Server.Database.Pool.MaxOpen)
		if err != nil {
			common.CloseOnReturn(serverStore, "close server database after users database connection failure")
			return nil, fmt.Errorf("users database connection failed: %w", err)
		}
		db.usersStore = usersStore
	} else {
		openRemoteStore := func() (*Store, error) {
			var remoteDB *sql.DB
			var err error
			if cfg.Server.Database.Driver == "libsql" {
				remoteDB, err = openLibSQLDB(cfg.Server.Database.URL, cfg.Server.Database.Token)
			} else {
				remoteDB, err = openDB(cfg.Server.Database.DSN(), cfg.Server.Database.Driver)
			}
			if err != nil {
				return nil, err
			}
			store := &Store{writeDB: remoteDB, readDB: remoteDB}
			store.configurePool(cfg.Server.Database.Driver, cfg.Server.Database.Pool)
			return store, nil
		}
		sharedStore, err := openRemoteStore()
		if err != nil {
			return nil, fmt.Errorf("server database connection failed: %w", err)
		}
		db.serverStore = sharedStore
		db.usersStore = sharedStore
		mirrorDirectory := cfg.Server.Database.DBDir
		if mirrorDirectory == "" {
			mirrorDirectory = paths.GetDefaultPaths().DBDir
		}
		mirror, err := openMirror(sharedStore, cfg.Server.Database.Driver, filepath.Join(mirrorDirectory, "cache.db"), cfg.Server.Security.EncryptionKey)
		if err != nil {
			common.CloseOnReturn(sharedStore, "close remote database after mirror open failure")
			return nil, err
		}
		mirror.connect = openRemoteStore
		mirror.setupRemote = func(reconnected *Store) error {
			reconnected.configurePool(cfg.Server.Database.Driver, cfg.Server.Database.Pool)
			return nil
		}
		db.mirror = mirror
	}

	// Configure connection pools per AI.md PART 10
	if cfg.Server.Database.Driver != "sqlite" {
		db.serverStore.configurePool(cfg.Server.Database.Driver, cfg.Server.Database.Pool)
	}

	return db, nil
}

func openLibSQLDB(rawURL, token string) (*sql.DB, error) {
	databaseConfig := config.DatabaseConfig{Driver: "libsql", URL: rawURL}
	databaseURL := databaseConfig.DSN()
	if databaseURL == "" {
		return nil, errors.New("libSQL database URL is invalid")
	}
	options := make([]libsql.Option, 0, 1)
	if token != "" {
		options = append(options, libsql.WithAuthToken(token))
	}
	connector, err := libsql.NewConnector(databaseURL, options...)
	if err != nil {
		return nil, redactLibSQLError(err, token)
	}
	db := openMeasuredConnector("libsql", connector)
	ctx, cancel := timeoutContext(5 * time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		common.CloseOnReturn(db, "close libSQL database after failed ping")
		return nil, fmt.Errorf("libSQL database ping failed: %w", redactLibSQLError(err, token))
	}
	return db, nil
}

func redactLibSQLError(err error, token string) error {
	if err == nil || token == "" || !strings.Contains(err.Error(), token) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), token, "[REDACTED]"))
}

func sqliteUsersDSN(serverDSN string) string {
	if serverDSN == ":memory:" || strings.Contains(serverDSN, "mode=memory") {
		return serverDSN
	}
	parsed, err := url.Parse(serverDSN)
	if err == nil && parsed.Scheme == "file" {
		parsed.Path = filepath.Join(filepath.Dir(parsed.Path), "users.db")
		parsed.RawPath = ""
		return parsed.String()
	}
	path, query, hasQuery := strings.Cut(serverDSN, "?")
	usersPath := filepath.Join(filepath.Dir(path), "users.db")
	if hasQuery {
		return usersPath + "?" + query
	}
	return usersPath
}

// openDB establishes a single database connection with timeout
// Per AI.md PART 10: All queries MUST have timeouts
func openDB(dsn, driver string) (*sql.DB, error) {
	db, err := openMeasuredDB(driver, dsn)
	if err != nil {
		return nil, err
	}

	// Test connection with 5 second timeout per AI.md PART 10
	ctx, cancel := timeoutContext(5 * time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		common.CloseOnReturn(db, "close database after failed ping")
		return nil, fmt.Errorf("database ping failed: %w", err)
	}

	return db, nil
}

// Close closes all database connections
func (db *DB) Close() error {
	var errs []string
	if db.mirror != nil {
		if err := db.mirror.close(); err != nil {
			errs = append(errs, fmt.Sprintf("database mirror: %v", err))
		}
	}
	if db.serverStore != nil {
		if err := db.serverStore.Close(); err != nil {
			errs = append(errs, fmt.Sprintf("server db: %v", err))
		}
		if db.usersStore != nil && db.usersStore != db.serverStore {
			if err := db.usersStore.Close(); err != nil {
				errs = append(errs, fmt.Sprintf("users db: %v", err))
			}
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("close errors: %s", strings.Join(errs, "; "))
	}
	return nil
}

// EnsureSchema creates all database tables and applies updates
// Per AI.md PART 10: "All schema changes are idempotent and run on every startup"
// "CREATE TABLE IF NOT EXISTS for self-creating schema"
// "No migration files. No version tracking."
func (db *DB) EnsureSchema() error {
	// Create server database schema
	if err := db.ensureServerSchema(); err != nil {
		return fmt.Errorf("server db schema: %w", err)
	}
	if err := db.EnsureClusterConfigSchema(); err != nil {
		return fmt.Errorf("cluster config schema: %w", err)
	}

	// Create users database schema
	if err := db.ensureUsersSchema(); err != nil {
		return fmt.Errorf("users db schema: %w", err)
	}
	if err := db.migrateCustomDomainAuditSchema(); err != nil {
		return fmt.Errorf("custom-domain audit schema: %w", err)
	}
	if err := db.EnsureSecuritySchema(); err != nil {
		return fmt.Errorf("security schema: %w", err)
	}
	if db.mirror != nil {
		if err := db.mirror.initializeSchema(context.Background()); err != nil {
			return fmt.Errorf("local database mirror schema: %w", err)
		}
		if err := db.mirror.syncAll(context.Background()); err != nil {
			return fmt.Errorf("initial local database mirror sync: %w", err)
		}
		db.mirror.mu.Lock()
		db.mirror.initialized = true
		db.mirror.mu.Unlock()
		db.mirror.start()
	}

	return nil
}

// ensureServerSchema creates server.db tables
// Per AI.md PART 10: Idempotent - safe to run multiple times
func (db *DB) ensureServerSchema() error {
	if db.ClusterConfigEnabled() || db.includeClusterTables {
		if err := db.ensureClusterSecretsSchema(); err != nil {
			return fmt.Errorf("cluster secrets schema: %w", err)
		}
	}
	// 1. Create tables (idempotent with CREATE TABLE IF NOT EXISTS)
	for _, stmt := range serverCreateStatements {
		if clusterOnlyServerTable(schemaStatementTable(stmt)) && !db.ClusterConfigEnabled() && !db.includeClusterTables {
			continue
		}
		if err := db.execSchema(db.serverStore, stmt); err != nil {
			return fmt.Errorf("create table: %w", err)
		}
	}

	// 2. Apply schema updates (idempotent ALTER TABLE)
	for _, stmt := range serverSchemaUpdates {
		if err := db.execSchema(db.serverStore, stmt); err != nil {
			// Per AI.md PART 10: Ignore "column already exists" errors
			if !isColumnExistsError(err) {
				return fmt.Errorf("schema update: %w", err)
			}
		}
	}
	return nil
}

// ensureUsersSchema creates users.db tables
// Per AI.md PART 10: Idempotent - safe to run multiple times
func (db *DB) ensureUsersSchema() error {
	// 1. Create tables (idempotent with CREATE TABLE IF NOT EXISTS)
	for _, stmt := range usersCreateStatements {
		if err := db.execSchema(db.usersStore, stmt); err != nil {
			return fmt.Errorf("create table: %w", err)
		}
	}

	// 2. Apply schema updates (idempotent ALTER TABLE)
	for _, stmt := range usersSchemaUpdates {
		if err := db.execSchema(db.usersStore, stmt); err != nil {
			// Per AI.md PART 10: Ignore "column already exists" errors
			if !isColumnExistsError(err) {
				return fmt.Errorf("schema update: %w", err)
			}
		}
	}
	if err := db.migrateEmailVerificationPurpose(); err != nil {
		return fmt.Errorf("migrate email verification purpose: %w", err)
	}
	if err := db.migrateUserPasswordNullable(); err != nil {
		return fmt.Errorf("migrate nullable user password: %w", err)
	}
	ctx, cancel := timeoutContext(5 * time.Minute)
	defer cancel()
	if err := db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE admin_preferences SET date_format='auto',time_format='auto' WHERE date_format='YYYY-MM-DD' AND time_format='24h'`)
		return err
	}); err != nil {
		return fmt.Errorf("migrate default admin date and time formats: %w", err)
	}
	if err := db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE user_preferences SET date_format='auto',time_format='auto' WHERE date_format='YYYY-MM-DD' AND time_format='24h'`)
		return err
	}); err != nil {
		return fmt.Errorf("migrate default user date and time formats: %w", err)
	}
	if err := db.migrateMFARecoverySchema(); err != nil {
		return fmt.Errorf("migrate MFA recovery storage: %w", err)
	}
	if err := db.migrateLegacyTOTPColumns(); err != nil {
		return fmt.Errorf("migrate legacy TOTP columns: %w", err)
	}
	if err := db.migrateTOTPUserScopeUnique(); err != nil {
		return fmt.Errorf("migrate TOTP identity constraint: %w", err)
	}
	if err := db.migrateReservedAdminUsernames(); err != nil {
		return fmt.Errorf("migrate reserved admin usernames: %w", err)
	}
	if err := db.migrateSharedUserOrgNamespace(); err != nil {
		return fmt.Errorf("migrate shared user and organization names: %w", err)
	}
	if err := db.validateTenantOwnership(); err != nil {
		return err
	}
	if err := db.backfillNativeMailRecipientDeliveries(ctx); err != nil {
		return fmt.Errorf("backfill native mail recipient deliveries: %w", err)
	}

	return nil
}

func (db *DB) migrateEmailVerificationPurpose() error {
	ctx, cancel := timeoutContext(5 * time.Minute)
	defer cancel()
	var names []string
	if err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, `SELECT * FROM email_verifications WHERE 1=0`)
		if err != nil {
			return err
		}
		var columnsErr error
		names, columnsErr = rows.Columns()
		closeErr := rows.Close()
		if columnsErr != nil {
			return columnsErr
		}
		return closeErr
	}); err != nil {
		return fmt.Errorf("inspect email verification columns: %w", err)
	}
	hasLegacyColumn := false
	for _, name := range names {
		if strings.EqualFold(name, "email_type") {
			hasLegacyColumn = true
			break
		}
	}
	if !hasLegacyColumn {
		return nil
	}
	return db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE email_verifications SET purpose=email_type WHERE email_type IN ('account','notification') AND purpose<>email_type`)
		return err
	})
}

// migrateLegacyTOTPColumns moves pre-table TOTP credentials into totp_secrets.
func (db *DB) migrateLegacyTOTPColumns() error {
	ctx, cancel := timeoutContext(5 * time.Minute)
	defer cancel()
	for _, source := range []struct {
		table string
		kind  string
	}{{"admins", "admin"}, {"users", "user"}} {
		var names []string
		inspectStatement := `SELECT * FROM ` + source.table + ` WHERE 1=0`
		err := db.ReadUsers(ctx, func(query ReadQuerier) error {
			columns, err := query.QueryContext(ctx, inspectStatement)
			if err != nil {
				return fmt.Errorf("statement %q: %w", inspectStatement, err)
			}
			var columnsErr error
			names, columnsErr = columns.Columns()
			closeErr := columns.Close()
			if columnsErr != nil {
				return fmt.Errorf("statement %q columns: %w", inspectStatement, columnsErr)
			}
			if closeErr != nil {
				return fmt.Errorf("statement %q close: %w", inspectStatement, closeErr)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("migrate %s TOTP columns: %w", source.table, err)
		}
		present := make(map[string]bool, len(names))
		for _, name := range names {
			present[strings.ToLower(name)] = true
		}
		secretColumn := firstPresentColumn(present, "totp_secret", "two_factor_secret")
		if secretColumn == "" {
			continue
		}
		if !present["id"] {
			return fmt.Errorf("migrate %s TOTP columns: statement %q requires an id column", source.table, inspectStatement)
		}
		enabledColumn := firstPresentColumn(present, "totp_enabled", "two_factor_enabled")
		legacyColumns := []string{secretColumn}
		if enabledColumn != "" {
			legacyColumns = append(legacyColumns, enabledColumn)
		}
		for _, name := range []string{"totp_created_at", "totp_last_used"} {
			if present[name] {
				legacyColumns = append(legacyColumns, name)
			}
		}
		nullable, err := db.legacyTOTPColumnNullability(ctx, source.table, legacyColumns)
		if err != nil {
			return fmt.Errorf("migrate %s TOTP columns: %w", source.table, err)
		}
		if err := db.migrateLegacyTOTPTable(ctx, source.table, source.kind, secretColumn, enabledColumn, legacyColumns, present, nullable); err != nil {
			return fmt.Errorf("migrate %s TOTP values: %w", source.table, err)
		}
	}
	return nil
}

func firstPresentColumn(present map[string]bool, choices ...string) string {
	for _, name := range choices {
		if present[name] {
			return name
		}
	}
	return ""
}

func (db *DB) legacyTOTPColumnNullability(ctx context.Context, table string, columns []string) (map[string]bool, error) {
	nullable := make(map[string]bool, len(columns))
	tableName := db.physicalTableName(table)
	query := ""
	switch db.driver {
	case "sqlite", "libsql", "turso":
		query = `PRAGMA table_info(` + tableName + `)`
	case "mysql", "mariadb":
		query = `SELECT column_name,IS_NULLABLE FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=?`
	case "pgx", "postgres", "postgresql":
		query = `SELECT column_name,is_nullable FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=?`
	case "sqlserver":
		query = `SELECT COLUMN_NAME,IS_NULLABLE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=SCHEMA_NAME() AND TABLE_NAME=?`
	default:
		return nil, fmt.Errorf("unsupported database driver %q", db.driver)
	}
	err := db.usersStore.Read(ctx, func(reader ReadQuerier) error {
		var rows *sql.Rows
		var err error
		if db.driver == "sqlite" || db.driver == "libsql" || db.driver == "turso" {
			rows, err = reader.QueryContext(ctx, query)
		} else {
			rows, err = reader.QueryContext(ctx, db.Bind(query), tableName)
		}
		if err != nil {
			return fmt.Errorf("statement %q: %w", query, err)
		}
		for rows.Next() {
			var name string
			var isNullable bool
			if db.driver == "sqlite" || db.driver == "libsql" || db.driver == "turso" {
				var cid, notNull, primaryKey int
				var columnType string
				var defaultValue sql.NullString
				if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
					return errors.Join(fmt.Errorf("statement %q scan: %w", query, err), rows.Close())
				}
				isNullable = notNull == 0
			} else {
				var status string
				if err := rows.Scan(&name, &status); err != nil {
					return errors.Join(fmt.Errorf("statement %q scan: %w", query, err), rows.Close())
				}
				isNullable = strings.EqualFold(status, "YES")
			}
			for _, column := range columns {
				if strings.EqualFold(name, column) {
					nullable[column] = isNullable
				}
			}
		}
		if err := rows.Err(); err != nil {
			return errors.Join(fmt.Errorf("statement %q rows: %w", query, err), rows.Close())
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("statement %q close: %w", query, err)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("inspect %s TOTP columns: %w", table, err)
	}
	for _, column := range columns {
		if _, found := nullable[column]; !found {
			return nil, fmt.Errorf("statement %q did not return column %s", query, column)
		}
	}
	return nullable, nil
}

func (db *DB) migrateLegacyTOTPTable(ctx context.Context, table, kind, secretColumn, enabledColumn string, legacyColumns []string, present map[string]bool, nullable map[string]bool) error {
	return db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
		selectColumns := []string{"id", secretColumn}
		for _, name := range []string{"totp_enabled", "totp_created_at", "totp_last_used"} {
			if name == "totp_enabled" {
				if enabledColumn != "" {
					selectColumns = append(selectColumns, enabledColumn)
				} else {
					selectColumns = append(selectColumns, "NULL AS "+name)
				}
			} else if present[name] {
				selectColumns = append(selectColumns, name)
			} else {
				selectColumns = append(selectColumns, "NULL AS "+name)
			}
		}
		query := `SELECT ` + strings.Join(selectColumns, ",") + ` FROM ` + table
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return fmt.Errorf("table %s statement %q: %w", table, query, err)
		}
		type legacyTOTPValue struct {
			id, createdAt, lastUsed any
			secret                  sql.NullString
			enabled                 any
		}
		var values []legacyTOTPValue
		for rows.Next() {
			var value legacyTOTPValue
			if err := rows.Scan(&value.id, &value.secret, &value.enabled, &value.createdAt, &value.lastUsed); err != nil {
				return errors.Join(fmt.Errorf("table %s statement %q scan: %w", table, query, err), rows.Close())
			}
			values = append(values, value)
		}
		if err := rows.Err(); err != nil {
			return errors.Join(fmt.Errorf("table %s statement %q rows: %w", table, query, err), rows.Close())
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("table %s statement %q close: %w", table, query, err)
		}
		for _, value := range values {
			if !value.secret.Valid || value.secret.String == "" {
				continue
			}
			if !legacyTOTPEnabled(value.enabled) {
				continue
			}
			var existing int
			existingStatement := db.bind(`SELECT COUNT(*) FROM totp_secrets WHERE user_type=? AND user_id=?`)
			if err := tx.QueryRowContext(ctx, existingStatement, kind, value.id).Scan(&existing); err != nil {
				return fmt.Errorf("table %s statement %q: %w", table, existingStatement, err)
			}
			if existing == 0 {
				secret := value.secret.String
				if !strings.HasPrefix(secret, "enc:v1:") {
					secret, err = config.EncryptSecret(db.encryptionKeySnapshot(), secret)
					if err != nil {
						return fmt.Errorf("table %s statement %q encrypt secret: %w", table, query, err)
					}
				}
				insertColumns := []string{"user_type", "user_id", "secret", "state", "created_at"}
				args := []any{kind, value.id, secret, "active", legacyTOTPTime(value.createdAt)}
				if present["totp_last_used"] {
					insertColumns = append(insertColumns, "last_used")
					args = append(args, value.lastUsed)
				}
				marks := strings.TrimRight(strings.Repeat("?,", len(args)), ",")
				insertStatement := db.bind(`INSERT INTO totp_secrets (` + strings.Join(insertColumns, ",") + `) VALUES (` + marks + `)`)
				if _, err := tx.ExecContext(ctx, insertStatement, args...); err != nil {
					return fmt.Errorf("table %s statement %q: %w", table, insertStatement, err)
				}
			}
		}
		setEmpty := make([]string, len(legacyColumns))
		conditions := make([]string, len(legacyColumns))
		for index, name := range legacyColumns {
			emptyValue := "NULL"
			condition := name + ` IS NOT NULL`
			if name == enabledColumn || strings.HasSuffix(name, "_enabled") {
				emptyValue = "0"
				condition = name + `<>0`
			} else if !nullable[name] {
				emptyValue = "''"
				condition = name + `<>''`
				if name == "totp_created_at" || name == "totp_last_used" {
					emptyValue = "0"
					condition = name + `<>0`
				}
			}
			setEmpty[index] = name + `=` + emptyValue
			conditions[index] = condition
		}
		if len(setEmpty) != 0 {
			updateStatement := `UPDATE ` + table + ` SET ` + strings.Join(setEmpty, ",") + ` WHERE ` + strings.Join(conditions, " OR ")
			if _, err := tx.ExecContext(ctx, updateStatement); err != nil {
				return fmt.Errorf("table %s statement %q: %w", table, updateStatement, err)
			}
		}
		return nil
	})
}

func legacyTOTPTime(value any) int64 {
	switch timestamp := value.(type) {
	case int64:
		return timestamp
	case int:
		return int64(timestamp)
	case float64:
		return int64(timestamp)
	case time.Time:
		return timestamp.UTC().Unix()
	case []byte:
		if parsed, err := strconv.ParseInt(string(timestamp), 10, 64); err == nil {
			return parsed
		}
		if parsed, err := time.Parse(time.RFC3339Nano, string(timestamp)); err == nil {
			return parsed.UTC().Unix()
		}
	case string:
		if parsed, err := strconv.ParseInt(timestamp, 10, 64); err == nil {
			return parsed
		}
		if parsed, err := time.Parse(time.RFC3339Nano, timestamp); err == nil {
			return parsed.UTC().Unix()
		}
	}
	return time.Now().UTC().Unix()
}

func legacyTOTPEnabled(value any) bool {
	if value == nil {
		return false
	}
	switch typed := value.(type) {
	case bool:
		return typed
	case int64:
		return typed != 0
	case int:
		return typed != 0
	case []byte:
		value = string(typed)
	}
	text := strings.TrimSpace(fmt.Sprint(value))
	return text != "" && text != "0" && !strings.EqualFold(text, "false")
}

func (db *DB) migrateSharedUserOrgNamespace() error {
	ctx, cancel := timeoutContext(5 * time.Minute)
	defer cancel()
	var username, slug string
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		statement := `SELECT u.username,o.slug FROM users u JOIN orgs o ON lower(u.username)=lower(o.slug) LIMIT 1`
		if db.driver == "sqlserver" {
			statement = `SELECT TOP 1 u.username,o.slug FROM users u JOIN orgs o ON lower(u.username)=lower(o.slug)`
		}
		return query.QueryRowContext(ctx, db.bind(statement)).Scan(&username, &slug)
	})
	if err == nil {
		return fmt.Errorf("username %q conflicts with organization slug %q", username, slug)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	for _, table := range []struct{ name, column string }{{"users", "username"}, {"orgs", "slug"}} {
		var duplicate string
		err := db.ReadUsers(ctx, func(query ReadQuerier) error {
			statement := `SELECT lower(` + table.column + `) FROM ` + table.name + ` GROUP BY lower(` + table.column + `) HAVING COUNT(*)>1 LIMIT 1`
			if db.driver == "sqlserver" {
				statement = `SELECT TOP 1 lower(` + table.column + `) FROM ` + table.name + ` GROUP BY lower(` + table.column + `) HAVING COUNT(*)>1`
			}
			return query.QueryRowContext(ctx, db.bind(statement)).Scan(&duplicate)
		})
		if err == nil {
			return fmt.Errorf("duplicate case-insensitive %s name %q", table.name, duplicate)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	return db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_org_names`); err != nil {
			return err
		}
		for _, item := range []struct{ column, kind string }{{"username", "user"}, {"slug", "org"}} {
			table := "users"
			if item.kind == "org" {
				table = "orgs"
			}
			insert := `INSERT INTO user_org_names (name,identity_type) SELECT lower(` + item.column + `),? FROM ` + table + ` WHERE ` + item.column + ` IS NOT NULL ON CONFLICT(name) DO NOTHING`
			if db.driver == "mysql" {
				insert = `INSERT IGNORE INTO user_org_names (name,identity_type) SELECT lower(` + item.column + `),? FROM ` + table + ` WHERE ` + item.column + ` IS NOT NULL`
			}
			if db.driver == "sqlserver" {
				insert = `INSERT INTO user_org_names (name,identity_type) SELECT lower(source.` + item.column + `),? FROM ` + table + ` AS source WHERE source.` + item.column + ` IS NOT NULL AND NOT EXISTS (SELECT 1 FROM user_org_names AS existing WHERE existing.name=lower(source.` + item.column + `))`
			}
			if _, err := tx.ExecContext(ctx, db.bind(insert), item.kind); err != nil {
				return err
			}
		}
		return nil
	})
}

func (db *DB) migrateReservedAdminUsernames() error {
	ctx, cancel := timeoutContext(5 * time.Minute)
	defer cancel()
	type reservedAdmin struct {
		id       int64
		username string
	}
	var reserved []reservedAdmin
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, `SELECT id,username FROM admins ORDER BY id`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var admin reservedAdmin
			if err := rows.Scan(&admin.id, &admin.username); err != nil {
				common.CloseOnReturn(rows, "close reserved admin rows after scan failure")
				return err
			}
			if config.IsReservedIdentityName(admin.username) {
				reserved = append(reserved, admin)
			}
		}
		if err := rows.Err(); err != nil {
			common.CloseOnReturn(rows, "close reserved admin rows after query failure")
			return err
		}
		return rows.Close()
	})
	if err != nil {
		return err
	}
	for _, admin := range reserved {
		updated := ""
		for suffix := 2; ; suffix++ {
			candidate := admin.username + "-" + fmt.Sprint(suffix)
			if config.IsReservedIdentityName(candidate) {
				continue
			}
			candidateAvailable := false
			err := db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
				var count int
				if err := tx.QueryRowContext(ctx, db.bind(`SELECT COUNT(*) FROM admins WHERE username=? AND id<>?`), candidate, admin.id).Scan(&count); err != nil {
					return err
				}
				if count != 0 {
					return nil
				}
				candidateAvailable = true
				result, err := tx.ExecContext(ctx, db.bind(`UPDATE admins SET username=?,updated_at=? WHERE id=? AND username=?`), candidate, time.Now().UTC().Unix(), admin.id, admin.username)
				if err != nil {
					return err
				}
				affected, err := result.RowsAffected()
				if err != nil {
					return err
				}
				if affected != 0 {
					updated = candidate
				}
				return nil
			})
			if isUniqueConstraintError(err) {
				continue
			}
			if err != nil {
				return err
			}
			if candidateAvailable {
				break
			}
		}
		if updated == "" {
			continue
		}
		logger.Audit("admin.username_renamed", "system", map[string]any{"category": "admin", "target_type": "admin", "severity": "warn"})
	}
	return nil
}

func (db *DB) bind(statement string) string {
	if db != nil {
		tableNames := db.tableNames
		if len(tableNames) == 0 {
			tableNames = remoteTableNames(db.driver)
		}
		if len(tableNames) > 0 {
			statement = rewriteTableNames(statement, tableNames)
		}
	}
	if db.driver == "mysql" || db.driver == "mariadb" {
		statement = quoteMySQLKeyIdentifiers(statement)
	}
	if db.driver == "sqlserver" || db.driver == "mssql" {
		statement = quoteSQLServerReservedIdentifiers(statement)
	}
	if db.driver != "pgx" && db.driver != "sqlserver" {
		return statement
	}
	if db.driver == "sqlserver" {
		return rewritePlaceholders(db.driver, statement)
	}
	for index := 1; strings.Contains(statement, "?"); index++ {
		statement = strings.Replace(statement, "?", fmt.Sprintf("$%d", index), 1)
	}
	return statement
}

func (db *DB) physicalTableName(logical string) string {
	if db == nil {
		return logical
	}
	if physical := db.tableNames[logical]; physical != "" {
		return physical
	}
	if physical := remoteTableNames(db.driver)[logical]; physical != "" {
		return physical
	}
	return logical
}

func (db *DB) migrateTOTPUserScopeUnique() error {
	ctx, cancel := timeoutContext(5 * time.Minute)
	defer cancel()
	switch db.driver {
	case "sqlite":
		var names []string
		if err := db.ReadUsers(ctx, func(query ReadQuerier) error {
			rows, err := query.QueryContext(ctx, `PRAGMA index_list('totp_secrets')`)
			if err != nil {
				return err
			}
			for rows.Next() {
				var sequence, unique, partial int
				var name, origin string
				if err := rows.Scan(&sequence, &name, &unique, &origin, &partial); err != nil {
					common.CloseOnReturn(rows, "close TOTP index rows after scan failure")
					return err
				}
				if unique != 0 {
					names = append(names, name)
				}
			}
			if err := rows.Err(); err != nil {
				common.CloseOnReturn(rows, "close TOTP index rows after iteration failure")
				return err
			}
			return rows.Close()
		}); err != nil {
			return err
		}
		for _, name := range names {
			columns := make([]string, 0, 2)
			if err := db.ReadUsers(ctx, func(query ReadQuerier) error {
				indexRows, err := query.QueryContext(ctx, `PRAGMA index_info("`+strings.ReplaceAll(name, `"`, `""`)+`")`)
				if err != nil {
					return err
				}
				for indexRows.Next() {
					var seq, cid int
					var column string
					if err := indexRows.Scan(&seq, &cid, &column); err != nil {
						common.CloseOnReturn(indexRows, "close TOTP index rows after scan failure")
						return err
					}
					columns = append(columns, column)
				}
				if err := indexRows.Err(); err != nil {
					common.CloseOnReturn(indexRows, "close TOTP index rows after iteration failure")
					return err
				}
				return indexRows.Close()
			}); err != nil {
				return err
			}
			if len(columns) == 1 && columns[0] == "user_id" {
				statements := []string{
					`CREATE TABLE totp_secrets_rebuild (id INTEGER PRIMARY KEY AUTOINCREMENT, user_type TEXT NOT NULL, user_id INTEGER NOT NULL, secret TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending_setup' CHECK (state IN ('pending_setup','pending_ack','active')), pending_expires_at INTEGER, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), last_used INTEGER, UNIQUE(user_type, user_id))`,
					`INSERT INTO totp_secrets_rebuild (id,user_type,user_id,secret,state,pending_expires_at,created_at,last_used) SELECT id,user_type,user_id,secret,state,pending_expires_at,created_at,last_used FROM totp_secrets`,
					`DROP TABLE totp_secrets`,
					`ALTER TABLE totp_secrets_rebuild RENAME TO totp_secrets`,
					`CREATE UNIQUE INDEX idx_totp_user ON totp_secrets(user_type, user_id)`,
				}
				return db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
					for _, statement := range statements {
						if _, err := tx.ExecContext(ctx, statement); err != nil {
							return fmt.Errorf("schema statement %q: %w", statement, err)
						}
					}
					return nil
				})
			}
		}
		return nil
	case "pgx", "postgres", "postgresql":
		return db.execSchema(db.usersStore, `ALTER TABLE totp_secrets DROP CONSTRAINT IF EXISTS totp_secrets_user_id_key`)
	case "mysql":
		var count int
		err := db.ReadUsers(ctx, func(query ReadQuerier) error {
			return query.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'totp_secrets' AND index_name = 'user_id'`).Scan(&count)
		})
		if err != nil || count == 0 {
			return err
		}
		return db.execSchema(db.usersStore, `ALTER TABLE totp_secrets DROP INDEX user_id`)
	default:
		return nil
	}
}

// migrateMFARecoverySchema moves legacy recovery hashes into the shared key set.
func (db *DB) migrateMFARecoverySchema() error {
	ctx, cancel := timeoutContext(5 * time.Minute)
	defer cancel()
	return db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
		hasLegacyTOTPEnabled, err := tableHasColumn(ctx, tx, db.physicalTableName("totp_secrets"), "enabled")
		if err != nil {
			return err
		}
		hasBackupCodes, err := tableHasColumn(ctx, tx, db.physicalTableName("totp_secrets"), "backup_codes")
		if err != nil {
			return err
		}
		totpQuery := `SELECT user_type,user_id,0,NULL,created_at FROM totp_secrets WHERE 1=0`
		if hasLegacyTOTPEnabled && hasBackupCodes {
			totpQuery = `SELECT user_type,user_id,enabled,backup_codes,created_at FROM totp_secrets`
		} else if hasLegacyTOTPEnabled {
			totpQuery = `SELECT user_type,user_id,enabled,NULL,created_at FROM totp_secrets`
		}
		rows, err := tx.QueryContext(ctx, db.bind(totpQuery))
		if err != nil {
			return err
		}
		{
			type legacyTOTP struct {
				kind                 string
				id, enabled, created int64
				codes                sql.NullString
			}
			var legacy []legacyTOTP
			for rows.Next() {
				var item legacyTOTP
				if err := rows.Scan(&item.kind, &item.id, &item.enabled, &item.codes, &item.created); err != nil {
					_ = rows.Close()
					return err
				}
				legacy = append(legacy, item)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			for _, item := range legacy {
				state := "pending_setup"
				if item.enabled != 0 {
					state = "active"
				}
				if _, err := tx.ExecContext(ctx, db.bind(`UPDATE totp_secrets SET state=?,pending_expires_at=CASE WHEN ?='active' THEN NULL ELSE created_at+900 END WHERE user_type=? AND user_id=?`), state, state, item.kind, item.id); err != nil {
					return err
				}
				var hashes []string
				if item.codes.Valid && item.codes.String != "" {
					if err := json.Unmarshal([]byte(item.codes.String), &hashes); err != nil {
						return fmt.Errorf("decode legacy TOTP recovery hashes: %w", err)
					}
				}
				if len(hashes) == 0 {
					continue
				}
				setInput := strings.Join(hashes, "\x00")
				setDigest := sha256.Sum256([]byte(setInput))
				setID := hex.EncodeToString(setDigest[:])
				keyState := state
				if keyState == "pending_setup" {
					keyState = "pending_ack"
				}
				for _, hash := range hashes {
					var exists int
					if err := tx.QueryRowContext(ctx, db.bind(`SELECT COUNT(*) FROM recovery_keys WHERE key_hash=?`), hash).Scan(&exists); err != nil {
						return err
					}
					if exists == 0 {
						if _, err := tx.ExecContext(ctx, db.bind(`INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state,created_at) VALUES(?,?,?,?,?,?)`), item.kind, item.id, setID, hash, keyState, item.created); err != nil {
							return err
						}
					}
				}
			}
		}
		hasLegacyPasskeyState, queryErr := tableHasColumn(ctx, tx, db.physicalTableName("passkeys"), "enabled")
		if queryErr != nil {
			return queryErr
		}
		var legacyPasskeys *sql.Rows
		if hasLegacyPasskeyState {
			legacyPasskeys, queryErr = tx.QueryContext(ctx, db.bind(`SELECT id,user_type,user_id,enabled,created_at FROM passkeys`))
		}
		if hasLegacyPasskeyState && queryErr != nil {
			return queryErr
		}
		if hasLegacyPasskeyState && queryErr == nil {
			type legacyPasskey struct {
				id, kind                string
				owner, enabled, created int64
			}
			var values []legacyPasskey
			for legacyPasskeys.Next() {
				var v legacyPasskey
				if err := legacyPasskeys.Scan(&v.id, &v.kind, &v.owner, &v.enabled, &v.created); err != nil {
					_ = legacyPasskeys.Close()
					return err
				}
				values = append(values, v)
			}
			if err := legacyPasskeys.Err(); err != nil {
				_ = legacyPasskeys.Close()
				return err
			}
			if err := legacyPasskeys.Close(); err != nil {
				return err
			}
			for _, v := range values {
				state := "pending_ack"
				if v.enabled != 0 {
					state = "active"
				}
				if _, err := tx.ExecContext(ctx, db.bind(`UPDATE passkeys SET state=?,pending_expires_at=CASE WHEN ?='active' THEN NULL ELSE created_at+900 END WHERE id=?`), state, state, v.id); err != nil {
					return err
				}
			}
		}
		legacyKeysExists, queryErr := tableExists(ctx, tx, db, "mfa_recovery_codes")
		if queryErr != nil {
			return queryErr
		}
		var legacyKeys *sql.Rows
		if legacyKeysExists {
			legacyKeys, queryErr = tx.QueryContext(ctx, db.bind(`SELECT user_type,user_id,code_hash,enabled,created_at FROM mfa_recovery_codes`))
		}
		if legacyKeysExists && queryErr != nil {
			return queryErr
		}
		if legacyKeysExists && queryErr == nil {
			type legacyKey struct {
				kind, hash              string
				owner, enabled, created int64
			}
			var values []legacyKey
			for legacyKeys.Next() {
				var v legacyKey
				if err := legacyKeys.Scan(&v.kind, &v.owner, &v.hash, &v.enabled, &v.created); err != nil {
					_ = legacyKeys.Close()
					return err
				}
				values = append(values, v)
			}
			if err := legacyKeys.Err(); err != nil {
				_ = legacyKeys.Close()
				return err
			}
			if err := legacyKeys.Close(); err != nil {
				return err
			}
			for _, v := range values {
				var exists int
				if err := tx.QueryRowContext(ctx, db.bind(`SELECT COUNT(*) FROM recovery_keys WHERE key_hash=?`), v.hash).Scan(&exists); err != nil {
					return err
				}
				if exists > 0 {
					continue
				}
				state := "pending_ack"
				if v.enabled != 0 {
					state = "active"
				}
				setDigest := sha256.Sum256([]byte(v.kind + ":" + fmt.Sprint(v.owner) + ":" + v.hash))
				if _, err := tx.ExecContext(ctx, db.bind(`INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state,created_at) VALUES(?,?,?,?,?,?)`), v.kind, v.owner, hex.EncodeToString(setDigest[:]), v.hash, state, v.created); err != nil {
					return err
				}
			}
		}
		legacyAcksExists, queryErr := tableExists(ctx, tx, db, "mfa_pending_acknowledgments")
		if queryErr != nil {
			return queryErr
		}
		var legacyAcks *sql.Rows
		if legacyAcksExists {
			legacyAcks, queryErr = tx.QueryContext(ctx, db.bind(`SELECT user_type,user_id,acknowledgment_hash,credential_type,credential_id,recovery_hash,created_at FROM mfa_pending_acknowledgments`))
		}
		if legacyAcksExists && queryErr != nil {
			return queryErr
		}
		if legacyAcksExists && queryErr == nil {
			type legacyAck struct {
				kind, ackHash, credentialKind, credentialID, setID string
				owner, created                                     int64
			}
			var values []legacyAck
			for legacyAcks.Next() {
				var v legacyAck
				if err := legacyAcks.Scan(&v.kind, &v.owner, &v.ackHash, &v.credentialKind, &v.credentialID, &v.setID, &v.created); err != nil {
					_ = legacyAcks.Close()
					return err
				}
				values = append(values, v)
			}
			if err := legacyAcks.Err(); err != nil {
				_ = legacyAcks.Close()
				return err
			}
			if err := legacyAcks.Close(); err != nil {
				return err
			}
			for _, v := range values {
				if _, err := tx.ExecContext(ctx, db.bind(`UPDATE recovery_keys SET set_id=? WHERE user_type=? AND user_id=? AND state='pending_ack' AND created_at=?`), v.setID, v.kind, v.owner, v.created); err != nil {
					return err
				}
				credentialID := v.credentialID
				if v.credentialKind == "totp" {
					var numericID int64
					if err := tx.QueryRowContext(ctx, db.bind(`SELECT id FROM totp_secrets WHERE user_type=? AND user_id=? AND created_at=?`), v.kind, v.owner, v.created).Scan(&numericID); err != nil {
						return err
					}
					credentialID = fmt.Sprint(numericID)
					if _, err := tx.ExecContext(ctx, db.bind(`UPDATE totp_secrets SET state='pending_ack',pending_expires_at=? WHERE user_type=? AND user_id=? AND id=?`), v.created+900, v.kind, v.owner, numericID); err != nil {
						return err
					}
				}
				if v.credentialKind == "passkey" {
					if _, err := tx.ExecContext(ctx, db.bind(`UPDATE passkeys SET state='pending_ack',pending_expires_at=? WHERE id=? AND user_type=? AND user_id=?`), v.created+900, credentialID, v.kind, v.owner); err != nil {
						return err
					}
				}
				var exists int
				if err := tx.QueryRowContext(ctx, db.bind(`SELECT COUNT(*) FROM recovery_acknowledgements WHERE id_hash=?`), v.ackHash).Scan(&exists); err != nil {
					return err
				}
				if exists == 0 {
					if _, err := tx.ExecContext(ctx, db.bind(`INSERT INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,expires_at) VALUES(?,?,?,?,?,?,?)`), v.ackHash, v.kind, v.owner, v.credentialKind, credentialID, v.setID, v.created+900); err != nil {
						return err
					}
				}
			}
		}
		if hasBackupCodes {
			if _, err := tx.ExecContext(ctx, db.bind(`UPDATE totp_secrets SET backup_codes=NULL WHERE backup_codes IS NOT NULL`)); err != nil {
				return err
			}
		}
		return nil
	})
}

func tableExists(ctx context.Context, queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, db *DB, table string) (bool, error) {
	physical := db.physicalTableName(table)
	var query string
	switch db.driver {
	case "pgx", "postgres", "postgresql":
		query = `SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=?)`
	case "mysql", "mariadb":
		query = `SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?)`
	case "sqlserver", "mssql":
		query = `SELECT CASE WHEN EXISTS(SELECT 1 FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA='dbo' AND TABLE_NAME=?) THEN 1 ELSE 0 END`
	default:
		query = `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)`
	}
	var exists bool
	if err := queryer.QueryRowContext(ctx, db.bind(query), physical).Scan(&exists); err != nil {
		return false, err
	}
	return exists, nil
}

func tableHasColumn(ctx context.Context, queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, table, column string) (bool, error) {
	validColumn := table == "totp_secrets" && (column == "backup_codes" || column == "enabled") || table == "usr_totp_secrets" && (column == "backup_codes" || column == "enabled") || table == "passkeys" && column == "enabled" || table == "usr_passkeys" && column == "enabled"
	if !validColumn {
		return false, errors.New("invalid schema identifier")
	}
	rows, err := queryer.QueryContext(ctx, `SELECT * FROM `+table+` WHERE 1=0`)
	if err != nil {
		return false, err
	}
	columns, err := rows.Columns()
	closeErr := rows.Close()
	if err != nil {
		return false, err
	}
	if closeErr != nil {
		return false, closeErr
	}
	for _, name := range columns {
		if strings.EqualFold(name, column) {
			return true, nil
		}
	}
	return false, nil
}

// validateTenantOwnership prevents legacy rows with unresolved ownership from being served.
func (db *DB) validateTenantOwnership() error {
	ctx, cancel := timeoutContext(5 * time.Second)
	defer cancel()
	var unassigned int64
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM mail_domains WHERE org_id = 0) +
		(SELECT COUNT(*) FROM mail_mailboxes WHERE org_id = 0) +
		(SELECT COUNT(*) FROM mail_aliases WHERE org_id = 0) +
		(SELECT COUNT(*) FROM mail_forwards WHERE org_id = 0)`).Scan(&unassigned)
	})
	if err != nil {
		return fmt.Errorf("validate tenant ownership: %w", err)
	}
	if unassigned > 0 {
		return fmt.Errorf("refusing to start: %d mail records have no unambiguous Organization owner; assign these records to an Organization before restarting", unassigned)
	}
	return nil
}

// execSchema executes a schema statement with timeout
// Per AI.md PART 10: Migrations have 5 minute timeout
func (db *DB) execSchema(store *Store, statement string) error {
	ctx, cancel := timeoutContext(5 * time.Minute)
	defer cancel()
	trimmed := strings.TrimSpace(statement)
	if (clusterDatabaseDriver(db.driver) || db.tableNames["config"] != "") && strings.HasPrefix(trimmed, "CREATE TRIGGER IF NOT EXISTS config_version_bump") {
		return nil
	}
	statement = rewriteTableNames(statement, db.tableNames)
	statement = adaptSchemaStatement(db.driver, statement)
	if db.driver == "sqlserver" || db.driver == "mssql" {
		if strings.Contains(strings.ToUpper(statement), "CREATE TABLE ") {
			columns := sqlServerIndexedColumns(schemaStatementTable(statement), db,
				serverCreateStatements, serverSchemaUpdates, usersCreateStatements, usersSchemaUpdates,
				mailCreateStatements, mailSchemaUpdates, caldavCreateStatements, carddavCreateStatements,
				mailingListCreateStatements, securityServerCreateStatements, securityUsersCreateStatements)
			statement = adaptSQLServerIndexedColumns(statement, columns)
		}
	}
	if (db.driver == "sqlserver" || db.driver == "mssql") && sqlServerCreateTableIfNotExists.MatchString(statement) {
		table := schemaStatementTable(statement)
		statement = "IF OBJECT_ID(N'" + strings.ReplaceAll(table, "'", "''") + "', N'U') IS NULL " + sqlServerCreateTableIfNotExists.ReplaceAllString(statement, "CREATE TABLE ")
	}
	if db.driver == "sqlserver" || db.driver == "mssql" {
		statement = adaptSQLServerIndexStatement(statement)
		statement = adaptSQLServerInsertIgnore(statement)
	}
	if db.driver == "mysql" || db.driver == "mariadb" {
		var err error
		var skip bool
		statement, skip, err = prepareMySQLIndexStatement(ctx, store, statement)
		if err != nil {
			return fmt.Errorf("prepare MySQL index statement: %w", err)
		}
		if skip {
			return nil
		}
		statement, err = adaptMySQLIndexStatement(ctx, store, statement)
		if err != nil {
			return fmt.Errorf("adapt MySQL index statement: %w", err)
		}
	}
	if db.driver == "pgx" {
		statement = strings.ReplaceAll(statement, " BLOB", " BYTEA")
		statement = strings.ReplaceAll(statement, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
		statement = strings.ReplaceAll(statement, "strftime('%s', 'now')", "CAST(EXTRACT(EPOCH FROM CURRENT_TIMESTAMP) AS BIGINT)")
		if strings.HasPrefix(trimmed, "INSERT OR IGNORE INTO ") {
			statement = strings.Replace(statement, "INSERT OR IGNORE INTO ", "INSERT INTO ", 1)
			statement = strings.TrimSuffix(strings.TrimSpace(statement), ";") + " ON CONFLICT DO NOTHING"
		}
	}
	err := store.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, statement)
		return err
	})
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("schema migration table %q statement %q timed out: %w", schemaStatementTable(statement), statement, err)
	}
	if err != nil {
		return fmt.Errorf("schema migration table %q statement %q: %w", schemaStatementTable(statement), statement, err)
	}
	return nil
}

func prepareMySQLIndexStatement(ctx context.Context, store *Store, statement string) (string, bool, error) {
	match := mysqlIndexIdentity.FindStringSubmatch(statement)
	if match == nil || store == nil || store.readDB == nil {
		return statement, false, nil
	}
	var exists bool
	err := store.readDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND INDEX_NAME=?)`, strings.Trim(match[2], " `"), strings.Trim(match[1], " `")).Scan(&exists)
	if err != nil {
		return "", false, err
	}
	if exists {
		return statement, true, nil
	}
	return mysqlIndexIfNotExists.ReplaceAllString(statement, ""), false, nil
}

func adaptMySQLIndexStatement(ctx context.Context, store *Store, statement string) (string, error) {
	match := mysqlIndexStatement.FindStringSubmatch(statement)
	if match == nil || store == nil || store.readDB == nil {
		return statement, nil
	}
	unique := strings.HasPrefix(strings.ToUpper(strings.TrimSpace(match[1])), "CREATE UNIQUE INDEX")
	columns := strings.Split(match[4], ",")
	for index, column := range columns {
		identifier := strings.TrimSpace(column)
		if strings.Contains(identifier, "(") {
			continue
		}
		fields := strings.Fields(identifier)
		if len(fields) == 0 {
			continue
		}
		name := strings.Trim(fields[0], "`\"[]")
		if name == "" {
			continue
		}
		var dataType string
		err := store.readDB.QueryRowContext(ctx, `SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?`, strings.Trim(match[2], " `"), name).Scan(&dataType)
		if err != nil {
			return "", fmt.Errorf("table %q column %q: %w", strings.Trim(match[2], " `"), name, err)
		}
		if strings.Contains(dataType, "text") || strings.Contains(dataType, "blob") {
			if unique {
				return "", fmt.Errorf("unique index %q uses unbounded column %q", statement, name)
			}
			suffix := ""
			if len(fields) > 1 {
				suffix = " " + fields[len(fields)-1]
			}
			columns[index] = fmt.Sprintf("`%s`(191)%s", name, suffix)
		}
	}
	return match[1] + match[2] + match[3] + strings.Join(columns, ", ") + match[5], nil
}

func schemaStatementTable(statement string) string {
	fields := strings.Fields(strings.TrimSpace(statement))
	if len(fields) == 0 {
		return "unknown"
	}
	upper := make([]string, len(fields))
	for i, field := range fields {
		upper[i] = strings.ToUpper(strings.Trim(field, "`\"[](),;"))
	}
	findAfter := func(words ...string) string {
		for i := 0; i+len(words) < len(upper); i++ {
			match := true
			for j, word := range words {
				if upper[i+j] != word {
					match = false
					break
				}
			}
			if match {
				name := strings.Trim(fields[i+len(words)], "`\"[](),;")
				if parenthesis := strings.IndexByte(name, '('); parenthesis >= 0 {
					name = name[:parenthesis]
				}
				if name != "" {
					return name
				}
			}
		}
		return ""
	}
	for i, word := range upper {
		if word != "TABLE" {
			continue
		}
		next := i + 1
		if next < len(upper) && upper[next] == "IF" {
			next++
			if next < len(upper) && (upper[next] == "NOT" || upper[next] == "EXISTS") {
				next++
			}
			if next < len(upper) && upper[next] == "EXISTS" {
				next++
			}
		}
		if next < len(fields) {
			if table := strings.Trim(fields[next], "`\"[](),;"); table != "" {
				return table
			}
		}
	}
	if table := findAfter("INTO"); table != "" {
		return table
	}
	if table := findAfter("ON"); table != "" {
		return table
	}
	if len(upper) > 1 && upper[0] == "UPDATE" {
		return strings.Trim(fields[1], "`\"[](),;")
	}
	if table := findAfter("FROM"); table != "" {
		return table
	}
	return "unknown"
}

var schemaIntegerType = regexp.MustCompile(`\bINTEGER\b`)
var schemaTimestampType = regexp.MustCompile(`\bTIMESTAMP\b`)
var schemaBooleanType = regexp.MustCompile(`\bBOOLEAN\b`)
var schemaBooleanDefault = regexp.MustCompile(`(?i)(\bDEFAULT\s+)TRUE\b`)
var schemaFalseDefault = regexp.MustCompile(`(?i)(\bDEFAULT\s+)FALSE\b`)
var schemaTextType = regexp.MustCompile(`\bTEXT\b`)
var schemaIndexedTextType = regexp.MustCompile(`\bTEXT(\s+(?:NOT NULL\s+)?(?:PRIMARY KEY|UNIQUE))\b`)
var schemaBoundIdentityTextType = regexp.MustCompile(`\b(source|external_id|pending_email|user_type|account_kind)\s+TEXT\b`)
var schemaReferencedTextType = regexp.MustCompile(`(\b[a-zA-Z_][a-zA-Z0-9_]*\s+)TEXT(\s+(?:NOT NULL\s+)?REFERENCES\b)`)
var schemaResearcherCommentType = regexp.MustCompile(`\bresearcher_comment\s+TEXT\s+NOT NULL\s+DEFAULT\s+''`)
var schemaKeyserverPublicationDefault = regexp.MustCompile(`\bkeyservers_published\s+TEXT\s+NOT NULL\s+DEFAULT\s+'\[\]'`)
var schemaConfigTypeDefault = regexp.MustCompile(`\btype\s+TEXT\s+NOT NULL\s+DEFAULT\s+'string'`)
var schemaComplianceStandardDefault = regexp.MustCompile(`\bstandard\s+TEXT\s+NOT NULL\s+DEFAULT\s+''`)
var schemaCheckedTextDefaultType = regexp.MustCompile(`(\b[a-zA-Z_][a-zA-Z0-9_]*\s+)TEXT(\s+NOT NULL\s+DEFAULT\s+'[^']+'\s+CHECK\s*\()`)
var schemaSAMLTextDefault = regexp.MustCompile(`\b(saml_name_id|saml_session_index)\s+TEXT\s+NOT NULL\s+DEFAULT\s+''`)
var schemaSnapshotTextDefault = regexp.MustCompile(`\bsnapshot\s+TEXT\s+NOT NULL\s+DEFAULT\s+''`)
var schemaEmptyTextDefault = regexp.MustCompile(`(\b[a-zA-Z_][a-zA-Z0-9_]*\s+)TEXT(\s+NOT NULL\s+DEFAULT\s*)''`)
var schemaGroupsTextDefault = regexp.MustCompile("`groups`\\s+TEXT(\\s+NOT NULL\\s+DEFAULT\\s*)'\\[\\]'")
var schemaNullableTextDefault = regexp.MustCompile(`(\b[a-zA-Z_][a-zA-Z0-9_]*\s+)TEXT(\s+DEFAULT\s*)'([^']*)'`)
var schemaNonEmptyTextDefault = regexp.MustCompile(`(\b[a-zA-Z_][a-zA-Z0-9_]*\s+)TEXT(\s+NOT NULL\s+DEFAULT\s+)'([^']+)'`)
var mysqlIndexStatement = regexp.MustCompile(`(?is)^(CREATE\s+(?:UNIQUE\s+)?INDEX(?:\s+IF\s+NOT\s+EXISTS)?\s+[^\s]+\s+ON\s+)([^\s(]+)(\s*\()([^)]*)(\).*)$`)
var mysqlIndexIdentity = regexp.MustCompile(`(?is)^CREATE\s+(?:UNIQUE\s+)?INDEX(?:\s+IF\s+NOT\s+EXISTS)?\s+([^\s]+)\s+ON\s+([^\s(]+)`)
var mysqlIndexIfNotExists = regexp.MustCompile(`(?i)\s+IF\s+NOT\s+EXISTS`)
var sqlServerCreateTableIfNotExists = regexp.MustCompile(`(?i)^CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+`)
var sqlServerIndexIfNotExists = regexp.MustCompile(`(?is)^CREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([^\s]+)\s+ON\s+([^\s(]+)(.*)$`)
var sqlServerInsertIgnore = regexp.MustCompile(`(?is)^INSERT\s+OR\s+IGNORE\s+INTO\s+([^\s(]+)\s*\(([^)]+)\)\s*VALUES\s*\(([^)]+)\)\s*;?$`)

func adaptSchemaStatement(driver, statement string) string {
	if driver == "sqlite" || driver == "libsql" || driver == "turso" {
		return statement
	}
	statement = strings.ReplaceAll(statement, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY")
	switch driver {
	case "mysql":
		statement = strings.ReplaceAll(statement, "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY", "BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY")
	case "sqlserver":
		statement = strings.ReplaceAll(statement, "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY", "BIGINT IDENTITY(1,1) PRIMARY KEY")
	}
	if driver == "pgx" {
		statement = strings.ReplaceAll(statement, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
	}
	statement = schemaIntegerType.ReplaceAllString(statement, "BIGINT")
	switch driver {
	case "pgx":
		statement = schemaTimestampType.ReplaceAllString(statement, "TIMESTAMPTZ")
		statement = strings.ReplaceAll(statement, "strftime('%s', 'now')", "CAST(EXTRACT(EPOCH FROM CURRENT_TIMESTAMP) AS BIGINT)")
	case "mysql":
		statement = quoteMySQLKeyIdentifiers(statement)
		statement = schemaTimestampType.ReplaceAllString(statement, "DATETIME")
		statement = schemaIndexedTextType.ReplaceAllString(statement, "VARCHAR(255)$1")
		statement = adaptMySQLKeyedTextColumns(statement)
		statement = schemaReferencedTextType.ReplaceAllString(statement, "${1}VARCHAR(255)${2}")
		statement = schemaBoundIdentityTextType.ReplaceAllString(statement, "$1 VARCHAR(255)")
		statement = schemaResearcherCommentType.ReplaceAllString(statement, "researcher_comment VARCHAR(2000) NOT NULL DEFAULT ''")
		statement = schemaKeyserverPublicationDefault.ReplaceAllString(statement, "keyservers_published TEXT NOT NULL")
		statement = schemaConfigTypeDefault.ReplaceAllString(statement, "type VARCHAR(255) NOT NULL DEFAULT 'string'")
		statement = schemaComplianceStandardDefault.ReplaceAllString(statement, "standard VARCHAR(255) NOT NULL DEFAULT ''")
		statement = schemaCheckedTextDefaultType.ReplaceAllString(statement, "${1}VARCHAR(255)${2}")
		statement = schemaSAMLTextDefault.ReplaceAllString(statement, "$1 TEXT NOT NULL")
		statement = schemaSnapshotTextDefault.ReplaceAllString(statement, "snapshot TEXT NOT NULL")
		statement = schemaEmptyTextDefault.ReplaceAllString(statement, "${1}VARCHAR(255)${2}''")
		statement = schemaGroupsTextDefault.ReplaceAllString(statement, "`groups` VARCHAR(255)${1}'[]'")
		statement = schemaNullableTextDefault.ReplaceAllString(statement, "${1}VARCHAR(255)${2}'${3}'")
		statement = schemaNonEmptyTextDefault.ReplaceAllString(statement, "${1}VARCHAR(255)${2}'${3}'")
		if strings.HasPrefix(strings.TrimSpace(statement), "INSERT OR IGNORE INTO ") {
			statement = strings.Replace(statement, "INSERT OR IGNORE INTO ", "INSERT IGNORE INTO ", 1)
		}
		statement = strings.ReplaceAll(statement, "strftime('%s', 'now')", "UNIX_TIMESTAMP()")
	case "sqlserver":
		statement = quoteSQLServerReservedIdentifiers(statement)
		statement = strings.ReplaceAll(statement, " BLOB", " VARBINARY(MAX)")
		statement = strings.ReplaceAll(statement, " ADD COLUMN ", " ADD ")
		statement = schemaTimestampType.ReplaceAllString(statement, "DATETIME2")
		statement = schemaBooleanType.ReplaceAllString(statement, "BIT")
		statement = schemaBooleanDefault.ReplaceAllString(statement, "${1}1")
		statement = schemaFalseDefault.ReplaceAllString(statement, "${1}0")
		statement = strings.ReplaceAll(statement, "length(", "LEN(")
		statement = schemaIndexedTextType.ReplaceAllString(statement, "VARCHAR(255)$1")
		statement = adaptMySQLKeyedTextColumns(statement)
		statement = schemaTextType.ReplaceAllString(statement, "NVARCHAR(MAX)")
		statement = strings.ReplaceAll(statement, "strftime('%s', 'now')", "DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())")
	}
	return statement
}

func adaptSQLServerIndexStatement(statement string) string {
	match := sqlServerIndexIfNotExists.FindStringSubmatch(statement)
	if match == nil {
		return statement
	}
	unique := match[1]
	index := strings.Trim(match[2], "`\"[]")
	table := strings.Trim(match[3], "`\"[]")
	indexLiteral := strings.ReplaceAll(index, "'", "''")
	tableLiteral := strings.ReplaceAll(table, "'", "''")
	return "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'" + indexLiteral + "' AND object_id = OBJECT_ID(N'" + tableLiteral + "')) CREATE " + unique + "INDEX [" + index + "] ON " + match[3] + match[4]
}

func adaptSQLServerInsertIgnore(statement string) string {
	match := sqlServerInsertIgnore.FindStringSubmatch(statement)
	if match == nil {
		return statement
	}
	columns := strings.Split(match[2], ",")
	values := strings.Split(match[3], ",")
	if len(columns) == 0 || len(columns) != len(values) {
		return statement
	}
	key := strings.TrimSpace(columns[0])
	value := strings.TrimSpace(values[0])
	return "IF NOT EXISTS (SELECT 1 FROM " + match[1] + " WHERE " + key + "=" + value + ") INSERT INTO " + match[1] + " (" + match[2] + ") VALUES (" + match[3] + ")"
}

func sqlServerIndexedColumns(table string, db *DB, schemas ...[]string) map[string]struct{} {
	columns := make(map[string]struct{})
	for _, schema := range schemas {
		for _, statement := range schema {
			if db != nil {
				statement = rewriteTableNames(statement, db.tableNames)
			}
			match := mysqlIndexStatement.FindStringSubmatch(statement)
			if match == nil || !strings.EqualFold(strings.Trim(match[2], "`\"[]"), strings.Trim(table, "`\"[]")) {
				continue
			}
			for _, expression := range strings.Split(match[4], ",") {
				name := strings.Trim(strings.Fields(strings.TrimSpace(expression))[0], "`\"[]")
				if regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`).MatchString(name) {
					columns[name] = struct{}{}
				}
			}
		}
	}
	return columns
}

func adaptSQLServerIndexedColumns(statement string, columns map[string]struct{}) string {
	for column := range columns {
		pattern := regexp.MustCompile(`(?i)(\b` + regexp.QuoteMeta(column) + `\s+)NVARCHAR\(MAX\)`)
		statement = pattern.ReplaceAllString(statement, "${1}VARCHAR(255)")
	}
	return statement
}

func adaptMySQLKeyedTextColumns(statement string) string {
	constraints := regexp.MustCompile(`(?i)(?:PRIMARY\s+KEY|UNIQUE)\s*\(([^)]*)\)`).FindAllStringSubmatch(statement, -1)
	for _, constraint := range constraints {
		for _, column := range strings.Split(constraint[1], ",") {
			name := strings.Trim(strings.Fields(strings.TrimSpace(column))[0], "`\"[]")
			if name == "" {
				continue
			}
			pattern := regexp.MustCompile(`(?i)(\b` + regexp.QuoteMeta(name) + `\s+)TEXT\b`)
			statement = pattern.ReplaceAllString(statement, "${1}VARCHAR(255)")
		}
	}
	return statement
}

func quoteMySQLKeyIdentifiers(statement string) string {
	tokens := sqlIdentifiers(statement)
	replacements := make([]sqlIdentifier, 0)
	for index, token := range tokens {
		if !token.keyword || (token.value != "KEY" && token.value != "GROUPS") || token.quoted != 0 {
			continue
		}
		if token.value == "KEY" && index > 0 && (tokens[index-1].value == "PRIMARY" || tokens[index-1].value == "FOREIGN" || tokens[index-1].value == "UNIQUE") {
			continue
		}
		replacements = append(replacements, sqlIdentifier{start: token.start, end: token.end, value: "`" + strings.ToLower(token.value) + "`"})
	}
	if len(replacements) == 0 {
		return statement
	}
	var result strings.Builder
	result.Grow(len(statement) + len(replacements)*2)
	position := 0
	for _, replacement := range replacements {
		result.WriteString(statement[position:replacement.start])
		result.WriteString(replacement.value)
		position = replacement.end
	}
	result.WriteString(statement[position:])
	return result.String()
}

func quoteSQLServerReservedIdentifiers(statement string) string {
	tokens := sqlIdentifiers(statement)
	replacements := make([]sqlIdentifier, 0)
	for index, token := range tokens {
		if !token.keyword || (token.value != "KEY" && token.value != "GROUPS") || token.quoted != 0 {
			continue
		}
		if token.value == "KEY" && index > 0 && (tokens[index-1].value == "PRIMARY" || tokens[index-1].value == "FOREIGN" || tokens[index-1].value == "UNIQUE") {
			continue
		}
		replacements = append(replacements, sqlIdentifier{start: token.start, end: token.end, value: "[" + strings.ToLower(token.value) + "]"})
	}
	if len(replacements) == 0 {
		return statement
	}
	var result strings.Builder
	result.Grow(len(statement) + len(replacements)*2)
	position := 0
	for _, replacement := range replacements {
		result.WriteString(statement[position:replacement.start])
		result.WriteString(replacement.value)
		position = replacement.end
	}
	result.WriteString(statement[position:])
	return result.String()
}

// WithSerializableRetry executes a function with serializable isolation and retry logic
// Per AI.md PART 10: Retry on Serialization Failure section

func (db *DB) withSerializableRetry(ctx context.Context, store *Store, maxRetries int, fn func(*sql.Tx) error) error {
	if store == nil {
		return errors.New("database write store is unavailable")
	}
	for attempt := 0; attempt < maxRetries; attempt++ {
		err := store.WriteWithOptions(ctx, &sql.TxOptions{
			Isolation: sql.LevelSerializable,
		}, fn)
		if err != nil {
			// Retry on serialization failure per AI.md PART 10
			if isSerializationError(err) && attempt < maxRetries-1 {
				timer := time.NewTimer(time.Duration(attempt*10) * time.Millisecond)
				select {
				case <-ctx.Done():
					if !timer.Stop() {
						<-timer.C
					}
					return ctx.Err()
				case <-timer.C:
				}
				continue
			}
			return err
		}
		return nil
	}
	return errors.New("max retries exceeded")
}
