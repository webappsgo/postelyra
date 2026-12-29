package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
)

// ReadQuerier is the read-only query surface exposed by Store.Read.
type ReadQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) RowScanner
}

// RowScanner is the read-only row-scanning surface returned by ReadQuerier.
type RowScanner interface {
	Scan(...any) error
}

type writeConnection interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type readQuerier struct {
	db      *sql.DB
	ctx     context.Context
	timeout time.Duration
}

func (q readQuerier) QueryContext(requestCtx context.Context, query string, args ...any) (*sql.Rows, error) {
	ctx, cancel := context.WithTimeout(q.ctx, q.timeout)
	stop := context.AfterFunc(requestCtx, cancel)
	rows, err := q.db.QueryContext(ctx, query, args...)
	if err != nil {
		stop()
		cancel()
		return nil, err
	}
	return rows, nil
}

func (q readQuerier) QueryRowContext(requestCtx context.Context, query string, args ...any) RowScanner {
	ctx, cancel := context.WithTimeout(q.ctx, q.timeout)
	stop := context.AfterFunc(requestCtx, cancel)
	return readRow{row: q.db.QueryRowContext(ctx, query, args...), cancel: func() {
		stop()
		cancel()
	}}
}

type readRow struct {
	row    *sql.Row
	cancel func()
}

func (r readRow) Scan(dest ...any) error {
	defer r.cancel()
	return r.row.Scan(dest...)
}

// Store owns the database handles and separates SQLite reads from writes.
type Store struct {
	writeDB    *sql.DB
	readDB     *sql.DB
	sqlite     bool
	sqlitePath string
}

func (s *Store) configurePool(driver string, settings config.DatabasePoolConfig) {
	if s == nil || s.sqlite {
		return
	}
	configurePoolHandle(s.writeDB, driver, settings)
	if s.readDB != s.writeDB {
		configurePoolHandle(s.readDB, driver, settings)
	}
}

func configurePoolHandle(db *sql.DB, driver string, settings config.DatabasePoolConfig) {
	if db == nil {
		return
	}
	maxOpen := settings.MaxOpen
	if maxOpen <= 0 {
		maxOpen = 25
	}
	maxIdle := settings.MaxIdle
	if maxIdle <= 0 {
		maxIdle = 5
	}
	maxLifetime, err := time.ParseDuration(settings.MaxLifetime)
	if err != nil || maxLifetime <= 0 {
		maxLifetime = 5 * time.Minute
	}
	maxIdleTime, err := time.ParseDuration(settings.MaxIdleTime)
	if err != nil || maxIdleTime <= 0 {
		maxIdleTime = time.Minute
	}
	switch driver {
	case "sqlite":
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		db.SetConnMaxLifetime(0)
	case "pgx", "postgres", "postgresql", "mysql", "libsql", "sqlserver":
		db.SetMaxOpenConns(maxOpen)
		db.SetMaxIdleConns(maxIdle)
		db.SetConnMaxLifetime(maxLifetime)
		db.SetConnMaxIdleTime(maxIdleTime)
	}
}

// OpenSQLite opens independently pooled read and write handles for one SQLite file.
func OpenSQLite(path string, readers int) (*Store, error) {
	return OpenSQLiteWithTableNames(path, readers, nil)
}

// OpenSQLiteWithTableNames opens a SQLite store that resolves logical table
// names to the physical names used by a shared remote database mirror.
func OpenSQLiteWithTableNames(path string, readers int, tableNames map[string]string) (*Store, error) {
	base, err := sqliteDSN(path)
	if err != nil {
		return nil, err
	}
	base += "?_pragma=busy_timeout(10000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	writeDB, err := openMeasuredDBWithTableNames("sqlite", base+"&_pragma=journal_mode(WAL)&_txlock=immediate", tableNames)
	if err != nil {
		return nil, err
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)
	readDB, err := openMeasuredDBWithTableNames("sqlite", base+"&_pragma=query_only(1)", tableNames)
	if err != nil {
		common.ReportCleanupError("close SQLite write handle after read handle open failure", writeDB.Close())
		return nil, err
	}
	if readers <= 0 {
		readers = 25
	}
	readDB.SetMaxOpenConns(readers)
	readDB.SetMaxIdleConns(readers)
	readDB.SetConnMaxLifetime(0)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var journalMode string
	if err := writeDB.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		common.ReportCleanupError("close SQLite read handle after WAL check failure", readDB.Close())
		common.ReportCleanupError("close SQLite write handle after WAL check failure", writeDB.Close())
		return nil, fmt.Errorf("check SQLite journal mode for %q: %w", path, err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		common.ReportCleanupError("close SQLite read handle after WAL refusal", readDB.Close())
		common.ReportCleanupError("close SQLite write handle after WAL refusal", writeDB.Close())
		return nil, fmt.Errorf("SQLite database %q refused WAL mode (got %q)", path, journalMode)
	}
	if err := writeDB.PingContext(ctx); err != nil {
		common.ReportCleanupError("close SQLite read handle after ping failure", readDB.Close())
		common.ReportCleanupError("close SQLite write handle after ping failure", writeDB.Close())
		return nil, fmt.Errorf("ping SQLite database %q: %w", path, err)
	}
	if err := readDB.PingContext(ctx); err != nil {
		common.ReportCleanupError("close SQLite read handle after ping failure", readDB.Close())
		common.ReportCleanupError("close SQLite write handle after ping failure", writeDB.Close())
		return nil, fmt.Errorf("ping SQLite read handle %q: %w", path, err)
	}
	return &Store{writeDB: writeDB, readDB: readDB, sqlite: true, sqlitePath: filepath.Clean(path)}, nil
}

func sqliteDSN(path string) (string, error) {
	if path == "" || !filepath.IsAbs(path) || strings.ContainsAny(path, "?\x00") {
		return "", errors.New("SQLite requires one absolute file path without URL options")
	}
	return "file:" + filepath.ToSlash(filepath.Clean(path)), nil
}

func (s *Store) snapshotSQLite(ctx context.Context) ([]byte, error) {
	if s == nil || !s.sqlite || s.writeDB == nil || s.sqlitePath == "" {
		return nil, errors.New("SQLite snapshot store is unavailable")
	}
	temporary, err := os.CreateTemp(filepath.Dir(s.sqlitePath), ".database-snapshot-*")
	if err != nil {
		return nil, fmt.Errorf("create SQLite snapshot file: %w", err)
	}
	temporaryPath := temporary.Name()
	if err := temporary.Chmod(0o600); err != nil {
		common.CloseOnReturn(temporary, "close insecure SQLite snapshot file")
		if removeErr := os.Remove(temporaryPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			common.ReportCleanupError("remove insecure SQLite snapshot file", removeErr)
		}
		return nil, fmt.Errorf("secure SQLite snapshot file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		if removeErr := os.Remove(temporaryPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			common.ReportCleanupError("remove failed SQLite snapshot file", removeErr)
		}
		return nil, fmt.Errorf("close SQLite snapshot file: %w", err)
	}
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			common.ReportCleanupError("remove SQLite snapshot file", err)
		}
	}()

	snapshotCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if _, err := s.writeDB.ExecContext(snapshotCtx, `VACUUM INTO ?`, temporaryPath); err != nil {
		return nil, fmt.Errorf("create SQLite snapshot: %w", err)
	}
	data, err := os.ReadFile(temporaryPath)
	if err != nil {
		return nil, fmt.Errorf("read SQLite snapshot: %w", err)
	}
	return data, nil
}

func (s *Store) createSQLiteMigrationBackup(ctx context.Context) (string, error) {
	if s == nil || !s.sqlite || s.writeDB == nil {
		return "", errors.New("SQLite schema migration backup is unavailable")
	}
	build, ok := debug.ReadBuildInfo()
	if !ok || build.Main.Path == "" {
		return "", errors.New("project module path is unavailable for schema migration backup")
	}
	parts := strings.Split(strings.Trim(build.Main.Path, "/"), "/")
	if len(parts) < 2 || parts[len(parts)-2] == "" || parts[len(parts)-1] == "" {
		return "", errors.New("project organization and internal name are unavailable for schema migration backup")
	}
	projectOrg, internalName := parts[len(parts)-2], parts[len(parts)-1]
	tempRoot := os.Getenv("TMPDIR")
	if tempRoot == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", errors.New("home directory is unavailable for schema migration backup")
		}
		tempRoot = filepath.Join(home, ".local", "tmp")
	}
	if !filepath.IsAbs(tempRoot) {
		return "", errors.New("temporary directory for schema migration backup must be absolute")
	}
	projectRoot := filepath.Join(tempRoot, projectOrg, internalName)
	runsDir := filepath.Join(projectRoot, "runs")
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		return "", fmt.Errorf("create project-scoped migration backup directory: %w", err)
	}
	if err := os.Chmod(projectRoot, 0o700); err != nil {
		return "", fmt.Errorf("secure project-scoped migration backup directory: %w", err)
	}
	if err := os.Chmod(runsDir, 0o700); err != nil {
		return "", fmt.Errorf("secure migration backup runs directory: %w", err)
	}
	runDir, err := os.MkdirTemp(runsDir, internalName+"-")
	if err != nil {
		return "", fmt.Errorf("create schema migration backup run directory: %w", err)
	}
	backupPath := filepath.Join(runDir, "users-password-nullability-pre-migration.sqlite")
	cleanupIncomplete := func() {
		if removeErr := os.Remove(backupPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			common.ReportCleanupError("remove incomplete users schema migration backup", removeErr)
		}
		if removeErr := os.Remove(runDir); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			common.ReportCleanupError("remove incomplete users schema migration backup directory", removeErr)
		}
	}
	backup, err := os.OpenFile(backupPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		if removeErr := os.Remove(runDir); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			common.ReportCleanupError("remove failed schema migration backup directory", removeErr)
		}
		return "", fmt.Errorf("create private users schema migration backup: %w", err)
	}
	if err := backup.Chmod(0o600); err != nil {
		common.CloseOnReturn(backup, "close insecure users schema migration backup")
		cleanupIncomplete()
		return "", fmt.Errorf("secure users schema migration backup: %w", err)
	}
	if err := backup.Close(); err != nil {
		cleanupIncomplete()
		return "", fmt.Errorf("close users schema migration backup: %w", err)
	}
	if _, err := s.writeDB.ExecContext(ctx, `VACUUM INTO ?`, backupPath); err != nil {
		cleanupIncomplete()
		return "", fmt.Errorf("snapshot users database before schema migration: %w", err)
	}
	return backupPath, nil
}

func (s *Store) removeSQLiteMigrationBackup(path string) error {
	if s == nil || !s.sqlite || path == "" || filepath.Base(path) != "users-password-nullability-pre-migration.sqlite" {
		return errors.New("invalid users schema migration backup path")
	}
	runDir := filepath.Dir(path)
	build, ok := debug.ReadBuildInfo()
	if !ok || build.Main.Path == "" {
		return errors.New("project module path is unavailable for schema migration backup cleanup")
	}
	parts := strings.Split(strings.Trim(build.Main.Path, "/"), "/")
	if len(parts) < 2 || filepath.Base(filepath.Dir(runDir)) != "runs" || !strings.HasPrefix(filepath.Base(runDir), parts[len(parts)-1]+"-") {
		return errors.New("users schema migration backup is outside its project run directory")
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(runDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Read runs fn with the read-only query interface.
func (s *Store) Read(ctx context.Context, fn func(ReadQuerier) error) error {
	return s.ReadWithTimeout(ctx, 5*time.Second, fn)
}

// ReadWithTimeout runs fn with the read-only query interface and a caller-selected deadline.
func (s *Store) ReadWithTimeout(ctx context.Context, timeout time.Duration, fn func(ReadQuerier) error) error {
	if s == nil || s.readDB == nil {
		return errors.New("database read store is unavailable")
	}
	if timeout <= 0 {
		return errors.New("database read timeout must be positive")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return fn(readQuerier{db: s.readDB, ctx: ctx, timeout: timeout})
}

func (s *Store) exec(ctx context.Context, statement string, args ...any) (sql.Result, error) {
	var result sql.Result
	err := s.Write(ctx, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(ctx, statement, args...)
		return err
	})
	return result, err
}

func (s *Store) withWriteConnection(ctx context.Context, fn func(writeConnection) error) error {
	if s == nil || s.writeDB == nil {
		return errors.New("database write store is unavailable")
	}
	if fn == nil {
		return errors.New("database connection operation is unavailable")
	}
	conn, err := s.writeDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() {
		common.ReportCleanupError("close reserved database connection", conn.Close())
	}()
	return fn(conn)
}

func (s *Store) writeSQLiteSchemaTransaction(ctx context.Context, fn func(*sql.Tx) error) (err error) {
	if s == nil || !s.sqlite || s.writeDB == nil || fn == nil {
		return errors.New("SQLite schema migration store is unavailable")
	}
	conn, err := s.writeDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, conn.Close()) }()
	if _, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`); err != nil {
		return fmt.Errorf("disable foreign keys for schema rebuild: %w", err)
	}
	defer func() {
		if _, enableErr := conn.ExecContext(context.Background(), `PRAGMA foreign_keys=ON`); enableErr != nil {
			err = errors.Join(err, fmt.Errorf("restore foreign keys after schema rebuild: %w", enableErr))
		}
	}()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			err = errors.Join(err, tx.Rollback())
		}
	}()
	if err = fn(tx); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return &CommitError{Err: err}
	}
	committed = true
	return nil
}

func (s *Store) scan(ctx context.Context, statement string, args []any, dest ...any) error {
	return s.Read(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, statement, args...).Scan(dest...)
	})
}

func (s *Store) healthCheck(ctx context.Context) error {
	for _, handle := range []*sql.DB{s.writeDB, s.readDB} {
		if handle == nil {
			return errors.New("database health handle is unavailable")
		}
		checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if err := handle.PingContext(checkCtx); err != nil {
			cancel()
			return err
		}
		var one int
		if err := handle.QueryRowContext(checkCtx, "SELECT 1").Scan(&one); err != nil || one != 1 {
			cancel()
			if err != nil {
				return err
			}
			return errors.New("database health query returned an unexpected result")
		}
		cancel()
	}
	return nil
}

func (s *Store) stats() sql.DBStats {
	if s == nil || s.writeDB == nil {
		return sql.DBStats{}
	}
	return s.writeDB.Stats()
}

func (s *Store) ping(ctx context.Context) error {
	if s == nil || s.writeDB == nil {
		return errors.New("database store is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return s.writeDB.PingContext(ctx)
}

// Write runs fn in one write transaction, retrying transient SQLite lock errors.
func (s *Store) Write(ctx context.Context, fn func(*sql.Tx) error) error {
	return s.WriteWithOptions(ctx, nil, fn)
}

// WriteWithOptions runs fn atomically using the requested transaction options.
func (s *Store) WriteWithOptions(ctx context.Context, options *sql.TxOptions, fn func(*sql.Tx) error) error {
	timeout := 30 * time.Second
	if s != nil && s.sqlite {
		timeout = 10 * time.Second
	}
	return s.WriteWithTimeout(ctx, timeout, options, fn)
}

// WriteWithTimeout runs fn atomically with a caller-selected transaction deadline.
func (s *Store) WriteWithTimeout(ctx context.Context, timeout time.Duration, options *sql.TxOptions, fn func(*sql.Tx) error) error {
	if s == nil || s.writeDB == nil {
		return errors.New("database write store is unavailable")
	}
	if timeout <= 0 {
		return errors.New("database write timeout must be positive")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	attempts := 1
	if s.sqlite {
		attempts = 5
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		beginWait, err := s.writeTransaction(ctx, options, fn)
		if s.sqlite {
			if metrics := activeMetrics.Load(); metrics != nil {
				metrics.ObserveSQLiteWriteWait(beginWait)
			}
		}
		if s.sqlite && isSQLiteBusy(err) {
			if metrics := activeMetrics.Load(); metrics != nil {
				metrics.RecordSQLiteBusy()
			}
		}
		if s.sqlite && beginWait > time.Second {
			// The logger receives no SQL text or parameters.
			caller := "unknown"
			if _, file, line, ok := runtime.Caller(1); ok {
				caller = fmt.Sprintf("%s:%d", file, line)
			}
			slog.Warn("db.busy", "wait_ms", beginWait.Milliseconds(), "caller", caller)
		}
		if err == nil || !s.sqlite || !isSQLiteBusy(err) {
			return err
		}
		lastErr = err
		if attempt+1 == attempts {
			break
		}
		backoff := time.Duration(25<<attempt)*time.Millisecond + time.Duration(rand.Intn(25))*time.Millisecond
		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		}
	}
	return lastErr
}

func (s *Store) withMySQLAdvisoryLock(ctx context.Context, name string, fn func(*sql.Tx) error) (err error) {
	if s == nil || s.writeDB == nil {
		return errors.New("database write store is unavailable")
	}
	if strings.TrimSpace(name) == "" {
		return errors.New("database advisory lock name is required")
	}
	conn, err := s.writeDB.Conn(ctx)
	if err != nil {
		return err
	}
	lockHeld := false
	defer func() {
		if lockHeld {
			releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 5*time.Second)
			var released sql.NullInt64
			releaseErr := conn.QueryRowContext(releaseCtx, `SELECT RELEASE_LOCK(?)`, name).Scan(&released)
			releaseCancel()
			if releaseErr == nil && (!released.Valid || released.Int64 != 1) {
				releaseErr = errors.New("database advisory lock was not released")
			}
			if releaseErr != nil {
				_ = conn.Raw(func(any) error { return driver.ErrBadConn })
				err = errors.Join(err, fmt.Errorf("release database advisory lock: %w", releaseErr))
			}
		}
		if closeErr := conn.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close database advisory-lock connection: %w", closeErr))
		}
	}()
	var acquired sql.NullInt64
	if err := conn.QueryRowContext(ctx, `SELECT GET_LOCK(?, 30)`, name).Scan(&acquired); err != nil {
		return err
	}
	if !acquired.Valid || acquired.Int64 != 1 {
		return errors.New("timed out acquiring database advisory lock")
	}
	lockHeld = true
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			err = errors.Join(err, tx.Rollback())
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *Store) writeTransaction(ctx context.Context, options *sql.TxOptions, fn func(*sql.Tx) error) (time.Duration, error) {
	started := time.Now()
	tx, err := s.writeDB.BeginTx(ctx, options)
	waited := time.Since(started)
	if err != nil {
		return waited, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return waited, err
	}
	if err := tx.Commit(); err != nil {
		return waited, &CommitError{Err: err}
	}
	return waited, nil
}

func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToUpper(err.Error())
	return strings.Contains(message, "SQLITE_BUSY") || strings.Contains(message, "SQLITE_LOCKED") || strings.Contains(message, "DATABASE IS LOCKED")
}

// close checkpoints SQLite WAL data before closing readers and writers.
// Close checkpoints SQLite data and releases the reader and writer handles.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var result error
	if s.sqlite && s.writeDB != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if _, err := s.writeDB.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			result = errors.Join(result, fmt.Errorf("checkpoint SQLite WAL: %w", err))
		}
		cancel()
	}
	if s.readDB != nil && s.readDB != s.writeDB {
		result = errors.Join(result, s.readDB.Close())
	}
	if s.writeDB != nil {
		result = errors.Join(result, s.writeDB.Close())
	}
	return result
}
