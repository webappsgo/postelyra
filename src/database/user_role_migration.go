package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var roleIDReference = regexp.MustCompile(`(?i)(\brole_id\s+[a-z][a-z0-9_]*(?:\s*\([^)]*\))?)(\s+REFERENCES\s+server_roles\s*\(\s*id\s*\))`)
var sqliteUsersTableName = regexp.MustCompile("(?i)^(CREATE TABLE(?: IF NOT EXISTS)?\\s+)(?:\"users\"|`users`|\\[users\\]|users)")
var localPremigrationUsersName = regexp.MustCompile(`^users\.db\.([0-9]{8}T[0-9]{6}Z)\.db$`)

func (db *DB) MigrateUserRoleIDNotNull(ctx context.Context) error {
	if db == nil || db.usersStore == nil {
		return errors.New("users database is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	nullable, columnType, err := db.userRoleIDColumn(ctx)
	if err != nil {
		return fmt.Errorf("inspect users.role_id constraint: %w", err)
	}
	if !nullable {
		return nil
	}
	var nullRoles int64
	if err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role_id IS NULL`).Scan(&nullRoles)
	}); err != nil {
		return fmt.Errorf("verify users.role_id backfill: %w", err)
	}
	if nullRoles != 0 {
		return fmt.Errorf("cannot constrain users.role_id while %d accounts have no mapped role", nullRoles)
	}
	switch db.driver {
	case "libsql", "turso":
		snapshot := fmt.Sprintf("users_premigration_%s", time.Now().UTC().Format("20060102T150405Z"))
		if err := db.createRemoteUsersSnapshot(ctx, snapshot); err != nil {
			return fmt.Errorf("snapshot users before role constraint migration: %w", err)
		}
	case "sqlite":
		if _, err := db.createLocalUsersPremigrationSnapshot(ctx); err != nil {
			return fmt.Errorf("snapshot users before role constraint migration: %w", err)
		}
	}
	before, err := db.userRoleRowCount(ctx)
	if err != nil {
		return err
	}
	migrate := func(tx *sql.Tx) error {
		switch db.driver {
		case "sqlite", "libsql", "turso":
			if err := migrateSQLiteUsersRoleIDNotNull(ctx, tx, before); err != nil {
				return err
			}
		default:
			statement, err := roleIDNotNullAlter(db.driver, columnType)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("constrain users.role_id: %w", err)
			}
		}
		return nil
	}
	if db.driver == "sqlite" {
		err = db.usersStore.writeSQLiteSchemaTransaction(ctx, migrate)
	} else {
		err = db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, migrate)
	}
	if err != nil {
		return err
	}
	after, err := db.userRoleRowCount(ctx)
	if err != nil {
		return fmt.Errorf("verify users row count after role constraint migration: %w", err)
	}
	if before != after {
		return fmt.Errorf("users row count changed during role constraint migration: before=%d after=%d", before, after)
	}
	nullable, _, err = db.userRoleIDColumn(ctx)
	if err != nil {
		return fmt.Errorf("verify users.role_id constraint: %w", err)
	}
	if nullable {
		return errors.New("users.role_id remains nullable after migration")
	}
	return nil
}

func (db *DB) createLocalUsersPremigrationSnapshot(ctx context.Context) (string, error) {
	if db == nil || db.driver != "sqlite" || db.usersStore == nil || !db.usersStore.sqlite || db.usersStore.sqlitePath == "" {
		return "", errors.New("local SQLite users snapshot is unavailable")
	}
	if !filepath.IsAbs(db.premigrationBackupDir) {
		return "", errors.New("pre-migration backup directory must be absolute")
	}
	directory := filepath.Join(db.premigrationBackupDir, "premigration")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", fmt.Errorf("create pre-migration snapshot directory: %w", err)
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return "", fmt.Errorf("inspect pre-migration snapshot directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("pre-migration snapshot path must be a real directory")
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return "", fmt.Errorf("secure pre-migration snapshot directory: %w", err)
	}
	var sourceRows int64
	if err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&sourceRows)
	}); err != nil {
		return "", fmt.Errorf("count users before snapshot: %w", err)
	}
	fileName := filepath.Base(db.usersStore.sqlitePath)
	if fileName == "." || fileName == string(filepath.Separator) || strings.TrimSpace(fileName) == "" {
		return "", errors.New("users database file name is unavailable")
	}
	var snapshotPath string
	for offset := 0; offset < 3600; offset++ {
		stamp := time.Now().UTC().Add(time.Duration(offset) * time.Second).Format("20060102T150405Z")
		candidate := filepath.Join(directory, fileName+"."+stamp+".db")
		if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			snapshotPath = candidate
			break
		} else if err != nil {
			return "", fmt.Errorf("inspect pre-migration snapshot destination: %w", err)
		}
	}
	if snapshotPath == "" {
		return "", errors.New("could not allocate a unique pre-migration snapshot name")
	}
	if _, err := db.usersStore.writeDB.ExecContext(ctx, `VACUUM INTO ?`, snapshotPath); err != nil {
		return "", fmt.Errorf("create SQLite snapshot: %w", err)
	}
	cleanupInvalid := func() error {
		if removeErr := os.Remove(snapshotPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return removeErr
		}
		return nil
	}
	if err := os.Chmod(snapshotPath, 0o600); err != nil {
		return "", errors.Join(fmt.Errorf("secure SQLite snapshot: %w", err), cleanupInvalid())
	}
	if err := verifyLocalUsersPremigrationSnapshot(ctx, snapshotPath, sourceRows); err != nil {
		return "", errors.Join(err, cleanupInvalid())
	}
	return snapshotPath, nil
}

func verifyLocalUsersPremigrationSnapshot(ctx context.Context, path string, expectedRows int64) (result error) {
	readonlyURL := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}).String()
	reader, err := sql.Open("sqlite", readonlyURL)
	if err != nil {
		return fmt.Errorf("open SQLite snapshot for verification: %w", err)
	}
	defer func() {
		result = errors.Join(result, reader.Close())
	}()
	rows, err := reader.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return fmt.Errorf("run SQLite snapshot integrity check: %w", err)
	}
	checks := 0
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			return errors.Join(fmt.Errorf("read SQLite snapshot integrity result: %w", err), rows.Close())
		}
		checks++
		if !strings.EqualFold(strings.TrimSpace(result), "ok") {
			return errors.Join(fmt.Errorf("SQLite snapshot integrity check failed: %s", result), rows.Close())
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("finish SQLite snapshot integrity check: %w", err)
	}
	if checks != 1 {
		return fmt.Errorf("SQLite snapshot integrity check returned %d results, want one ok result", checks)
	}
	var snapshotRows int64
	if err := reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&snapshotRows); err != nil {
		return fmt.Errorf("count users in SQLite snapshot: %w", err)
	}
	if snapshotRows != expectedRows {
		return fmt.Errorf("SQLite snapshot users row count mismatch: source=%d snapshot=%d", expectedRows, snapshotRows)
	}
	return nil
}

func (db *DB) CleanupPremigrationSnapshots(ctx context.Context, now time.Time) (int, error) {
	removed := 0
	if db != nil && db.driver == "sqlite" {
		count, err := db.cleanupLocalPremigrationSnapshots(now)
		if err != nil {
			return count, err
		}
		removed += count
	}
	remoteRemoved, err := db.CleanupRemotePremigrationSnapshots(ctx, now)
	return removed + remoteRemoved, err
}

func (db *DB) cleanupLocalPremigrationSnapshots(now time.Time) (int, error) {
	if db == nil || !filepath.IsAbs(db.premigrationBackupDir) {
		return 0, nil
	}
	directory := filepath.Join(db.premigrationBackupDir, "premigration")
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("inspect pre-migration snapshot directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return 0, errors.New("pre-migration snapshot path must be a real directory")
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return 0, fmt.Errorf("list pre-migration snapshots: %w", err)
	}
	cutoff := now.UTC().Add(-7 * 24 * time.Hour)
	removed := 0
	for _, entry := range entries {
		match := localPremigrationUsersName.FindStringSubmatch(entry.Name())
		if len(match) != 2 || entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			continue
		}
		created, err := time.Parse("20060102T150405Z", match[1])
		if err != nil || created.After(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil {
			return removed, fmt.Errorf("remove expired pre-migration snapshot %s: %w", entry.Name(), err)
		}
		removed++
	}
	return removed, nil
}

func (db *DB) userRoleIDColumn(ctx context.Context) (bool, string, error) {
	var nullable bool
	var nullableText, columnType string
	tableName := db.physicalTableName("users")
	switch db.driver {
	case "sqlite", "libsql", "turso":
		var found bool
		err := db.usersStore.Read(ctx, func(query ReadQuerier) (readErr error) {
			rows, err := query.QueryContext(ctx, `PRAGMA table_info(`+tableName+`)`)
			if err != nil {
				return err
			}
			defer func() { readErr = errors.Join(readErr, rows.Close()) }()
			for rows.Next() {
				var cid, notNull, primaryKey int
				var name, kind string
				var defaultValue sql.NullString
				if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
					return err
				}
				if strings.EqualFold(name, "role_id") {
					nullable, columnType, found = notNull == 0, kind, true
				}
			}
			return rows.Err()
		})
		if err != nil {
			return false, "", err
		}
		if !found {
			return false, "", sql.ErrNoRows
		}
		return nullable, columnType, nil
	case "mysql", "mariadb":
		err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
			return query.QueryRowContext(ctx, db.Bind(`SELECT IS_NULLABLE,COLUMN_TYPE FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name='role_id'`), tableName).Scan(&nullableText, &columnType)
		})
		return strings.EqualFold(nullableText, "YES"), columnType, err
	case "pgx", "postgres", "postgresql":
		err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
			return query.QueryRowContext(ctx, db.Bind(`SELECT is_nullable,data_type FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? AND column_name='role_id'`), tableName).Scan(&nullableText, &columnType)
		})
		return strings.EqualFold(nullableText, "YES"), columnType, err
	case "sqlserver":
		err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
			return query.QueryRowContext(ctx, db.Bind(`SELECT IS_NULLABLE,DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=SCHEMA_NAME() AND TABLE_NAME=? AND COLUMN_NAME='role_id'`), tableName).Scan(&nullableText, &columnType)
		})
		return strings.EqualFold(nullableText, "YES"), columnType, err
	default:
		return false, "", fmt.Errorf("role_id constraint migration is unsupported for database driver %q", db.driver)
	}
}

func (db *DB) userRoleRowCount(ctx context.Context) (int64, error) {
	var count int64
	err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count)
	})
	if err != nil {
		return 0, fmt.Errorf("count users for role constraint migration: %w", err)
	}
	return count, nil
}

func roleIDNotNullAlter(driver, columnType string) (string, error) {
	if !safeSQLType.MatchString(columnType) {
		return "", fmt.Errorf("unsafe or unsupported users.role_id type %q", columnType)
	}
	switch driver {
	case "mysql", "mariadb":
		return "ALTER TABLE users MODIFY COLUMN role_id " + columnType + " NOT NULL", nil
	case "pgx", "postgres", "postgresql":
		return `ALTER TABLE users ALTER COLUMN role_id SET NOT NULL`, nil
	case "sqlserver":
		return "ALTER TABLE users ALTER COLUMN role_id " + columnType + " NOT NULL", nil
	default:
		return "", fmt.Errorf("role_id constraint migration is unsupported for database driver %q", driver)
	}
}

func migrateSQLiteUsersRoleIDNotNull(ctx context.Context, tx *sql.Tx, expected int64) error {
	if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys=ON`); err != nil {
		return fmt.Errorf("defer foreign-key validation for users role rebuild: %w", err)
	}
	var createSQL string
	if err := tx.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='users'`).Scan(&createSQL); err != nil {
		return fmt.Errorf("read users table definition: %w", err)
	}
	updatedSQL, replacements := roleIDReference.ReplaceAllString(createSQL, "$1 NOT NULL$2"), len(roleIDReference.FindAllString(createSQL, -1))
	if replacements != 1 {
		return fmt.Errorf("expected one users.role_id reference to server_roles(id), found %d", replacements)
	}
	updatedSQL = sqliteUsersTableName.ReplaceAllString(updatedSQL, "${1}users_role_id_new")
	if updatedSQL == createSQL {
		return errors.New("could not name users role replacement table")
	}
	columns, err := sqliteTableColumns(ctx, tx, "users")
	if err != nil {
		return err
	}
	artifacts, err := sqliteUserSchemaArtifacts(ctx, tx)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, updatedSQL); err != nil {
		return fmt.Errorf("create users role replacement: %w", err)
	}
	columnList := quoteSQLiteNames(columns)
	if _, err := tx.ExecContext(ctx, `INSERT INTO users_role_id_new (`+columnList+`) SELECT `+columnList+` FROM users`); err != nil {
		return fmt.Errorf("copy users to role replacement: %w", err)
	}
	var copied int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users_role_id_new`).Scan(&copied); err != nil || copied != expected {
		return fmt.Errorf("validate users role replacement: expected=%d actual=%d err=%v", expected, copied, err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE users`); err != nil {
		return fmt.Errorf("replace users table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE users_role_id_new RENAME TO users`); err != nil {
		return fmt.Errorf("rename users role replacement: %w", err)
	}
	for _, statement := range artifacts {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("restore users index or trigger: %w", err)
		}
	}
	return sqliteForeignKeyCheck(ctx, tx)
}
