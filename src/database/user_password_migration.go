package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var passwordNotNullDefinition = regexp.MustCompile(`(?i)(\bpassword\s+[^,]+?)\s+NOT\s+NULL\b`)
var safeSQLType = regexp.MustCompile(`(?i)^[a-z][a-z0-9_ ]*(?:\([0-9, ]+\)|\(max\))?(?: unsigned)?$`)
var premigrationTableName = regexp.MustCompile(`^([a-z][a-z0-9_]*)_premigration_([0-9]{8}T[0-9]{6}Z)$`)

func (db *DB) migrateUserPasswordNullable() error {
	if db == nil || db.usersStore == nil {
		return errors.New("users database is unavailable")
	}
	ctx, cancel := timeoutContext(5 * time.Minute)
	defer cancel()
	nullable, columnType, err := db.userPasswordColumn(ctx)
	if err != nil {
		return fmt.Errorf("inspect users.password constraint: %w", err)
	}
	if nullable {
		if db.driver == "mysql" || db.driver == "mariadb" {
			return db.cleanupMySQLUserPasswordBackup(ctx)
		}
		return nil
	}
	backupPath := ""
	remoteBackupTable := ""
	if db.driver == "sqlite" {
		backupPath, err = db.usersStore.createSQLiteMigrationBackup(ctx)
		if err != nil {
			return fmt.Errorf("snapshot users database before password constraint migration: %w", err)
		}
	}
	if db.driver == "libsql" || db.driver == "turso" {
		remoteBackupTable = fmt.Sprintf("users_premigration_%s", time.Now().UTC().Format("20060102T150405Z"))
		if err := db.createRemoteUsersSnapshot(ctx, remoteBackupTable); err != nil {
			return fmt.Errorf("snapshot users database before password constraint migration: %w", err)
		}
	}
	if db.driver == "mysql" || db.driver == "mariadb" {
		if err := db.migrateMySQLUserPassword(ctx, columnType); err != nil {
			if backupPath != "" {
				return fmt.Errorf("%w; pre-migration backup retained at %s", err, backupPath)
			}
			return err
		}
	} else if err := func() error {
		migrate := func(tx *sql.Tx) error {
			before, err := userCount(ctx, tx)
			if err != nil {
				return fmt.Errorf("count users before password constraint migration: %w", err)
			}
			switch db.driver {
			case "sqlite":
				if err := migrateSQLiteUsersPassword(ctx, tx, before); err != nil {
					return err
				}
			case "libsql", "turso":
				if err := migrateSQLiteUsersPassword(ctx, tx, before); err != nil {
					return err
				}
			default:
				if err := backupRemoteUsersForConstraintMigration(ctx, tx, db.driver, before); err != nil {
					return err
				}
				statement, err := nullablePasswordAlter(db.driver, columnType)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, statement); err != nil {
					return fmt.Errorf("widen users.password nullability: %w", err)
				}
				if err := validateRemoteUsersBackup(ctx, tx, db.driver, before); err != nil {
					return err
				}
				if err := dropRemoteUsersBackup(ctx, tx, db.driver); err != nil {
					return err
				}
			}
			after, err := userCount(ctx, tx)
			if err != nil {
				return fmt.Errorf("count users after password constraint migration: %w", err)
			}
			if before != after {
				return fmt.Errorf("users row count changed during password constraint migration: before=%d after=%d", before, after)
			}
			return nil
		}
		if db.driver == "sqlite" {
			return db.usersStore.writeSQLiteSchemaTransaction(ctx, migrate)
		}
		return db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, migrate)
	}(); err != nil {
		if backupPath != "" {
			return fmt.Errorf("%w; pre-migration backup retained at %s", err, backupPath)
		}
		return err
	}
	if remoteBackupTable != "" {
		var backupCount int64
		if err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
			return query.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+remoteBackupTable).Scan(&backupCount)
		}); err != nil {
			return fmt.Errorf("validate retained users pre-migration snapshot %s: %w", remoteBackupTable, err)
		}
		var currentCount int64
		if err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
			return query.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&currentCount)
		}); err != nil {
			return fmt.Errorf("validate migrated users row count: %w", err)
		}
		if backupCount != currentCount {
			return fmt.Errorf("users pre-migration snapshot row count mismatch: snapshot=%d current=%d", backupCount, currentCount)
		}
	}
	nullable, _, err = db.userPasswordColumn(ctx)
	if err != nil {
		if backupPath != "" {
			return fmt.Errorf("%w; pre-migration backup retained at %s", err, backupPath)
		}
		return fmt.Errorf("verify users.password nullability migration: %w", err)
	}
	if !nullable {
		if backupPath != "" {
			return fmt.Errorf("users.password remains NOT NULL after migration; pre-migration backup retained at %s", backupPath)
		}
		return errors.New("users.password remains NOT NULL after migration")
	}
	if backupPath != "" {
		if err := db.usersStore.removeSQLiteMigrationBackup(backupPath); err != nil {
			return fmt.Errorf("remove completed users schema migration backup at %s: %w", backupPath, err)
		}
	}
	return nil
}

func (db *DB) createRemoteUsersSnapshot(ctx context.Context, table string) error {
	if db == nil || db.usersStore == nil || (db.driver != "libsql" && db.driver != "turso") || !premigrationTableName.MatchString(table) {
		return errors.New("invalid remote users pre-migration snapshot request")
	}
	return db.usersStore.WriteWithTimeout(ctx, 5*time.Minute, nil, func(tx *sql.Tx) error {
		var expected int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&expected); err != nil {
			return fmt.Errorf("count users before snapshot: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "CREATE TABLE "+table+" AS SELECT * FROM users"); err != nil {
			return fmt.Errorf("create users snapshot %s: %w", table, err)
		}
		var actual int64
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&actual); err != nil {
			return fmt.Errorf("verify users snapshot %s: %w", table, err)
		}
		if actual != expected {
			return fmt.Errorf("users snapshot row count mismatch: expected=%d actual=%d", expected, actual)
		}
		return nil
	})
}

func (db *DB) CleanupRemotePremigrationSnapshots(ctx context.Context, now time.Time) (int, error) {
	if db == nil || db.usersStore == nil {
		return 0, errors.New("users database store is unavailable")
	}
	if db.driver != "libsql" && db.driver != "turso" {
		return 0, nil
	}
	cutoff := now.UTC().Add(-7 * 24 * time.Hour)
	var expired []string
	if err := db.usersStore.Read(ctx, func(query ReadQuerier) (err error) {
		rows, err := query.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table'`)
		if err != nil {
			return err
		}
		defer func() {
			err = errors.Join(err, rows.Close())
		}()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			match := premigrationTableName.FindStringSubmatch(name)
			if len(match) != 3 {
				continue
			}
			created, err := time.Parse("20060102T150405Z", match[2])
			if err != nil || created.After(cutoff) {
				continue
			}
			expired = append(expired, name)
		}
		return rows.Err()
	}); err != nil {
		return 0, fmt.Errorf("list expired pre-migration snapshots: %w", err)
	}
	removed := 0
	for _, table := range expired {
		if !premigrationTableName.MatchString(table) {
			continue
		}
		if err := db.usersStore.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "DROP TABLE "+table)
			return err
		}); err != nil {
			return removed, fmt.Errorf("drop expired pre-migration snapshot %s: %w", table, err)
		}
		removed++
	}
	return removed, nil
}

func (db *DB) migrateMySQLUserPassword(ctx context.Context, columnType string) error {
	statement, err := nullablePasswordAlter(db.driver, columnType)
	if err != nil {
		return err
	}
	return db.usersStore.withWriteConnection(ctx, func(conn writeConnection) error {
		var backupExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='users_password_nullability_backup'`).Scan(&backupExists); err != nil {
			return fmt.Errorf("inspect retained users password migration backup: %w", err)
		}
		var before, backup int64
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&before); err != nil {
			return fmt.Errorf("count users before password constraint migration: %w", err)
		}
		if backupExists == 0 {
			if _, err := conn.ExecContext(ctx, `CREATE TABLE users_password_nullability_backup LIKE users`); err != nil {
				return fmt.Errorf("create users password migration backup: %w", err)
			}
		} else if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users_password_nullability_backup`).Scan(&backup); err != nil {
			return fmt.Errorf("count retained users password migration backup: %w", err)
		}
		if backupExists == 0 || backup == 0 && before > 0 {
			if _, err := conn.ExecContext(ctx, `DELETE FROM users_password_nullability_backup`); err != nil {
				return fmt.Errorf("clear incomplete users password migration backup: %w", err)
			}
			if _, err := conn.ExecContext(ctx, `INSERT INTO users_password_nullability_backup SELECT * FROM users`); err != nil {
				return fmt.Errorf("copy users into password migration backup: %w", err)
			}
			if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users_password_nullability_backup`).Scan(&backup); err != nil {
				return fmt.Errorf("count users password migration backup: %w", err)
			}
		}
		if backup != before {
			return fmt.Errorf("retained users backup row count mismatch: expected=%d actual=%d; backup table users_password_nullability_backup was retained", before, backup)
		}
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("widen users.password nullability; backup table users_password_nullability_backup was retained: %w", err)
		}
		var after, backupAfter int64
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&after); err != nil {
			return fmt.Errorf("count users after password constraint migration: %w", err)
		}
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users_password_nullability_backup`).Scan(&backupAfter); err != nil {
			return fmt.Errorf("validate users backup after password constraint migration: %w", err)
		}
		if before != after || before != backupAfter {
			return fmt.Errorf("users row count changed during password constraint migration: before=%d after=%d backup=%d; backup table users_password_nullability_backup was retained", before, after, backupAfter)
		}
		var nullable string
		if err := conn.QueryRowContext(ctx, `SELECT IS_NULLABLE FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='users' AND column_name='password'`).Scan(&nullable); err != nil || !strings.EqualFold(nullable, "YES") {
			return fmt.Errorf("verify widened users.password nullability: nullable=%q err=%v; backup table users_password_nullability_backup was retained", nullable, err)
		}
		if _, err := conn.ExecContext(ctx, `DROP TABLE users_password_nullability_backup`); err != nil {
			return fmt.Errorf("drop validated users password migration backup: %w", err)
		}
		return nil
	})
}

func (db *DB) cleanupMySQLUserPasswordBackup(ctx context.Context) error {
	return db.usersStore.withWriteConnection(ctx, func(conn writeConnection) error {
		var exists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='users_password_nullability_backup'`).Scan(&exists); err != nil {
			return fmt.Errorf("inspect retained users password migration backup: %w", err)
		}
		if exists == 0 {
			return nil
		}
		var users, backup int64
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&users); err != nil {
			return fmt.Errorf("count users while checking retained migration backup: %w", err)
		}
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users_password_nullability_backup`).Scan(&backup); err != nil {
			return fmt.Errorf("count retained users password migration backup: %w", err)
		}
		if users != backup {
			return fmt.Errorf("users count %d differs from retained backup count %d; backup table users_password_nullability_backup was retained", users, backup)
		}
		if _, err := conn.ExecContext(ctx, `DROP TABLE users_password_nullability_backup`); err != nil {
			return fmt.Errorf("drop validated users password migration backup: %w", err)
		}
		return nil
	})
}

func (db *DB) userPasswordColumn(ctx context.Context) (bool, string, error) {
	var nullable, columnType string
	tableName := db.physicalTableName("users")
	switch db.driver {
	case "sqlite", "libsql", "turso":
		return sqliteUserPasswordColumn(ctx, db.usersStore, tableName)
	case "mysql", "mariadb":
		err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
			return query.QueryRowContext(ctx, db.Bind(`SELECT IS_NULLABLE,COLUMN_TYPE FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name='password'`), tableName).Scan(&nullable, &columnType)
		})
		return strings.EqualFold(nullable, "YES"), columnType, err
	case "pgx", "postgres", "postgresql":
		err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
			return query.QueryRowContext(ctx, db.Bind(`SELECT is_nullable,data_type FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? AND column_name='password'`), tableName).Scan(&nullable, &columnType)
		})
		return strings.EqualFold(nullable, "YES"), columnType, err
	case "sqlserver":
		err := db.usersStore.Read(ctx, func(query ReadQuerier) error {
			return query.QueryRowContext(ctx, db.Bind(`SELECT IS_NULLABLE,CASE WHEN DATA_TYPE IN ('nvarchar','nchar') AND CHARACTER_MAXIMUM_LENGTH=-1 THEN DATA_TYPE+'(max)' WHEN CHARACTER_MAXIMUM_LENGTH IS NOT NULL THEN DATA_TYPE+'('+CONVERT(varchar(10),CHARACTER_MAXIMUM_LENGTH)+')' ELSE DATA_TYPE END FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=SCHEMA_NAME() AND TABLE_NAME=? AND COLUMN_NAME='password'`), tableName).Scan(&nullable, &columnType)
		})
		return strings.EqualFold(nullable, "YES"), columnType, err
	default:
		return false, "", fmt.Errorf("password nullability migration is unsupported for database driver %q", db.driver)
	}
}

func sqliteUserPasswordColumn(ctx context.Context, store *Store, tableName string) (bool, string, error) {
	var nullable bool
	var columnType string
	err := store.Read(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, `PRAGMA table_info(`+tableName+`)`)
		if err != nil {
			return err
		}
		found := false
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, kind string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
				return errors.Join(err, rows.Close())
			}
			if strings.EqualFold(name, "password") {
				nullable, columnType, found = notNull == 0, kind, true
			}
		}
		if err := rows.Err(); err != nil {
			return errors.Join(err, rows.Close())
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close users column metadata: %w", err)
		}
		if !found {
			return sql.ErrNoRows
		}
		return nil
	})
	return nullable, columnType, err
}

func nullablePasswordAlter(driver, columnType string) (string, error) {
	if !safeSQLType.MatchString(columnType) {
		return "", fmt.Errorf("unsafe or unsupported users.password type %q", columnType)
	}
	switch driver {
	case "mysql", "mariadb":
		return "ALTER TABLE users MODIFY COLUMN password " + columnType + " NULL", nil
	case "pgx", "postgres", "postgresql":
		return `ALTER TABLE users ALTER COLUMN password DROP NOT NULL`, nil
	case "sqlserver":
		return "ALTER TABLE users ALTER COLUMN password " + columnType + " NULL", nil
	default:
		return "", fmt.Errorf("password nullability migration is unsupported for database driver %q", driver)
	}
}

func backupRemoteUsersForConstraintMigration(ctx context.Context, tx *sql.Tx, driver string, expected int64) error {
	statement := `CREATE TEMP TABLE users_password_nullability_backup AS SELECT * FROM users`
	switch driver {
	case "mysql", "mariadb":
		statement = `CREATE TEMPORARY TABLE users_password_nullability_backup AS SELECT * FROM users`
	case "sqlserver":
		statement = `SELECT * INTO #users_password_nullability_backup FROM users`
	}
	if _, err := tx.ExecContext(ctx, statement); err != nil {
		return fmt.Errorf("backup users before password constraint migration: %w", err)
	}
	countQuery := `SELECT COUNT(*) FROM users_password_nullability_backup`
	if driver == "sqlserver" {
		countQuery = `SELECT COUNT(*) FROM #users_password_nullability_backup`
	}
	var backupCount int64
	if err := tx.QueryRowContext(ctx, countQuery).Scan(&backupCount); err != nil {
		return fmt.Errorf("validate users backup before password constraint migration: %w", err)
	}
	if backupCount != expected {
		return fmt.Errorf("users backup row count mismatch: expected=%d actual=%d", expected, backupCount)
	}
	return nil
}

func validateRemoteUsersBackup(ctx context.Context, tx *sql.Tx, driver string, expected int64) error {
	query := `SELECT COUNT(*) FROM users_password_nullability_backup`
	if driver == "sqlserver" {
		query = `SELECT COUNT(*) FROM #users_password_nullability_backup`
	}
	var count int64
	if err := tx.QueryRowContext(ctx, query).Scan(&count); err != nil {
		return fmt.Errorf("validate users backup after password constraint migration: %w", err)
	}
	if count != expected {
		return fmt.Errorf("users backup row count changed during password constraint migration: before=%d after=%d", expected, count)
	}
	return nil
}

func dropRemoteUsersBackup(ctx context.Context, tx *sql.Tx, driver string) error {
	if driver == "sqlserver" {
		_, err := tx.ExecContext(ctx, `DROP TABLE #users_password_nullability_backup`)
		return err
	}
	_, err := tx.ExecContext(ctx, `DROP TABLE users_password_nullability_backup`)
	return err
}

func migrateSQLiteUsersPassword(ctx context.Context, tx *sql.Tx, expected int64) error {
	if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys=ON`); err != nil {
		return fmt.Errorf("defer foreign-key validation for users rebuild: %w", err)
	}
	var createSQL string
	if err := tx.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='users'`).Scan(&createSQL); err != nil {
		return fmt.Errorf("read users table definition: %w", err)
	}
	updatedSQL := strings.Replace(createSQL, "CREATE TABLE IF NOT EXISTS users", "CREATE TABLE users_password_nullable_new", 1)
	if updatedSQL == createSQL {
		updatedSQL = strings.Replace(createSQL, "CREATE TABLE users", "CREATE TABLE users_password_nullable_new", 1)
	}
	updatedSQL, replacements := replacePasswordNotNull(updatedSQL)
	if replacements != 1 {
		return fmt.Errorf("expected one NOT NULL users.password definition, found %d", replacements)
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
		return fmt.Errorf("create nullable users replacement: %w", err)
	}
	columnList := quoteSQLiteNames(columns)
	copySQL := `INSERT INTO users_password_nullable_new (` + columnList + `) SELECT ` + columnList + ` FROM users`
	if _, err := tx.ExecContext(ctx, copySQL); err != nil {
		return fmt.Errorf("copy users to nullable replacement: %w", err)
	}
	var copied int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users_password_nullable_new`).Scan(&copied); err != nil || copied != expected {
		return fmt.Errorf("validate nullable users replacement: expected=%d actual=%d err=%v", expected, copied, err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE users`); err != nil {
		return fmt.Errorf("replace users table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE users_password_nullable_new RENAME TO users`); err != nil {
		return fmt.Errorf("rename nullable users replacement: %w", err)
	}
	for _, statement := range artifacts {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("restore users index or trigger: %w", err)
		}
	}
	return sqliteForeignKeyCheck(ctx, tx)
}

func replacePasswordNotNull(statement string) (string, int) {
	matches := passwordNotNullDefinition.FindAllString(statement, -1)
	return passwordNotNullDefinition.ReplaceAllString(statement, "$1"), len(matches)
}

func sqliteTableColumns(ctx context.Context, tx *sql.Tx, table string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT * FROM `+table+` WHERE 1=0`)
	if err != nil {
		return nil, fmt.Errorf("read %s columns: %w", table, err)
	}
	columns, err := rows.Columns()
	closeErr := rows.Close()
	if err != nil {
		return nil, fmt.Errorf("read %s columns: %w", table, err)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close %s column metadata: %w", table, closeErr)
	}
	if len(columns) == 0 {
		return nil, fmt.Errorf("read %s columns: query returned no columns", table)
	}
	return columns, nil
}

func sqliteUserSchemaArtifacts(ctx context.Context, tx *sql.Tx) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT sql FROM sqlite_master WHERE tbl_name='users' AND type IN ('index','trigger') AND sql IS NOT NULL ORDER BY type,name`)
	if err != nil {
		return nil, fmt.Errorf("read users indexes and triggers: %w", err)
	}
	var statements []string
	for rows.Next() {
		var statement string
		if err := rows.Scan(&statement); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		statements = append(statements, statement)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close users schema artifact rows: %w", err)
	}
	return statements, nil
}

func quoteSQLiteNames(names []string) string {
	quoted := make([]string, len(names))
	for index, name := range names {
		quoted[index] = `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
	}
	return strings.Join(quoted, ",")
}

func sqliteForeignKeyCheck(ctx context.Context, tx *sql.Tx) (result error) {
	rows, err := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return fmt.Errorf("validate foreign keys after users rebuild: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			result = errors.Join(result, fmt.Errorf("close foreign key validation rows: %w", err))
		}
	}()
	if rows.Next() {
		var table string
		var rowID, foreignKeyID sql.NullInt64
		var parent string
		if err := rows.Scan(&table, &rowID, &parent, &foreignKeyID); err != nil {
			return err
		}
		return fmt.Errorf("foreign key validation failed after users rebuild: table=%s parent=%s", table, parent)
	}
	return rows.Err()
}

func userCount(ctx context.Context, queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (int64, error) {
	var count int64
	err := queryer.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count)
	return count, err
}
