package database

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMigrateUserPasswordNullablePreservesUsersSchemaAndRows(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "users.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close users store: %v", err)
		}
	})
	db := &DB{usersStore: store, driver: "sqlite"}
	ctx := context.Background()
	statements := []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, email TEXT, password TEXT NOT NULL)`,
		`CREATE TABLE user_consents (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE NO ACTION)`,
		`CREATE INDEX idx_users_email_migration_test ON users(email)`,
		`CREATE TABLE user_migration_log (user_id INTEGER NOT NULL)`,
		`CREATE TRIGGER users_migration_test_trigger AFTER UPDATE OF username ON users BEGIN INSERT INTO user_migration_log(user_id) VALUES (NEW.id); END`,
		`INSERT INTO users(id,username,email,password) VALUES (1,'preserved','preserved@example.test','hash')`,
		`INSERT INTO user_consents(id,user_id) VALUES (1,1)`,
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		for _, statement := range statements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.migrateUserPasswordNullable(); err != nil {
		t.Fatalf("migrateUserPasswordNullable() error = %v", err)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO users(id,username,email,password) VALUES (2,'pending','pending@example.test',NULL)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET username='renamed' WHERE id=1`); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("nullable password or trigger failed: %v", err)
	}
	if err := store.Read(ctx, func(query ReadQuerier) error {
		var indexCount, triggerCount, logCount, consentCount, preservedCount int
		for _, check := range []struct {
			query string
			dest  *int
		}{
			{`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_users_email_migration_test'`, &indexCount},
			{`SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name='users_migration_test_trigger'`, &triggerCount},
			{`SELECT COUNT(*) FROM user_migration_log WHERE user_id=1`, &logCount},
			{`SELECT COUNT(*) FROM user_consents WHERE user_id=1`, &consentCount},
			{`SELECT COUNT(*) FROM users WHERE id=1 AND username='renamed' AND password='hash'`, &preservedCount},
		} {
			if err := query.QueryRowContext(ctx, check.query).Scan(check.dest); err != nil {
				return err
			}
		}
		if indexCount != 1 || triggerCount != 1 || logCount != 1 || consentCount != 1 || preservedCount != 1 {
			t.Fatalf("index=%d trigger=%d log=%d consent=%d preserved=%d", indexCount, triggerCount, logCount, consentCount, preservedCount)
		}
		rows, err := query.QueryContext(ctx, `PRAGMA foreign_key_check`)
		if err != nil {
			return err
		}
		if rows.Next() {
			if err := rows.Close(); err != nil {
				t.Errorf("close foreign key check rows: %v", err)
			}
			t.Fatal("foreign_key_check returned a violation")
		}
		rowsErr := rows.Err()
		closeErr := rows.Close()
		if rowsErr != nil {
			return rowsErr
		}
		return closeErr
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRemotePremigrationSnapshotRetention(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "users.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close users store: %v", err)
		}
	})
	db := &DB{usersStore: store, driver: "libsql"}
	ctx := context.Background()
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.createRemoteUsersSnapshot(ctx, "users_premigration_20200101T000000Z"); err != nil {
		t.Fatalf("create remote snapshot: %v", err)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE users_premigration_20261220T031500Z AS SELECT * FROM users`)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `CREATE TABLE unrelated_premigration_notimestamp (id INTEGER)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	removed, err := db.CleanupRemotePremigrationSnapshots(ctx, time.Date(2026, 12, 20, 3, 15, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("cleanup remote snapshots: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed snapshots = %d, want 1", removed)
	}
	if err := store.Read(ctx, func(query ReadQuerier) error {
		for _, check := range []struct {
			name string
			want int
		}{
			{"users_premigration_20200101T000000Z", 0},
			{"users_premigration_20261220T031500Z", 1},
			{"unrelated_premigration_notimestamp", 1},
		} {
			var count int
			if err := query.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, check.name).Scan(&count); err != nil {
				return err
			}
			if count != check.want {
				t.Errorf("table %s count = %d, want %d", check.name, count, check.want)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateUserPasswordNullableRetainsBackupAndRollsBackOnForeignKeyFailure(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "users.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close users store: %v", err)
		}
	})
	db := &DB{usersStore: store, driver: "sqlite"}
	ctx := context.Background()
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password TEXT NOT NULL)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE user_consents (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id))`); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.withWriteConnection(ctx, func(conn writeConnection) error {
		if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `INSERT INTO user_consents(id,user_id) VALUES (1,99)`); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx, `PRAGMA foreign_keys=ON`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	err = db.migrateUserPasswordNullable()
	if err == nil || !strings.Contains(err.Error(), "pre-migration backup retained at ") {
		t.Fatalf("migrateUserPasswordNullable() error = %v, want retained backup path", err)
	}
	backupPath := strings.TrimPrefix(err.Error()[strings.Index(err.Error(), "pre-migration backup retained at "):], "pre-migration backup retained at ")
	backupInfo, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("retained backup %q is unavailable: %v", backupPath, err)
	}
	if backupInfo.Mode().Perm() != 0o600 {
		t.Fatalf("retained backup permissions = %o, want 600", backupInfo.Mode().Perm())
	}
	if err := store.removeSQLiteMigrationBackup(backupPath); err != nil {
		t.Fatalf("remove retained test backup: %v", err)
	}
	nullable, _, err := db.userPasswordColumn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if nullable {
		t.Fatal("failed migration changed users.password nullability")
	}
	if err := store.Read(ctx, func(query ReadQuerier) error {
		var users, orphanedConsents int
		if err := query.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&users); err != nil {
			return err
		}
		if err := query.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_consents WHERE user_id=99`).Scan(&orphanedConsents); err != nil {
			return err
		}
		if users != 0 || orphanedConsents != 1 {
			t.Fatalf("rollback state users=%d orphaned_consents=%d", users, orphanedConsents)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNullablePasswordAlterSupportsRemoteDrivers(t *testing.T) {
	for driver, values := range map[string][2]string{
		"mysql":     {"varchar(255)", "ALTER TABLE users MODIFY COLUMN password varchar(255) NULL"},
		"postgres":  {"text", "ALTER TABLE users ALTER COLUMN password DROP NOT NULL"},
		"sqlserver": {"nvarchar(max)", "ALTER TABLE users ALTER COLUMN password nvarchar(max) NULL"},
	} {
		t.Run(driver, func(t *testing.T) {
			got, err := nullablePasswordAlter(driver, values[0])
			if err != nil || !strings.EqualFold(got, values[1]) {
				t.Fatalf("nullablePasswordAlter() = %q, %v; want %q", got, err, values[1])
			}
		})
	}
}
