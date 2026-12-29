package database

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMigrateUserRoleIDNotNullPreservesUsersAndForeignKeys(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "users.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close users store: %v", err)
		}
	})
	backupDir := t.TempDir()
	db := &DB{usersStore: store, driver: "sqlite", premigrationBackupDir: backupDir}
	ctx := context.Background()
	statements := []string{
		`CREATE TABLE server_roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE)`,
		`INSERT INTO server_roles(id,name) VALUES (7,'moderator')`,
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, role TEXT NOT NULL, role_id INTEGER REFERENCES server_roles(id))`,
		`CREATE TABLE user_activity (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id))`,
		`CREATE INDEX idx_users_role_migration_test ON users(role_id)`,
		`INSERT INTO users(id,username,role,role_id) VALUES (3,'mapped','moderator',7)`,
		`INSERT INTO user_activity(id,user_id) VALUES (1,3)`,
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
	if err := db.MigrateUserRoleIDNotNull(ctx); err != nil {
		t.Fatalf("MigrateUserRoleIDNotNull: %v", err)
	}
	if err := db.MigrateUserRoleIDNotNull(ctx); err != nil {
		t.Fatalf("repeat MigrateUserRoleIDNotNull: %v", err)
	}
	snapshotDir := filepath.Join(backupDir, "premigration")
	snapshots, err := os.ReadDir(snapshotDir)
	if err != nil || len(snapshots) != 1 {
		t.Fatalf("pre-migration snapshots = %d, err=%v; want one retained snapshot", len(snapshots), err)
	}
	snapshotInfo, err := snapshots[0].Info()
	if err != nil || snapshotInfo.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot mode = %v, err=%v; want 0600", snapshotInfo, err)
	}
	nullable, _, err := db.userRoleIDColumn(ctx)
	if err != nil || nullable {
		t.Fatalf("role_id nullable=%v err=%v, want NOT NULL", nullable, err)
	}
	if err := store.Read(ctx, func(query ReadQuerier) (readErr error) {
		var roleID, userID, indexCount int
		if err := query.QueryRowContext(ctx, `SELECT role_id FROM users WHERE id=3 AND username='mapped' AND role='moderator'`).Scan(&roleID); err != nil {
			return err
		}
		if err := query.QueryRowContext(ctx, `SELECT user_id FROM user_activity WHERE id=1`).Scan(&userID); err != nil {
			return err
		}
		if err := query.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_users_role_migration_test'`).Scan(&indexCount); err != nil {
			return err
		}
		if roleID != 7 || userID != 3 || indexCount != 1 {
			t.Fatalf("role_id=%d user_id=%d indexCount=%d", roleID, userID, indexCount)
		}
		rows, err := query.QueryContext(ctx, `PRAGMA foreign_key_check`)
		if err != nil {
			return err
		}
		defer func() { readErr = errors.Join(readErr, rows.Close()) }()
		if rows.Next() {
			return sql.ErrNoRows
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	removed, err := db.CleanupPremigrationSnapshots(ctx, time.Now().UTC().Add(8*24*time.Hour))
	if err != nil || removed != 1 {
		t.Fatalf("expire pre-migration snapshot: removed=%d err=%v", removed, err)
	}
	remaining, err := os.ReadDir(snapshotDir)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("remaining pre-migration snapshots = %d, err=%v", len(remaining), err)
	}
}

func TestMigrateUserRoleIDNotNullRefusesUnmappedRowsWithoutChangingThem(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "users.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close users store: %v", err)
		}
	})
	db := &DB{usersStore: store, driver: "sqlite", premigrationBackupDir: t.TempDir()}
	ctx := context.Background()
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		for _, statement := range []string{
			`CREATE TABLE server_roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE)`,
			`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, role TEXT NOT NULL, role_id INTEGER REFERENCES server_roles(id))`,
			`INSERT INTO users(id,username,role,role_id) VALUES (9,'unmapped','unknown',NULL)`,
		} {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateUserRoleIDNotNull(ctx); err == nil || !strings.Contains(err.Error(), "1 accounts have no mapped role") {
		t.Fatalf("MigrateUserRoleIDNotNull error = %v", err)
	}
	if err := store.Read(ctx, func(query ReadQuerier) error {
		var role string
		var roleID sql.NullInt64
		if err := query.QueryRowContext(ctx, `SELECT role,role_id FROM users WHERE id=9`).Scan(&role, &roleID); err != nil {
			return err
		}
		if role != "unknown" || roleID.Valid {
			t.Fatalf("unmapped account changed: role=%q role_id=%v", role, roleID)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateUserRoleIDNotNullStopsWhenSnapshotCannotBeCreated(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "users.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close users store: %v", err)
		}
	})
	blockedPath := filepath.Join(t.TempDir(), "backup-file")
	if err := os.WriteFile(blockedPath, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	db := &DB{usersStore: store, driver: "sqlite", premigrationBackupDir: blockedPath}
	ctx := context.Background()
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		for _, statement := range []string{
			`CREATE TABLE server_roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE)`,
			`INSERT INTO server_roles(id,name) VALUES (1,'user')`,
			`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, role TEXT NOT NULL, role_id INTEGER REFERENCES server_roles(id))`,
			`INSERT INTO users(id,username,role,role_id) VALUES (1,'mapped','user',1)`,
		} {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateUserRoleIDNotNull(ctx); err == nil || !strings.Contains(err.Error(), "snapshot users before role constraint migration") {
		t.Fatalf("MigrateUserRoleIDNotNull error = %v, want snapshot failure", err)
	}
	nullable, _, err := db.userRoleIDColumn(ctx)
	if err != nil || !nullable {
		t.Fatalf("failed snapshot changed role_id nullable=%v err=%v", nullable, err)
	}
}

func TestRoleIDNotNullAlterSupportsRemoteDrivers(t *testing.T) {
	for _, test := range []struct {
		driver string
		typeName string
		want string
	}{
		{"mysql", "bigint unsigned", "ALTER TABLE users MODIFY COLUMN role_id bigint unsigned NOT NULL"},
		{"mariadb", "int", "ALTER TABLE users MODIFY COLUMN role_id int NOT NULL"},
		{"pgx", "integer", "ALTER TABLE users ALTER COLUMN role_id SET NOT NULL"},
		{"postgres", "bigint", "ALTER TABLE users ALTER COLUMN role_id SET NOT NULL"},
		{"sqlserver", "int", "ALTER TABLE users ALTER COLUMN role_id int NOT NULL"},
	} {
		t.Run(test.driver, func(t *testing.T) {
			got, err := roleIDNotNullAlter(test.driver, test.typeName)
			if err != nil || !strings.EqualFold(got, test.want) {
				t.Fatalf("roleIDNotNullAlter() = %q, %v; want %q", got, err, test.want)
			}
		})
	}
	if _, err := roleIDNotNullAlter("mysql", "int); DROP TABLE users;--"); err == nil {
		t.Fatal("unsafe role_id type was accepted")
	}
}
