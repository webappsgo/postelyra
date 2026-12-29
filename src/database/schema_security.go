package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var securityServerCreateStatements = []string{
	`CREATE TABLE IF NOT EXISTS security_ip_blocks (
		cidr TEXT PRIMARY KEY,
		ip TEXT NOT NULL,
		block_type TEXT NOT NULL,
		reason TEXT NOT NULL,
		blocked_at INTEGER NOT NULL,
		expires_at INTEGER,
		offense_count INTEGER NOT NULL DEFAULT 0,
		auto_blocked BOOLEAN NOT NULL DEFAULT FALSE,
		blocked_by TEXT NOT NULL DEFAULT '',
		released_at INTEGER,
		released_by TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_security_ip_blocks_expiry ON security_ip_blocks(expires_at)`,
	`CREATE TABLE IF NOT EXISTS security_ip_block_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		cidr TEXT NOT NULL,
		ip TEXT NOT NULL,
		block_type TEXT NOT NULL,
		reason TEXT NOT NULL,
		blocked_at INTEGER NOT NULL,
		expires_at INTEGER,
		offense_count INTEGER NOT NULL DEFAULT 0,
		auto_blocked BOOLEAN NOT NULL DEFAULT FALSE,
		blocked_by TEXT NOT NULL DEFAULT '',
		released_at INTEGER,
		released_by TEXT NOT NULL DEFAULT '',
		archived_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_security_ip_block_history_cidr_time ON security_ip_block_history(cidr,archived_at)`,
	`CREATE TABLE IF NOT EXISTS security_ip_offenses (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ip TEXT NOT NULL,
		offense_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_security_ip_offenses_ip_time ON security_ip_offenses(ip,offense_at)`,
}

var securityUsersCreateStatements = []string{
	`CREATE TABLE IF NOT EXISTS account_login_failures (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		account_kind TEXT NOT NULL,
		account_id INTEGER NOT NULL,
		failed_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_account_login_failures_identity_time ON account_login_failures(account_kind,account_id,failed_at)`,
}

// EnsureSecuritySchema creates the persistent data required by IP blocking and
// account lockout. It is idempotent and safe to call on every startup.
func (db *DB) EnsureSecuritySchema() error {
	if db == nil || db.serverStore == nil || db.usersStore == nil {
		return fmt.Errorf("security schema databases are unavailable")
	}
	for _, statement := range securityServerCreateStatements {
		if err := db.execSchema(db.serverStore, statement); err != nil {
			return fmt.Errorf("create server security table: %w", err)
		}
	}
	if err := db.ensureSecurityIPBlockHistoryColumns(); err != nil {
		return err
	}
	for _, statement := range securityUsersCreateStatements {
		if err := db.execSchema(db.usersStore, statement); err != nil {
			return fmt.Errorf("create account lockout table: %w", err)
		}
	}
	return nil
}

func (db *DB) ensureSecurityIPBlockHistoryColumns() error {
	columns := map[string]bool{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tableName := db.physicalTableName("security_ip_blocks")
	err := db.serverStore.Read(ctx, func(query ReadQuerier) (readErr error) {
		statement := `PRAGMA table_info("` + tableName + `")`
		switch db.driver {
		case "pgx":
			statement = `SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=?`
		case "mysql":
			statement = `SELECT column_name FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=?`
		case "sqlserver":
			statement = `SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=SCHEMA_NAME() AND TABLE_NAME=?`
		}
		var rows *sql.Rows
		var err error
		if db.driver == "sqlite" || db.driver == "libsql" || db.driver == "turso" {
			rows, err = query.QueryContext(ctx, statement)
		} else {
			rows, err = query.QueryContext(ctx, db.Bind(statement), tableName)
		}
		if err != nil {
			return err
		}
		defer func() { readErr = errors.Join(readErr, rows.Close()) }()
		for rows.Next() {
			if db.driver != "sqlite" && db.driver != "libsql" && db.driver != "turso" {
				var name string
				if err := rows.Scan(&name); err != nil {
					return err
				}
				columns[name] = true
				continue
			}
			var cid, notNull, primaryKey int
			var name, dataType string
			var defaultValue any
			if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				return err
			}
			columns[name] = true
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("read IP block schema: %w", err)
	}
	definitions := map[string]string{"released_at": "INTEGER", "released_by": "TEXT NOT NULL DEFAULT ''"}
	if db.driver == "sqlserver" {
		definitions = map[string]string{"released_at": "BIGINT NULL", "released_by": "NVARCHAR(255) NOT NULL DEFAULT ''"}
	}
	for name, definition := range definitions {
		if columns[name] {
			continue
		}
		statement := `ALTER TABLE security_ip_blocks ADD ` + name + ` ` + definition
		if db.driver != "sqlserver" {
			statement = `ALTER TABLE security_ip_blocks ADD COLUMN ` + name + ` ` + definition
		}
		if err := db.execSchema(db.serverStore, statement); err != nil {
			return fmt.Errorf("add IP block history column %s: %w", name, err)
		}
	}
	return nil
}
