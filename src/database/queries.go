package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ReadServerRow runs one bounded query against the server store and scans its
// result before the read context is released.
func (db *DB) ReadServerRow(ctx context.Context, statement string, args []any, dest ...any) error {
	return db.ReadServerScan(ctx, statement, args, func(row RowScanner) error { return row.Scan(dest...) })
}

// AppSecretRecord is the logical database value of an application secret.
type AppSecretRecord struct {
	Name      string
	Value     string
	UpdatedAt string
}

// ReadAppSecrets returns application secrets from the primary database. Backup
// exports use this method so they never depend on a local mirror copy.
func (db *DB) ReadAppSecrets(ctx context.Context) ([]AppSecretRecord, error) {
	if db == nil || db.serverStore == nil {
		return nil, errors.New("server database store is unavailable")
	}
	secrets := make([]AppSecretRecord, 0)
	err := db.serverStore.Read(ctx, func(query ReadQuerier) (readErr error) {
		rows, err := query.QueryContext(ctx, `SELECT name,value,updated_at FROM app_secrets ORDER BY name`)
		if err != nil {
			return err
		}
		defer func() { readErr = errors.Join(readErr, rows.Close()) }()
		for rows.Next() {
			var secret AppSecretRecord
			if err := rows.Scan(&secret.Name, &secret.Value, &secret.UpdatedAt); err != nil {
				return err
			}
			secrets = append(secrets, secret)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return secrets, nil
}

// ReadAppSecret returns one logical application secret from the selected
// server read source, decrypting the local mirror envelope when present.
func (db *DB) ReadAppSecret(ctx context.Context, name string) (string, error) {
	var value string
	err := db.ReadServerRow(ctx, `SELECT value FROM app_secrets WHERE name=?`, []any{name}, &value)
	if err != nil {
		return "", err
	}
	return value, nil
}

// ReadUsersRow runs one bounded query against the users store and scans its
// result before the read context is released.
func (db *DB) ReadUsersRow(ctx context.Context, statement string, args []any, dest ...any) error {
	return db.ReadUsers(ctx, func(queryer ReadQuerier) error {
		return queryer.QueryRowContext(ctx, db.bind(statement), args...).Scan(dest...)
	})
}

// ReadServerRows consumes a bounded server-store result set before closing its
// rows and releasing the read context.
func (db *DB) ReadServerRows(ctx context.Context, statement string, args []any, consume func(*sql.Rows) error) error {
	return db.readRows(ctx, statement, args, consume, db.ReadServer)
}

// ReadUsersRows consumes a bounded users-store result set before closing its
// rows and releasing the read context.
func (db *DB) ReadUsersRows(ctx context.Context, statement string, args []any, consume func(*sql.Rows) error) error {
	return db.readRows(ctx, statement, args, consume, db.ReadUsers)
}

func (db *DB) readRows(ctx context.Context, statement string, args []any, consume func(*sql.Rows) error, read func(context.Context, func(ReadQuerier) error) error) error {
	if consume == nil {
		return errors.New("database row consumer is required")
	}
	return read(ctx, func(queryer ReadQuerier) error {
		rows, err := queryer.QueryContext(ctx, db.bind(statement), args...)
		if err != nil {
			return err
		}
		consumeErr := consume(rows)
		rowsErr := rows.Err()
		closeErr := rows.Close()
		return errors.Join(consumeErr, rowsErr, closeErr)
	})
}

// WriteServerExec runs one server-store statement inside a bounded write
// transaction and returns the driver's result.
func (db *DB) WriteServerExec(ctx context.Context, statement string, args ...any) (sql.Result, error) {
	var result sql.Result
	err := db.WriteServer(ctx, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(ctx, db.bind(statement), args...)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("write server database: %w", err)
	}
	return result, nil
}

// WriteUsersExec runs one users-store statement inside a bounded write
// transaction and returns the driver's result.
func (db *DB) WriteUsersExec(ctx context.Context, statement string, args ...any) (sql.Result, error) {
	var result sql.Result
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(ctx, db.bind(statement), args...)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("write users database: %w", err)
	}
	return result, nil
}
