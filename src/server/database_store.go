package server

import (
	"context"
	"database/sql"

	"github.com/webappsgo/postelyra/src/database"
)

type storeRow struct {
	scan func(...any) error
}

func (r storeRow) Scan(dest ...any) error {
	return r.scan(dest...)
}

func serverRow(ctx context.Context, db *database.DB, statement string, args ...any) storeRow {
	return storeRow{scan: func(dest ...any) error {
		return db.ReadServerScan(ctx, statement, args, func(row database.RowScanner) error {
			return row.Scan(dest...)
		})
	}}
}

func usersRow(ctx context.Context, db *database.DB, statement string, args ...any) storeRow {
	return storeRow{scan: func(dest ...any) error {
		return db.ReadUsersScan(ctx, statement, args, func(row database.RowScanner) error {
			return row.Scan(dest...)
		})
	}}
}

func serverExec(ctx context.Context, db *database.DB, statement string, args ...any) (sql.Result, error) {
	return db.WriteServerExec(ctx, statement, args...)
}

func usersExec(ctx context.Context, db *database.DB, statement string, args ...any) (sql.Result, error) {
	return db.WriteUsersExec(ctx, statement, args...)
}

func serverRows(ctx context.Context, db *database.DB, statement string, args []any, consume func(*sql.Rows) error) error {
	return db.ReadServerRows(ctx, statement, args, consume)
}

func usersRows(ctx context.Context, db *database.DB, statement string, args []any, consume func(*sql.Rows) error) error {
	return db.ReadUsersRows(ctx, statement, args, consume)
}
