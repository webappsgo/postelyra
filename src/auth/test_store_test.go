package auth

import (
	"context"
	"database/sql"

	"github.com/webappsgo/postelyra/src/database"
)

type authTestRow struct {
	db        *database.DB
	statement string
	args      []any
	server    bool
}

func (r authTestRow) Scan(dest ...any) error {
	if r.server {
		return r.db.ReadServerRow(context.Background(), r.statement, r.args, dest...)
	}
	return r.db.ReadUsersRow(context.Background(), r.statement, r.args, dest...)
}

func queryUsersForTest(db *database.DB, statement string, args ...any) authTestRow {
	return authTestRow{db: db, statement: statement, args: args}
}

func queryServerForTest(db *database.DB, statement string, args ...any) authTestRow {
	return authTestRow{db: db, statement: statement, args: args, server: true}
}

func execUsersForTest(db *database.DB, statement string, args ...any) (sql.Result, error) {
	return db.WriteUsersExec(context.Background(), statement, args...)
}

func execServerForTest(db *database.DB, statement string, args ...any) (sql.Result, error) {
	return db.WriteServerExec(context.Background(), statement, args...)
}
