package customdomain

import (
	"context"
	"database/sql"

	"github.com/webappsgo/postelyra/src/database"
)

type testRow struct {
	db        *database.DB
	statement string
	args      []any
	server    bool
}

func (r testRow) Scan(dest ...any) error {
	if r.server {
		return r.db.ReadServerRow(context.Background(), r.statement, r.args, dest...)
	}
	return r.db.ReadUsersRow(context.Background(), r.statement, r.args, dest...)
}

func queryUsersForTest(db *database.DB, statement string, args ...any) testRow {
	return testRow{db: db, statement: statement, args: args}
}

func queryServerForTest(db *database.DB, statement string, args ...any) testRow {
	return testRow{db: db, statement: statement, args: args, server: true}
}

func execUsersForTest(db *database.DB, statement string, args ...any) (sql.Result, error) {
	return db.WriteUsersExec(context.Background(), statement, args...)
}
