package server

import (
	"context"
	"database/sql"
	"testing"

	"github.com/webappsgo/postelyra/src/database"
)

type testDatabaseStore struct {
	t      *testing.T
	db     *database.DB
	server bool
}

func testServerStore(t *testing.T, db *database.DB) testDatabaseStore {
	t.Helper()
	return testDatabaseStore{t: t, db: db, server: true}
}

func testUsersStore(t *testing.T, db *database.DB) testDatabaseStore {
	t.Helper()
	return testDatabaseStore{t: t, db: db}
}

func (s testDatabaseStore) Exec(statement string, args ...any) (sql.Result, error) {
	s.t.Helper()
	ctx := context.Background()
	if s.server {
		return s.db.WriteServerExec(ctx, statement, args...)
	}
	return s.db.WriteUsersExec(ctx, statement, args...)
}

func (s testDatabaseStore) QueryRow(statement string, args ...any) testDatabaseRow {
	s.t.Helper()
	return testDatabaseRow{store: s, statement: statement, args: args}
}

type testDatabaseRow struct {
	store     testDatabaseStore
	statement string
	args      []any
}

func (r testDatabaseRow) Scan(dest ...any) error {
	ctx := context.Background()
	scan := func(row database.RowScanner) error { return row.Scan(dest...) }
	if r.store.server {
		return r.store.db.ReadServerScan(ctx, r.statement, r.args, scan)
	}
	return r.store.db.ReadUsersScan(ctx, r.statement, r.args, scan)
}
