package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"path/filepath"
	"testing"
)

func TestSQLMetricLabels(t *testing.T) {
	tests := []struct {
		query, operation, table string
	}{
		{query: `SELECT * FROM users`, operation: "select", table: "users"},
		{query: `INSERT INTO public.tokens(id) VALUES (?)`, operation: "insert", table: "tokens"},
		{query: `UPDATE "admins" SET enabled=?`, operation: "update", table: "admins"},
		{query: `WITH recent AS (SELECT 1) SELECT * FROM recent`, operation: "select", table: "unknown"},
		{query: ``, operation: "unknown", table: "unknown"},
	}
	for _, test := range tests {
		operation, table := sqlMetricLabels(test.query)
		if operation != test.operation || table != test.table {
			t.Errorf("sqlMetricLabels(%q) = %q, %q; want %q, %q", test.query, operation, table, test.operation, test.table)
		}
	}
}

func TestNameSQLServerArguments(t *testing.T) {
	args := []driver.NamedValue{{Ordinal: 1, Value: "first"}, {Ordinal: 2, Value: int64(2)}}
	got := nameNumberedArguments("sqlserver", "SELECT * FROM t WHERE id=@p1 AND name=@p2", args)
	if got[0].Name != "p1" || got[1].Name != "p2" || got[0].Value != "first" || got[1].Value != int64(2) {
		t.Fatalf("SQL Server named arguments = %#v", got)
	}
	if args[0].Name != "" || nameNumberedArguments("mysql", "SELECT * FROM t WHERE id=?", args)[0].Name != "" {
		t.Fatal("SQL Server argument binding mutated the caller or another driver")
	}
	if got := nameNumberedArguments("mssql", "SELECT * FROM t WHERE id=@p1 AND name=@p2", args); got[0].Name != "p1" || got[1].Name != "p2" {
		t.Fatalf("MSSQL alias arguments = %#v", got)
	}
	if got := nameNumberedArguments("sqlite", "SELECT * FROM t WHERE id=@p1", args); got[0].Name != "p1" {
		t.Fatalf("SQLite mirror arguments = %#v", got)
	}
}

func TestRewritePlaceholdersForSQLServer(t *testing.T) {
	tests := []struct {
		name, driver, query, want string
	}{
		{
			name:   "question marks become positional parameters",
			driver: "sqlserver",
			query:  `SELECT * FROM users WHERE id=? AND email=?`,
			want:   `SELECT * FROM users WHERE id=@p1 AND email=@p2`,
		},
		{
			name:   "quoted question marks remain literals",
			driver: "sqlserver",
			query:  `SELECT '?' AS literal, id FROM users WHERE id=?`,
			want:   `SELECT '?' AS literal, id FROM users WHERE id=@p1`,
		},
		{
			name:   "identifiers and comments remain unchanged",
			driver: "sqlserver",
			query:  "SELECT [a?] FROM users -- ? is not a parameter\nWHERE id=?",
			want:   "SELECT [a?] FROM users -- ? is not a parameter\nWHERE id=@p1",
		},
		{
			name:   "other drivers remain unchanged",
			driver: "sqlite",
			query:  `SELECT * FROM users WHERE id=?`,
			want:   `SELECT * FROM users WHERE id=?`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := rewritePlaceholders(test.driver, test.query); got != test.want {
				t.Fatalf("rewritePlaceholders() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestOpenSQLiteSeparatesReadAndWriteHandles(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "store.db"), 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close SQLite store: %v", err)
		}
	})
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), `CREATE TABLE store_probe (value TEXT NOT NULL)`)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(context.Background(), `INSERT INTO store_probe(value) VALUES (?)`, "ready")
		return err
	}); err != nil {
		t.Fatalf("write through store: %v", err)
	}
	if err := store.Read(context.Background(), func(reader ReadQuerier) error {
		var value string
		if err := reader.QueryRowContext(context.Background(), `SELECT value FROM store_probe`).Scan(&value); err != nil {
			return err
		}
		if value != "ready" {
			t.Fatalf("stored value = %q, want ready", value)
		}
		return nil
	}); err != nil {
		t.Fatalf("read through store: %v", err)
	}
	if err := store.healthCheck(context.Background()); err != nil {
		t.Fatalf("probe both SQLite handles: %v", err)
	}
	if err := store.Read(context.Background(), func(reader ReadQuerier) error {
		_, err := reader.QueryContext(context.Background(), `INSERT INTO store_probe(value) VALUES ('forbidden')`)
		return err
	}); err == nil {
		t.Fatal("SQLite read API accepted a write")
	}
}

func TestSQLiteWriteRollsBackCallbackAndCommitFailures(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "rollback.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`CREATE TABLE rollback_probe(value TEXT PRIMARY KEY)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	callbackErr := errors.New("callback failed")
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO rollback_probe(value) VALUES('callback')`); err != nil {
			return err
		}
		return callbackErr
	}); !errors.Is(err, callbackErr) {
		t.Fatalf("callback failure = %v, want %v", err, callbackErr)
	}
	commitContext, cancel := context.WithCancel(context.Background())
	commitErr := store.Write(commitContext, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO rollback_probe(value) VALUES('commit')`); err != nil {
			return err
		}
		cancel()
		return nil
	})
	cancel()
	if commitErr == nil {
		t.Fatal("canceled transaction commit unexpectedly succeeded")
	}
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO rollback_probe(value) VALUES('recovered')`)
		return err
	}); err != nil {
		t.Fatalf("write after rollback failure did not recover: %v", err)
	}
	var count int
	if err := store.scan(context.Background(), `SELECT COUNT(*) FROM rollback_probe`, nil, &count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("committed rows after failures = %d, want only recovered row", count)
	}
}
