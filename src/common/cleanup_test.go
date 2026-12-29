package common

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

type cleanupTestCloser struct{ err error }

func (c cleanupTestCloser) Close() error { return c.err }

func TestCloseOnReturnAndReportCleanupError(t *testing.T) {
	CloseOnReturn(nil, "nil resource")
	CloseOnReturn(cleanupTestCloser{}, "successful close")
	CloseOnReturn(cleanupTestCloser{err: errors.New("close failure")}, "failed close")
	ReportCleanupError("no failure", nil)
	ReportCleanupError("reported failure", errors.New("cleanup failure"))

}

func TestRollbackOnReturnHandlesTransactionsAndNil(t *testing.T) {
	RollbackOnReturn(nil, "nil transaction")
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	RollbackOnReturn(tx, "rollback open transaction")

	tx, err = db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	RollbackOnReturn(tx, "ignore committed transaction")
}

func TestTemporaryFileCleanupHelpers(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "temporary")
	if err := os.WriteFile(file, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	RemoveOnReturn(file, "remove existing temporary file")
	RemoveOnReturn(file, "ignore missing temporary file")

	directory := filepath.Join(root, "temporary-directory")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	RemoveAllOnReturn(directory, "remove temporary directory")
	RemoveAllOnReturn(directory, "ignore missing temporary directory")
}
