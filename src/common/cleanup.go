package common

import (
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"os"
)

// CloseOnReturn closes a resource and reports a cleanup failure.
func CloseOnReturn(resource io.Closer, operation string) {
	if resource == nil {
		return
	}
	if err := resource.Close(); err != nil {
		ReportCleanupError(operation, err)
	}
}

// RollbackOnReturn releases an unfinished transaction and ignores the expected
// already-closed result after a successful commit.
func RollbackOnReturn(tx *sql.Tx, operation string) {
	if tx == nil {
		return
	}
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		ReportCleanupError(operation, err)
	}
}

// ReportCleanupError logs a cleanup failure without hiding the operation that caused it.
func ReportCleanupError(operation string, err error) {
	if err != nil {
		slog.Warn("resource cleanup failed", "operation", operation, "error", err)
	}
}

// RemoveOnReturn removes a temporary file and reports unexpected failures.
func RemoveOnReturn(path, operation string) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		slog.Warn("temporary file cleanup failed", "operation", operation, "error", err)
	}
}

// RemoveAllOnReturn removes a temporary directory and reports failures.
func RemoveAllOnReturn(path, operation string) {
	if err := os.RemoveAll(path); err != nil {
		slog.Warn("temporary directory cleanup failed", "operation", operation, "error", err)
	}
}
