package database

import (
	"context"
	"strings"
	"time"
)

// timeoutContext creates a context with timeout for database operations
func timeoutContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), timeout)
}

// isColumnExistsError checks if error is "column already exists"
// Per AI.md PART 10: Handle cross-database compatibility
func isColumnExistsError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "duplicate column") ||
		strings.Contains(msg, "already exists") ||
		strings.Contains(msg, "Duplicate column name") ||
		strings.Contains(msg, "Column names in each table must be unique")
}

func isUniqueConstraintError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint failed") ||
		strings.Contains(message, "duplicate key value violates unique constraint") ||
		strings.Contains(message, "unique key constraint") ||
		strings.Contains(message, "duplicate key") ||
		strings.Contains(message, "duplicate entry")
}

// isSerializationError checks if error is serialization failure (for retry logic)
// Per AI.md PART 10: PostgreSQL 40001, MySQL 1213
func isSerializationError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "40001") || // PostgreSQL serialization_failure
		strings.Contains(msg, "1213") // MySQL Deadlock found
}
