package database

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// BackfillOrganizationTokenExpiry gives legacy non-expiring organization tokens a bounded lifetime.
func (db *DB) BackfillOrganizationTokenExpiry(ctx context.Context, expirationDays int) error {
	if expirationDays < 1 || expirationDays > 3650 {
		return errors.New("organization token expiration days must be between 1 and 3650")
	}
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, db.Bind(`UPDATE tokens SET expires_at=created_at+? WHERE owner_type=? AND expires_at IS NULL`), int64(expirationDays)*int64((24*time.Hour)/time.Second), "org")
		return err
	})
}
