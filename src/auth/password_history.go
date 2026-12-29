package auth

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/database"
)

type passwordHistoryQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func PasswordWasUsed(ctx context.Context, db *database.DB, kind string, accountID int64, password string, count int) (bool, error) {
	if db == nil {
		return false, fmt.Errorf("password history is unavailable")
	}
	if count <= 0 {
		return false, nil
	}
	if (kind != "admin" && kind != "user") || accountID <= 0 {
		return false, fmt.Errorf("invalid password history identity")
	}
	used := false
	err := db.ReadUsers(ctx, func(q database.ReadQuerier) error {
		query := passwordHistoryStatement(db.Driver(), `SELECT hash FROM password_history WHERE account_kind=? AND account_id=? ORDER BY created_at DESC,id DESC LIMIT ?`)
		rows, err := q.QueryContext(ctx, query, kind, accountID, count)
		if err != nil {
			return fmt.Errorf("read password history: %w", err)
		}
		used, err = passwordHistoryRowsUsed(rows, password)
		return err
	})
	if err != nil {
		return false, err
	}
	return used, nil
}

func PasswordWasUsedTx(ctx context.Context, tx *sql.Tx, db *database.DB, kind string, accountID int64, password string, count int) (bool, error) {
	if tx == nil || db == nil {
		return false, fmt.Errorf("password history is unavailable")
	}
	return passwordWasUsed(ctx, tx, db.Driver(), kind, accountID, password, count)
}

func passwordWasUsed(ctx context.Context, queryer passwordHistoryQueryer, driver, kind string, accountID int64, password string, count int) (bool, error) {
	if count <= 0 {
		return false, nil
	}
	if (kind != "admin" && kind != "user") || accountID <= 0 {
		return false, fmt.Errorf("invalid password history identity")
	}
	query := passwordHistoryStatement(driver, `SELECT hash FROM password_history WHERE account_kind=? AND account_id=? ORDER BY created_at DESC,id DESC LIMIT ?`)
	rows, err := queryer.QueryContext(ctx, query, kind, accountID, count)
	if err != nil {
		return false, fmt.Errorf("read password history: %w", err)
	}
	used, err := passwordHistoryRowsUsed(rows, password)
	if err != nil {
		return false, err
	}
	return used, nil
}

func passwordHistoryRowsUsed(rows *sql.Rows, password string) (bool, error) {
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var encoded string
		if err := rows.Scan(&encoded); err != nil {
			return false, fmt.Errorf("read password history hash: %w", err)
		}
		if !strings.HasPrefix(encoded, "$argon2id$") {
			continue
		}
		matches, err := VerifyPassword(encoded, password)
		if err != nil {
			return false, fmt.Errorf("verify password history hash: %w", err)
		}
		if matches {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("read password history: %w", err)
	}
	return false, nil
}

func RecordPasswordHistory(ctx context.Context, tx *sql.Tx, db *database.DB, kind string, accountID int64, encoded string, count int, changedAt time.Time) error {
	if count <= 0 || !strings.HasPrefix(encoded, "$argon2id$") {
		return nil
	}
	if tx == nil || db == nil || (kind != "admin" && kind != "user") || accountID <= 0 {
		return fmt.Errorf("invalid password history record")
	}
	if changedAt.IsZero() {
		changedAt = time.Now().UTC()
	}
	if _, err := tx.ExecContext(ctx, passwordHistoryStatement(db.Driver(), `INSERT INTO password_history(account_kind,account_id,hash,created_at) VALUES(?,?,?,?)`), kind, accountID, encoded, changedAt.UTC().Unix()); err != nil {
		return fmt.Errorf("record password history: %w", err)
	}
	rows, err := tx.QueryContext(ctx, passwordHistoryStatement(db.Driver(), `SELECT id FROM password_history WHERE account_kind=? AND account_id=? ORDER BY created_at DESC,id DESC`), kind, accountID)
	if err != nil {
		return fmt.Errorf("load password history for pruning: %w", err)
	}
	var staleIDs []int64
	for index := 0; rows.Next(); index++ {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return fmt.Errorf("load password history id: %w", err)
		}
		if index >= count {
			staleIDs = append(staleIDs, id)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("load password history for pruning: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close password history rows: %w", err)
	}
	deleteQuery := passwordHistoryStatement(db.Driver(), `DELETE FROM password_history WHERE id=? AND account_kind=? AND account_id=?`)
	for _, id := range staleIDs {
		if _, err := tx.ExecContext(ctx, deleteQuery, id, kind, accountID); err != nil {
			return fmt.Errorf("prune password history: %w", err)
		}
	}
	return nil
}

func passwordHistoryStatement(driver, query string) string {
	if driver != "pgx" {
		return query
	}
	for index := 1; strings.Contains(query, "?"); index++ {
		query = strings.Replace(query, "?", "$"+strconv.Itoa(index), 1)
	}
	return query
}
