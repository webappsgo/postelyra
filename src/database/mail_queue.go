package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type NativeMailQueueEntry struct {
	ID          string
	Status      string
	ArrivalTime int64
	MessageSize int64
	Sender      string
	Recipients  []string
	Reason      string
	Held        bool
}

func (db *DB) ListNativeMailQueue(ctx context.Context) ([]NativeMailQueueEntry, error) {
	if db == nil {
		return nil, errors.New("native mail queue is unavailable")
	}
	entries := make([]NativeMailQueueEntry, 0)
	err := db.ReadUsersRows(ctx, `SELECT id,status,created_at,message_size,envelope_from,envelope_to,last_error,held FROM mail_native_queue WHERE status NOT IN ('delivered','bounced','rejected') ORDER BY created_at DESC,id`, nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var item NativeMailQueueEntry
			var envelopeTo string
			var held int
			if err := rows.Scan(&item.ID, &item.Status, &item.ArrivalTime, &item.MessageSize, &item.Sender, &envelopeTo, &item.Reason, &held); err != nil {
				return err
			}
			item.Recipients = nativeMailRecipients(envelopeTo)
			item.Held = held != 0
			entries = append(entries, item)
		}
		return rows.Err()
	})
	return entries, err
}

func (db *DB) GetNativeMailQueueEntry(ctx context.Context, id string) (NativeMailQueueEntry, error) {
	if db == nil || !validNativeMailQueueID(id) {
		return NativeMailQueueEntry{}, sql.ErrNoRows
	}
	var item NativeMailQueueEntry
	var envelopeTo string
	var held int
	err := db.ReadUsersRow(ctx, `SELECT id,status,created_at,message_size,envelope_from,envelope_to,last_error,held FROM mail_native_queue WHERE id=?`, []any{id}, &item.ID, &item.Status, &item.ArrivalTime, &item.MessageSize, &item.Sender, &envelopeTo, &item.Reason, &held)
	if err != nil {
		return NativeMailQueueEntry{}, err
	}
	item.Recipients = nativeMailRecipients(envelopeTo)
	item.Held = held != 0
	return item, nil
}

func (db *DB) SetNativeMailHeld(ctx context.Context, id string, held bool, now time.Time) error {
	if db == nil || !validNativeMailQueueID(id) {
		return errors.New("native mail queue identifier is invalid")
	}
	now = nativeMailQueueTime(now)
	value := 0
	action := "released"
	if held {
		value = 1
		action = "held"
	}
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var status string
		var current int
		if err := tx.QueryRowContext(ctx, db.Bind(`SELECT status,held FROM mail_native_queue WHERE id=?`), id).Scan(&status, &current); err != nil {
			return err
		}
		if terminalNativeMailQueueStatus(status) {
			return sql.ErrNoRows
		}
		if current == value {
			return nil
		}
		if _, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_native_queue SET held=?,updated_at=? WHERE id=?`), value, now.Unix(), id); err != nil {
			return err
		}
		return recordNativeMailQueueEvent(ctx, tx, db, id, action, now)
	})
}

func (db *DB) RetryNativeMail(ctx context.Context, id string, now time.Time) error {
	if db == nil || !validNativeMailQueueID(id) {
		return errors.New("native mail queue identifier is invalid")
	}
	now = nativeMailQueueTime(now)
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var status string
		if err := tx.QueryRowContext(ctx, db.Bind(`SELECT status FROM mail_native_queue WHERE id=?`), id).Scan(&status); err != nil {
			return err
		}
		if terminalNativeMailQueueStatus(status) {
			return sql.ErrNoRows
		}
		if _, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_native_queue SET status='queued',next_attempt_at=?,last_error='',updated_at=? WHERE id=?`), now.Unix(), now.Unix(), id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_messages SET state='queued',updated_at=? WHERE id=? AND state IN ('queued','deferred')`), now.Unix(), id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_native_recipient_deliveries SET status='queued',next_attempt_at=?,claim_generation=claim_generation+1,lease_until=0,updated_at=? WHERE queue_id=? AND status IN ('queued','deferred','inflight')`), now.Unix(), now.Unix(), id); err != nil {
			return err
		}
		return recordNativeMailQueueEvent(ctx, tx, db, id, "retried", now)
	})
}

func (db *DB) FlushNativeMailQueue(ctx context.Context, now time.Time) error {
	if db == nil {
		return errors.New("native mail queue is unavailable")
	}
	now = nativeMailQueueTime(now)
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, db.Bind(`SELECT id,status,next_attempt_at FROM mail_native_queue WHERE status IN ('queued','deferred') AND held=0 ORDER BY created_at,id`))
		if err != nil {
			return err
		}
		type eligible struct {
			id, status string
			next       int64
		}
		items := make([]eligible, 0)
		for rows.Next() {
			var item eligible
			if err := rows.Scan(&item.id, &item.status, &item.next); err != nil {
				_ = rows.Close()
				return err
			}
			items = append(items, item)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		for _, item := range items {
			if item.status == "queued" && item.next <= now.Unix() {
				continue
			}
			if _, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_native_queue SET status='queued',next_attempt_at=?,updated_at=? WHERE id=? AND held=0`), now.Unix(), now.Unix(), item.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_messages SET state='queued',updated_at=? WHERE id=? AND state IN ('queued','deferred')`), now.Unix(), item.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_native_recipient_deliveries SET status='queued',next_attempt_at=?,claim_generation=claim_generation+1,lease_until=0,updated_at=? WHERE queue_id=? AND status IN ('queued','deferred','inflight')`), now.Unix(), now.Unix(), item.id); err != nil {
				return err
			}
			if err := recordNativeMailQueueEvent(ctx, tx, db, item.id, "flushed", now); err != nil {
				return err
			}
		}
		return nil
	})
}

func (db *DB) DeleteNativeMail(ctx context.Context, id string, now time.Time) error {
	if db == nil || !validNativeMailQueueID(id) {
		return errors.New("native mail queue identifier is invalid")
	}
	now = nativeMailQueueTime(now)
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var status string
		if err := tx.QueryRowContext(ctx, db.Bind(`SELECT status FROM mail_native_queue WHERE id=?`), id).Scan(&status); err != nil {
			return err
		}
		if terminalNativeMailQueueStatus(status) {
			return sql.ErrNoRows
		}
		if err := recordNativeMailQueueEvent(ctx, tx, db, id, "deleted", now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_messages SET state='deleted',updated_at=? WHERE id=? AND state IN ('queued','deferred')`), now.Unix(), id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, db.Bind(`DELETE FROM mail_native_recipient_deliveries WHERE queue_id=?`), id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, db.Bind(`DELETE FROM mail_native_queue WHERE id=?`), id)
		return err
	})
}

func recordNativeMailQueueEvent(ctx context.Context, tx *sql.Tx, db *DB, queueID, action string, now time.Time) error {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	eventID := "qevt_" + hex.EncodeToString(random[:])
	_, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_native_queue_events(event_id,queue_id,action,occurred_at) VALUES(?,?,?,?)`), eventID, queueID, action, now.Unix())
	return err
}

func nativeMailRecipients(value string) []string {
	var recipients []string
	if json.Unmarshal([]byte(value), &recipients) == nil && len(recipients) > 0 {
		return recipients
	}
	if strings.TrimSpace(value) == "" {
		return []string{}
	}
	return []string{value}
}

func validNativeMailQueueID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9') || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func terminalNativeMailQueueStatus(status string) bool {
	switch status {
	case "delivered", "bounced", "rejected", "deleted":
		return true
	default:
		return false
	}
}

func nativeMailQueueTime(now time.Time) time.Time {
	if now.IsZero() {
		now = time.Now()
	}
	return now.UTC()
}
