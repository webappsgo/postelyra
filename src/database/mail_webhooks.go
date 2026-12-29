package database

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type MailWebhookDelivery struct {
	DeliveryID int64
	OrgID      int64
	WebhookID  int64
	URL        string
	Secret     string
	Attempts   int
	Event      MailDeliveryEvent
}

func (db *DB) ClaimMailWebhookDeliveries(ctx context.Context, now time.Time, limit int) ([]MailWebhookDelivery, error) {
	if db == nil || limit < 1 || limit > 100 {
		return nil, errors.New("mail webhook delivery claim is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	leaseUntil := now.Add(10 * time.Minute).Unix()
	items := make([]MailWebhookDelivery, 0)
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_webhook_deliveries SET attempts=attempts+1,next_attempt_at=? WHERE id IN (SELECT id FROM mail_webhook_deliveries WHERE delivered_at IS NULL AND attempts<10 AND next_attempt_at<=? ORDER BY next_attempt_at,id LIMIT ?)`), leaseUntil, now.Unix(), limit)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, db.Bind(`SELECT d.id,d.org_id,d.webhook_id,d.attempts,w.url,w.signing_secret,e.event_id,e.message_id,e.type,e.recipient,e.response,e.occurred_at FROM mail_webhook_deliveries d JOIN mail_event_webhooks w ON w.id=d.webhook_id AND w.org_id=d.org_id AND w.enabled=1 JOIN mail_delivery_events e ON e.event_id=d.event_id AND e.org_id=d.org_id WHERE d.delivered_at IS NULL AND d.next_attempt_at=? ORDER BY d.id`), leaseUntil)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var item MailWebhookDelivery
			var occurred int64
			if err := rows.Scan(&item.DeliveryID, &item.OrgID, &item.WebhookID, &item.Attempts, &item.URL, &item.Secret, &item.Event.ID, &item.Event.MessageID, &item.Event.Type, &item.Event.Recipient, &item.Event.Response, &occurred); err != nil {
				return err
			}
			item.Event.OccurredAt = time.Unix(occurred, 0).UTC()
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (db *DB) CompleteMailWebhookDelivery(ctx context.Context, id int64, status int, now time.Time) error {
	if db == nil || id < 1 || status < 200 || status >= 300 {
		return errors.New("mail webhook delivery result is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	_, err := db.WriteUsersExec(ctx, `UPDATE mail_webhook_deliveries SET last_status=?,last_error='',delivered_at=? WHERE id=? AND delivered_at IS NULL`, status, now.UTC().Unix(), id)
	return err
}

func (db *DB) RetryMailWebhookDelivery(ctx context.Context, id int64, status int, reason string, now time.Time) error {
	if db == nil || id < 1 || len(reason) > 200 {
		return errors.New("mail webhook retry result is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var attempts int
	if err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, db.Bind(`SELECT attempts FROM mail_webhook_deliveries WHERE id=? AND delivered_at IS NULL`), id).Scan(&attempts)
	}); err != nil {
		return err
	}
	next := int64(9223372036854775807)
	if attempts < 10 {
		delay := time.Minute * time.Duration(1<<min(attempts-1, 8))
		if delay > 6*time.Hour {
			delay = 6 * time.Hour
		}
		next = now.UTC().Add(delay).Unix()
	}
	_, err := db.WriteUsersExec(ctx, `UPDATE mail_webhook_deliveries SET last_status=?,last_error=?,next_attempt_at=? WHERE id=? AND delivered_at IS NULL`, status, reason, next, id)
	return err
}
