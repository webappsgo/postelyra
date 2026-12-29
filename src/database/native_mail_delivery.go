package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

type NativeMailRecipientDelivery struct {
	ID                   string
	QueueID              string
	OrganizationID       int64
	Recipient            string
	EnvelopeFrom         string
	EncryptedMessage     string
	MessageSize          int64
	EncryptionKeyVersion int
	Attempts             int
	ClaimGeneration      int64
	LeaseUntil           time.Time
}

func insertNativeMailRecipientDeliveriesTx(ctx context.Context, tx *sql.Tx, db *DB, queueID string, organizationID int64, envelopeTo string, nextAttemptAt, now int64) error {
	recipients := nativeMailRecipients(envelopeTo)
	if len(recipients) == 0 {
		return errors.New("native mail queue has no recipients")
	}
	for index, recipient := range recipients {
		if recipient == "" || len(recipient) > 254 || strings.ContainsAny(recipient, "\r\n\x00") {
			return errors.New("native mail queue recipient is invalid")
		}
		id := nativeMailRecipientDeliveryID(queueID, index, recipient)
		var exists int
		err := tx.QueryRowContext(ctx, db.Bind(`SELECT 1 FROM mail_native_recipient_deliveries WHERE recipient_id=?`), id).Scan(&exists)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_native_recipient_deliveries (recipient_id,queue_id,org_id,recipient_index,recipient,status,attempts,next_attempt_at,claim_generation,lease_until,last_response,created_at,updated_at) VALUES (?,?,?,?,?,'queued',0,?,0,0,'',?,?)`), id, queueID, organizationID, index, recipient, nextAttemptAt, now, now)
		if err != nil && isUniqueConstraintError(err) {
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func nativeMailRecipientDeliveryID(queueID string, recipientIndex int, recipient string) string {
	value := fmt.Sprintf("%s\x00%d\x00%s", queueID, recipientIndex, recipient)
	digest := sha256.Sum256([]byte(value))
	return "nmd_" + hex.EncodeToString(digest[:])
}

func (db *DB) RecordNativeMailRecipientAttempt(ctx context.Context, claim NativeMailRecipientDelivery, outcome, response string, nextAttemptAt, occurredAt time.Time) error {
	if db == nil || claim.ID == "" || claim.QueueID == "" || claim.OrganizationID < 1 || claim.Recipient == "" || claim.Attempts < 1 || claim.ClaimGeneration < 1 {
		return errors.New("native mail recipient attempt is invalid")
	}
	if outcome != "delivered" && outcome != "deferred" && outcome != "bounced" && outcome != "rejected" {
		return errors.New("native mail recipient outcome is invalid")
	}
	if len(response) > 512 || strings.ContainsAny(response, "\r\n\x00") {
		return errors.New("native mail recipient response is invalid")
	}
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	occurredAt = occurredAt.UTC()
	if outcome == "deferred" {
		if nextAttemptAt.IsZero() || !nextAttemptAt.After(occurredAt) {
			return errors.New("deferred native mail recipient attempt requires a future retry time")
		}
		nextAttemptAt = nextAttemptAt.UTC()
	} else if !nextAttemptAt.IsZero() {
		return errors.New("terminal native mail recipient attempt cannot have a retry time")
	}
	if nextAttemptAt.IsZero() {
		nextAttemptAt = time.Unix(0, 0).UTC()
	}
	attemptID := nativeMailRecipientAttemptID(claim.ID, claim.ClaimGeneration)
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var existingID, existingQueueID, existingRecipient, existingOutcome, existingResponse string
		var existingOrgID int64
		var existingAttempt int
		var existingGeneration, existingAt, existingNext int64
		err := tx.QueryRowContext(ctx, db.Bind(`SELECT recipient_id,queue_id,org_id,recipient,attempt_number,claim_generation,outcome,response,occurred_at,next_attempt_at
			FROM mail_native_recipient_attempts WHERE attempt_id=?`), attemptID).Scan(&existingID, &existingQueueID, &existingOrgID, &existingRecipient, &existingAttempt, &existingGeneration, &existingOutcome, &existingResponse, &existingAt, &existingNext)
		if err == nil {
			if existingID == claim.ID && existingQueueID == claim.QueueID && existingOrgID == claim.OrganizationID && existingRecipient == claim.Recipient && existingAttempt == claim.Attempts && existingGeneration == claim.ClaimGeneration && existingOutcome == outcome && existingResponse == response && existingAt == occurredAt.Unix() && existingNext == nextAttemptAt.Unix() {
				return nil
			}
			return errors.New("native mail recipient attempt replay conflicts with its durable result")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		result, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_native_recipient_attempts (attempt_id,recipient_id,queue_id,org_id,recipient,attempt_number,claim_generation,outcome,response,occurred_at,next_attempt_at)
			SELECT ?,d.recipient_id,d.queue_id,d.org_id,d.recipient,d.attempts,d.claim_generation,?,?,?,?
			FROM mail_native_recipient_deliveries d
			WHERE d.recipient_id=? AND d.queue_id=? AND d.org_id=? AND d.recipient=? AND d.status='inflight' AND d.attempts=? AND d.claim_generation=?`), attemptID, outcome, response, occurredAt.Unix(), nextAttemptAt.Unix(), claim.ID, claim.QueueID, claim.OrganizationID, claim.Recipient, claim.Attempts, claim.ClaimGeneration)
		if err != nil {
			return err
		}
		inserted, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if inserted != 1 {
			return sql.ErrNoRows
		}
		result, err = tx.ExecContext(ctx, db.Bind(`UPDATE mail_native_recipient_deliveries SET status=?,next_attempt_at=?,lease_until=0,last_response=?,updated_at=?
			WHERE recipient_id=? AND queue_id=? AND org_id=? AND status='inflight' AND attempts=? AND claim_generation=?`), outcome, nextAttemptAt.Unix(), response, occurredAt.Unix(), claim.ID, claim.QueueID, claim.OrganizationID, claim.Attempts, claim.ClaimGeneration)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return sql.ErrNoRows
		}
		return recordNativeRecipientOutcomeEventTx(ctx, tx, db, claim, outcome, response, occurredAt)
	})
}

func recordNativeRecipientOutcomeEventTx(ctx context.Context, tx *sql.Tx, db *DB, claim NativeMailRecipientDelivery, outcome, response string, occurredAt time.Time) error {
	eventID := claim.QueueID + "-recipient-" + nativeMailRecipientAttemptID(claim.ID, claim.ClaimGeneration)
	if err := appendMailDeliveryEventForRecipientTx(ctx, tx, db, claim.OrganizationID, claim.QueueID, eventID, outcome, response, claim.Recipient, false, occurredAt); err != nil {
		return err
	}
	if outcome == "deferred" {
		return nil
	}
	var unfinished, bounced, rejected int
	if err := tx.QueryRowContext(ctx, db.Bind(`SELECT SUM(CASE WHEN status NOT IN ('delivered','bounced','rejected') THEN 1 ELSE 0 END),SUM(CASE WHEN status='bounced' THEN 1 ELSE 0 END),SUM(CASE WHEN status='rejected' THEN 1 ELSE 0 END) FROM mail_native_recipient_deliveries WHERE queue_id=? AND org_id=?`), claim.QueueID, claim.OrganizationID).Scan(&unfinished, &bounced, &rejected); err != nil {
		return err
	}
	if unfinished != 0 {
		return nil
	}
	terminalOutcome := "delivered"
	if rejected > 0 {
		terminalOutcome = "rejected"
	} else if bounced > 0 {
		terminalOutcome = "bounced"
	} else {
		terminalOutcome = "delivered"
	}
	if terminalOutcome != "delivered" && terminalOutcome != "bounced" && terminalOutcome != "rejected" {
		return errors.New("native mail recipient terminal outcome is invalid")
	}
	if _, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_messages SET state=?,updated_at=? WHERE id=? AND org_id=? AND state NOT IN ('bounced','rejected','complaint')`), terminalOutcome, occurredAt.Unix(), claim.QueueID, claim.OrganizationID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_native_queue SET status=?,updated_at=? WHERE id=? AND org_id=? AND status NOT IN ('bounced','rejected','deleted')`), terminalOutcome, occurredAt.Unix(), claim.QueueID, claim.OrganizationID)
	return err
}

func nativeMailRecipientAttemptID(recipientID string, claimGeneration int64) string {
	value := fmt.Sprintf("%s\x00%d", recipientID, claimGeneration)
	digest := sha256.Sum256([]byte(value))
	return "nma_" + hex.EncodeToString(digest[:])
}

func (db *DB) ClaimNextNativeMailRecipientDelivery(ctx context.Context, now time.Time, lease time.Duration) (NativeMailRecipientDelivery, error) {
	if db == nil || lease <= 0 {
		return NativeMailRecipientDelivery{}, errors.New("native mail delivery claim is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	leaseUntil := now.Add(lease)
	if leaseUntil.Unix() <= now.Unix() {
		return NativeMailRecipientDelivery{}, errors.New("native mail delivery lease is invalid")
	}
	var claimed NativeMailRecipientDelivery
	var leaseUntilUnix int64
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		selectQuery := `SELECT d.recipient_id,d.queue_id,d.org_id,d.recipient_index,d.recipient,d.claim_generation
			FROM mail_native_recipient_deliveries d
			JOIN mail_native_queue q ON q.id=d.queue_id AND q.org_id=d.org_id
			WHERE q.held=0 AND q.status IN ('queued','deferred') AND
				((d.status IN ('queued','deferred') AND d.next_attempt_at<=?) OR (d.status='inflight' AND d.lease_until<=?))
			ORDER BY q.created_at,d.recipient_index,d.recipient_id`
		if db.driver == "sqlserver" {
			selectQuery = strings.Replace(selectQuery, "SELECT ", "SELECT TOP 1 ", 1)
		} else {
			selectQuery += ` LIMIT 1`
		}
		var id, queueID, recipient string
		var organizationID int64
		var recipientIndex int
		var oldGeneration int64
		if err := tx.QueryRowContext(ctx, db.Bind(selectQuery), now.Unix(), now.Unix()).Scan(&id, &queueID, &organizationID, &recipientIndex, &recipient, &oldGeneration); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_native_recipient_deliveries
			SET status='inflight',attempts=attempts+1,claim_generation=claim_generation+1,lease_until=?,updated_at=?
			WHERE recipient_id=? AND claim_generation=? AND
				((status IN ('queued','deferred') AND next_attempt_at<=?) OR (status='inflight' AND lease_until<=?)) AND
				EXISTS (SELECT 1 FROM mail_native_queue q WHERE q.id=? AND q.org_id=? AND q.held=0 AND q.status IN ('queued','deferred'))`), leaseUntil.Unix(), now.Unix(), id, oldGeneration, now.Unix(), now.Unix(), queueID, organizationID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return sql.ErrNoRows
		}
		return tx.QueryRowContext(ctx, db.Bind(`SELECT d.recipient_id,d.queue_id,d.org_id,d.recipient,q.envelope_from,q.encrypted_message,q.message_size,q.encryption_key_version,d.attempts,d.claim_generation,d.lease_until
			FROM mail_native_recipient_deliveries d JOIN mail_native_queue q ON q.id=d.queue_id AND q.org_id=d.org_id WHERE d.recipient_id=?`), id).
			Scan(&claimed.ID, &claimed.QueueID, &claimed.OrganizationID, &claimed.Recipient, &claimed.EnvelopeFrom, &claimed.EncryptedMessage, &claimed.MessageSize, &claimed.EncryptionKeyVersion, &claimed.Attempts, &claimed.ClaimGeneration, &leaseUntilUnix)
	})
	if err != nil {
		return NativeMailRecipientDelivery{}, err
	}
	claimed.LeaseUntil = time.Unix(leaseUntilUnix, 0).UTC()
	return claimed, nil
}

func (db *DB) backfillNativeMailRecipientDeliveries(ctx context.Context) error {
	if db == nil {
		return errors.New("native mail recipient delivery store is unavailable")
	}
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, db.Bind(`SELECT q.id,q.org_id,q.envelope_to,q.next_attempt_at,q.created_at
			FROM mail_native_queue q
			WHERE q.status NOT IN ('delivered','bounced','rejected','deleted')
			AND NOT EXISTS (SELECT 1 FROM mail_native_recipient_deliveries d WHERE d.queue_id=q.id)`))
		if err != nil {
			return err
		}
		type pendingQueue struct {
			id, envelopeTo string
			organizationID int64
			nextAttemptAt  int64
			createdAt      int64
		}
		queues := make([]pendingQueue, 0)
		for rows.Next() {
			var queue pendingQueue
			if err := rows.Scan(&queue.id, &queue.organizationID, &queue.envelopeTo, &queue.nextAttemptAt, &queue.createdAt); err != nil {
				_ = rows.Close()
				return err
			}
			queues = append(queues, queue)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		for _, queue := range queues {
			if err := insertNativeMailRecipientDeliveriesTx(ctx, tx, db, queue.id, queue.organizationID, queue.envelopeTo, queue.nextAttemptAt, queue.createdAt); err != nil {
				return fmt.Errorf("backfill recipient delivery work for queue %s: %w", queue.id, err)
			}
		}
		return nil
	})
}
