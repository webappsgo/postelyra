package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/mailrelay"
)

var ErrMailIdempotencyConflict = errors.New("idempotency key was used for a different message")
var ErrAgentMailHandoffConflict = errors.New("agent mail queue ID was reused for different content")

type AgentMailRecipientGroup struct {
	OrganizationID int64
	Recipients     []string
}

type AgentMailHandoffInput struct {
	AgentID              string
	QueueID              string
	ExpectedPrimary      *ClusterPrimary
	RequestHash          string
	EnvelopeFrom         string
	Message              []byte
	EncryptionKey        string
	EncryptionKeyVersion int
	Groups               []AgentMailRecipientGroup
	Disposition          string
	DSNMessage           []byte
	DSNRecipient         string
	DSNFailures          []string
	Now                  time.Time
}

type AgentMailDSNJob struct {
	AgentID              string
	QueueID              string
	EncryptedMessage     string
	MessageSize          int64
	EncryptionKeyVersion int
	Recipient            string
	Attempts             int
	LeaseUntil           int64
}

func (db *DB) ClaimNextAgentMailDSNJob(ctx context.Context, now time.Time, lease time.Duration) (AgentMailDSNJob, error) {
	var job AgentMailDSNJob
	if db == nil || lease <= 0 {
		return job, errors.New("agent DSN claim is invalid")
	}
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, db.Bind(`SELECT agent_id,queue_id,encrypted_message,message_size,encryption_key_version,recipient,attempts FROM mail_agent_dsn_jobs WHERE (status='sending' AND lease_until<=?) OR (status='queued' AND next_attempt_at<=?) ORDER BY next_attempt_at,created_at LIMIT 1`), now.Unix(), now.Unix()).Scan(&job.AgentID, &job.QueueID, &job.EncryptedMessage, &job.MessageSize, &job.EncryptionKeyVersion, &job.Recipient, &job.Attempts)
		if err != nil {
			return err
		}
		job.Attempts++
		job.LeaseUntil = now.Add(lease).Unix()
		result, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_agent_dsn_jobs SET status='sending',attempts=?,lease_until=?,updated_at=? WHERE agent_id=? AND queue_id=? AND ((status='sending' AND lease_until<=?) OR (status='queued' AND next_attempt_at<=?))`), job.Attempts, job.LeaseUntil, now.Unix(), job.AgentID, job.QueueID, now.Unix(), now.Unix())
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
		return nil
	})
	return job, err
}

func (db *DB) FinishAgentMailDSNJob(ctx context.Context, job AgentMailDSNJob, deliveryErr error, permanentFailure bool, nextAttempt time.Time, now time.Time) error {
	if db == nil || job.AgentID == "" || job.QueueID == "" {
		return errors.New("agent DSN completion is invalid")
	}
	status, response := "sent", ""
	if deliveryErr != nil {
		status, response = "queued", deliveryErr.Error()
		if permanentFailure {
			status = "failed"
		}
	}
	if len(response) > 500 {
		response = response[:500]
	}
	result, err := db.WriteUsersExec(ctx, `UPDATE mail_agent_dsn_jobs SET status=?,next_attempt_at=?,lease_until=0,last_error=?,updated_at=? WHERE agent_id=? AND queue_id=? AND status='sending' AND attempts=? AND lease_until=?`, status, nextAttempt.Unix(), response, now.UTC().Unix(), job.AgentID, job.QueueID, job.Attempts, job.LeaseUntil)
	if err != nil {
		return err
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if updated != 1 {
		return errors.New("agent DSN lease was lost before completion")
	}
	return nil
}

func (db *DB) CheckAgentMailHandoff(ctx context.Context, agentID, queueID, requestHash string) (string, error) {
	if db == nil || agentID == "" || len(agentID) > 128 || queueID == "" || len(queueID) > 128 || len(requestHash) != 64 {
		return "", errors.New("agent mail handoff lookup is invalid")
	}
	var storedHash, disposition string
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, db.Bind(`SELECT request_hash,disposition FROM mail_agent_handoffs WHERE agent_id=? AND queue_id=?`), agentID, queueID).Scan(&storedHash, &disposition)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if storedHash != requestHash {
		return "", ErrAgentMailHandoffConflict
	}
	if disposition != "accepted" && disposition != "dsn_queued" && disposition != "dsn_suppressed" {
		return "", errors.New("stored Agent mail handoff disposition is invalid")
	}
	return disposition, nil
}

func (db *DB) ConfirmAgentMailHandoff(ctx context.Context, primary *ClusterPrimary, agentID, queueID, requestHash string) (string, error) {
	if primary == nil {
		return db.CheckAgentMailHandoff(ctx, agentID, queueID, requestHash)
	}
	if db == nil || !db.HasUsersStore() || agentID == "" || len(agentID) > 128 || queueID == "" || len(queueID) > 128 || len(requestHash) != 64 {
		return "", errors.New("agent mail handoff confirmation is invalid")
	}
	if _, err := hex.DecodeString(requestHash); err != nil {
		return "", errors.New("agent mail handoff request hash is invalid")
	}
	var storedHash, disposition string
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if err := db.verifyClusterPrimaryFenceTx(ctx, tx, primary); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, db.Bind(`SELECT request_hash,disposition FROM mail_agent_handoffs WHERE agent_id=? AND queue_id=?`), agentID, queueID).Scan(&storedHash, &disposition)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if storedHash != requestHash {
		return "", ErrAgentMailHandoffConflict
	}
	if disposition != "accepted" && disposition != "dsn_queued" && disposition != "dsn_suppressed" {
		return "", errors.New("stored Agent mail handoff disposition is invalid")
	}
	return disposition, nil
}

// AcceptAgentMailHandoff atomically deduplicates an Agent transaction and
// commits its encrypted message to every assigned Organization queue.
func (db *DB) AcceptAgentMailHandoff(ctx context.Context, input AgentMailHandoffInput) (bool, error) {
	if db == nil || input.AgentID == "" || len(input.AgentID) > 128 || input.QueueID == "" || len(input.QueueID) > 128 ||
		strings.ContainsAny(input.AgentID+input.QueueID+input.EnvelopeFrom, "\r\n\x00") || len(input.EnvelopeFrom) > 254 ||
		len(input.RequestHash) != 64 || len(input.Message) == 0 || len(input.Message) > mailrelay.MaxMessageBytes ||
		input.EncryptionKeyVersion < 1 || len(input.Groups) > 100 || len(input.DSNMessage) > mailrelay.MaxMessageBytes ||
		(input.Disposition != "" && input.Disposition != "accepted" && input.Disposition != "dsn_queued" && input.Disposition != "dsn_suppressed") {
		return false, errors.New("agent mail handoff input is invalid")
	}
	if _, err := hex.DecodeString(input.RequestHash); err != nil {
		return false, errors.New("agent mail handoff request hash is invalid")
	}
	if _, err := config.EncryptSecret(input.EncryptionKey, ""); err != nil {
		return false, errors.New("agent mail handoff encryption key is invalid")
	}
	if input.Now.IsZero() {
		input.Now = time.Now().UTC()
	}
	input.Now = input.Now.UTC()
	if len(input.Groups) == 0 && (input.Disposition == "" || input.Disposition == "accepted") {
		return false, errors.New("agent mail handoff has no durable disposition")
	}
	if input.DSNRecipient != "" && (len(input.DSNRecipient) > 254 || strings.ContainsAny(input.DSNRecipient, "\r\n\x00")) {
		return false, errors.New("agent DSN recipient is invalid")
	}
	if input.Disposition == "dsn_queued" && (len(input.DSNMessage) == 0 || input.DSNRecipient == "") {
		return false, errors.New("agent DSN job is incomplete")
	}
	if (input.Disposition == "dsn_queued" || input.Disposition == "dsn_suppressed") && len(input.DSNFailures) == 0 {
		return false, errors.New("agent DSN job has no permanent failures")
	}
	for _, recipient := range input.DSNFailures {
		if recipient == "" || len(recipient) > 254 || strings.ContainsAny(recipient, "\r\n\x00") {
			return false, errors.New("agent DSN failure recipient is invalid")
		}
	}
	seenOrganizations := make(map[int64]struct{}, len(input.Groups))
	totalRecipients := 0
	for _, group := range input.Groups {
		if group.OrganizationID < 1 || len(group.Recipients) == 0 {
			return false, errors.New("agent mail handoff recipient group is invalid")
		}
		if _, found := seenOrganizations[group.OrganizationID]; found {
			return false, errors.New("agent mail handoff has duplicate organization groups")
		}
		seenOrganizations[group.OrganizationID] = struct{}{}
		totalRecipients += len(group.Recipients)
		if totalRecipients > 100 {
			return false, errors.New("agent mail handoff has too many recipients")
		}
		for _, recipient := range group.Recipients {
			if recipient == "" || len(recipient) > 254 || strings.ContainsAny(recipient, "\r\n\x00") {
				return false, errors.New("agent mail handoff recipient is invalid")
			}
		}
	}
	replayed := false
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if err := db.verifyClusterPrimaryFenceTx(ctx, tx, input.ExpectedPrimary); err != nil {
			return err
		}
		var storedHash, disposition string
		lookupErr := tx.QueryRowContext(ctx, db.Bind(`SELECT request_hash,disposition FROM mail_agent_handoffs WHERE agent_id=? AND queue_id=?`), input.AgentID, input.QueueID).Scan(&storedHash, &disposition)
		if lookupErr == nil {
			if storedHash != input.RequestHash {
				return ErrAgentMailHandoffConflict
			}
			if disposition != "accepted" && disposition != "dsn_queued" && disposition != "dsn_suppressed" {
				return errors.New("stored Agent mail handoff disposition is invalid")
			}
			replayed = true
			return nil
		}
		if !errors.Is(lookupErr, sql.ErrNoRows) {
			return lookupErr
		}
		now := input.Now.Unix()
		for _, group := range input.Groups {
			queueDigest := sha256.Sum256([]byte(input.AgentID + "\x00" + input.QueueID + "\x00" + fmt.Sprint(group.OrganizationID)))
			messageID := hex.EncodeToString(queueDigest[:])
			recipients, err := json.Marshal(group.Recipients)
			if err != nil {
				return err
			}
			encrypted, err := config.EncryptSecret(input.EncryptionKey, string(input.Message))
			if err != nil {
				return fmt.Errorf("encrypt Agent mail handoff: %w", err)
			}
			if _, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_messages (id,org_id,token_owner_type,token_owner_id,idempotency_hash,request_hash,sender,recipient,state,queue_id,created_at,updated_at) VALUES (?,?, 'org', ?,NULL,?,?,?,?,?,?,?)`), messageID, group.OrganizationID, group.OrganizationID, input.RequestHash, input.EnvelopeFrom, group.Recipients[0], "queued", messageID, now, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_native_queue (id,org_id,envelope_from,envelope_to,encrypted_message,message_size,encryption_key_version,status,attempts,next_attempt_at,held,last_error,created_at,updated_at) VALUES (?,?,?,?,?,?,?,'queued',0,?,0,'',?,?)`), messageID, group.OrganizationID, input.EnvelopeFrom, string(recipients), encrypted, len(input.Message), input.EncryptionKeyVersion, now, now, now); err != nil {
				return err
			}
			if err := insertNativeMailRecipientDeliveriesTx(ctx, tx, db, messageID, group.OrganizationID, string(recipients), now, now); err != nil {
				return err
			}
			if err := appendMailDeliveryEventTx(ctx, tx, db, group.OrganizationID, messageID, messageID+"-accepted", "accepted", "", input.Now); err != nil {
				return err
			}
		}
		disposition = input.Disposition
		if disposition == "" {
			disposition = "accepted"
		}
		if disposition == "dsn_queued" || disposition == "dsn_suppressed" {
			failures, err := json.Marshal(input.DSNFailures)
			if err != nil {
				return err
			}
			encryptedFailures, err := config.EncryptSecret(input.EncryptionKey, string(failures))
			if err != nil {
				return fmt.Errorf("encrypt Agent DSN failure data: %w", err)
			}
			if _, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_agent_dsn_jobs(agent_id,queue_id,encrypted_message,encrypted_failures,message_size,encryption_key_version,recipient,status,attempts,next_attempt_at,last_error,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'queued',0,?,'',?,?)`), input.AgentID, input.QueueID, "", encryptedFailures, len(input.DSNMessage), input.EncryptionKeyVersion, input.DSNRecipient, now, now, now); err != nil {
				return err
			}
			if disposition == "dsn_queued" {
				encrypted, err := config.EncryptSecret(input.EncryptionKey, string(input.DSNMessage))
				if err != nil {
					return fmt.Errorf("encrypt Agent DSN job: %w", err)
				}
				if _, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_agent_dsn_jobs SET encrypted_message=? WHERE agent_id=? AND queue_id=?`), encrypted, input.AgentID, input.QueueID); err != nil {
					return err
				}
			} else {
				if _, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_agent_dsn_jobs SET status='suppressed' WHERE agent_id=? AND queue_id=?`), input.AgentID, input.QueueID); err != nil {
					return err
				}
			}
		}
		_, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_agent_handoffs(agent_id,queue_id,request_hash,disposition,created_at) VALUES(?,?,?,?,?)`), input.AgentID, input.QueueID, input.RequestHash, disposition, now)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("accept Agent mail handoff: %w", err)
	}
	return replayed, nil
}

type MailMessage struct {
	ID             string    `json:"id"`
	OrganizationID int64     `json:"organization_id"`
	OwnerType      string    `json:"-"`
	OwnerID        int64     `json:"-"`
	Sender         string    `json:"sender"`
	Recipient      string    `json:"recipient"`
	State          string    `json:"state"`
	QueueID        string    `json:"-"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type MailDeliveryEvent struct {
	ID           string    `json:"event_id"`
	MessageID    string    `json:"message_id"`
	Type         string    `json:"type"`
	EnvelopeFrom string    `json:"envelope_from"`
	Recipient    string    `json:"recipient"`
	Response     string    `json:"response,omitempty"`
	ByteCount    int64     `json:"byte_count"`
	OccurredAt   time.Time `json:"occurred_at"`
}

type MailMessageInput struct {
	ID              string
	OrganizationID  int64
	OwnerType       string
	OwnerID         int64
	IdempotencyHash string
	RequestHash     string
	Sender          string
	Recipient       string
	QueueID         string
	Now             time.Time
}

type NativeMailQueueInput struct {
	OrganizationID       int64
	MessageID            string
	EnvelopeFrom         string
	EnvelopeTo           string
	EncryptedMessage     string
	MessageSize          int64
	EncryptionKeyVersion int
	Now                  time.Time
}

func (db *DB) CreateMailMessage(ctx context.Context, input MailMessageInput) (MailMessage, bool, error) {
	if db == nil || input.OrganizationID < 1 || input.OwnerID < 1 || (input.OwnerType != "user" && input.OwnerType != "org") ||
		len(input.ID) < 20 || len(input.ID) > 128 || len(input.RequestHash) != 64 ||
		(input.IdempotencyHash != "" && len(input.IdempotencyHash) != 64) || input.Sender == "" || input.Recipient == "" {
		return MailMessage{}, false, errors.New("transactional message input is invalid")
	}
	if input.Now.IsZero() {
		input.Now = time.Now().UTC()
	}
	input.Now = input.Now.UTC()
	created := MailMessage{ID: input.ID, OrganizationID: input.OrganizationID, OwnerType: input.OwnerType, OwnerID: input.OwnerID, Sender: input.Sender, Recipient: input.Recipient, State: "submitting", QueueID: input.QueueID, CreatedAt: input.Now, UpdatedAt: input.Now}
	var existing MailMessage
	found := false
	err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if input.IdempotencyHash != "" {
			var storedHash string
			var createdAt, updatedAt int64
			lookupErr := tx.QueryRowContext(ctx, db.Bind(`SELECT id,request_hash,token_owner_type,token_owner_id,sender,recipient,state,queue_id,created_at,updated_at FROM mail_messages WHERE org_id=? AND idempotency_hash=?`), input.OrganizationID, input.IdempotencyHash).
				Scan(&existing.ID, &storedHash, &existing.OwnerType, &existing.OwnerID, &existing.Sender, &existing.Recipient, &existing.State, &existing.QueueID, &createdAt, &updatedAt)
			if lookupErr == nil {
				if storedHash != input.RequestHash || existing.OwnerType != input.OwnerType || existing.OwnerID != input.OwnerID {
					return ErrMailIdempotencyConflict
				}
				existing.OrganizationID = input.OrganizationID
				existing.CreatedAt = time.Unix(createdAt, 0).UTC()
				existing.UpdatedAt = time.Unix(updatedAt, 0).UTC()
				found = true
				return nil
			}
			if !errors.Is(lookupErr, sql.ErrNoRows) {
				return lookupErr
			}
		}
		var idempotency any
		if input.IdempotencyHash != "" {
			idempotency = input.IdempotencyHash
		}
		if _, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_messages (id,org_id,token_owner_type,token_owner_id,idempotency_hash,request_hash,sender,recipient,state,queue_id,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`), input.ID, input.OrganizationID, input.OwnerType, input.OwnerID, idempotency, input.RequestHash, input.Sender, input.Recipient, created.State, input.QueueID, input.Now.Unix(), input.Now.Unix()); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		if input.IdempotencyHash != "" && isUniqueConstraintError(err) {
			var storedHash string
			var createdAt, updatedAt int64
			lookupErr := db.ReadUsersScan(ctx,
				`SELECT id,request_hash,token_owner_type,token_owner_id,sender,recipient,state,queue_id,created_at,updated_at FROM mail_messages WHERE org_id=? AND idempotency_hash=?`,
				[]any{input.OrganizationID, input.IdempotencyHash},
				func(row RowScanner) error {
					return row.Scan(&existing.ID, &storedHash, &existing.OwnerType, &existing.OwnerID, &existing.Sender, &existing.Recipient, &existing.State, &existing.QueueID, &createdAt, &updatedAt)
				})
			if lookupErr == nil {
				if storedHash != input.RequestHash || existing.OwnerType != input.OwnerType || existing.OwnerID != input.OwnerID {
					return MailMessage{}, false, ErrMailIdempotencyConflict
				}
				existing.OrganizationID = input.OrganizationID
				existing.CreatedAt = time.Unix(createdAt, 0).UTC()
				existing.UpdatedAt = time.Unix(updatedAt, 0).UTC()
				return existing, true, nil
			}
		}
		return MailMessage{}, false, err
	}
	if found {
		return existing, true, nil
	}
	return created, false, nil
}

func (db *DB) CompleteMailMessageSubmission(ctx context.Context, organizationID int64, id, queueID string, now time.Time) error {
	if db == nil || organizationID < 1 || strings.TrimSpace(id) == "" || len(queueID) > 128 {
		return errors.New("transactional message submission result is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_messages SET state='queued',queue_id=?,updated_at=? WHERE id=? AND org_id=? AND state='submitting'`), queueID, now.UTC().Unix(), id, organizationID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			var state string
			if err := tx.QueryRowContext(ctx, db.Bind(`SELECT state FROM mail_messages WHERE id=? AND org_id=?`), id, organizationID).Scan(&state); err != nil {
				return err
			}
			if state != "queued" {
				return errors.New("transactional message is not awaiting submission")
			}
		}
		return appendMailDeliveryEventTx(ctx, tx, db, organizationID, id, id+"-accepted", "accepted", "", now.UTC())
	})
}

func (db *DB) EnqueueNativeMail(ctx context.Context, input NativeMailQueueInput) error {
	if db == nil || input.OrganizationID < 1 || len(input.MessageID) < 20 || len(input.MessageID) > 128 ||
		input.EnvelopeFrom == "" || input.EnvelopeTo == "" || input.EncryptedMessage == "" || input.MessageSize < 1 || input.MessageSize > 2<<20 || input.EncryptionKeyVersion < 1 {
		return errors.New("native mail queue input is invalid")
	}
	if input.Now.IsZero() {
		input.Now = time.Now().UTC()
	}
	input.Now = input.Now.UTC()
	now := input.Now.Unix()
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_messages SET state='queued',queue_id=?,updated_at=? WHERE id=? AND org_id=? AND state='submitting'`), input.MessageID, now, input.MessageID, input.OrganizationID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed == 0 {
			var state string
			if err := tx.QueryRowContext(ctx, db.Bind(`SELECT state FROM mail_messages WHERE id=? AND org_id=?`), input.MessageID, input.OrganizationID).Scan(&state); err != nil {
				return err
			}
			if state != "queued" {
				return errors.New("transactional message is not awaiting native queue acceptance")
			}
			var envelopeTo string
			var nextAttemptAt int64
			if err := tx.QueryRowContext(ctx, db.Bind(`SELECT envelope_to,next_attempt_at FROM mail_native_queue WHERE id=? AND org_id=?`), input.MessageID, input.OrganizationID).Scan(&envelopeTo, &nextAttemptAt); err != nil {
				return err
			}
			if err := insertNativeMailRecipientDeliveriesTx(ctx, tx, db, input.MessageID, input.OrganizationID, envelopeTo, nextAttemptAt, now); err != nil {
				return err
			}
			return appendMailDeliveryEventTx(ctx, tx, db, input.OrganizationID, input.MessageID, input.MessageID+"-accepted", "accepted", "", input.Now)
		}
		if _, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_native_queue (id,org_id,envelope_from,envelope_to,encrypted_message,message_size,encryption_key_version,status,attempts,next_attempt_at,held,last_error,created_at,updated_at) VALUES (?,?,?,?,?,?,?,'queued',0,?,0,'',?,?)`), input.MessageID, input.OrganizationID, input.EnvelopeFrom, input.EnvelopeTo, input.EncryptedMessage, input.MessageSize, input.EncryptionKeyVersion, now, now, now); err != nil {
			return err
		}
		if err := insertNativeMailRecipientDeliveriesTx(ctx, tx, db, input.MessageID, input.OrganizationID, input.EnvelopeTo, now, now); err != nil {
			return err
		}
		return appendMailDeliveryEventTx(ctx, tx, db, input.OrganizationID, input.MessageID, input.MessageID+"-accepted", "accepted", "", input.Now)
	})
}

func (db *DB) RejectMailMessageSubmission(ctx context.Context, organizationID int64, id, response string, occurredAt time.Time) error {
	if db == nil || organizationID < 1 || strings.TrimSpace(id) == "" || len(response) > 512 {
		return errors.New("transactional message rejection is invalid")
	}
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_messages SET state='rejected',updated_at=? WHERE id=? AND org_id=? AND state='submitting'`), occurredAt.UTC().Unix(), id, organizationID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return errors.New("transactional message is not awaiting submission")
		}
		return appendMailDeliveryEventTx(ctx, tx, db, organizationID, id, id+"-rejected", "rejected", response, occurredAt.UTC())
	})
}

func (db *DB) GetMailMessage(ctx context.Context, organizationID int64, id string) (MailMessage, error) {
	if db == nil || organizationID < 1 || strings.TrimSpace(id) == "" {
		return MailMessage{}, sql.ErrNoRows
	}
	var message MailMessage
	var createdAt, updatedAt int64
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, db.Bind(`SELECT id,org_id,token_owner_type,token_owner_id,sender,recipient,state,queue_id,created_at,updated_at FROM mail_messages WHERE org_id=? AND id=?`), organizationID, id).
			Scan(&message.ID, &message.OrganizationID, &message.OwnerType, &message.OwnerID, &message.Sender, &message.Recipient, &message.State, &message.QueueID, &createdAt, &updatedAt)
	})
	if err != nil {
		return MailMessage{}, err
	}
	message.CreatedAt = time.Unix(createdAt, 0).UTC()
	message.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return message, nil
}

func (db *DB) ListMailDeliveryEvents(ctx context.Context, organizationID int64, messageID string) ([]MailDeliveryEvent, error) {
	if db == nil || organizationID < 1 || strings.TrimSpace(messageID) == "" {
		return nil, sql.ErrNoRows
	}
	events := make([]MailDeliveryEvent, 0)
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, db.Bind(`SELECT event_id,message_id,type,envelope_from,recipient,response,byte_count,occurred_at FROM mail_delivery_events WHERE org_id=? AND message_id=? ORDER BY occurred_at,event_id`), organizationID, messageID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var event MailDeliveryEvent
			var occurredAt int64
			if err := rows.Scan(&event.ID, &event.MessageID, &event.Type, &event.EnvelopeFrom, &event.Recipient, &event.Response, &event.ByteCount, &occurredAt); err != nil {
				return err
			}
			event.OccurredAt = time.Unix(occurredAt, 0).UTC()
			events = append(events, event)
		}
		return rows.Err()
	})
	return events, err
}

// AppendMailDeliveryEvent writes a durable event, updates the message state,
// suppresses permanent failures, and queues subscribed webhook deliveries.
func (db *DB) AppendMailDeliveryEvent(ctx context.Context, organizationID int64, messageID, eventID, eventType, response string, occurredAt time.Time) error {
	if db == nil || organizationID < 1 || strings.TrimSpace(messageID) == "" || strings.TrimSpace(eventID) == "" || len(eventID) > 128 || len(response) > 512 || !validMailEventType(eventType) {
		return errors.New("mail delivery event input is invalid")
	}
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	occurredAt = occurredAt.UTC()
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		return appendMailDeliveryEventTx(ctx, tx, db, organizationID, messageID, eventID, eventType, response, occurredAt)
	})
}

func appendMailDeliveryEventTx(ctx context.Context, tx *sql.Tx, db *DB, organizationID int64, messageID, eventID, eventType, response string, occurredAt time.Time) error {
	return appendMailDeliveryEventForRecipientTx(ctx, tx, db, organizationID, messageID, eventID, eventType, response, "", true, occurredAt)
}

func appendMailDeliveryEventForRecipientTx(ctx context.Context, tx *sql.Tx, db *DB, organizationID int64, messageID, eventID, eventType, response, eventRecipient string, updateMessageState bool, occurredAt time.Time) error {
	var recipient string
	if eventRecipient == "" {
		if err := tx.QueryRowContext(ctx, db.Bind(`SELECT recipient FROM mail_messages WHERE id=? AND org_id=?`), messageID, organizationID).Scan(&recipient); err != nil {
			return err
		}
	} else {
		recipient = eventRecipient
	}
	var byteCount int64
	if err := tx.QueryRowContext(ctx, db.Bind(`SELECT message_size FROM mail_native_queue WHERE id=? AND org_id=?`), messageID, organizationID).Scan(&byteCount); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var envelopeFrom string
	if err := tx.QueryRowContext(ctx, db.Bind(`SELECT COALESCE(NULLIF((SELECT sender FROM mail_messages WHERE id=? AND org_id=?),''),NULLIF((SELECT envelope_from FROM mail_native_queue WHERE id=? AND org_id=?),''),'')`), messageID, organizationID, messageID, organizationID).Scan(&envelopeFrom); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_delivery_events (event_id,message_id,org_id,type,envelope_from,recipient,response,byte_count,occurred_at) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(event_id) DO NOTHING`), eventID, messageID, organizationID, eventType, envelopeFrom, recipient, response, byteCount, occurredAt.Unix())
	if err != nil {
		return err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 0 {
		return nil
	}
	if err := recordNativeMailEventStatsTx(ctx, tx, db, organizationID, messageID, eventType, occurredAt); err != nil {
		return err
	}
	state := eventType
	if eventType == "accepted" {
		state = "queued"
	}
	if eventType == "deferred" {
		state = "deferred"
	}
	if updateMessageState && (eventType == "deferred" || eventType == "delivered" || eventType == "bounced" || eventType == "complaint" || eventType == "rejected") {
		query := `UPDATE mail_messages SET state=?,updated_at=? WHERE id=? AND org_id=?`
		if eventType != "complaint" {
			query += ` AND state NOT IN ('delivered','bounced','rejected','complaint')`
		}
		if _, err := tx.ExecContext(ctx, db.Bind(query), state, occurredAt.Unix(), messageID, organizationID); err != nil {
			return err
		}
	}
	if updateMessageState && (eventType == "delivered" || eventType == "bounced" || eventType == "rejected") {
		if _, err := tx.ExecContext(ctx, db.Bind(`UPDATE mail_native_queue SET status=?,updated_at=? WHERE id=? AND org_id=? AND status NOT IN ('delivered','bounced','rejected')`), eventType, occurredAt.Unix(), messageID, organizationID); err != nil {
			return err
		}
	}
	if eventType == "bounced" || eventType == "complaint" {
		if _, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_suppressions (org_id,recipient,reason,event_id,created_at) VALUES (?,?,?,?,?) ON CONFLICT(org_id,recipient) DO NOTHING`), organizationID, strings.ToLower(recipient), eventType, eventID, occurredAt.Unix()); err != nil {
			return err
		}
	}
	rows, err := tx.QueryContext(ctx, db.Bind(`SELECT id,event_types FROM mail_event_webhooks WHERE org_id=? AND enabled=1`), organizationID)
	if err != nil {
		return err
	}
	type subscription struct {
		webhookID  int64
		eventTypes []string
	}
	var subscriptions []subscription
	for rows.Next() {
		var item subscription
		var encodedTypes string
		if err := rows.Scan(&item.webhookID, &encodedTypes); err != nil {
			_ = rows.Close()
			return err
		}
		if err := json.Unmarshal([]byte(encodedTypes), &item.eventTypes); err != nil {
			_ = rows.Close()
			return fmt.Errorf("decode webhook event subscriptions: %w", err)
		}
		subscriptions = append(subscriptions, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, item := range subscriptions {
		for _, subscribedType := range item.eventTypes {
			if subscribedType != eventType {
				continue
			}
			if _, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_webhook_deliveries (org_id,webhook_id,event_id,attempts,next_attempt_at) VALUES (?,?,?,?,?) ON CONFLICT(webhook_id,event_id) DO NOTHING`), organizationID, item.webhookID, eventID, 0, occurredAt.Unix()); err != nil {
				return err
			}
			break
		}
	}
	return rows.Err()
}

func validMailEventType(eventType string) bool {
	switch eventType {
	case "accepted", "delivered", "deferred", "bounced", "rejected", "complaint":
		return true
	default:
		return false
	}
}

func (db *DB) LinkMailMessageQueueID(ctx context.Context, messageID, queueID string) error {
	if db == nil || strings.TrimSpace(messageID) == "" || !validPostfixQueueID(queueID) {
		return errors.New("mail queue correlation is invalid")
	}
	result, err := db.WriteUsersExec(ctx, `UPDATE mail_messages SET queue_id=? WHERE id=?`, queueID, messageID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func recordNativeMailEventStatsTx(ctx context.Context, tx *sql.Tx, db *DB, organizationID int64, messageID, eventType string, occurredAt time.Time) error {
	var messageSize int64
	err := tx.QueryRowContext(ctx, db.Bind(`SELECT message_size FROM mail_native_queue WHERE id=? AND org_id=?`), messageID, organizationID).Scan(&messageSize)
	if errors.Is(err, sql.ErrNoRows) {
		if eventType != "rejected" {
			return nil
		}
		var state string
		if err := tx.QueryRowContext(ctx, db.Bind(`SELECT state FROM mail_messages WHERE id=? AND org_id=?`), messageID, organizationID).Scan(&state); err != nil {
			return err
		}
		if state != "rejected" {
			return nil
		}
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var sent, delivered, rejected, bounced, deferred, bytes int64
	switch eventType {
	case "accepted":
		sent, bytes = 1, messageSize
	case "delivered":
		delivered = 1
	case "rejected":
		rejected = 1
	case "bounced":
		bounced = 1
	case "deferred":
		deferred = 1
	default:
		return nil
	}
	hour := occurredAt.UTC().Truncate(time.Hour).Unix()
	day := time.Date(occurredAt.UTC().Year(), occurredAt.UTC().Month(), occurredAt.UTC().Day(), 0, 0, 0, 0, time.UTC).Unix()
	for _, bucket := range []struct {
		table     string
		timestamp string
		value     int64
	}{{"mail_stats_hourly", "hour_timestamp", hour}, {"mail_stats_daily", "day_timestamp", day}} {
		statement := fmt.Sprintf(`INSERT INTO %s (mail_server_id,%s,sent_count,delivered_count,rejected_count,bounced_count,deferred_count,total_size_bytes) VALUES (1,?,?,?,?,?,?,?)`, bucket.table, bucket.timestamp)
		if db.Driver() == "mysql" {
			statement += ` ON DUPLICATE KEY UPDATE sent_count=sent_count+VALUES(sent_count),delivered_count=delivered_count+VALUES(delivered_count),rejected_count=rejected_count+VALUES(rejected_count),bounced_count=bounced_count+VALUES(bounced_count),deferred_count=deferred_count+VALUES(deferred_count),total_size_bytes=total_size_bytes+VALUES(total_size_bytes)`
		} else {
			statement += fmt.Sprintf(` ON CONFLICT(mail_server_id,%s) DO UPDATE SET sent_count=sent_count+excluded.sent_count,delivered_count=delivered_count+excluded.delivered_count,rejected_count=rejected_count+excluded.rejected_count,bounced_count=bounced_count+excluded.bounced_count,deferred_count=deferred_count+excluded.deferred_count,total_size_bytes=total_size_bytes+excluded.total_size_bytes`, bucket.timestamp)
		}
		if _, err := tx.ExecContext(ctx, db.Bind(statement), bucket.value, sent, delivered, rejected, bounced, deferred, bytes); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) GetMailMessageByQueueID(ctx context.Context, queueID string) (MailMessage, error) {
	if db == nil || !validPostfixQueueID(queueID) {
		return MailMessage{}, sql.ErrNoRows
	}
	var message MailMessage
	var createdAt, updatedAt int64
	err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, db.Bind(`SELECT id,org_id,token_owner_type,token_owner_id,sender,recipient,state,queue_id,created_at,updated_at FROM mail_messages WHERE queue_id=?`), queueID).
			Scan(&message.ID, &message.OrganizationID, &message.OwnerType, &message.OwnerID, &message.Sender, &message.Recipient, &message.State, &message.QueueID, &createdAt, &updatedAt)
	})
	if err != nil {
		return MailMessage{}, err
	}
	message.CreatedAt = time.Unix(createdAt, 0).UTC()
	message.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return message, nil
}

func validPostfixQueueID(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9') {
			continue
		}
		return false
	}
	return true
}
