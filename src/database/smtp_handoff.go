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

// NativeSMTPHandoffInput contains an already-authorized native SMTP transaction.
type NativeSMTPHandoffInput struct {
	QueueID              string
	EnvelopeFrom         string
	Message              []byte
	EncryptionKey        string
	EncryptionKeyVersion int
	Groups               []AgentMailRecipientGroup
	Now                  time.Time
}

// AcceptNativeSMTPMessage durably queues one SMTP transaction for all recipient organizations.
func (db *DB) AcceptNativeSMTPMessage(ctx context.Context, input NativeSMTPHandoffInput) error {
	if db == nil || len(input.QueueID) < 20 || len(input.QueueID) > 128 ||
		strings.ContainsAny(input.QueueID+input.EnvelopeFrom, "\r\n\x00") || len(input.EnvelopeFrom) > 254 ||
		len(input.Message) == 0 || len(input.Message) > mailrelay.MaxMessageBytes ||
		input.EncryptionKeyVersion < 1 || len(input.Groups) == 0 || len(input.Groups) > 100 {
		return errors.New("native SMTP handoff input is invalid")
	}
	if _, err := config.EncryptSecret(input.EncryptionKey, ""); err != nil {
		return errors.New("native SMTP handoff encryption key is invalid")
	}
	if input.Now.IsZero() {
		input.Now = time.Now().UTC()
	}
	input.Now = input.Now.UTC()
	seenOrganizations := make(map[int64]struct{}, len(input.Groups))
	totalRecipients := 0
	for _, group := range input.Groups {
		if group.OrganizationID < 1 || len(group.Recipients) == 0 {
			return errors.New("native SMTP recipient group is invalid")
		}
		if _, exists := seenOrganizations[group.OrganizationID]; exists {
			return errors.New("native SMTP handoff has duplicate organization groups")
		}
		seenOrganizations[group.OrganizationID] = struct{}{}
		totalRecipients += len(group.Recipients)
		if totalRecipients > 100 {
			return errors.New("native SMTP handoff has too many recipients")
		}
		for _, recipient := range group.Recipients {
			if recipient == "" || len(recipient) > 254 || strings.ContainsAny(recipient, "\r\n\x00") {
				return errors.New("native SMTP recipient is invalid")
			}
		}
	}
	requestHash := nativeSMTPHandoffHash(input.QueueID, input.EnvelopeFrom, input.Groups, input.Message)
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		now := input.Now.Unix()
		for _, group := range input.Groups {
			messageID := nativeSMTPMessageID(input.QueueID, group.OrganizationID)
			recipients, err := json.Marshal(group.Recipients)
			if err != nil {
				return err
			}
			encrypted, err := config.EncryptSecret(input.EncryptionKey, string(input.Message))
			if err != nil {
				return fmt.Errorf("encrypt native SMTP handoff: %w", err)
			}
			if _, err := tx.ExecContext(ctx, db.Bind(`INSERT INTO mail_messages (id,org_id,token_owner_type,token_owner_id,idempotency_hash,request_hash,sender,recipient,state,queue_id,created_at,updated_at) VALUES (?,?,'org',?,NULL,?,?,?,?,?,?,?)`), messageID, group.OrganizationID, group.OrganizationID, requestHash, input.EnvelopeFrom, group.Recipients[0], "queued", messageID, now, now); err != nil {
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
		return nil
	})
}

func nativeSMTPMessageID(queueID string, organizationID int64) string {
	digest := sha256.Sum256([]byte(queueID + "\x00" + fmt.Sprint(organizationID)))
	return "smtp_" + hex.EncodeToString(digest[:])
}

func nativeSMTPHandoffHash(queueID, envelopeFrom string, groups []AgentMailRecipientGroup, message []byte) string {
	hasher := sha256.New()
	writeNativeSMTPHashField(hasher, []byte(queueID))
	writeNativeSMTPHashField(hasher, []byte(envelopeFrom))
	for _, group := range groups {
		writeNativeSMTPHashField(hasher, []byte(fmt.Sprint(group.OrganizationID)))
		for _, recipient := range group.Recipients {
			writeNativeSMTPHashField(hasher, []byte(recipient))
		}
	}
	writeNativeSMTPHashField(hasher, message)
	return hex.EncodeToString(hasher.Sum(nil))
}

func writeNativeSMTPHashField(hasher interface{ Write([]byte) (int, error) }, value []byte) {
	_, _ = fmt.Fprintf(hasher, "%d\x00", len(value))
	_, _ = hasher.Write(value)
}
