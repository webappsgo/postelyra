package database

import (
	"context"
	"database/sql"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestAcceptNativeSMTPMessageCommitsEncryptedWorkForEveryOrganization(t *testing.T) {
	db := newMailEventsTestDB(t)
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	input := NativeSMTPHandoffInput{
		QueueID:       "native_smtp_queue_0123456789abcdef",
		EnvelopeFrom:  "sender@example.net",
		Message:       []byte("From: sender@example.net\r\nTo: alice@example.test\r\n\r\nmessage body\r\n"),
		EncryptionKey: key, EncryptionKeyVersion: 4,
		Groups: []AgentMailRecipientGroup{
			{OrganizationID: 8, Recipients: []string{"alice@example.test", "bob@example.test"}},
			{OrganizationID: 9, Recipients: []string{"carol@example.test"}},
		},
		Now: time.Date(2026, time.December, 22, 12, 0, 0, 0, time.UTC),
	}
	if err := db.AcceptNativeSMTPMessage(context.Background(), input); err != nil {
		t.Fatalf("AcceptNativeSMTPMessage: %v", err)
	}
	for _, organizationID := range []int64{8, 9} {
		messageID := nativeSMTPMessageID(input.QueueID, organizationID)
		var encrypted string
		var queued, deliveries, acceptedEvents int
		if err := db.ReadUsersRow(context.Background(), `SELECT encrypted_message FROM mail_native_queue WHERE id=? AND org_id=?`, []any{messageID, organizationID}, &encrypted); err != nil {
			t.Fatalf("load encrypted queue item for organization %d: %v", organizationID, err)
		}
		if strings.Contains(encrypted, "message body") {
			t.Fatal("native SMTP message body was stored in plaintext")
		}
		if err := db.ReadUsersRow(context.Background(), `SELECT COUNT(*) FROM mail_native_queue WHERE id=? AND org_id=? AND status='queued'`, []any{messageID, organizationID}, &queued); err != nil {
			t.Fatal(err)
		}
		if err := db.ReadUsersRow(context.Background(), `SELECT COUNT(*) FROM mail_native_recipient_deliveries WHERE queue_id=? AND org_id=?`, []any{messageID, organizationID}, &deliveries); err != nil {
			t.Fatal(err)
		}
		if err := db.ReadUsersRow(context.Background(), `SELECT COUNT(*) FROM mail_delivery_events WHERE message_id=? AND org_id=? AND type='accepted'`, []any{messageID, organizationID}, &acceptedEvents); err != nil {
			t.Fatal(err)
		}
		if queued != 1 || deliveries == 0 || acceptedEvents != 1 {
			t.Fatalf("organization %d acceptance = queued %d, deliveries %d, accepted events %d", organizationID, queued, deliveries, acceptedEvents)
		}
	}
}

func TestAcceptNativeSMTPMessageRollsBackEveryOrganizationOnFailure(t *testing.T) {
	db := newMailEventsTestDB(t)
	queueID := "native_smtp_queue_atomic_0123456789"
	conflictingID := nativeSMTPMessageID(queueID, 9)
	if err := db.WriteUsers(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), db.Bind(`INSERT INTO mail_messages (id,org_id,token_owner_type,token_owner_id,request_hash,sender,recipient,state,queue_id,created_at,updated_at) VALUES (?,9,'org',9,?,'sender@example.net','existing@example.test','queued',?,1,1)`), conflictingID, strings.Repeat("a", 64), conflictingID)
		return err
	}); err != nil {
		t.Fatalf("seed conflict row: %v", err)
	}
	input := NativeSMTPHandoffInput{
		QueueID: queueID, EnvelopeFrom: "sender@example.net", Message: []byte("From: sender@example.net\r\n\r\nbody\r\n"),
		EncryptionKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), EncryptionKeyVersion: 1,
		Groups: []AgentMailRecipientGroup{
			{OrganizationID: 8, Recipients: []string{"first@example.test"}},
			{OrganizationID: 9, Recipients: []string{"second@example.test"}},
		},
	}
	if err := db.AcceptNativeSMTPMessage(context.Background(), input); err == nil {
		t.Fatal("conflicting second organization was accepted")
	}
	var firstQueueRows int
	if err := db.ReadUsersRow(context.Background(), `SELECT COUNT(*) FROM mail_native_queue WHERE org_id=8`, nil, &firstQueueRows); err != nil {
		t.Fatal(err)
	}
	if firstQueueRows != 0 {
		t.Fatalf("first organization queue rows after rollback = %d", firstQueueRows)
	}
}
