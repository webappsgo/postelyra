package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestNativeMailQueueLifecycleIsDurable(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC)
	for _, id := range []string{"message_native_queue_0001", "message_native_queue_0002"} {
		input := MailMessageInput{ID: id, OrganizationID: 4, OwnerType: "org", OwnerID: 4, RequestHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Sender: "sender@example.test", Recipient: "recipient@example.test", Now: now}
		if _, _, err := db.CreateMailMessage(ctx, input); err != nil {
			t.Fatalf("CreateMailMessage(%s): %v", id, err)
		}
		if err := db.EnqueueNativeMail(ctx, NativeMailQueueInput{OrganizationID: 4, MessageID: id, EnvelopeFrom: input.Sender, EnvelopeTo: input.Recipient, EncryptedMessage: "enc:v1:ciphertext", MessageSize: 128, EncryptionKeyVersion: 1, Now: now}); err != nil {
			t.Fatalf("EnqueueNativeMail(%s): %v", id, err)
		}
	}

	entries, err := db.ListNativeMailQueue(ctx)
	if err != nil || len(entries) != 2 || entries[0].ID != "message_native_queue_0001" || entries[0].Sender != "sender@example.test" || len(entries[0].Recipients) != 1 || entries[0].Recipients[0] != "recipient@example.test" {
		t.Fatalf("ListNativeMailQueue = %#v, %v", entries, err)
	}
	if err := db.SetNativeMailHeld(ctx, entries[0].ID, true, now.Add(time.Minute)); err != nil {
		t.Fatalf("SetNativeMailHeld(true): %v", err)
	}
	if err := db.RetryNativeMail(ctx, entries[0].ID, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("RetryNativeMail: %v", err)
	}
	if err := db.FlushNativeMailQueue(ctx, now.Add(3*time.Minute)); err != nil {
		t.Fatalf("FlushNativeMailQueue: %v", err)
	}
	var held, attempts int
	var nextAttempt int64
	if err := db.ReadUsersRow(ctx, `SELECT held,attempts,next_attempt_at FROM mail_native_queue WHERE id=?`, []any{entries[0].ID}, &held, &attempts, &nextAttempt); err != nil {
		t.Fatal(err)
	}
	if held != 1 || attempts != 0 || nextAttempt != now.Add(2*time.Minute).Unix() {
		t.Fatalf("queue retry/hold state = held %d attempts %d next %d", held, attempts, nextAttempt)
	}
	if err := db.SetNativeMailHeld(ctx, entries[0].ID, false, now.Add(4*time.Minute)); err != nil {
		t.Fatalf("SetNativeMailHeld(false): %v", err)
	}
	if err := db.DeleteNativeMail(ctx, entries[0].ID, now.Add(5*time.Minute)); err != nil {
		t.Fatalf("DeleteNativeMail: %v", err)
	}
	if _, err := db.GetNativeMailQueueEntry(ctx, entries[0].ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted queue entry lookup error = %v", err)
	}
	var eventCount int
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM mail_native_queue_events WHERE queue_id=?`, []any{entries[0].ID}, &eventCount); err != nil || eventCount != 4 {
		t.Fatalf("queue lifecycle events = %d, %v", eventCount, err)
	}
}

func TestNativeMailAcceptanceCreatesPerRecipientDeliveryWork(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	input := MailMessageInput{ID: "message_native_recipient_work_001", OrganizationID: 4, OwnerType: "org", OwnerID: 4, RequestHash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Sender: "sender@example.test", Recipient: "first@example.test", Now: now}
	if _, _, err := db.CreateMailMessage(ctx, input); err != nil {
		t.Fatalf("CreateMailMessage: %v", err)
	}
	recipients, err := json.Marshal([]string{"first@example.test", "second@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	queueInput := NativeMailQueueInput{OrganizationID: 4, MessageID: input.ID, EnvelopeFrom: input.Sender, EnvelopeTo: string(recipients), EncryptedMessage: "enc:v1:ciphertext", MessageSize: 128, EncryptionKeyVersion: 1, Now: now}
	if err := db.EnqueueNativeMail(ctx, queueInput); err != nil {
		t.Fatalf("EnqueueNativeMail: %v", err)
	}
	if err := db.EnqueueNativeMail(ctx, queueInput); err != nil {
		t.Fatalf("idempotent EnqueueNativeMail replay: %v", err)
	}
	var count int
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM mail_native_recipient_deliveries WHERE queue_id=?`, []any{input.ID}, &count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("per-recipient delivery work rows = %d, want 2", count)
	}
	var acceptedEvents int
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM mail_delivery_events WHERE message_id=? AND type='accepted'`, []any{input.ID}, &acceptedEvents); err != nil {
		t.Fatal(err)
	}
	if acceptedEvents != 1 {
		t.Fatalf("accepted events = %d, want one message-level event", acceptedEvents)
	}
}

func TestNativeMailRecipientDeliveryClaimsRecoverExpiredWork(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	input := MailMessageInput{ID: "message_native_recipient_claim_001", OrganizationID: 4, OwnerType: "org", OwnerID: 4, RequestHash: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", Sender: "sender@example.test", Recipient: "first@example.test", Now: now}
	if _, _, err := db.CreateMailMessage(ctx, input); err != nil {
		t.Fatalf("CreateMailMessage: %v", err)
	}
	recipients, err := json.Marshal([]string{"first@example.test", "second@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnqueueNativeMail(ctx, NativeMailQueueInput{OrganizationID: 4, MessageID: input.ID, EnvelopeFrom: input.Sender, EnvelopeTo: string(recipients), EncryptedMessage: "enc:v1:ciphertext", MessageSize: 128, EncryptionKeyVersion: 1, Now: now}); err != nil {
		t.Fatalf("EnqueueNativeMail: %v", err)
	}
	first, err := db.ClaimNextNativeMailRecipientDelivery(ctx, now, time.Minute)
	if err != nil || first.Recipient != "first@example.test" || first.Attempts != 1 || first.ClaimGeneration != 1 || first.EncryptedMessage != "enc:v1:ciphertext" {
		t.Fatalf("first recipient claim = %#v, %v", first, err)
	}
	second, err := db.ClaimNextNativeMailRecipientDelivery(ctx, now.Add(10*time.Second), time.Minute)
	if err != nil || second.Recipient != "second@example.test" || second.Attempts != 1 || second.ID == first.ID {
		t.Fatalf("second recipient claim = %#v, %v", second, err)
	}
	if _, err := db.ClaimNextNativeMailRecipientDelivery(ctx, now.Add(20*time.Second), time.Minute); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("claim before lease expiry = %v, want sql.ErrNoRows", err)
	}
	reclaimed, err := db.ClaimNextNativeMailRecipientDelivery(ctx, now.Add(time.Minute), time.Minute)
	if err != nil || reclaimed.ID != first.ID || reclaimed.Attempts != 2 || reclaimed.ClaimGeneration != first.ClaimGeneration+1 {
		t.Fatalf("expired recipient claim = %#v, %v", reclaimed, err)
	}
}

func TestNativeMailRecipientDeliveryRowsCommitWithQueueAcceptance(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, time.December, 18, 13, 0, 0, 0, time.UTC)
	input := MailMessageInput{ID: "message_native_recipient_atomic_001", OrganizationID: 4, OwnerType: "org", OwnerID: 4, RequestHash: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", Sender: "sender@example.test", Recipient: "recipient@example.test", Now: now}
	if _, _, err := db.CreateMailMessage(ctx, input); err != nil {
		t.Fatalf("CreateMailMessage: %v", err)
	}
	if _, err := db.WriteUsersExec(ctx, `CREATE TRIGGER reject_recipient_delivery BEFORE INSERT ON mail_native_recipient_deliveries BEGIN SELECT RAISE(ABORT,'blocked'); END`); err != nil {
		t.Fatal(err)
	}
	err := db.EnqueueNativeMail(ctx, NativeMailQueueInput{OrganizationID: 4, MessageID: input.ID, EnvelopeFrom: input.Sender, EnvelopeTo: input.Recipient, EncryptedMessage: "enc:v1:ciphertext", MessageSize: 128, EncryptionKeyVersion: 1, Now: now})
	if err == nil {
		t.Fatal("queue acceptance succeeded despite recipient work failure")
	}
	var queueCount, eventCount int
	var state string
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM mail_native_queue WHERE id=?`, []any{input.ID}, &queueCount); err != nil {
		t.Fatal(err)
	}
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM mail_delivery_events WHERE message_id=?`, []any{input.ID}, &eventCount); err != nil {
		t.Fatal(err)
	}
	if err := db.ReadUsersRow(ctx, `SELECT state FROM mail_messages WHERE id=?`, []any{input.ID}, &state); err != nil {
		t.Fatal(err)
	}
	if queueCount != 0 || eventCount != 0 || state != "submitting" {
		t.Fatalf("failed acceptance left queue=%d events=%d state=%q", queueCount, eventCount, state)
	}
}

func TestNativeMailRecipientAttemptHistoryIsDurableAndFenced(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, time.December, 18, 14, 0, 0, 0, time.UTC)
	input := MailMessageInput{ID: "message_native_recipient_attempt_001", OrganizationID: 4, OwnerType: "org", OwnerID: 4, RequestHash: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", Sender: "sender@example.test", Recipient: "recipient@example.test", Now: now}
	if _, _, err := db.CreateMailMessage(ctx, input); err != nil {
		t.Fatalf("CreateMailMessage: %v", err)
	}
	if err := db.EnqueueNativeMail(ctx, NativeMailQueueInput{OrganizationID: 4, MessageID: input.ID, EnvelopeFrom: input.Sender, EnvelopeTo: input.Recipient, EncryptedMessage: "enc:v1:ciphertext", MessageSize: 128, EncryptionKeyVersion: 1, Now: now}); err != nil {
		t.Fatalf("EnqueueNativeMail: %v", err)
	}
	first, err := db.ClaimNextNativeMailRecipientDelivery(ctx, now, time.Minute)
	if err != nil {
		t.Fatalf("first recipient claim: %v", err)
	}
	retryAt := now.Add(2 * time.Minute)
	if err := db.RecordNativeMailRecipientAttempt(ctx, first, "deferred", "temporary SMTP failure", retryAt, now.Add(10*time.Second)); err != nil {
		t.Fatalf("record deferred recipient attempt: %v", err)
	}
	if err := db.RecordNativeMailRecipientAttempt(ctx, first, "deferred", "temporary SMTP failure", retryAt, now.Add(10*time.Second)); err != nil {
		t.Fatalf("idempotent deferred attempt replay: %v", err)
	}
	forgedReplay := first
	forgedReplay.OrganizationID++
	if err := db.RecordNativeMailRecipientAttempt(ctx, forgedReplay, "deferred", "temporary SMTP failure", retryAt, now.Add(10*time.Second)); err == nil {
		t.Fatal("recipient attempt replay accepted mismatched queue ownership")
	}
	var attemptCount int
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM mail_native_recipient_attempts WHERE recipient_id=?`, []any{first.ID}, &attemptCount); err != nil {
		t.Fatal(err)
	}
	if attemptCount != 1 {
		t.Fatalf("deferred attempt history rows = %d, want 1", attemptCount)
	}
	if _, err := db.ClaimNextNativeMailRecipientDelivery(ctx, now.Add(time.Minute), time.Minute); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("claim before scheduled retry = %v, want sql.ErrNoRows", err)
	}
	second, err := db.ClaimNextNativeMailRecipientDelivery(ctx, retryAt, time.Minute)
	if err != nil || second.ID != first.ID || second.Attempts != 2 || second.ClaimGeneration != first.ClaimGeneration+1 {
		t.Fatalf("retry recipient claim = %#v, %v", second, err)
	}
	if err := db.RecordNativeMailRecipientAttempt(ctx, first, "delivered", "250 2.0.0 accepted", time.Time{}, retryAt); err == nil {
		t.Fatal("stale recipient claim recorded an outcome")
	}
	if err := db.RecordNativeMailRecipientAttempt(ctx, second, "delivered", "250 2.0.0 accepted", time.Time{}, retryAt); err != nil {
		t.Fatalf("record delivered recipient attempt: %v", err)
	}
	var outcomes string
	if err := db.ReadUsersRow(ctx, `SELECT GROUP_CONCAT(outcome, ',') FROM mail_native_recipient_attempts WHERE recipient_id=? ORDER BY attempt_number`, []any{first.ID}, &outcomes); err != nil {
		t.Fatal(err)
	}
	if outcomes != "deferred,delivered" {
		t.Fatalf("recipient attempt outcomes = %q", outcomes)
	}
	var queueState, messageState string
	var deferredEvents, deliveredEvents int
	if err := db.ReadUsersRow(ctx, `SELECT status FROM mail_native_queue WHERE id=?`, []any{input.ID}, &queueState); err != nil {
		t.Fatal(err)
	}
	if err := db.ReadUsersRow(ctx, `SELECT state FROM mail_messages WHERE id=?`, []any{input.ID}, &messageState); err != nil {
		t.Fatal(err)
	}
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM mail_delivery_events WHERE message_id=? AND type='deferred'`, []any{input.ID}, &deferredEvents); err != nil {
		t.Fatal(err)
	}
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM mail_delivery_events WHERE message_id=? AND type='delivered'`, []any{input.ID}, &deliveredEvents); err != nil {
		t.Fatal(err)
	}
	if queueState != "delivered" || messageState != "delivered" || deferredEvents != 1 || deliveredEvents != 1 {
		t.Fatalf("recipient outcomes left queue=%q message=%q deferred_events=%d delivered_events=%d", queueState, messageState, deferredEvents, deliveredEvents)
	}
}
