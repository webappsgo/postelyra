package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestMailMessageCreationIsIdempotentAndTenantScoped(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "mail-events.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	input := MailMessageInput{
		ID: "message_0123456789abcdef", OrganizationID: 7, OwnerType: "org", OwnerID: 7,
		IdempotencyHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		RequestHash:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Sender:          "sender@example.test", Recipient: "recipient@example.net", QueueID: "QUEUE123",
		Now: time.Date(2026, time.December, 5, 12, 0, 0, 0, time.UTC),
	}
	created, replayed, err := db.CreateMailMessage(context.Background(), input)
	if err != nil || replayed || created.State != "submitting" || created.ID != input.ID {
		t.Fatalf("first CreateMailMessage = %#v, replayed=%t, err=%v", created, replayed, err)
	}
	if err := db.CompleteMailMessageSubmission(context.Background(), input.OrganizationID, input.ID, input.QueueID, input.Now); err != nil {
		t.Fatalf("CompleteMailMessageSubmission: %v", err)
	}
	input.ID = "message_ffffffffffffffff"
	replayedMessage, replayed, err := db.CreateMailMessage(context.Background(), input)
	if err != nil || !replayed || replayedMessage.ID != created.ID {
		t.Fatalf("idempotent CreateMailMessage = %#v, replayed=%t, err=%v", replayedMessage, replayed, err)
	}
	input.RequestHash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	if _, _, err := db.CreateMailMessage(context.Background(), input); !errors.Is(err, ErrMailIdempotencyConflict) {
		t.Fatalf("reused idempotency key error = %v", err)
	}
	input.RequestHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	input.OwnerType = "user"
	input.OwnerID = 99
	if _, _, err := db.CreateMailMessage(context.Background(), input); !errors.Is(err, ErrMailIdempotencyConflict) {
		t.Fatalf("idempotency key reuse by another token owner error = %v", err)
	}
	if _, err := db.GetMailMessage(context.Background(), 8, created.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("cross-organization message lookup error = %v", err)
	}
	events, err := db.ListMailDeliveryEvents(context.Background(), 7, created.ID)
	if err != nil || len(events) != 1 || events[0].Type != "accepted" || events[0].MessageID != created.ID {
		t.Fatalf("accepted events = %#v, err=%v", events, err)
	}
}

func TestAgentMailHandoffCommitsEncryptedQueueAndDeduplicatesByAgentAndQueue(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	keyBytes := make([]byte, 32)
	key := base64.StdEncoding.EncodeToString(keyBytes)
	message := []byte("Received: by mx.example.test with ESMTP id queue_12345678901234567890; Tue, 16 Dec 2026 12:00:00 +0000\r\nFrom: sender@example.net\r\nTo: user@example.test\r\n\r\nbody\r\n")
	input := AgentMailHandoffInput{
		AgentID: "agent-123", QueueID: "queue_12345678901234567890", RequestHash: strings.Repeat("a", 64),
		EnvelopeFrom: "sender@example.net", Message: message, EncryptionKey: key, EncryptionKeyVersion: 4,
		Groups: []AgentMailRecipientGroup{{OrganizationID: 9, Recipients: []string{"user@example.test", "other@example.test"}}},
		Now:    time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC),
	}
	replayed, err := db.AcceptAgentMailHandoff(ctx, input)
	if err != nil || replayed {
		t.Fatalf("first handoff = replayed %t, err %v", replayed, err)
	}
	var queueID, envelopeTo, encrypted, status string
	var size int64
	var keyVersion int
	if err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		if err := query.QueryRowContext(ctx, `SELECT id,envelope_to,encrypted_message,status,message_size,encryption_key_version FROM mail_native_queue`).Scan(&queueID, &envelopeTo, &encrypted, &status, &size, &keyVersion); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	plain, err := config.DecryptSecret(key, encrypted)
	if err != nil || plain != string(message) {
		t.Fatalf("encrypted handoff message = %q, err %v", plain, err)
	}
	var recipients []string
	if err := json.Unmarshal([]byte(envelopeTo), &recipients); err != nil || strings.Join(recipients, ",") != "user@example.test,other@example.test" {
		t.Fatalf("stored SMTP envelope recipients = %q, err %v", envelopeTo, err)
	}
	if queueID == "" || status != "queued" || size != int64(len(message)) || keyVersion != 4 {
		t.Fatalf("stored native queue metadata = id %q status %q size %d key version %d", queueID, status, size, keyVersion)
	}
	var counts [3]int
	if err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		for index, statement := range []string{
			`SELECT COUNT(*) FROM mail_agent_handoffs`,
			`SELECT COUNT(*) FROM mail_native_queue`,
			`SELECT COUNT(*) FROM mail_delivery_events WHERE type='accepted'`,
		} {
			if err := query.QueryRowContext(ctx, statement).Scan(&counts[index]); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if counts != [3]int{1, 1, 1} {
		t.Fatalf("durable handoff rows = %v", counts)
	}
	replayed, err = db.AcceptAgentMailHandoff(ctx, input)
	if err != nil || !replayed {
		t.Fatalf("repeated handoff = replayed %t, err %v", replayed, err)
	}
	input.RequestHash = strings.Repeat("b", 64)
	if _, err := db.AcceptAgentMailHandoff(ctx, input); !errors.Is(err, ErrAgentMailHandoffConflict) {
		t.Fatalf("reused Agent queue ID error = %v", err)
	}
}

func TestAgentMailPermanentFailureCommitsOneEncryptedDSNOrSuppression(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	input := AgentMailHandoffInput{
		AgentID: "agent-dsn", QueueID: "queue_dsn_123", RequestHash: strings.Repeat("c", 64),
		EnvelopeFrom: "sender@example.net", Message: []byte("From: sender@example.net\r\n\r\nbody\r\n"),
		EncryptionKey: key, EncryptionKeyVersion: 4, Disposition: "dsn_queued",
		DSNMessage: []byte("Auto-Submitted: auto-replied\r\nContent-Type: multipart/report; report-type=delivery-status\r\n\r\nreport"),
		DSNRecipient: "sender@example.net", DSNFailures: []string{"missing@example.test"}, Now: time.Now().UTC(),
	}
	replayed, err := db.AcceptAgentMailHandoff(ctx, input)
	if err != nil || replayed {
		t.Fatalf("first DSN handoff = replayed %t, err %v", replayed, err)
	}
	disposition, err := db.CheckAgentMailHandoff(ctx, input.AgentID, input.QueueID, input.RequestHash)
	if err != nil || disposition != "dsn_queued" {
		t.Fatalf("recorded DSN disposition = %q, err %v", disposition, err)
	}
	job, err := db.ClaimNextAgentMailDSNJob(ctx, time.Now().UTC(), time.Minute)
	if err != nil || job.AgentID != input.AgentID || job.QueueID != input.QueueID {
		t.Fatalf("claimed DSN job = %#v, err %v", job, err)
	}
	plain, err := config.DecryptSecret(key, job.EncryptedMessage)
	if err != nil || plain != string(input.DSNMessage) {
		t.Fatalf("encrypted DSN content = %q, err %v", plain, err)
	}
	input.AgentID, input.QueueID, input.RequestHash = "agent-suppressed", "queue_dsn_suppressed", strings.Repeat("d", 64)
	input.Disposition, input.DSNMessage, input.DSNRecipient, input.EnvelopeFrom = "dsn_suppressed", nil, "", ""
	if replayed, err := db.AcceptAgentMailHandoff(ctx, input); err != nil || replayed {
		t.Fatalf("suppressed DSN handoff = replayed %t, err %v", replayed, err)
	}
	disposition, err = db.CheckAgentMailHandoff(ctx, input.AgentID, input.QueueID, input.RequestHash)
	if err != nil || disposition != "dsn_suppressed" {
		t.Fatalf("recorded suppressed disposition = %q, err %v", disposition, err)
	}
	var suppressed int
	if err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, db.Bind(`SELECT COUNT(*) FROM mail_agent_dsn_jobs WHERE agent_id=? AND queue_id=? AND status='suppressed' AND encrypted_failures<>''`), input.AgentID, input.QueueID).Scan(&suppressed)
	}); err != nil || suppressed != 1 {
		t.Fatalf("durable suppression rows = %d, err %v", suppressed, err)
	}
}

func TestMailDeliveryEventCreatesSuppressionAndWebhookDelivery(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, time.December, 5, 12, 0, 0, 0, time.UTC)
	input := MailMessageInput{ID: "message_abcdef0123456789", OrganizationID: 9, OwnerType: "org", OwnerID: 9, RequestHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Sender: "sender@example.test", Recipient: "recipient@example.net", Now: now}
	if _, _, err := db.CreateMailMessage(ctx, input); err != nil {
		t.Fatalf("CreateMailMessage: %v", err)
	}
	if err := db.CompleteMailMessageSubmission(ctx, input.OrganizationID, input.ID, "QUEUE-1", now); err != nil {
		t.Fatalf("CompleteMailMessageSubmission: %v", err)
	}
	types, _ := json.Marshal([]string{"bounced", "complaint"})
	if _, err := db.WriteUsersExec(ctx, `INSERT INTO mail_event_webhooks(org_id,url,event_types,signing_secret,enabled,created_at,updated_at) VALUES(?,?,?,?,1,?,?)`, 9, "https://hooks.example.net/events", string(types), "enc:v1:secret", now.Unix(), now.Unix()); err != nil {
		t.Fatalf("insert webhook: %v", err)
	}
	if err := db.AppendMailDeliveryEvent(ctx, 9, input.ID, "event-bounce-1", "bounced", "5.1.1", now.Add(time.Minute)); err != nil {
		t.Fatalf("AppendMailDeliveryEvent: %v", err)
	}
	var state, reason string
	if err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		if err := query.QueryRowContext(ctx, `SELECT state FROM mail_messages WHERE id=?`, input.ID).Scan(&state); err != nil {
			return err
		}
		return query.QueryRowContext(ctx, `SELECT reason FROM mail_suppressions WHERE org_id=? AND recipient=?`, 9, input.Recipient).Scan(&reason)
	}); err != nil {
		t.Fatalf("read message and suppression: %v", err)
	}
	if state != "bounced" || reason != "bounced" {
		t.Fatalf("message state=%q suppression reason=%q", state, reason)
	}
	items, err := db.ClaimMailWebhookDeliveries(ctx, now.Add(2*time.Minute), 10)
	if err != nil || len(items) != 1 || items[0].Event.ID != "event-bounce-1" || items[0].Attempts != 1 {
		t.Fatalf("ClaimMailWebhookDeliveries = %#v, %v", items, err)
	}
}

func TestDeferredMailDeliveryEventUpdatesMessageState(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC()
	input := MailMessageInput{ID: "message_deferred_123456789", OrganizationID: 12, OwnerType: "org", OwnerID: 12, RequestHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Sender: "sender@example.test", Recipient: "recipient@example.net", Now: now}
	if _, _, err := db.CreateMailMessage(ctx, input); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteMailMessageSubmission(ctx, input.OrganizationID, input.ID, "QUEUE12", now); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendMailDeliveryEvent(ctx, input.OrganizationID, input.ID, "event-deferred-1", "deferred", "temporary failure", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	message, err := db.GetMailMessage(ctx, input.OrganizationID, input.ID)
	if err != nil || message.State != "deferred" {
		t.Fatalf("deferred message = %#v, err=%v", message, err)
	}
	if err := db.AppendMailDeliveryEvent(ctx, input.OrganizationID, input.ID, "event-delivered-1", "delivered", "250 ok", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendMailDeliveryEvent(ctx, input.OrganizationID, input.ID, "event-deferred-1", "deferred", "temporary failure", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendMailDeliveryEvent(ctx, input.OrganizationID, input.ID, "event-deferred-stale-2", "deferred", "late retry failure", now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	message, err = db.GetMailMessage(ctx, input.OrganizationID, input.ID)
	if err != nil || message.State != "delivered" {
		t.Fatalf("late deferred event regressed message state = %#v, err=%v", message, err)
	}
}

func TestPrivacyAliasReplyRoutesStoreOnlyTokenHashesAndEnforceAliasState(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	statements := []string{
		`INSERT INTO mail_domains(id,org_id,domain,owner_type,owner_id,enabled) VALUES(1,5,'mail.example.test','org',5,1)`,
		`INSERT INTO mail_mailboxes(id,org_id,domain_id,local_part,password,enabled) VALUES(2,5,1,'owner','hash',1)`,
		`INSERT INTO privacy_relay_domains(id,domain,verified,enabled,created_at,updated_at) VALUES(3,'relay.example.test',1,1,1,1)`,
		`INSERT INTO privacy_aliases(id,owner_user_id,org_id,mailbox_id,relay_domain_id,address,created_at,updated_at) VALUES(4,6,5,2,3,'p123@relay.example.test',1,1)`,
	}
	for _, statement := range statements {
		if _, err := db.WriteUsersExec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, time.December, 6, 12, 0, 0, 0, time.UTC)
	token, err := db.CreatePrivacyAliasReplyRoute(ctx, 4, 6, "Alice <alice@example.net>", now)
	if err != nil {
		t.Fatal(err)
	}
	var storedHash string
	if err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, db.Bind(`SELECT token_hash FROM privacy_alias_reply_routes WHERE alias_id=?`), 4).Scan(&storedHash)
	}); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(token))
	if storedHash != hex.EncodeToString(digest[:]) || storedHash == token {
		t.Fatal("reply route token was not stored as a SHA-256 hash")
	}
	route, err := db.ResolvePrivacyAliasReplyRoute(ctx, token, now.Add(time.Minute))
	if err != nil || route.Address != "p123@relay.example.test" || route.MailboxAddress != "owner@mail.example.test" || route.OriginalSender != "alice@example.net" {
		t.Fatalf("resolved reply route = %#v, err=%v", route, err)
	}
	if _, err := db.ResolvePrivacyAliasReplyRoute(ctx, token, now.Add(31*24*time.Hour)); err == nil {
		t.Fatal("expired reply route was accepted")
	}
	if _, err := db.WriteUsersExec(ctx, `CREATE TRIGGER reject_alias_reply_route_delete BEFORE DELETE ON privacy_alias_reply_routes BEGIN SELECT RAISE(ABORT,'blocked'); END`); err != nil {
		t.Fatal(err)
	}
	disabled := false
	if err := db.UpdatePrivacyAlias(ctx, 4, 6, nil, &disabled, now); err == nil {
		t.Fatal("alias disable succeeded despite failed route invalidation")
	}
	if _, err := db.ResolvePrivacyAliasReplyRoute(ctx, token, now.Add(time.Minute)); err != nil {
		t.Fatalf("failed disable did not roll back atomically: %v", err)
	}
	if _, err := db.WriteUsersExec(ctx, `DROP TRIGGER reject_alias_reply_route_delete`); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdatePrivacyAlias(ctx, 4, 6, nil, &disabled, now); err != nil {
		t.Fatalf("disable alias: %v", err)
	}
	enabled := true
	if err := db.UpdatePrivacyAlias(ctx, 4, 6, nil, &enabled, now); err != nil {
		t.Fatalf("re-enable alias: %v", err)
	}
	if _, err := db.ResolvePrivacyAliasReplyRoute(ctx, token, now.Add(time.Minute)); err == nil {
		t.Fatal("reply route remained valid after alias was disabled and re-enabled")
	}
	deleteToken, err := db.CreatePrivacyAliasReplyRoute(ctx, 4, 6, "bob@example.net", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(ctx, `CREATE TRIGGER reject_alias_reply_route_delete BEFORE DELETE ON privacy_alias_reply_routes BEGIN SELECT RAISE(ABORT,'blocked'); END`); err != nil {
		t.Fatal(err)
	}
	if err := db.DeletePrivacyAlias(ctx, 4, 6); err == nil {
		t.Fatal("alias delete succeeded despite failed route invalidation")
	}
	if _, err := db.ResolvePrivacyAliasReplyRoute(ctx, deleteToken, now.Add(time.Minute)); err != nil {
		t.Fatalf("failed delete did not roll back atomically: %v", err)
	}
	if _, err := db.WriteUsersExec(ctx, `DROP TRIGGER reject_alias_reply_route_delete`); err != nil {
		t.Fatal(err)
	}
	if err := db.DeletePrivacyAlias(ctx, 4, 6); err != nil {
		t.Fatalf("delete alias: %v", err)
	}
	if _, err := db.ResolvePrivacyAliasReplyRoute(ctx, deleteToken, now.Add(time.Minute)); err == nil {
		t.Fatal("reply route remained valid after alias deletion")
	}
}

func TestMailSubmissionStateAndEventsAreAtomic(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC()
	accepted := MailMessageInput{ID: "message_atomic_accepted_123", OrganizationID: 15, OwnerType: "org", OwnerID: 15, RequestHash: strings.Repeat("a", 64), Sender: "sender@example.test", Recipient: "recipient@example.net", Now: now}
	if _, _, err := db.CreateMailMessage(ctx, accepted); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(ctx, `CREATE TRIGGER reject_accepted_event BEFORE INSERT ON mail_delivery_events WHEN NEW.type='accepted' BEGIN SELECT RAISE(ABORT,'blocked'); END`); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteMailMessageSubmission(ctx, accepted.OrganizationID, accepted.ID, "QUEUE-A", now); err == nil {
		t.Fatal("submission completion succeeded despite event-write failure")
	}
	assertMailStateAndEvents(t, db, accepted.OrganizationID, accepted.ID, "submitting", 0)
	if _, err := db.WriteUsersExec(ctx, `DROP TRIGGER reject_accepted_event`); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteMailMessageSubmission(ctx, accepted.OrganizationID, accepted.ID, "QUEUE-A", now); err != nil {
		t.Fatalf("CompleteMailMessageSubmission: %v", err)
	}
	assertMailStateAndEvents(t, db, accepted.OrganizationID, accepted.ID, "queued", 1)

	rejected := MailMessageInput{ID: "message_atomic_rejected_123", OrganizationID: 15, OwnerType: "org", OwnerID: 15, RequestHash: strings.Repeat("b", 64), Sender: "sender@example.test", Recipient: "other@example.net", Now: now}
	if _, _, err := db.CreateMailMessage(ctx, rejected); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(ctx, `CREATE TRIGGER reject_rejected_event BEFORE INSERT ON mail_delivery_events WHEN NEW.type='rejected' BEGIN SELECT RAISE(ABORT,'blocked'); END`); err != nil {
		t.Fatal(err)
	}
	if err := db.RejectMailMessageSubmission(ctx, rejected.OrganizationID, rejected.ID, "rejected", now); err == nil {
		t.Fatal("submission rejection succeeded despite event-write failure")
	}
	assertMailStateAndEvents(t, db, rejected.OrganizationID, rejected.ID, "submitting", 0)
}

func TestNativeMailAcceptanceUpdatesStatsOnceWithTheDurableEvent(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, time.December, 10, 12, 34, 56, 0, time.UTC)
	input := MailMessageInput{ID: "message_stats_acceptance_123", OrganizationID: 15, OwnerType: "org", OwnerID: 15, RequestHash: strings.Repeat("c", 64), Sender: "sender@example.test", Recipient: "recipient@example.net", Now: now}
	if _, _, err := db.CreateMailMessage(ctx, input); err != nil {
		t.Fatal(err)
	}
	queueInput := NativeMailQueueInput{OrganizationID: input.OrganizationID, MessageID: input.ID, EnvelopeFrom: input.Sender, EnvelopeTo: input.Recipient, EncryptedMessage: "enc:v1:opaque", MessageSize: 321, EncryptionKeyVersion: 1, Now: now}
	if err := db.EnqueueNativeMail(ctx, queueInput); err != nil {
		t.Fatalf("EnqueueNativeMail: %v", err)
	}
	if err := db.EnqueueNativeMail(ctx, queueInput); err != nil {
		t.Fatalf("idempotent EnqueueNativeMail replay: %v", err)
	}
	events, err := db.ListMailDeliveryEvents(ctx, input.OrganizationID, input.ID)
	if err != nil || len(events) != 1 || events[0].Type != "accepted" || events[0].ByteCount != queueInput.MessageSize || events[0].EnvelopeFrom != queueInput.EnvelopeFrom {
		t.Fatalf("accepted event metadata = %#v, err=%v; want sender %q and byte count %d", events, err, queueInput.EnvelopeFrom, queueInput.MessageSize)
	}
	if err := db.AppendMailDeliveryEvent(ctx, input.OrganizationID, input.ID, "message_stats_deferred_123", "deferred", "temporary failure", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendMailDeliveryEvent(ctx, input.OrganizationID, input.ID, "message_stats_delivered_123", "delivered", "250 delivered", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendMailDeliveryEvent(ctx, input.OrganizationID, input.ID, "message_stats_delivered_123", "delivered", "250 delivered", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendMailDeliveryEvent(ctx, input.OrganizationID, input.ID, "message_stats_rejected_123", "rejected", "550 rejected", now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendMailDeliveryEvent(ctx, input.OrganizationID, input.ID, "message_stats_rejected_123", "rejected", "550 rejected", now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	prequeueRejection := input
	prequeueRejection.ID = "message_stats_prequeue_rejection_123"
	prequeueRejection.RequestHash = strings.Repeat("d", 64)
	if _, _, err := db.CreateMailMessage(ctx, prequeueRejection); err != nil {
		t.Fatal(err)
	}
	if err := db.RejectMailMessageSubmission(ctx, prequeueRejection.OrganizationID, prequeueRejection.ID, "550 rejected", now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	var hourlySent, hourlyDelivered, hourlyRejected, hourlyDeferred, hourlyBytes, dailySent, dailyDelivered, dailyRejected, dailyDeferred, dailyBytes int64
	if err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		if err := query.QueryRowContext(ctx, `SELECT sent_count,delivered_count,rejected_count,deferred_count,total_size_bytes FROM mail_stats_hourly WHERE mail_server_id=1 AND hour_timestamp=?`, now.Truncate(time.Hour).Unix()).Scan(&hourlySent, &hourlyDelivered, &hourlyRejected, &hourlyDeferred, &hourlyBytes); err != nil {
			return err
		}
		return query.QueryRowContext(ctx, `SELECT sent_count,delivered_count,rejected_count,deferred_count,total_size_bytes FROM mail_stats_daily WHERE mail_server_id=1 AND day_timestamp=?`, time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Unix()).Scan(&dailySent, &dailyDelivered, &dailyRejected, &dailyDeferred, &dailyBytes)
	}); err != nil {
		t.Fatal(err)
	}
	if hourlySent != 1 || hourlyDelivered != 1 || hourlyRejected != 2 || hourlyDeferred != 1 || hourlyBytes != 321 || dailySent != 1 || dailyDelivered != 1 || dailyRejected != 2 || dailyDeferred != 1 || dailyBytes != 321 {
		t.Fatalf("native event stats hourly=(%d,%d,%d,%d,%d) daily=(%d,%d,%d,%d,%d), want acceptance, delivery, two rejections, and defer once", hourlySent, hourlyDelivered, hourlyRejected, hourlyDeferred, hourlyBytes, dailySent, dailyDelivered, dailyRejected, dailyDeferred, dailyBytes)
	}
}

func TestMailDeliveryEventEnvelopeSenderMigrationBackfillsExistingRows(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, time.December, 10, 12, 34, 56, 0, time.UTC)
	input := MailMessageInput{ID: "message_event_sender_migration_01", OrganizationID: 15, OwnerType: "org", OwnerID: 15, RequestHash: strings.Repeat("d", 64), Sender: "sender@example.test", Recipient: "recipient@example.net", Now: now}
	if _, _, err := db.CreateMailMessage(ctx, input); err != nil {
		t.Fatal(err)
	}
	queueInput := NativeMailQueueInput{OrganizationID: input.OrganizationID, MessageID: input.ID, EnvelopeFrom: input.Sender, EnvelopeTo: input.Recipient, EncryptedMessage: "enc:v1:opaque", MessageSize: 321, EncryptionKeyVersion: 1, Now: now}
	if err := db.EnqueueNativeMail(ctx, queueInput); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(ctx, `ALTER TABLE mail_delivery_events DROP COLUMN envelope_from`); err != nil {
		t.Fatalf("prepare legacy delivery-event schema: %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("migrate legacy delivery-event schema: %v", err)
	}
	events, err := db.ListMailDeliveryEvents(ctx, input.OrganizationID, input.ID)
	if err != nil || len(events) != 1 || events[0].EnvelopeFrom != input.Sender {
		t.Fatalf("migrated event envelope sender = %#v, err=%v; want %q", events, err, input.Sender)
	}
}

func TestTerminalMailEventRemovesMessageFromDeliverableQueue(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC()
	input := MailMessageInput{ID: "message_terminal_queue_123", OrganizationID: 23, OwnerType: "org", OwnerID: 23, RequestHash: strings.Repeat("d", 64), Sender: "sender@example.test", Recipient: "recipient@example.net", Now: now}
	if _, _, err := db.CreateMailMessage(ctx, input); err != nil {
		t.Fatal(err)
	}
	queue := NativeMailQueueInput{OrganizationID: input.OrganizationID, MessageID: input.ID, EnvelopeFrom: input.Sender, EnvelopeTo: input.Recipient, EncryptedMessage: "enc:v1:opaque", MessageSize: 321, EncryptionKeyVersion: 1, Now: now}
	if err := db.EnqueueNativeMail(ctx, queue); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(ctx, `CREATE TRIGGER reject_terminal_queue_update BEFORE UPDATE OF status ON mail_native_queue WHEN NEW.status='delivered' BEGIN SELECT RAISE(ABORT,'blocked'); END`); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendMailDeliveryEvent(ctx, input.OrganizationID, input.ID, "event-terminal-queue-1", "delivered", "250 delivered", now.Add(time.Minute)); err == nil {
		t.Fatal("terminal event succeeded despite queue transition failure")
	}
	assertMailStateAndEvents(t, db, input.OrganizationID, input.ID, "queued", 1)
	if _, err := db.WriteUsersExec(ctx, `DROP TRIGGER reject_terminal_queue_update`); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendMailDeliveryEvent(ctx, input.OrganizationID, input.ID, "event-terminal-queue-1", "delivered", "250 delivered", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := db.ReadUsers(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, `SELECT status FROM mail_native_queue WHERE id=? AND org_id=?`, input.ID, input.OrganizationID).Scan(&status)
	}); err != nil {
		t.Fatal(err)
	}
	if status != "delivered" {
		t.Fatalf("terminal queue status = %q, want delivered", status)
	}
}

func assertMailStateAndEvents(t *testing.T, db *DB, organizationID int64, messageID, wantState string, wantEvents int) {
	t.Helper()
	message, err := db.GetMailMessage(context.Background(), organizationID, messageID)
	if err != nil || message.State != wantState {
		t.Fatalf("message state = %#v, err=%v; want %q", message, err, wantState)
	}
	events, err := db.ListMailDeliveryEvents(context.Background(), organizationID, messageID)
	if err != nil || len(events) != wantEvents {
		t.Fatalf("message events = %#v, err=%v; want %d", events, err, wantEvents)
	}
}

func newMailEventsTestDB(t *testing.T) *DB {
	t.Helper()
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "mail-events-extra.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	return db
}
