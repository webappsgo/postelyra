package database

import (
	"context"
	"testing"
	"time"
)

func TestNativeMailMetricTablesAreRestoredBySchemaUpdates(t *testing.T) {
	db := newMailEventsTestDB(t)
	for _, table := range []string{"mail_queue_samples", "mail_service_health_samples", "mail_native_recipient_attempts"} {
		if _, err := db.WriteUsersExec(context.Background(), `DROP TABLE `+table); err != nil {
			t.Fatalf("drop %s to simulate an existing installation: %v", table, err)
		}
	}
	if err := db.ensureUsersSchema(); err != nil {
		t.Fatalf("apply idempotent users schema updates: %v", err)
	}
	for _, table := range []string{"mail_queue_samples", "mail_service_health_samples", "mail_native_recipient_attempts"} {
		var count int
		if err := db.ReadUsersRow(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, []any{table}, &count); err != nil {
			t.Fatalf("read migrated %s table: %v", table, err)
		}
		if count != 1 {
			t.Fatalf("schema update did not recreate %s", table)
		}
	}
}

func TestNativeMailServiceHealthSamplesAreNodeScopedIdempotentAndRetained(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	base := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	first := NativeMailServiceHealthSample{NodeID: "mail-1", SampledAt: base, DatabaseStatus: "ok", CacheStatus: "ok", DiskStatus: "ok", SchedulerStatus: "ok"}
	inserted, err := db.RecordNativeMailServiceHealthSample(ctx, first)
	if err != nil || !inserted {
		t.Fatalf("record first service health sample = inserted %t, err %v", inserted, err)
	}
	replayed := first
	replayed.SampledAt = base.Add(20 * time.Second)
	replayed.CacheStatus = "error"
	inserted, err = db.RecordNativeMailServiceHealthSample(ctx, replayed)
	if err != nil || inserted {
		t.Fatalf("same-minute health sample replay = inserted %t, err %v", inserted, err)
	}
	secondNode := first
	secondNode.NodeID = "mail-2"
	inserted, err = db.RecordNativeMailServiceHealthSample(ctx, secondNode)
	if err != nil || !inserted {
		t.Fatalf("record second node health sample = inserted %t, err %v", inserted, err)
	}
	invalid := first
	invalid.SampledAt = base.Add(time.Minute)
	invalid.DatabaseStatus = "secret:database-host"
	if _, err := db.RecordNativeMailServiceHealthSample(ctx, invalid); err == nil {
		t.Fatal("unsafe service health status was accepted")
	}
	deleted, err := db.PruneNativeMailMetrics(ctx, base.Add(time.Minute))
	if err != nil || deleted != 2 {
		t.Fatalf("prune service health history = %d, err %v", deleted, err)
	}
}

func TestNativeMailQueueSamplesAreIdempotentAndRetainPendingQueueState(t *testing.T) {
	db := newMailEventsTestDB(t)
	ctx := context.Background()
	base := time.Date(2026, time.December, 18, 12, 10, 0, 0, time.UTC)
	entries := []struct {
		id      string
		size    int64
		created time.Time
	}{
		{id: "message_metrics_queued_0001", size: 128, created: base},
		{id: "message_metrics_held_00002", size: 256, created: base.Add(5 * time.Minute)},
		{id: "message_metrics_done_00003", size: 512, created: base.Add(10 * time.Minute)},
	}
	for _, entry := range entries {
		input := MailMessageInput{ID: entry.id, OrganizationID: 4, OwnerType: "org", OwnerID: 4, RequestHash: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", Sender: "sender@example.test", Recipient: "recipient@example.test", Now: entry.created}
		if _, _, err := db.CreateMailMessage(ctx, input); err != nil {
			t.Fatalf("CreateMailMessage(%s): %v", entry.id, err)
		}
		if err := db.EnqueueNativeMail(ctx, NativeMailQueueInput{OrganizationID: 4, MessageID: entry.id, EnvelopeFrom: input.Sender, EnvelopeTo: input.Recipient, EncryptedMessage: "enc:v1:ciphertext", MessageSize: entry.size, EncryptionKeyVersion: 1, Now: entry.created}); err != nil {
			t.Fatalf("EnqueueNativeMail(%s): %v", entry.id, err)
		}
	}
	sampleAt := time.Date(2026, time.December, 18, 12, 34, 50, 0, time.UTC)
	if err := db.SetNativeMailHeld(ctx, entries[1].id, true, sampleAt); err != nil {
		t.Fatalf("hold native queue entry: %v", err)
	}
	if err := db.AppendMailDeliveryEvent(ctx, 4, entries[2].id, "event_native_metrics_delivered_001", "delivered", "250 2.0.0 accepted", sampleAt); err != nil {
		t.Fatalf("mark native queue entry delivered: %v", err)
	}
	sample, inserted, err := db.RecordNativeMailQueueSample(ctx, sampleAt)
	if err != nil {
		t.Fatalf("record queue sample: %v", err)
	}
	if !inserted || !sample.SampledAt.Equal(sampleAt.Truncate(time.Minute)) || sample.QueueDepth != 2 || sample.QueuedBytes != 384 || sample.OldestAgeSeconds != 24*60 {
		t.Fatalf("queue sample = %#v, inserted=%t", sample, inserted)
	}
	replayed, inserted, err := db.RecordNativeMailQueueSample(ctx, sampleAt.Add(9*time.Second))
	if err != nil || inserted || replayed != sample {
		t.Fatalf("same-minute queue sample replay = %#v, inserted=%t, err=%v", replayed, inserted, err)
	}
	next, inserted, err := db.RecordNativeMailQueueSample(ctx, sampleAt.Add(time.Minute))
	if err != nil || !inserted || !next.SampledAt.Equal(sample.SampledAt.Add(time.Minute)) {
		t.Fatalf("next-minute queue sample = %#v, inserted=%t, err=%v", next, inserted, err)
	}
	samples, err := db.ListNativeMailQueueSamples(ctx, sample.SampledAt.Add(-time.Minute), next.SampledAt.Add(time.Minute))
	if err != nil || len(samples) != 2 || samples[0] != sample || samples[1] != next {
		t.Fatalf("native queue samples = %#v, err=%v", samples, err)
	}
	deleted, err := db.PruneNativeMailQueueSamples(ctx, next.SampledAt)
	if err != nil || deleted != 1 {
		t.Fatalf("prune expired queue samples = %d, %v", deleted, err)
	}
	var count int
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM mail_queue_samples`, nil, &count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("retained queue samples = %d, want 1", count)
	}
}
