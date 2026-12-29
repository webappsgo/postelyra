package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/database"
)

func TestAgentMailSpoolEncryptsDurablyRetriesAndAcknowledges(t *testing.T) {
	dataDir := t.TempDir()
	state, err := OpenState(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Set(map[string]string{"agent_id": "agent-one"}); err != nil {
		t.Fatal(err)
	}
	id := "queue_012345678901234567890123"
	message := []byte("From: sender@example.test\r\nTo: recipient@example.test\r\n\r\nprivate body")
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	if err := state.EnqueueMail(id, "sender@example.test", []string{"recipient@example.test"}, message, 1<<20, now); err != nil {
		t.Fatalf("enqueue mail: %v", err)
	}
	spoolStats, err := state.MailSpoolStats()
	if err != nil || spoolStats.MessageCount != 1 || spoolStats.StorageBytes < int64(len(message)) {
		t.Fatalf("mail spool stats = %+v, %v", spoolStats, err)
	}
	var encrypted []byte
	if err := state.store.Read(context.Background(), func(query database.ReadQuerier) error {
		return query.QueryRowContext(context.Background(), `SELECT encrypted_payload FROM agent_mail_spool WHERE id=?`, id).Scan(&encrypted)
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encrypted), "private body") || strings.Contains(string(encrypted), "recipient@example.test") {
		t.Fatal("agent spool stores plaintext message data")
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	state, err = OpenState(dataDir)
	if err != nil {
		t.Fatalf("reopen agent state: %v", err)
	}
	t.Cleanup(func() {
		if err := state.Close(); err != nil {
			t.Errorf("close agent state: %v", err)
		}
	})
	items, err := state.PendingMail(10, now)
	if err != nil || len(items) != 1 {
		t.Fatalf("pending mail = %d, %v", len(items), err)
	}
	if items[0].ID != id || items[0].AgentID != "agent-one" || items[0].EnvelopeFrom != "sender@example.test" || len(items[0].EnvelopeTo) != 1 || items[0].EnvelopeTo[0] != "recipient@example.test" || string(items[0].Message) != string(message) || items[0].MessageSize != int64(len(message)) {
		t.Fatalf("recovered spool entry = %+v", items[0])
	}
	if err := state.EnqueueMail(id, "sender@example.test", []string{"recipient@example.test"}, message, 1, now); err != nil {
		t.Fatalf("idempotent enqueue retry: %v", err)
	}
	if err := state.DeferMail(id, now.Add(time.Hour)); err != nil {
		t.Fatalf("defer mail: %v", err)
	}
	items, err = state.PendingMail(10, now)
	if err != nil || len(items) != 0 {
		t.Fatalf("mail before retry time = %d, %v", len(items), err)
	}
	items, err = state.PendingMail(10, now.Add(time.Hour))
	if err != nil || len(items) != 1 || items[0].Attempts != 1 {
		t.Fatalf("mail at retry time = %+v, %v", items, err)
	}
	if err := state.AcknowledgeMail(id); err != nil {
		t.Fatalf("acknowledge accepted handoff: %v", err)
	}
	spoolStats, err = state.MailSpoolStats()
	if err != nil || spoolStats.MessageCount != 0 || spoolStats.StorageBytes != 0 {
		t.Fatalf("empty mail spool stats = %+v, %v", spoolStats, err)
	}
	items, err = state.PendingMail(10, now.Add(2*time.Hour))
	if err != nil || len(items) != 0 {
		t.Fatalf("pending mail after acknowledgement = %d, %v", len(items), err)
	}
	keyInfo, err := os.Stat(filepath.Join(dataDir, "db", "mail-spool.key"))
	if err != nil || keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("spool key mode = %v, %v", keyInfo, err)
	}
}

func TestAgentMailSpoolRejectsCapacityOverflowAndIDReuse(t *testing.T) {
	state, err := OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Set(map[string]string{"agent_id": "agent-one"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := state.Close(); err != nil {
			t.Errorf("close agent state: %v", err)
		}
	})
	now := time.Now().UTC()
	message := []byte("message")
	id := "queue_012345678901234567890123"
	if err := state.EnqueueMail(id, "", []string{"recipient@example.test"}, message, 1<<20, now); err != nil {
		t.Fatal(err)
	}
	var used int64
	if err := state.store.Read(context.Background(), func(query database.ReadQuerier) error {
		return query.QueryRowContext(context.Background(), `SELECT storage_bytes FROM agent_mail_spool WHERE id=?`, id).Scan(&used)
	}); err != nil {
		t.Fatal(err)
	}
	if err := state.EnqueueMail("queue_112345678901234567890123", "", []string{"other@example.test"}, message, used, now); !errors.Is(err, ErrMailSpoolFull) {
		t.Fatalf("capacity overflow error = %v", err)
	}
	if err := state.EnqueueMail(id, "", []string{"recipient@example.test"}, []byte("different"), 1<<20, now); !errors.Is(err, ErrMailSpoolConflict) {
		t.Fatalf("reused queue ID error = %v", err)
	}
	if err := state.EnqueueMail("queue_212345678901234567890123", "sender@example.test\r\nBcc: victim@example.test", []string{"recipient@example.test"}, message, 1<<20, now); err == nil {
		t.Fatal("envelope header injection was accepted")
	}
}

func TestAgentMailSpoolWakesDeferredEntriesWhenPrimaryChanges(t *testing.T) {
	state, err := OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Set(map[string]string{"agent_id": "agent-one"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := state.Close(); err != nil {
			t.Errorf("close agent state: %v", err)
		}
	})
	now := time.Now().UTC()
	id := "queue_012345678901234567890123"
	if err := state.EnqueueMail(id, "", []string{"recipient@example.test"}, []byte("message"), 1<<20, now); err != nil {
		t.Fatal(err)
	}
	if err := state.DeferMail(id, now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := state.WakePendingMail(now.Add(time.Minute)); err != nil {
		t.Fatalf("wake deferred mail after primary change: %v", err)
	}
	items, err := state.PendingMail(10, now.Add(time.Minute))
	if err != nil || len(items) != 1 || items[0].ID != id || items[0].Attempts != 1 {
		t.Fatalf("mail after primary change = %+v, %v", items, err)
	}
}

func TestAgentMailSpoolPreservesTheSMTPMinimumRecipientCount(t *testing.T) {
	state, err := OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Set(map[string]string{"agent_id": "agent-one"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := state.Close(); err != nil {
			t.Errorf("close agent state: %v", err)
		}
	})
	recipients := make([]string, 100)
	for i := range recipients {
		recipients[i] = fmt.Sprintf("user%d@example.test", i)
	}
	if err := state.EnqueueMail("queue_312345678901234567890123", "", recipients, []byte("message"), 1<<20, time.Now().UTC()); err != nil {
		t.Fatalf("enqueue 100 recipients: %v", err)
	}
	items, err := state.PendingMail(10, time.Now().UTC())
	if err != nil || len(items) != 1 || len(items[0].EnvelopeTo) != 100 {
		t.Fatalf("stored recipients = %d, err=%v", len(items), err)
	}
	if err := state.EnqueueMail("queue_412345678901234567890123", "", append(recipients, "extra@example.test"), []byte("message"), 1<<20, time.Now().UTC()); err == nil {
		t.Fatal("more than 100 recipients were accepted")
	}
}
