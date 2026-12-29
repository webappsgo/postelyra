package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"
	"time"
)

func TestMailWebhookSignatureUsesStableEventIDAndExactBody(t *testing.T) {
	const eventID = "evt_123"
	const secret = "one-time-signing-secret"
	body := []byte(`{"event_id":"evt_123","type":"delivered"}`)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(eventID + "."))
	_, _ = mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	if got := mailWebhookSignature(eventID, body, secret); got != want {
		t.Fatalf("mailWebhookSignature() = %q, want %q", got, want)
	}
	if mailWebhookSignature(eventID, append(body, ' '), secret) == want {
		t.Fatal("signature did not change when the exact request body changed")
	}
}

func TestMailWebhookCompletionSurvivesRequestContextCancellation(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	store := testUsersStore(t, s.db)
	if _, err := store.Exec(`INSERT INTO mail_webhook_deliveries(org_id,webhook_id,event_id,attempts,next_attempt_at) VALUES(1,2,'evt_success',1,1)`); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := store.QueryRow(`SELECT id FROM mail_webhook_deliveries WHERE event_id='evt_success'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	requestCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := completeMailWebhookDelivery(requestCtx, s.db, id, http.StatusNoContent, time.Now().UTC()); err != nil {
		t.Fatalf("complete delivery after request cancellation: %v", err)
	}
	var delivered bool
	if err := store.QueryRow(`SELECT delivered_at IS NOT NULL FROM mail_webhook_deliveries WHERE id=?`, id).Scan(&delivered); err != nil {
		t.Fatal(err)
	}
	if !delivered {
		t.Fatal("successful webhook delivery was not marked complete")
	}
}
