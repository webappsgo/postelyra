package logger

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRemoteLokiBatchesRedactsAndReportsStatus(t *testing.T) {
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Basic bG9raTpwYXNzd29yZA==" {
			t.Errorf("authorization header = %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("X-Scope-OrgID") != "tenant-a" {
			t.Errorf("tenant header = %q", r.Header.Get("X-Scope-OrgID"))
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode Loki payload: %v", err)
		}
		encoded, _ := json.Marshal(payload)
		received <- string(encoded)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	logger, err := New(Config{Level: "debug", LogDir: t.TempDir(), Format: "text"})
	if err != nil {
		t.Fatal(err)
	}
	previous := global
	global = logger
	t.Cleanup(func() { global = previous })
	if err := ConfigureLoki(LokiConfig{
		Enabled: true, PushURL: server.URL + "/loki/api/v1/push", TenantID: "tenant-a",
		AuthType: "basic", Username: "loki", Password: "password", Labels: map[string]string{"service": "postelyra"},
		BatchSize: 1, FlushInterval: time.Second, QueueCapacity: 2,
	}); err != nil {
		t.Fatalf("ConfigureLoki: %v", err)
	}
	logger.writeLog(InfoLevel, "record password=password", nil)
	select {
	case body := <-received:
		if strings.Contains(body, "password=password") || !strings.Contains(body, "[REDACTED]") {
			t.Fatalf("remote payload did not redact credentials: %s", body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Loki sink did not send a queued event")
	}
	deadline := time.Now().Add(time.Second)
	for LokiStatus().LastSuccessAt == nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	status := LokiStatus()
	if !status.Enabled || status.State != "idle" || status.LastSuccessAt == nil {
		t.Fatalf("Loki status = %#v", status)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRemoteLokiDebugRequiresExplicitOptIn(t *testing.T) {
	remote, err := newRemoteLoki(LokiConfig{
		Enabled: true, PushURL: "http://localhost/loki/api/v1/push", AuthType: "none",
		Labels: map[string]string{"service": "postelyra"}, BatchSize: 1, FlushInterval: time.Second, QueueCapacity: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remote.close()
	if dropped := remote.enqueue(remoteEvent{time: time.Now(), level: "debug", line: "debug"}); dropped {
		t.Fatal("debug opt-out must not be reported as a queue drop")
	}
	if got := len(remote.queue); got != 0 {
		t.Fatalf("debug event entered queue: depth %d", got)
	}
}
