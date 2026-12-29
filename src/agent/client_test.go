package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAgentTokenTravelsOnlyInAuthorizationHeader(t *testing.T) {
	token := "adm_test-secret-token"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" || strings.Contains(r.URL.String(), token) {
			t.Error("token appeared in request URL")
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			t.Errorf("Authorization = %q", got)
		}
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), token) {
			t.Error("token appeared in request body")
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
	}))
	defer server.Close()
	cfg := DefaultConfig()
	cfg.Server.Primary = server.URL
	client, err := NewClient(cfg, token)
	if err != nil {
		t.Fatal(err)
	}
	client.HTTP = server.Client()
	if err := client.request(context.Background(), http.MethodPost, server.URL+"/api/v1/server/administration/agents/register", map[string]string{"hostname": "mx"}, true, false, nil); err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticatedAgentRequestsRejectHTTP(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Primary = "http://example.test"
	client, err := NewClient(cfg, "adm_test-secret-token")
	if err != nil {
		t.Fatal(err)
	}
	err = client.request(context.Background(), http.MethodGet, "http://example.test/api/v1/agents/policy", nil, true, false, nil)
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("cleartext credentials were not rejected: %v", err)
	}
}

func TestHealthResponseSupportsDirectServerSchema(t *testing.T) {
	body := `{"status":"healthy","cluster":{"primary":"https://primary.example.test","nodes":["https://node.example.test"]}}`
	var response HealthResponse
	if err := json.Unmarshal([]byte(body), &response); err != nil {
		t.Fatal(err)
	}
	if response.Cluster.Primary != "https://primary.example.test" || len(response.Cluster.Nodes) != 1 {
		t.Fatalf("cluster health was not decoded: %+v", response.Cluster)
	}
}

func TestClientUsesOrganizationScopeForAgentLifecycleRequests(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/server/healthz") && r.Header.Get("Authorization") != "Bearer org_scoped-token" {
			t.Errorf("Authorization header = %q", r.Header.Get("Authorization"))
		}
		if !strings.HasPrefix(r.URL.Path, "/api/v1/orgs/example-org/agents/") && !strings.HasSuffix(r.URL.Path, "/server/healthz") {
			t.Errorf("request path = %q", r.URL.Path)
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			_, _ = w.Write([]byte(`{"ok":true,"data":{"agent_id":"agent-id","kid":"key-id","public_key":"public-key"}}`))
		case strings.HasSuffix(r.URL.Path, "/policy"):
			_, _ = w.Write([]byte(`{"ok":true,"data":[{"seq":1}]}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"), strings.HasSuffix(r.URL.Path, "/report"):
			_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
		case strings.HasSuffix(r.URL.Path, "/server/healthz"):
			_, _ = w.Write([]byte(`{"cluster":{"primary":"https://primary.example.test","nodes":[]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	cfg := DefaultConfig()
	cfg.Server.Primary = server.URL
	cfg.Auth.Org = "example-org"
	cfg.Auth.Token = "org_scoped-token"
	cfg.Identity.Hostname = "mx.example.test"
	cfg.Collection.Interval = "30s"
	client, err := NewClient(cfg, "org_scoped-token")
	if err != nil {
		t.Fatal(err)
	}
	client.HTTP = server.Client()
	enrollment, err := client.Register(context.Background(), "1.0.0")
	if err != nil || enrollment.AgentID != "agent-id" {
		t.Fatalf("Register() = %+v, %v", enrollment, err)
	}
	policy, err := client.Policy(context.Background(), 0)
	if err != nil || len(policy) != 1 {
		t.Fatalf("Policy() = %#v, %v", policy, err)
	}
	if err := client.Heartbeat(context.Background(), map[string]int{"uptime_seconds": 30}); err != nil {
		t.Fatalf("Heartbeat(): %v", err)
	}
	if err := client.Report(context.Background(), []json.RawMessage{json.RawMessage(`{"queue_count":0}`)}); err != nil {
		t.Fatalf("Report(): %v", err)
	}
	health, err := client.Healthz(context.Background(), server.URL)
	if err != nil || health.Cluster.Primary != "https://primary.example.test" {
		t.Fatalf("Healthz() = %+v, %v", health.Cluster, err)
	}
}

func TestAgentMailHandoffPreservesEnvelopeAndValidatesDurableAcknowledgement(t *testing.T) {
	token := "org_scoped-token"
	message := []byte("Received: by mx.example.test with ESMTP id queue_12345678901234567890; Tue, 16 Dec 2026 12:00:00 +0000\r\nFrom: sender@example.net\r\nTo: user@example.test\r\n\r\nbody\r\n")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/orgs/example-org/agents/mail/handoff" {
			t.Errorf("handoff request = %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("Content-Type") != "message/rfc822" || r.Header.Get("X-Postelyra-Agent-ID") != "agent-123" || r.Header.Get("X-Postelyra-Queue-ID") != "queue_12345678901234567890" {
			t.Errorf("handoff metadata headers are incomplete: %#v", r.Header)
		}
		if r.Header.Get("X-Postelyra-Envelope-From") != "sender@example.net" || strings.Join(r.Header.Values("X-Postelyra-Envelope-To"), ",") != "user@example.test,other@example.test" {
			t.Errorf("SMTP envelope was not preserved: %#v", r.Header)
		}
		got, err := io.ReadAll(r.Body)
		if err != nil || string(got) != string(message) {
			t.Errorf("handoff message = %q, err=%v", got, err)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":true,"data":{"agent_id":"agent-123","queue_id":"queue_12345678901234567890","disposition":"accepted"}}`))
	}))
	defer server.Close()
	cfg := DefaultConfig()
	cfg.Server.Primary = server.URL
	cfg.Auth.Org = "example-org"
	cfg.Auth.Token = "org_scoped-token"
	client, err := NewClient(cfg, token)
	if err != nil {
		t.Fatal(err)
	}
	client.HTTP = server.Client()
	ack, err := client.HandoffMail(context.Background(), "agent-123", "queue_12345678901234567890", "sender@example.net", []string{"user@example.test", "other@example.test"}, message)
	if err != nil {
		t.Fatalf("HandoffMail(): %v", err)
	}
	if ack.AgentID != "agent-123" || ack.QueueID != "queue_12345678901234567890" || ack.Disposition != "accepted" {
		t.Fatalf("HandoffMail() acknowledgement = %+v", ack)
	}
}

func TestAgentMailHandoffRejectsMismatchedAcknowledgement(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":true,"data":{"agent_id":"another-agent","queue_id":"queue_12345678901234567890","disposition":"accepted"}}`))
	}))
	defer server.Close()
	cfg := DefaultConfig()
	cfg.Server.Primary = server.URL
	cfg.Auth.Org = "example-org"
	cfg.Auth.Token = "org_scoped-token"
	client, err := NewClient(cfg, "org_scoped-token")
	if err != nil {
		t.Fatal(err)
	}
	client.HTTP = server.Client()
	if _, err := client.HandoffMail(context.Background(), "agent-123", "queue_12345678901234567890", "sender@example.net", []string{"user@example.test"}, []byte("From: sender@example.net\r\n\r\nbody\r\n")); err == nil || !strings.Contains(err.Error(), "acknowledgement") {
		t.Fatalf("mismatched handoff acknowledgement was accepted: %v", err)
	}
}

func TestAgentMailHandoffAcceptsDurableSuppressionAcknowledgement(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":true,"data":{"agent_id":"agent-123","queue_id":"queue_12345678901234567890","disposition":"dsn_suppressed"}}`))
	}))
	defer server.Close()
	cfg := DefaultConfig()
	cfg.Server.Primary = server.URL
	cfg.Auth.Org = "example-org"
	cfg.Auth.Token = "org_scoped-token"
	client, err := NewClient(cfg, "org_scoped-token")
	if err != nil {
		t.Fatal(err)
	}
	client.HTTP = server.Client()
	ack, err := client.HandoffMail(context.Background(), "agent-123", "queue_12345678901234567890", "", []string{"missing@example.test"}, []byte("From: sender@example.net\r\n\r\nbody\r\n"))
	if err != nil || ack.Disposition != "dsn_suppressed" {
		t.Fatalf("suppression acknowledgement = %+v, err=%v", ack, err)
	}
}

func TestClientRejectsInvalidOrganizationScopeAndHealthCandidate(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Primary = "https://primary.example.test"
	client, err := NewClient(cfg, "org_scoped-token")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.scopeBase(); err == nil {
		t.Fatal("organization token without auth.org was accepted")
	}
	if _, err := client.Healthz(context.Background(), "file:///etc/passwd"); err == nil {
		t.Fatal("non-HTTP health candidate was accepted")
	}
	if durationSeconds("invalid") != 60 || durationSeconds("500ms") != 60 || durationSeconds("90s") != 90 {
		t.Fatal("client duration normalization is incorrect")
	}
}
