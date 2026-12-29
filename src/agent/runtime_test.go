package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAgentRuntimeBindsSMTPBeforeDroppingPrivileges(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	state, err := OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := state.Close(); err != nil {
			t.Errorf("close agent state: %v", err)
		}
	}()
	if err := state.Set(map[string]string{"agent_id": "2d7c69c7-88f4-4475-8d58-58962f5fa0ef"}); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Auth.Token = "adm_agent-token"
	cfg.Server.Primary = "https://127.0.0.1:1"
	cfg.SMTP.Address = "127.0.0.1"
	cfg.SMTP.Port = port
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dropped := false
	runtime := Runtime{
		Config: cfg, ConfigDir: t.TempDir(), State: state,
		DropPrivileges: func() error {
			connection, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
			if err != nil {
				return errors.New("SMTP listener was not bound before privilege drop")
			}
			_ = connection.Close()
			dropped = true
			cancel()
			return nil
		},
	}
	err = runtime.Start(ctx)
	if !dropped {
		t.Fatal("runtime did not reach privilege drop after binding SMTP")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("runtime result after controlled shutdown = %v, want context cancellation", err)
	}
}

func TestAgentRuntimeCycleReportsBufferedHealthAndQueueState(t *testing.T) {
	var reported bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer adm_agent-token" {
			t.Errorf("authorization header = %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/policy"):
			_, _ = w.Write([]byte(`{"ok":true,"data":[]}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
		case strings.HasSuffix(r.URL.Path, "/report"):
			var input struct {
				Samples []struct {
					CustomMetrics map[string]json.RawMessage `json:"custom_metrics"`
				} `json:"samples"`
			}
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil || len(input.Samples) != 1 {
				t.Errorf("report samples = %d, decode error = %v", len(input.Samples), err)
			} else {
				metrics := input.Samples[0].CustomMetrics
				if _, ok := metrics["queue_count"]; !ok {
					t.Error("Agent report omitted its local spool message count")
				}
				if _, ok := metrics["queue_bytes"]; !ok {
					t.Error("Agent report omitted its local spool byte count")
				}
				if _, ok := metrics["postfix_running"]; ok {
					t.Error("Agent report still exposes external Postfix status")
				}
			}
			reported = true
			_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.Mail.Mode = "satellite"
	cfg.Server.Primary = server.URL
	state, err := OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := state.Close(); err != nil {
			t.Errorf("close agent state: %v", err)
		}
	})
	if err := state.Set(map[string]string{"agent_id": "agent-one"}); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(cfg, "adm_agent-token")
	if err != nil {
		t.Fatal(err)
	}
	client.HTTP = server.Client()
	runtime := Runtime{
		Config: cfg, ConfigDir: t.TempDir(), State: state, Client: client,
		Version: "1.0.0", Started: time.Now().Add(-time.Minute),
	}
	if err := runtime.cycle(context.Background(), HealthResponse{}); err != nil {
		t.Fatalf("run agent cycle: %v", err)
	}
	if !reported {
		t.Fatal("agent did not report its durable sample")
	}
	pending, err := state.PendingSamples(10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending samples after successful report = %d, %v", len(pending), err)
	}
	if _, err := state.Get("last_report_at"); err != nil {
		t.Fatalf("successful report time was not recorded: %v", err)
	}
}

func TestAgentRuntimeCycleAppliesSignedServerMailMode(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(publicKey)
	keyID := hex.EncodeToString(digest[:])[:16]
	state, err := OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := state.Close(); err != nil {
			t.Errorf("close agent state: %v", err)
		}
	})
	if err := state.PinRegistration(Enrollment{
		AgentID: "agent-one", KeyID: keyID,
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
	}); err != nil {
		t.Fatal(err)
	}
	instruction := signedTestInstruction(t, privateKey, keyID, "agent-one", 1, "backup_mx_config", BackupMXConfig{
		Domains: []string{"example.test"}, PrimaryHost: "mx.example.test", PrimaryPort: 25,
		MXPriority: 20, RelayMode: "trusted_ip", Mail: AgentMailConfig{Mode: "backup"},
	}, time.Now().UTC())
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/policy"):
			_, _ = w.Write([]byte(`{"ok":true,"data":[` + string(instruction) + `]}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"), strings.HasSuffix(r.URL.Path, "/report"):
			_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.Server.Primary = server.URL
	client, err := NewClient(cfg, "adm_agent-token")
	if err != nil {
		t.Fatal(err)
	}
	client.HTTP = server.Client()
	runtime := Runtime{Config: cfg, ConfigDir: t.TempDir(), State: state, Client: client, Version: "1.0.0", Started: time.Now()}
	if err := runtime.cycle(context.Background(), HealthResponse{}); err != nil {
		t.Fatalf("run policy cycle: %v", err)
	}
	stored, err := state.BackupConfig()
	if err != nil || stored.Mail.Mode != "backup" {
		t.Fatalf("stored server mail mode = %q, %v", stored.Mail.Mode, err)
	}
	sequence, err := state.Get("last_sequence")
	if err != nil || sequence != "1" {
		t.Fatalf("applied policy sequence = %q, %v", sequence, err)
	}
}

func TestAgentRuntimeUsesLocalMailModeWhenOlderSignedPolicyOmitsIt(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(publicKey)
	keyID := hex.EncodeToString(digest[:])[:16]
	state, err := OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := state.Close(); err != nil {
			t.Errorf("close agent state: %v", err)
		}
	})
	if err := state.PinRegistration(Enrollment{AgentID: "agent-one", KeyID: keyID, PublicKey: base64.RawURLEncoding.EncodeToString(publicKey)}); err != nil {
		t.Fatal(err)
	}
	instruction := signedTestInstruction(t, privateKey, keyID, "agent-one", 1, "backup_mx_config", BackupMXConfig{
		Domains: []string{"example.test"}, PrimaryHost: "mx.example.test", PrimaryPort: 25,
		MXPriority: 20, RelayMode: "trusted_ip",
	}, time.Now().UTC())
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/policy"):
			_, _ = w.Write([]byte(`{"ok":true,"data":[` + string(instruction) + `]}`))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"), strings.HasSuffix(r.URL.Path, "/report"):
			_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.Mail.Mode = "backup"
	cfg.Server.Primary = server.URL
	client, err := NewClient(cfg, "adm_agent-token")
	if err != nil {
		t.Fatal(err)
	}
	client.HTTP = server.Client()
	runtime := Runtime{Config: cfg, ConfigDir: t.TempDir(), State: state, Client: client, Version: "1.0.0", Started: time.Now()}
	if err := runtime.cycle(context.Background(), HealthResponse{}); err != nil {
		t.Fatalf("run policy cycle: %v", err)
	}
	stored, err := state.BackupConfig()
	if err != nil || stored.Mail.Mode != "backup" {
		t.Fatalf("stored local mail mode = %q, %v; want backup", stored.Mail.Mode, err)
	}
}

func TestAgentRuntimeAdvancesSequenceForUnknownSigningKeyRevocation(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(publicKey)
	keyID := hex.EncodeToString(digest[:])[:16]
	state, err := OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := state.Close(); err != nil {
			t.Errorf("close agent state: %v", err)
		}
	})
	if err := state.PinRegistration(Enrollment{AgentID: "agent-one", KeyID: keyID, PublicKey: base64.RawURLEncoding.EncodeToString(publicKey)}); err != nil {
		t.Fatal(err)
	}
	instruction := signedTestInstruction(t, privateKey, keyID, "agent-one", 1, "key_revoke", KeyRevoke{KeyID: "0000000000000000"}, time.Now().UTC())
	runtime := Runtime{State: state}
	if err := runtime.ApplyInstruction(instruction); err != nil {
		t.Fatalf("apply unknown-key revocation: %v", err)
	}
	sequence, err := state.Get("last_sequence")
	if err != nil || sequence != "1" {
		t.Fatalf("last instruction sequence = %q, %v; want 1", sequence, err)
	}
}

func TestAgentRuntimeAppliesLocalTrustedSourcesOnlyWhenSignedPolicyOmitsThem(t *testing.T) {
	runtime := Runtime{Config: DefaultConfig()}
	runtime.Config.Mail.Mode = "satellite"
	runtime.Config.Mail.TrustedSources = []string{"203.0.113.10", "2001:db8::/32"}

	legacy := runtime.applyLocalMailDefaults(BackupMXConfig{Mail: AgentMailConfig{}})
	if legacy.Mail.Mode != "satellite" || len(legacy.Mail.TrustedSources) != 2 || legacy.Mail.TrustedSources[0] != "203.0.113.10" {
		t.Fatalf("legacy signed policy defaults = %+v", legacy.Mail)
	}

	current := runtime.applyLocalMailDefaults(BackupMXConfig{Mail: AgentMailConfig{Mode: "backup", TrustedSources: []string{}}})
	if current.Mail.Mode != "backup" || current.Mail.TrustedSources == nil || len(current.Mail.TrustedSources) != 0 {
		t.Fatalf("signed policy did not take precedence: %+v", current.Mail)
	}
}

func TestAgentRuntimeNormalizesClusterAndFallbackDurations(t *testing.T) {
	if got := normalizeServerURL("  https://primary.example.test/// "); got != "https://primary.example.test" {
		t.Fatalf("normalized server URL = %q", got)
	}
	cluster := normalizeCluster([]string{"https://primary.example.test/", "https://backup.example.test/", "https://backup.example.test", ""}, "https://primary.example.test")
	if len(cluster) != 1 || cluster[0] != "https://backup.example.test" {
		t.Fatalf("normalized cluster = %#v", cluster)
	}
	if !sameServer("HTTPS://MX.EXAMPLE.TEST/", "https://mx.example.test") || sameServer("https://one.example.test", "https://two.example.test") {
		t.Fatal("server identity comparison returned an unexpected result")
	}
	fallback := 5 * time.Second
	if durationOr("bad", fallback) != fallback || durationOr("0s", fallback) != fallback || durationOr("2s", fallback) != 2*time.Second {
		t.Fatal("runtime duration fallback is incorrect")
	}
	if !sleepContext(context.Background(), time.Millisecond) {
		t.Fatal("runtime timer did not finish")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sleepContext(ctx, time.Hour) {
		t.Fatal("runtime timer ignored cancellation")
	}
}

func TestAgentRuntimePrimaryConnectivityUsesStoredEndpoint(t *testing.T) {
	state, err := OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := state.Close(); err != nil {
			t.Errorf("close state: %v", err)
		}
	})
	if primaryConnected(context.Background(), state) {
		t.Fatal("empty primary endpoint was reported connected")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close primary listener: %v", err)
		}
	})
	host, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Set(map[string]string{"primary_host": host, "primary_port": strconv.Itoa(port)}); err != nil {
		t.Fatal(err)
	}
	if !primaryConnected(context.Background(), state) {
		t.Fatal("listening primary endpoint was reported disconnected")
	}
}
