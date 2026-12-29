package agent

import (
	"bufio"
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAgentMailForwarderAcknowledgesSMTP250Only(t *testing.T) {
	message := []byte("Received: by mx.example.test; Tue, 16 Dec 2026 12:00:00 +0000\r\nFrom: sender@example.net\r\nTo: user@example.test\r\n\r\nbody\r\n")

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
	cfg := DefaultConfig()
	cfg.Server.Timeout = "1s"
	runtime := &Runtime{Config: cfg, State: state, ConfigDir: t.TempDir()}
	now := time.Now().UTC()
	queueID := "queue_012345678901234567890123"
	policy := BackupMXConfig{Domains: []string{"example.test"}, PrimaryHost: "127.0.0.1", PrimaryPort: startAgentSMTPForwardTestServer(t, 250, "agent-one", queueID), MXPriority: 10, RelayMode: "trusted_ip"}
	if err := state.SaveBackupConfig(policy); err != nil {
		t.Fatal(err)
	}
	if err := state.EnqueueMail(queueID, "sender@example.net", []string{"user@example.test"}, message, 1<<20, now); err != nil {
		t.Fatal(err)
	}
	if err := runtime.forwardSpooledMail(context.Background()); err != nil {
		t.Fatalf("forward accepted mail: %v", err)
	}
	if items, err := state.PendingMail(10, now.Add(time.Second)); err != nil || len(items) != 0 {
		t.Fatalf("spool after durable handoff = %d, %v", len(items), err)
	}

	queueID = "queue_112345678901234567890123"
	policy.PrimaryPort = startAgentSMTPForwardTestServer(t, 451, "agent-one", queueID)
	if err := state.SaveBackupConfig(policy); err != nil {
		t.Fatal(err)
	}
	if err := state.EnqueueMail(queueID, "sender@example.net", []string{"user@example.test"}, message, 1<<20, now); err != nil {
		t.Fatal(err)
	}
	if err := runtime.forwardSpooledMail(context.Background()); err != nil {
		t.Fatalf("defer transient handoff failure: %v", err)
	}
	if items, err := state.PendingMail(10, now); err != nil || len(items) != 0 {
		t.Fatalf("deferred message was immediately retried: %d, %v", len(items), err)
	}
	items, err := state.PendingMail(10, time.Now().UTC().Add(40*time.Minute))
	if err != nil || len(items) != 1 || items[0].ID != queueID || items[0].Attempts != 1 {
		t.Fatalf("transiently failed message was not retained: %+v, %v", items, err)
	}
}

func TestAgentSMTPRejectsMismatchedDurableAcknowledgement(t *testing.T) {
	policy := BackupMXConfig{Domains: []string{"example.test"}, PrimaryHost: "127.0.0.1", PrimaryPort: startAgentSMTPForwardTestServer(t, 250, "agent-one", "queue_312345678901234567890123"), MXPriority: 10, RelayMode: "trusted_ip"}
	item := SpooledMail{AgentID: "agent-one", ID: "queue_212345678901234567890123", EnvelopeFrom: "sender@example.net", EnvelopeTo: []string{"user@example.test"}, Message: []byte("From: sender@example.net\r\n\r\nbody\r\n")}
	if err := forwardSpooledMailSMTP(context.Background(), "1s", policy, LocalSecrets{}, item); err == nil || !strings.Contains(err.Error(), "invalid durable Agent mail acknowledgement") {
		t.Fatalf("mismatched SMTP acknowledgement was accepted: %v", err)
	}
}

func TestAgentCycleForwardsPersistedMailWhenControlPlaneIsUnavailable(t *testing.T) {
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
	policy := BackupMXConfig{Domains: []string{"example.test"}, PrimaryHost: "127.0.0.1", PrimaryPort: startAgentSMTPForwardTestServer(t, 250, "agent-one", "queue_212345678901234567890123"), MXPriority: 10, RelayMode: "trusted_ip"}
	if err := state.SaveBackupConfig(policy); err != nil {
		t.Fatal(err)
	}
	queueID := "queue_212345678901234567890123"
	message := []byte("Received: by agent; Tue, 16 Dec 2026 12:00:00 +0000\r\nFrom: sender@example.net\r\n\r\nbody\r\n")
	if err := state.EnqueueMail(queueID, "sender@example.net", []string{"user@example.test"}, message, 1<<20, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Server.Timeout = "1s"
	runtime := &Runtime{Config: cfg, ConfigDir: t.TempDir(), State: state, Client: &Client{Config: cfg, Token: "invalid"}}
	if err := runtime.cycle(context.Background(), HealthResponse{}); err == nil {
		t.Fatal("cycle did not report the unavailable control plane")
	}
	if items, err := state.PendingMail(10, time.Now().UTC()); err != nil || len(items) != 0 {
		t.Fatalf("spool after SMTP forwarding during control-plane outage = %d, %v", len(items), err)
	}
}

func startAgentSMTPForwardTestServer(t *testing.T, dataResponse int, agentID, queueID string) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		reader := bufio.NewReader(connection)
		_, _ = connection.Write([]byte("220 mx.example.test ESMTP\r\n"))
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				return
			}
			command := strings.TrimRight(line, "\r\n")
			switch {
			case strings.HasPrefix(command, "EHLO "):
				_, _ = connection.Write([]byte("250-mx.example.test\r\n250 8BITMIME\r\n"))
			case strings.HasPrefix(command, "MAIL FROM:") || strings.HasPrefix(command, "RCPT TO:"):
				_, _ = connection.Write([]byte("250 accepted\r\n"))
			case command == "DATA":
				_, _ = connection.Write([]byte("354 send message\r\n"))
				for {
					dataLine, dataErr := reader.ReadString('\n')
					if dataErr != nil || dataLine == ".\r\n" {
						break
					}
				}
				response := strconv.Itoa(dataResponse) + " queue result\r\n"
				if dataResponse == 250 {
					response = "250 2.0.0 postelyra-agent-ack " + agentID + " " + queueID + " accepted\r\n"
				}
				_, _ = connection.Write([]byte(response))
				return
			default:
				_, _ = connection.Write([]byte("500 unsupported\r\n"))
			}
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func TestAgentMailRetryDelayIsBounded(t *testing.T) {
	config := DefaultConfig().Mail
	if got := agentMailRetryDelay(config, 0); got < 30*time.Minute || got > 36*time.Minute {
		t.Fatalf("initial retry delay = %s, want 30m through 36m", got)
	}
	if got := agentMailRetryDelay(config, 4); got < 8*time.Hour || got > 24*time.Hour {
		t.Fatalf("exponential retry delay = %s, want at least 8h and at most 24h", got)
	}
	if got := agentMailRetryDelay(config, 100); got != 24*time.Hour {
		t.Fatalf("maximum retry delay = %s", got)
	}
}
