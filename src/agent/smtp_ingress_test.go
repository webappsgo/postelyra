package agent

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/webappsgo/postelyra/src/mailrelay"
)

const agentSMTPTestMessage = "From: sender@example.test\r\nTo: recipient@example.test\r\nSubject: test\r\n\r\nmessage body\r\n"
const agentSMTPTestAgentID = "2d7c69c7-88f4-4475-8d58-58962f5fa0ef"

func TestAgentSMTPIngressDurablyQueuesBeforeAcceptingMessage(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "mx.example.test"
	server, state, address := startAgentSMTPTestServer(t, cfg, BackupMXConfig{
		Domains: []string{"example.test"}, Mail: AgentMailConfig{Mode: "satellite", TrustedSources: []string{"127.0.0.1"}},
		PrimaryHost: "mx.example.test", PrimaryPort: 25, MXPriority: 20, RelayMode: "trusted_ip",
	})
	_ = server
	connection, reader := openAgentSMTPTestConnection(t, address)
	defer func() { _ = connection.Close() }()
	writeAgentSMTPCommand(t, connection, reader, "EHLO client.example.test", 250)
	writeAgentSMTPCommand(t, connection, reader, "MAIL FROM:<sender@example.test>", 250)
	writeAgentSMTPCommand(t, connection, reader, "RCPT TO:<recipient@example.test>", 250)
	writeAgentSMTPCommand(t, connection, reader, "DATA", 354)
	if _, err := fmt.Fprintf(connection, "%s.\r\n", agentSMTPTestMessage); err != nil {
		t.Fatal(err)
	}
	writeAgentSMTPCommand(t, connection, reader, "", 250)

	items, err := state.PendingMail(10, time.Now().UTC())
	if err != nil || len(items) != 1 {
		t.Fatalf("durable spool entries after SMTP 250 = %d, %v", len(items), err)
	}
	item := items[0]
	if item.AgentID != agentSMTPTestAgentID || item.EnvelopeFrom != "sender@example.test" || len(item.EnvelopeTo) != 1 || item.EnvelopeTo[0] != "recipient@example.test" {
		t.Fatalf("spooled SMTP envelope = %+v", item)
	}
	message := string(item.Message)
	if !strings.HasPrefix(message, "Received: from client.example.test (client.example.test [127.0.0.1]) by mx.example.test with ESMTP id postelyra_"+agentSMTPTestAgentID+"_queue_") {
		t.Fatalf("message does not begin with the generated trace field: %q", message[:min(len(message), 180)])
	}
	if !strings.HasSuffix(message, agentSMTPTestMessage) {
		t.Fatal("Agent changed message bytes other than prepending its Received field")
	}
}

func TestAgentSMTPIngressRejectsWhenDurableSpoolIsFull(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "mx.example.test"
	cfg.Mail.SpoolMaxBytes = 1
	server, state, address := startAgentSMTPTestServer(t, cfg, BackupMXConfig{
		Domains: []string{"example.test"}, Mail: AgentMailConfig{Mode: "backup"},
		PrimaryHost: "mx.example.test", PrimaryPort: 25, MXPriority: 20, RelayMode: "trusted_ip",
	})
	_ = server
	connection, reader := openAgentSMTPTestConnection(t, address)
	defer func() { _ = connection.Close() }()
	writeAgentSMTPCommand(t, connection, reader, "EHLO client.example.test", 250)
	writeAgentSMTPCommand(t, connection, reader, "MAIL FROM:<sender@example.test>", 250)
	writeAgentSMTPCommand(t, connection, reader, "RCPT TO:<recipient@example.test>", 250)
	writeAgentSMTPCommand(t, connection, reader, "DATA", 354)
	if _, err := fmt.Fprintf(connection, "%s.\r\n", agentSMTPTestMessage); err != nil {
		t.Fatal(err)
	}
	code := readAgentSMTPReply(t, reader)
	if code != 452 {
		t.Fatalf("DATA response = %d, want temporary insufficient-storage response 452", code)
	}
	items, err := state.PendingMail(10, time.Now().UTC())
	if err != nil || len(items) != 0 {
		t.Fatalf("spool entries after rejected message = %d, %v", len(items), err)
	}
}

func TestAgentSMTPIngressRejectsUnassignedDomains(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "mx.example.test"
	server, _, address := startAgentSMTPTestServer(t, cfg, BackupMXConfig{
		Domains: []string{"example.test"}, Mail: AgentMailConfig{Mode: "backup"},
		PrimaryHost: "mx.example.test", PrimaryPort: 25, MXPriority: 20, RelayMode: "trusted_ip",
	})
	_ = server
	connection, reader := openAgentSMTPTestConnection(t, address)
	defer func() { _ = connection.Close() }()
	writeAgentSMTPCommand(t, connection, reader, "EHLO client.example.test", 250)
	writeAgentSMTPCommand(t, connection, reader, "MAIL FROM:<sender@example.test>", 250)
	writeAgentSMTPCommand(t, connection, reader, "RCPT TO:<victim@external.test>", 550)
}

func TestAgentSMTPIngressDoesNotAdvertiseAUTHOrUnavailableSTARTTLS(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "mx.example.test"
	server, _, address := startAgentSMTPTestServer(t, cfg, BackupMXConfig{
		Domains: []string{"example.test"}, Mail: AgentMailConfig{Mode: "backup"},
		PrimaryHost: "mx.example.test", PrimaryPort: 25, MXPriority: 20, RelayMode: "trusted_ip",
	})
	_ = server
	connection, reader := openAgentSMTPTestConnection(t, address)
	defer func() { _ = connection.Close() }()
	if _, err := fmt.Fprint(connection, "EHLO client.example.test\r\n"); err != nil {
		t.Fatal(err)
	}
	var response strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read SMTP capabilities: %v", err)
		}
		response.WriteString(line)
		if len(line) < 4 || line[3] != '-' {
			break
		}
	}
	responseText := response.String()
	if !strings.HasPrefix(responseText, "250") {
		t.Fatalf("EHLO response code = %q, want 250", responseText)
	}
	capabilities := strings.ToUpper(responseText)
	if strings.Contains(capabilities, "AUTH") {
		t.Fatalf("unauthenticated Agent MX listener advertised AUTH: %q", response.String())
	}
	if strings.Contains(capabilities, "STARTTLS") {
		t.Fatalf("Agent listener without a certificate advertised STARTTLS: %q", response.String())
	}
	writeAgentSMTPCommand(t, connection, reader, "VRFY postmaster@example.test", 252)
}

func TestAgentSMTPIngressAdvertisesAndEnforcesRFC1870Size(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "mx.example.test"
	server, _, address := startAgentSMTPTestServer(t, cfg, BackupMXConfig{
		Domains: []string{"example.test"}, Mail: AgentMailConfig{Mode: "backup"},
		PrimaryHost: "mx.example.test", PrimaryPort: 25, MXPriority: 20, RelayMode: "trusted_ip",
	})
	_ = server
	connection, reader := openAgentSMTPTestConnection(t, address)
	defer func() { _ = connection.Close() }()
	if _, err := fmt.Fprint(connection, "EHLO client.example.test\r\n"); err != nil {
		t.Fatal(err)
	}
	var response strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read SMTP capabilities: %v", err)
		}
		response.WriteString(line)
		if len(line) < 4 || line[3] != '-' {
			break
		}
	}
	if !strings.Contains(strings.ToUpper(response.String()), fmt.Sprintf("SIZE %d", mailrelay.MaxMessageBytes-maxAgentReceivedHeaderBytes)) {
		t.Fatalf("EHLO did not advertise the maximum message size after trace-header capacity: %q", response.String())
	}
	writeAgentSMTPCommand(t, connection, reader, fmt.Sprintf("MAIL FROM:<sender@example.test> SIZE=%d", mailrelay.MaxMessageBytes-maxAgentReceivedHeaderBytes+1), 552)
	writeAgentSMTPCommand(t, connection, reader, fmt.Sprintf("MAIL FROM:<sender@example.test> SIZE=%d", mailrelay.MaxMessageBytes-maxAgentReceivedHeaderBytes), 250)
	writeAgentSMTPCommand(t, connection, reader, "RSET", 250)
}

func TestAgentSMTPSourcePolicyMatchesSatelliteAndBackupModes(t *testing.T) {
	for _, test := range []struct {
		name   string
		policy BackupMXConfig
		remote string
		want   bool
	}{
		{name: "RFC1918 IPv4", policy: BackupMXConfig{Mail: AgentMailConfig{Mode: "satellite"}}, remote: "192.168.10.4:25", want: true},
		{name: "IPv6 ULA", policy: BackupMXConfig{Mail: AgentMailConfig{Mode: "satellite"}}, remote: "[fd12:3456::4]:25", want: true},
		{name: "public IPv4 denied", policy: BackupMXConfig{Mail: AgentMailConfig{Mode: "satellite"}}, remote: "198.51.100.4:25", want: false},
		{name: "explicit source allowed", policy: BackupMXConfig{Mail: AgentMailConfig{Mode: "satellite", TrustedSources: []string{"198.51.100.0/24"}}}, remote: "198.51.100.4:25", want: true},
		{name: "backup accepts public source", policy: BackupMXConfig{Mail: AgentMailConfig{Mode: "backup"}}, remote: "198.51.100.4:25", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := agentSMTPSourceAllowed(test.policy, testSMTPAddr(test.remote)); got != test.want {
				t.Fatalf("source policy = %t, want %t", got, test.want)
			}
		})
	}
}

func TestAgentSMTPRecipientPolicyAllowsPostmasterAndAssignedDomainOnly(t *testing.T) {
	domains := []string{"example.test"}
	for _, test := range []struct {
		address string
		want    bool
	}{
		{address: "user@example.test", want: true},
		{address: "Postmaster@example.test", want: true},
		{address: "Postmaster", want: true},
		{address: "user@external.test", want: false},
		{address: "user@example.test\r\nRCPT TO:<victim@external.test>", want: false},
	} {
		if got := agentSMTPRecipientAssigned(domains, test.address); got != test.want {
			t.Errorf("recipient %q allowed = %t, want %t", test.address, got, test.want)
		}
	}
}

func TestAgentSMTPIngressAcceptsRFC5321PostmasterForms(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "mx.example.test"
	server, _, address := startAgentSMTPTestServer(t, cfg, BackupMXConfig{
		Domains: []string{"example.test"}, Mail: AgentMailConfig{Mode: "backup"},
		PrimaryHost: "mx.example.test", PrimaryPort: 25, MXPriority: 20, RelayMode: "trusted_ip",
	})
	_ = server
	for _, recipient := range []string{"Postmaster", "Postmaster@example.test"} {
		t.Run(recipient, func(t *testing.T) {
			connection, reader := openAgentSMTPTestConnection(t, address)
			defer func() { _ = connection.Close() }()
			writeAgentSMTPCommand(t, connection, reader, "EHLO client.example.test", 250)
			writeAgentSMTPCommand(t, connection, reader, "MAIL FROM:<sender@example.test>", 250)
			writeAgentSMTPCommand(t, connection, reader, "RCPT TO:<"+recipient+">", 250)
		})
	}
}

func startAgentSMTPTestServer(t *testing.T, cfg Config, policy BackupMXConfig) (*smtp.Server, *State, string) {
	t.Helper()
	state, err := OpenState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Set(map[string]string{"agent_id": agentSMTPTestAgentID}); err != nil {
		t.Fatal(err)
	}
	if err := state.SaveBackupConfig(policy); err != nil {
		t.Fatal(err)
	}
	server, err := newAgentSMTPServer(cfg, state, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Errorf("close SMTP server: %v", err)
		}
		select {
		case err := <-serveDone:
			if err != nil {
				t.Errorf("serve SMTP test listener: %v", err)
			}
		case <-time.After(time.Second):
			t.Error("SMTP server did not stop")
		}
		if err := state.Close(); err != nil {
			t.Errorf("close Agent state: %v", err)
		}
	})
	return server, state, listener.Addr().String()
}

func openAgentSMTPTestConnection(t *testing.T, address string) (net.Conn, *bufio.Reader) {
	t.Helper()
	connection, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(connection)
	if code := readAgentSMTPReply(t, reader); code != 220 {
		t.Fatalf("SMTP greeting = %d, want 220", code)
	}
	return connection, reader
}

func writeAgentSMTPCommand(t *testing.T, connection net.Conn, reader *bufio.Reader, command string, want int) {
	t.Helper()
	if command != "" {
		if _, err := fmt.Fprintf(connection, "%s\r\n", command); err != nil {
			t.Fatal(err)
		}
	}
	if code := readAgentSMTPReply(t, reader); code != want {
		t.Fatalf("SMTP response to %q = %d, want %d", command, code, want)
	}
}

func readAgentSMTPReply(t *testing.T, reader *bufio.Reader) int {
	t.Helper()
	code := 0
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read SMTP response: %v", err)
		}
		if len(line) < 4 {
			t.Fatalf("SMTP response line is malformed: %q", line)
		}
		if code == 0 {
			if _, err := fmt.Sscanf(line[:3], "%d", &code); err != nil {
				t.Fatalf("SMTP response code is malformed: %q", line)
			}
		}
		if line[3] != '-' {
			return code
		}
	}
}

type testSMTPAddr string

func (a testSMTPAddr) Network() string { return "tcp" }
func (a testSMTPAddr) String() string  { return string(a) }
