package agent

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

type agentSMTPForwardCapture struct {
	commands []string
	message  string
}

func TestForwardSpooledMailSMTPWaitsForDurableServerAcceptance(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	commands := make(chan agentSMTPForwardCapture, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		reader := bufio.NewReader(connection)
		_, _ = connection.Write([]byte("220 mx.example.test ESMTP\r\n"))
		seen := make([]string, 0, 8)
		var message strings.Builder
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				break
			}
			command := strings.TrimRight(line, "\r\n")
			seen = append(seen, command)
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
					message.WriteString(dataLine)
				}
				_, _ = connection.Write([]byte("250 2.0.0 postelyra-agent-ack agent-one queue_012345678901234567890123 accepted\r\n"))
				commands <- agentSMTPForwardCapture{commands: seen, message: message.String()}
				return
			case command == "QUIT":
				_, _ = connection.Write([]byte("221 bye\r\n"))
				return
			default:
				_, _ = connection.Write([]byte("500 unsupported\r\n"))
			}
		}
	}()

	policy := BackupMXConfig{Domains: []string{"example.test"}, PrimaryHost: "127.0.0.1", PrimaryPort: listener.Addr().(*net.TCPAddr).Port, MXPriority: 10, RelayMode: "trusted_ip"}
	item := SpooledMail{ID: "queue_012345678901234567890123", AgentID: "agent-one", EnvelopeFrom: "sender@example.net", EnvelopeTo: []string{"user@example.test"}, Message: []byte("Received: by agent; Tue, 16 Dec 2026 12:00:00 +0000\r\nFrom: sender@example.net\r\n\r\nbody\r\n")}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := forwardSpooledMailSMTP(ctx, "1s", policy, LocalSecrets{}, item); err != nil {
		t.Fatalf("forward message through SMTP: %v", err)
	}
	select {
	case capture := <-commands:
		if len(capture.commands) < 4 || !strings.HasPrefix(capture.commands[1], "MAIL FROM:") || !strings.HasPrefix(capture.commands[2], "RCPT TO:") || capture.commands[3] != "DATA" {
			t.Fatalf("SMTP command order = %#v", capture.commands)
		}
		if !strings.Contains(capture.message, "Received: by agent") || !strings.Contains(capture.message, "\r\n\r\nbody\r\n") {
			t.Fatalf("SMTP message content was not preserved: %q", capture.message)
		}
	case <-time.After(time.Second):
		t.Fatal("SMTP server did not finish the message handoff")
	}
}

func TestForwardSpooledMailSMTPRequiresTLSForAgentCredentials(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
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
			if strings.HasPrefix(line, "EHLO ") {
				_, _ = connection.Write([]byte("250-mx.example.test\r\n250 8BITMIME\r\n"))
				return
			}
		}
	}()

	policy := BackupMXConfig{Domains: []string{"example.test"}, PrimaryHost: "127.0.0.1", PrimaryPort: listener.Addr().(*net.TCPAddr).Port, MXPriority: 10, RelayMode: "smtp_auth", SMTPUsername: "agent-user", SMTPPassword: "encrypted"}
	item := SpooledMail{ID: "queue_012345678901234567890123", AgentID: "agent-one", EnvelopeFrom: "sender@example.net", EnvelopeTo: []string{"user@example.test"}, Message: []byte("From: sender@example.net\r\n\r\nbody\r\n")}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err = forwardSpooledMailSMTP(ctx, "1s", policy, LocalSecrets{SMTPUsername: "agent-user", SMTPPassword: "password"}, item)
	if err == nil || !strings.Contains(err.Error(), "requires STARTTLS") {
		t.Fatalf("forward without STARTTLS error = %v", err)
	}
}
