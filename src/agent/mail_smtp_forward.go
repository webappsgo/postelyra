package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	netsmtp "net/smtp"
	"strconv"
	"strings"
	"time"
)

func forwardSpooledMailSMTP(ctx context.Context, timeout string, policy BackupMXConfig, secrets LocalSecrets, item SpooledMail) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := policy.ValidateStored(); err != nil {
		return errors.New("agent SMTP forwarding policy is invalid")
	}
	if item.AgentID == "" || item.ID == "" || len(item.EnvelopeTo) == 0 || len(item.EnvelopeTo) > 100 || len(item.Message) == 0 {
		return errors.New("spooled SMTP message is invalid")
	}
	connectTimeout := durationOr(timeout, 30*time.Second)
	dialer := net.Dialer{Timeout: connectTimeout}
	host := strings.Trim(policy.PrimaryHost, "[]")
	address := net.JoinHostPort(host, strconv.Itoa(policy.PrimaryPort))
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("connect to the active mail server: %w", err)
	}
	defer func() { _ = connection.Close() }()
	deadline := time.Now().Add(connectTimeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := connection.SetDeadline(deadline); err != nil {
		return fmt.Errorf("set SMTP forwarding deadline: %w", err)
	}
	client, err := netsmtp.NewClient(connection, host)
	if err != nil {
		return fmt.Errorf("start SMTP forwarding session: %w", err)
	}
	defer func() { _ = client.Close() }()

	startTLS, _ := client.Extension("STARTTLS")
	if policy.RelayMode == "smtp_auth" && !startTLS {
		return errors.New("authenticated Agent forwarding requires STARTTLS")
	}
	if startTLS {
		if err := client.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}); err != nil {
			return fmt.Errorf("secure SMTP forwarding with STARTTLS: %w", err)
		}
	}
	if policy.RelayMode == "smtp_auth" {
		if secrets.SMTPUsername == "" || secrets.SMTPPassword == "" {
			return errors.New("agent SMTP credentials are unavailable")
		}
		if err := client.Auth(netsmtp.PlainAuth("", secrets.SMTPUsername, secrets.SMTPPassword, host)); err != nil {
			return fmt.Errorf("authenticate Agent SMTP forwarding: %w", err)
		}
	}
	if err := client.Mail(item.EnvelopeFrom); err != nil {
		return fmt.Errorf("set Agent SMTP envelope sender: %w", err)
	}
	for _, recipient := range item.EnvelopeTo {
		if err := client.Rcpt(recipient); err != nil {
			return fmt.Errorf("set Agent SMTP envelope recipient: %w", err)
		}
	}
	command, err := client.Text.Cmd("DATA")
	if err != nil {
		return fmt.Errorf("begin Agent SMTP message transfer: %w", err)
	}
	client.Text.StartResponse(command)
	code, _, err := client.Text.ReadResponse(354)
	client.Text.EndResponse(command)
	if err != nil {
		return fmt.Errorf("begin Agent SMTP message transfer: %w", err)
	}
	if code != 354 {
		return fmt.Errorf("begin Agent SMTP message transfer: unexpected status %d", code)
	}
	writer := client.Text.DotWriter()
	if _, err := writer.Write(item.Message); err != nil {
		_ = writer.Close()
		return fmt.Errorf("write Agent SMTP message: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("server did not durably accept Agent SMTP message: %w", err)
	}
	code, response, err := client.Text.ReadResponse(250)
	if err != nil {
		return fmt.Errorf("server did not durably accept Agent SMTP message: %w", err)
	}
	if code != 250 {
		return fmt.Errorf("server did not durably accept Agent SMTP message: unexpected status %d", code)
	}
	fields := strings.Fields(response)
	if len(fields) != 5 || fields[0] != "2.0.0" || fields[1] != "postelyra-agent-ack" || fields[2] != item.AgentID || fields[3] != item.ID || (fields[4] != "accepted" && fields[4] != "dsn_queued" && fields[4] != "dsn_suppressed") {
		return errors.New("server returned an invalid durable Agent mail acknowledgement")
	}
	return nil
}
