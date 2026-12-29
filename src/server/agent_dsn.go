package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func (s *nativeSMTPSession) agentRecipientOrganization(address string) (int64, bool) {
	if s == nil || s.backend == nil || s.backend.server == nil || s.backend.server.db == nil {
		return 0, false
	}
	domain, valid := nativeSMTPRecipientDomain(address)
	if !valid {
		return 0, false
	}
	agentID := s.agentID
	if agentID == "" {
		agentID = s.trustedAgentID
	}
	if agentID == "" {
		return 0, false
	}
	if _, assigned := s.agentDomains[domain]; !assigned {
		return 0, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var organizationID int64
	err := s.backend.server.db.ReadUsersRow(ctx, `SELECT org_id FROM mail_domains WHERE lower(domain)=lower(?) AND enabled=1 AND verification_status='verified'`, []any{domain}, &organizationID)
	return organizationID, err == nil && organizationID > 0
}

func nativeSMTPIsDSNOrAutoSubmitted(message []byte) bool {
	parsed, err := mail.ReadMessage(bytes.NewReader(message))
	if err != nil {
		return true
	}
	if value := strings.TrimSpace(parsed.Header.Get("Auto-Submitted")); value != "" && !strings.EqualFold(value, "no") {
		return true
	}
	mediaType, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	return err == nil && strings.EqualFold(mediaType, "multipart/report") && strings.EqualFold(params["report-type"], "delivery-status")
}

func nativeSMTPBuildAgentDSN(recipient string, failures []string, original []byte, fqdn string, now time.Time) ([]byte, error) {
	parsedRecipient, err := mail.ParseAddress(recipient)
	if err != nil || parsedRecipient.Address != recipient || len(failures) == 0 || strings.ContainsAny(fqdn, "\r\n\x00") {
		return nil, errors.New("agent DSN input is invalid")
	}
	if fqdn == "" || strings.ContainsAny(fqdn, " \t[]") {
		fqdn = "localhost"
	}
	digest := sha256.Sum256(append(append([]byte(recipient), original...), []byte(strings.Join(failures, "\x00"))...))
	boundary := "postelyra-dsn-" + hex.EncodeToString(digest[:12])
	messageID := hex.EncodeToString(digest[:]) + "@" + fqdn
	var output bytes.Buffer
	fmt.Fprintf(&output, "From: Mail Delivery Subsystem <MAILER-DAEMON@%s>\r\nTo: %s\r\nDate: %s\r\nMessage-ID: <%s>\r\nAuto-Submitted: auto-replied\r\nMIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=\"%s\"\r\n\r\n", fqdn, recipient, now.UTC().Format(time.RFC1123Z), messageID, boundary)
	writer := multipart.NewWriter(&output)
	if err := writer.SetBoundary(boundary); err != nil {
		return nil, err
	}
	part, err := writer.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=UTF-8"}})
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(part, "Delivery to one or more recipients failed permanently.\r\n"); err != nil {
		return nil, err
	}
	part, err = writer.CreatePart(textproto.MIMEHeader{"Content-Type": {"message/delivery-status"}})
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(part, "Reporting-MTA: dns; %s\r\n\r\n", fqdn); err != nil {
		return nil, err
	}
	for _, failed := range failures {
		parsed, parseErr := mail.ParseAddress(failed)
		if parseErr != nil || parsed.Address != failed || strings.ContainsAny(failed, "\r\n\x00") {
			return nil, errors.New("agent DSN recipient is invalid")
		}
		if _, err := fmt.Fprintf(part, "Final-Recipient: rfc822; %s\r\nAction: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.1.1 recipient unavailable\r\n\r\n", failed); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func (s *Server) deliverAgentMailDSNJobs(ctx context.Context) error {
	if s.db == nil || !s.db.HasUsersStore() || s.cfg == nil {
		return nil
	}
	for range 25 {
		job, err := s.db.ClaimNextAgentMailDSNJob(ctx, time.Now().UTC(), nativeMailDeliveryLease)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("claim agent DSN job: %w", err)
		}
		deliveryErr := s.deliverAgentMailDSN(ctx, job)
		now := time.Now().UTC()
		next := now.Add(nativeMailRetryDelay(job.Attempts))
		permanent := deliveryErr != nil && nativeMailFailureOutcome(deliveryErr) == "bounced"
		if err := s.db.FinishAgentMailDSNJob(ctx, job, deliveryErr, permanent, next, now); err != nil {
			return fmt.Errorf("finish agent DSN job: %w", err)
		}
	}
	return nil
}

func (s *Server) deliverAgentMailDSN(ctx context.Context, job database.AgentMailDSNJob) error {
	if s.cfg.Server.Security.EncryptionKeyVersion != job.EncryptionKeyVersion {
		return errors.New("agent DSN encryption key version is unavailable")
	}
	message, err := config.DecryptSecret(s.cfg.Server.Security.EncryptionKey, job.EncryptedMessage)
	if err != nil {
		return fmt.Errorf("decrypt Agent DSN: %w", err)
	}
	parts := strings.SplitN(job.Recipient, "@", 2)
	if len(parts) != 2 {
		return errors.New("agent DSN recipient domain is invalid")
	}
	addresses, err := net.DefaultResolver.LookupMX(ctx, parts[1])
	if err != nil {
		return err
	}
	if len(addresses) == 0 {
		addresses = []*net.MX{{Host: parts[1]}}
	}
	var permanent error
	transient := false
	for _, mx := range addresses {
		host := strings.TrimSuffix(mx.Host, ".")
		if host == "" || strings.ContainsAny(host, " \r\n\x00") {
			continue
		}
		connection, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(25)))
		if err != nil {
			transient = true
			continue
		}
		deadline := time.Now().Add(45 * time.Second)
		if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
			deadline = contextDeadline
		}
		_ = connection.SetDeadline(deadline)
		client, err := smtp.NewClient(connection, host)
		if err != nil {
			_ = connection.Close()
			transient = true
			continue
		}
		if startTLS, _ := client.Extension("STARTTLS"); startTLS {
			if err := client.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}); err != nil {
				_ = client.Close()
				transient = true
				continue
			}
		}
		err = client.Mail("")
		if err == nil {
			err = client.Rcpt(job.Recipient)
		}
		if err == nil {
			var writer io.WriteCloser
			writer, err = client.Data()
			if err == nil {
				_, err = writer.Write([]byte(message))
				err = errors.Join(err, writer.Close())
			}
		}
		_ = client.Close()
		if err == nil {
			return nil
		}
		var response *textproto.Error
		if errors.As(err, &response) && response.Code >= 500 {
			permanent = err
		} else {
			transient = true
		}
	}
	if permanent != nil && !transient {
		return permanent
	}
	return errors.New("agent DSN delivery was deferred")
}
