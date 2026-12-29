package server

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

const nativeMailDeliveryLease = 2 * time.Minute

func (s *Server) deliverNativeMailQueue(ctx context.Context) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return nil
	}
	for range 25 {
		claim, err := s.db.ClaimNextNativeMailRecipientDelivery(ctx, time.Now().UTC(), nativeMailDeliveryLease)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("claim native mail recipient delivery: %w", err)
		}
		if err := s.deliverNativeMailRecipient(ctx, claim); err != nil {
			occurredAt := time.Now().UTC()
			if nativeMailFailureOutcome(err) == "bounced" {
				if recordErr := s.db.RecordNativeMailRecipientAttempt(ctx, claim, "bounced", nativeMailSafeResponse(err.Error()), time.Time{}, occurredAt); recordErr != nil {
					return errors.Join(fmt.Errorf("record permanent native mail delivery failure: %w", err), recordErr)
				}
				continue
			}
			nextAttempt := occurredAt.Add(nativeMailRetryDelay(claim.Attempts))
			if recordErr := s.db.RecordNativeMailRecipientAttempt(ctx, claim, "deferred", nativeMailSafeResponse(err.Error()), nextAttempt, occurredAt); recordErr != nil {
				return errors.Join(fmt.Errorf("defer native mail recipient delivery: %w", err), recordErr)
			}
		}
	}
	return nil
}

func nativeMailFailureOutcome(err error) string {
	var response *textproto.Error
	if errors.As(err, &response) && response.Code >= 500 {
		return "bounced"
	}
	return "deferred"
}

func nativeMailFinalMXFailure(permanentFailure, temporaryFailure error) error {
	if temporaryFailure != nil {
		return temporaryFailure
	}
	return permanentFailure
}

func (s *Server) deliverNativeMailRecipient(ctx context.Context, claim database.NativeMailRecipientDelivery) error {
	if s.cfg == nil || s.cfg.Server.Security.EncryptionKeyVersion != claim.EncryptionKeyVersion {
		return errors.New("native mail encryption key version is unavailable")
	}
	message, err := config.DecryptSecret(s.cfg.Server.Security.EncryptionKey, claim.EncryptedMessage)
	if err != nil {
		return fmt.Errorf("decrypt native mail message: %w", err)
	}
	parts := strings.SplitN(claim.Recipient, "@", 2)
	if len(parts) != 2 {
		return errors.New("native mail recipient domain is invalid")
	}
	domain := strings.TrimSpace(strings.TrimPrefix(parts[1], "["))
	if end := strings.IndexByte(domain, ']'); end >= 0 {
		domain = domain[:end]
	}
	if host, _, splitErr := net.SplitHostPort(domain); splitErr == nil {
		domain = host
	}
	if domain == "" {
		return errors.New("native mail recipient domain is invalid")
	}
	var policy *mtaSTSPolicy
	if net.ParseIP(domain) == nil {
		policy, err = s.loadNativeMtaSTSPolicy(ctx, domain)
		if err != nil {
			return err
		}
	}
	port := 25
	addresses, err := net.DefaultResolver.LookupMX(ctx, domain)
	if err != nil {
		return fmt.Errorf("resolve recipient MX: %w", err)
	}
	if len(addresses) == 0 {
		addresses = []*net.MX{{Host: domain, Pref: 0}}
	}
	var permanentFailure error
	var temporaryFailure error
	for _, mx := range addresses {
		host := strings.TrimSuffix(mx.Host, ".")
		if host == "" || strings.ContainsAny(host, " \r\n\x00") {
			continue
		}
		if policy != nil && policy.Mode == "enforce" && !policy.allowsMX(host) {
			temporaryFailure = fmt.Errorf("MX host %q is not permitted by MTA-STS policy", host)
			continue
		}
		address := net.JoinHostPort(host, strconv.Itoa(port))
		dialer := &net.Dialer{Timeout: 15 * time.Second}
		conn, dialErr := dialer.DialContext(ctx, "tcp", address)
		if dialErr != nil {
			temporaryFailure = dialErr
			continue
		}
		deadline := time.Now().Add(45 * time.Second)
		if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
			deadline = contextDeadline
		}
		if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
			_ = conn.Close()
			temporaryFailure = deadlineErr
			continue
		}
		client, clientErr := smtp.NewClient(conn, host)
		if clientErr != nil {
			_ = conn.Close()
			temporaryFailure = clientErr
			continue
		}
		startTLS, _ := client.Extension("STARTTLS")
		if policy != nil && policy.Mode == "enforce" && !startTLS {
			_ = client.Close()
			temporaryFailure = errors.New("MTA-STS policy requires STARTTLS")
			continue
		}
		if startTLS {
			if tlsErr := client.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}); tlsErr != nil {
				_ = client.Close()
				temporaryFailure = tlsErr
				continue
			}
		}
		mailErr := client.Mail(claim.EnvelopeFrom)
		if mailErr == nil {
			mailErr = client.Rcpt(claim.Recipient)
			if mailErr == nil {
				var writer io.WriteCloser
				writer, mailErr = client.Data()
				if mailErr == nil {
					_, mailErr = writer.Write([]byte(message))
					mailErr = errors.Join(mailErr, writer.Close())
				}
			}
		}
		if mailErr == nil {
			recordErr := s.db.RecordNativeMailRecipientAttempt(ctx, claim, "delivered", "remote server accepted the recipient", time.Time{}, time.Now().UTC())
			_ = client.Quit()
			_ = client.Close()
			return recordErr
		}
		_ = client.Close()
		if nativeMailFailureOutcome(mailErr) == "bounced" {
			permanentFailure = mailErr
		} else {
			temporaryFailure = mailErr
		}
	}
	err = nativeMailFinalMXFailure(permanentFailure, temporaryFailure)
	if err == nil {
		err = errors.New("no valid MX host was available")
	}
	return fmt.Errorf("delivery to %s failed: %w", claim.Recipient, err)
}

func nativeMailRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if attempt > 10 {
		attempt = 10
	}
	delay := time.Minute * time.Duration(1<<min(attempt-1, 8))
	if delay > 6*time.Hour {
		return 6 * time.Hour
	}
	return delay
}

func nativeMailSafeResponse(value string) string {
	value = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, value)
	if len(value) > 500 {
		return value[:500]
	}
	return value
}
