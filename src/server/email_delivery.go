package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

type emailContent struct {
	Subject     string
	Body        string
	HTMLBody    string
	ReplyTo     string
	MessageID   string
	Attachments []emailAttachment
}

type emailAttachment struct {
	Name        string
	ContentType string
	Data        []byte
}

func emailEventEnabled(settings config.NotificationEmailConfig, event string, defaultEnabled bool) bool {
	if enabled, ok := settings.Events[event]; ok {
		return bool(enabled)
	}
	return defaultEnabled
}

func defaultEmailEventEnabled(event string) bool {
	defaults := map[string]bool{
		"startup": false, "shutdown": false, "backup_complete": false, "backup_failed": true,
		"ssl_expiring": true, "ssl_renewed": false, "ssl_renewal_failed": true,
		"login_alert": true, "security_alert": true, "scheduler_error": true,
		"2fa_enabled": true, "2fa_disabled": true, "database_error": true, "database_recovered": true, "disk_low": true,
		"maintenance_entered": true, "maintenance_recovered": true,
		"password_changed": true, "token_regenerated": true, "update_available": false,
		"update_installed": true, "update_failed": true, "update_staged": true,
	}
	return defaults[event]
}

func emailPreferenceEvents() []string {
	events := []string{
		"startup", "shutdown", "backup_complete", "backup_failed", "ssl_expiring", "ssl_renewed",
		"ssl_renewal_failed", "login_alert", "security_alert", "scheduler_error", "password_changed",
		"token_regenerated", "update_available", "update_installed", "update_failed", "update_staged", "maintenance_entered", "maintenance_recovered",
	}
	sort.Strings(events)
	return events
}

func probeSMTP(ctx context.Context, settings config.NotificationEmailConfig) error {
	if ctx == nil || settings.SMTP.Host == "" || settings.SMTP.Port < 1 || settings.SMTP.Port > 65535 {
		return fmt.Errorf("SMTP is not configured")
	}
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(settings.SMTP.Host, strconv.Itoa(settings.SMTP.Port)))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	mode := strings.ToLower(strings.TrimSpace(settings.SMTP.TLS))
	if mode == "" {
		mode = "auto"
	}
	implicitTLS := mode == "tls" || mode == "auto" && settings.SMTP.Port == 465
	secure := implicitTLS
	if implicitTLS {
		tlsConn := tls.Client(conn, smtpTLSConfig(settings.SMTP.Host))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("SMTP TLS handshake: %w", err)
		}
		conn = tlsConn
	}
	client, err := smtp.NewClient(conn, settings.SMTP.Host)
	if err != nil {
		return fmt.Errorf("SMTP greeting: %w", err)
	}
	defer func() { _ = client.Close() }()
	if err := client.Hello("localhost"); err != nil {
		return fmt.Errorf("SMTP EHLO: %w", err)
	}
	supportsSTARTTLS, _ := client.Extension("STARTTLS")
	if mode == "starttls" && !supportsSTARTTLS {
		return fmt.Errorf("SMTP server does not offer STARTTLS")
	}
	if !implicitTLS && mode != "none" && supportsSTARTTLS {
		if err := client.StartTLS(smtpTLSConfig(settings.SMTP.Host)); err != nil {
			return fmt.Errorf("SMTP STARTTLS: %w", err)
		}
		secure = true
	}
	if settings.SMTP.Username != "" && !secure {
		return fmt.Errorf("SMTP authentication requires an encrypted connection")
	}
	return nil
}

func sendTemplatedEmailWithOrigin(ctx context.Context, settings config.NotificationEmailConfig, templateName, recipient string, values map[string]string, fqdn, linkOrigin string, timeFormatters ...func(time.Time) string) error {
	if err := validateEmailRuntimeInputs(templateName, values); err != nil {
		return err
	}
	item, err := loadEmailTemplate(templateName)
	if err != nil {
		return err
	}
	runtimeValues := emailRuntimeValues(recipient, fqdn, linkOrigin)
	for key, value := range values {
		runtimeValues[key] = value
	}
	if missingEmailLinkOrigin(item, runtimeValues) {
		return fmt.Errorf("email delivery is disabled because an absolute link has no configured public URL origin")
	}
	if len(timeFormatters) != 0 && timeFormatters[0] != nil {
		for _, key := range []string{"time", "timestamp"} {
			value := runtimeValues[key]
			parsed, err := time.Parse(time.RFC3339Nano, value)
			if err == nil {
				runtimeValues[key] = timeFormatters[0](parsed)
			}
		}
	}
	preview, err := previewEmailTemplate(item, runtimeValues)
	if err != nil {
		return err
	}
	return deliverEmail(ctx, settings, recipient, emailContent{Subject: preview.Subject, Body: preview.Body}, fqdn)
}

func (s *Server) sendTemplatedEmail(ctx context.Context, settings config.NotificationEmailConfig, templateName, recipient string, values map[string]string, fqdn string) error {
	if !s.emailTransportAvailable() {
		return fmt.Errorf("email delivery is unavailable because SMTP transport is not ready")
	}
	settings = s.runtimeEmailSettings(settings)
	dateFormat, timeFormat, timezone := s.emailTimePreferences(ctx, recipient)
	serverTimezone := "America/New_York"
	if s.cfg != nil && strings.TrimSpace(s.cfg.Server.Timezone) != "" {
		serverTimezone = s.cfg.Server.Timezone
	}
	formatter := func(value time.Time) string {
		return i18n.FormatRequestTime(value, "en", dateFormat, timeFormat, timezone, serverTimezone, false)
	}
	linkOrigin := s.generatedLinkBaseURL()
	mailFQDN := strings.TrimSpace(fqdn)
	if origin, err := url.Parse(linkOrigin); err == nil && origin.Hostname() != "" {
		mailFQDN = origin.Hostname()
	}
	return sendTemplatedEmailWithOrigin(ctx, settings, templateName, recipient, values, mailFQDN, linkOrigin, formatter)
}

func (s *Server) sendTemplatedEmailForRequest(ctx context.Context, r *http.Request, settings config.NotificationEmailConfig, templateName, recipient string, values map[string]string) error {
	if !s.emailTransportAvailable() {
		return fmt.Errorf("email delivery is unavailable because SMTP transport is not ready")
	}
	settings = s.runtimeEmailSettings(settings)
	linkOrigin := s.BuildURL(r, "/")
	parsed, err := url.Parse(linkOrigin)
	if err != nil || parsed.Hostname() == "" || parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("email link origin is unavailable")
	}
	dateFormat, timeFormat, timezone := s.emailTimePreferences(ctx, recipient)
	serverTimezone := "America/New_York"
	if s.cfg != nil && strings.TrimSpace(s.cfg.Server.Timezone) != "" {
		serverTimezone = s.cfg.Server.Timezone
	}
	formatter := func(value time.Time) string {
		return i18n.FormatRequestTime(value, "en", dateFormat, timeFormat, timezone, serverTimezone, false)
	}
	linkOrigin = strings.TrimRight(linkOrigin, "/")
	return sendTemplatedEmailWithOrigin(ctx, settings, templateName, recipient, values, parsed.Hostname(), linkOrigin, formatter)
}

func (s *Server) emailTransportAvailable() bool {
	s.smtpMu.RLock()
	known, available := s.smtpStateKnown, s.smtpAvailable
	s.smtpMu.RUnlock()
	if known {
		return available
	}
	return s.cfg != nil && bool(s.cfg.Server.Notifications.Email.Enabled)
}

func (s *Server) setEmailTransportAvailable(available bool) {
	s.smtpMu.Lock()
	s.smtpAvailable = available
	s.smtpStateKnown = true
	s.smtpMu.Unlock()
	if s.cfg != nil {
		s.cfg.Server.Notifications.Email.Enabled = config.Boolean(available)
	}
}

func (s *Server) runtimeEmailSettings(settings config.NotificationEmailConfig) config.NotificationEmailConfig {
	s.smtpMu.RLock()
	host, port := s.smtpDetectedHost, s.smtpDetectedPort
	s.smtpMu.RUnlock()
	if settings.SMTP.Host == "" && host != "" {
		settings.SMTP.Host = host
		settings.SMTP.Port = port
	}
	return settings
}

func (s *Server) setDetectedSMTP(host string, port int) {
	s.smtpMu.Lock()
	s.smtpDetectedHost = host
	s.smtpDetectedPort = port
	s.smtpMu.Unlock()
}

func (s *Server) clearDetectedSMTP() {
	s.smtpMu.Lock()
	s.smtpDetectedHost = ""
	s.smtpDetectedPort = 0
	s.smtpMu.Unlock()
}

func (s *Server) emailTimePreferences(ctx context.Context, recipient string) (string, string, string) {
	dateFormat, timeFormat, timezone := "auto", "auto", ""
	if s.db == nil || !s.db.HasUsersStore() {
		return dateFormat, timeFormat, timezone
	}
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COALESCE(p.date_format,'auto'),COALESCE(p.time_format,'auto'),'' FROM admins a LEFT JOIN admin_preferences p ON p.admin_id=a.id WHERE lower(a.email)=lower(?) LIMIT 1`), recipient).Scan(&dateFormat, &timeFormat, &timezone); err == nil {
		return dateFormat, timeFormat, timezone
	}
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COALESCE(p.date_format,'auto'),COALESCE(p.time_format,'auto'),COALESCE(u.timezone,'') FROM users u LEFT JOIN user_preferences p ON p.user_id=u.id WHERE lower(u.email)=lower(?) LIMIT 1`), recipient).Scan(&dateFormat, &timeFormat, &timezone); err == nil {
		return dateFormat, timeFormat, timezone
	}
	return "auto", "auto", ""
}

func validateEmailRuntimeInputs(templateName string, values map[string]string) error {
	required := map[string]string{"password_reset": "reset_link", "email_verify": "verify_link", "user_activation": "activation_url"}[templateName]
	if required == "" {
		return nil
	}
	value := strings.TrimSpace(values[required])
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return fmt.Errorf("%s email requires a runtime absolute {%s} URL", templateName, required)
	}
	return nil
}

func emailRuntimeValues(recipient, fqdn string, linkOrigins ...string) map[string]string {
	now := time.Now().UTC()
	values := make(map[string]string, len(emailTemplateVariables))
	for key, value := range emailTemplateVariables {
		values[key] = value
	}
	values["fqdn"] = fqdn
	values["recipient_email"] = recipient
	values["timestamp"] = now.Format(time.RFC3339)
	values["time"] = now.Format(time.RFC3339)
	values["year"] = strconv.Itoa(now.Year())
	appName := "postelyra"
	adminPath := "administration"
	if cfg := config.Get(); cfg != nil {
		if strings.TrimSpace(cfg.Server.AppName) != "" {
			appName = cfg.Server.AppName
		}
		if strings.TrimSpace(cfg.Server.Branding.Title) != "" {
			appName = cfg.Server.Branding.Title
		}
		if cfg.Server.AdminPath != "" {
			adminPath = cfg.Server.AdminPath
		}
		if cfg.Server.Notifications.Email.From.Email != "" {
			values["admin_email"] = cfg.Server.Notifications.Email.From.Email
		}
	}
	baseURL := ""
	if len(linkOrigins) != 0 {
		baseURL = strings.TrimRight(linkOrigins[0], "/")
	}
	values["app_name"] = appName
	values["app_url"] = baseURL
	values["login_url"] = baseURL + "/server/auth/login"
	values["profile_url"] = baseURL + "/server/" + adminPath + "/profile"
	values["admin_url"] = baseURL + "/server/" + adminPath
	values["mfa_setup_url"] = baseURL + "/server/" + adminPath + "/security/auth"
	return values
}

func missingEmailLinkOrigin(item emailTemplate, values map[string]string) bool {
	content := item.Subject + "\n" + item.Body
	for _, key := range []string{"app_url", "login_url", "profile_url", "admin_url", "mfa_setup_url", "verify_link", "reset_link", "invite_link", "audit_url", "activation_url"} {
		if strings.Contains(content, "{"+key+"}") && strings.TrimSpace(values[key]) == "" {
			return true
		}
	}
	return false
}

func deliverEmail(ctx context.Context, settings config.NotificationEmailConfig, recipient string, content emailContent, fqdn string) error {
	if ctx == nil {
		return fmt.Errorf("email context is required")
	}
	if settings.SMTP.Host == "" || settings.SMTP.Port < 1 || settings.SMTP.Port > 65535 {
		return fmt.Errorf("SMTP is not configured")
	}
	message, address, err := buildEmailMessage(settings.From.Name, settings.From.Email, recipient, fqdn, content, time.Now())
	if err != nil {
		return err
	}
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(settings.SMTP.Host, strconv.Itoa(settings.SMTP.Port)))
	if err != nil {
		return fmt.Errorf("connect to SMTP server: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	mode := strings.ToLower(strings.TrimSpace(settings.SMTP.TLS))
	if mode == "" {
		mode = "auto"
	}
	implicitTLS := mode == "tls" || mode == "auto" && settings.SMTP.Port == 465
	secure := implicitTLS
	if implicitTLS {
		tlsConn := tls.Client(conn, smtpTLSConfig(settings.SMTP.Host))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("SMTP TLS handshake: %w", err)
		}
		conn = tlsConn
	}
	client, err := smtp.NewClient(conn, settings.SMTP.Host)
	if err != nil {
		return fmt.Errorf("SMTP greeting: %w", err)
	}
	defer func() { _ = client.Close() }()
	supportsSTARTTLS, _ := client.Extension("STARTTLS")
	if mode == "starttls" && !supportsSTARTTLS {
		return fmt.Errorf("SMTP server does not offer STARTTLS")
	}
	if !implicitTLS && mode != "none" && supportsSTARTTLS {
		if err := client.StartTLS(smtpTLSConfig(settings.SMTP.Host)); err != nil {
			return fmt.Errorf("SMTP STARTTLS: %w", err)
		}
		secure = true
	}
	if settings.SMTP.Username != "" {
		if !secure {
			return fmt.Errorf("SMTP authentication requires an encrypted connection")
		}
		if err := client.Auth(smtp.PlainAuth("", settings.SMTP.Username, settings.SMTP.Password, settings.SMTP.Host)); err != nil {
			return fmt.Errorf("SMTP authentication: %w", err)
		}
	}
	if err := client.Mail(address.Address); err != nil {
		return fmt.Errorf("SMTP sender: %w", err)
	}
	recipientAddress, err := mail.ParseAddressList(recipient)
	if err != nil || len(recipientAddress) != 1 {
		return fmt.Errorf("recipient address is invalid")
	}
	if err := client.Rcpt(recipientAddress[0].Address); err != nil {
		return fmt.Errorf("SMTP recipient: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP message: %w", err)
	}
	_, writeErr := writer.Write(message)
	closeErr := writer.Close()
	if writeErr != nil || closeErr != nil {
		return fmt.Errorf("SMTP message delivery: %w", errors.Join(writeErr, closeErr))
	}
	return nil
}

func buildEmailMessage(fromName, fromEmail, recipient, fqdn string, content emailContent, sentAt time.Time) ([]byte, *mail.Address, error) {
	for label, value := range map[string]string{"sender name": fromName, "sender address": fromEmail, "recipient": recipient, "subject": content.Subject, "FQDN": fqdn} {
		if strings.ContainsAny(value, "\r\n\x00") {
			return nil, nil, fmt.Errorf("%s contains a forbidden header character", label)
		}
	}
	from, err := mail.ParseAddress(fromEmail)
	if err != nil || from.Address != fromEmail {
		return nil, nil, fmt.Errorf("sender email address is invalid")
	}
	if fromName != "" {
		from = &mail.Address{Name: fromName, Address: from.Address}
	}
	recipients, err := mail.ParseAddressList(recipient)
	if err != nil || len(recipients) != 1 || recipients[0].Address == "" {
		return nil, nil, fmt.Errorf("recipient address is invalid")
	}
	if strings.TrimSpace(content.Subject) == "" {
		return nil, nil, fmt.Errorf("email subject cannot be empty")
	}
	if strings.TrimSpace(content.Body) == "" && strings.TrimSpace(content.HTMLBody) == "" {
		return nil, nil, fmt.Errorf("email body cannot be empty")
	}
	var replyTo string
	if content.ReplyTo != "" {
		if strings.ContainsAny(content.ReplyTo, "\r\n\x00") {
			return nil, nil, fmt.Errorf("reply-to contains a forbidden header character")
		}
		parsedReplyTo, err := mail.ParseAddress(content.ReplyTo)
		if err != nil || parsedReplyTo.Address != content.ReplyTo {
			return nil, nil, fmt.Errorf("reply-to address is invalid")
		}
		replyTo = parsedReplyTo.String()
	}
	if strings.TrimSpace(fqdn) == "" {
		fqdn = "localhost"
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, nil, fmt.Errorf("generate message ID: %w", err)
	}
	messageID := hex.EncodeToString(id[:])
	if content.MessageID != "" {
		if len(content.MessageID) > 128 || !validGeneratedMessageID(content.MessageID) {
			return nil, nil, fmt.Errorf("message ID is invalid")
		}
		messageID = content.MessageID
	}
	boundaryToken := "postelyra-" + hex.EncodeToString(id[:8])
	encodedSubject := mime.QEncoding.Encode("UTF-8", content.Subject)
	var message bytes.Buffer
	fmt.Fprintf(&message, "From: %s\r\nTo: %s\r\n", from.String(), recipients[0].String())
	if replyTo != "" {
		fmt.Fprintf(&message, "Reply-To: %s\r\n", replyTo)
	}
	fmt.Fprintf(&message, "Subject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nAuto-Submitted: auto-generated\r\n", encodedSubject, sentAt.Format(time.RFC1123Z), messageID, fqdn)
	if len(content.Attachments) == 0 {
		contentType := mime.FormatMediaType("multipart/alternative", map[string]string{"boundary": boundaryToken})
		fmt.Fprintf(&message, "Content-Type: %s\r\n\r\n", contentType)
		multipartWriter := multipart.NewWriter(&message)
		if err := multipartWriter.SetBoundary(boundaryToken); err != nil {
			return nil, nil, fmt.Errorf("set MIME boundary: %w", err)
		}
		if err := writeEmailAlternative(multipartWriter, content.Body, content.HTMLBody); err != nil {
			return nil, nil, err
		}
		if err := multipartWriter.Close(); err != nil {
			return nil, nil, err
		}
	} else {
		outerBoundary := boundaryToken
		alternativeBoundary := boundaryToken + "-alternative"
		contentType := mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": outerBoundary})
		fmt.Fprintf(&message, "Content-Type: %s\r\n\r\n", contentType)
		outer := multipart.NewWriter(&message)
		if err := outer.SetBoundary(outerBoundary); err != nil {
			return nil, nil, fmt.Errorf("set MIME boundary: %w", err)
		}
		alternativeHeader := make(textproto.MIMEHeader)
		alternativeHeader.Set("Content-Type", mime.FormatMediaType("multipart/alternative", map[string]string{"boundary": alternativeBoundary}))
		alternativePart, err := outer.CreatePart(alternativeHeader)
		if err != nil {
			return nil, nil, err
		}
		alternative := multipart.NewWriter(alternativePart)
		if err := alternative.SetBoundary(alternativeBoundary); err != nil {
			return nil, nil, fmt.Errorf("set alternative MIME boundary: %w", err)
		}
		if err := writeEmailAlternative(alternative, content.Body, content.HTMLBody); err != nil {
			return nil, nil, err
		}
		if err := alternative.Close(); err != nil {
			return nil, nil, err
		}
		for _, attachment := range content.Attachments {
			if attachment.Name == "" || strings.ContainsAny(attachment.Name, "\\/\r\n\x00") || attachment.ContentType == "" {
				return nil, nil, errors.New("email attachment metadata is invalid")
			}
			header := make(textproto.MIMEHeader)
			header.Set("Content-Type", mime.FormatMediaType(attachment.ContentType, map[string]string{"name": attachment.Name}))
			header.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": attachment.Name}))
			header.Set("Content-Transfer-Encoding", "base64")
			part, err := outer.CreatePart(header)
			if err != nil {
				return nil, nil, err
			}
			encoded := base64.StdEncoding.EncodeToString(attachment.Data)
			for start := 0; start < len(encoded); start += 76 {
				end := start + 76
				if end > len(encoded) {
					end = len(encoded)
				}
				if _, err := io.WriteString(part, encoded[start:end]+"\r\n"); err != nil {
					return nil, nil, err
				}
			}
		}
		if err := outer.Close(); err != nil {
			return nil, nil, err
		}
	}
	return message.Bytes(), from, nil
}

func validGeneratedMessageID(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func writeEmailAlternative(writer *multipart.Writer, body string, htmlBody ...string) error {
	if body == "" {
		body = "This message is available in HTML format."
	}
	plainHeader := make(textproto.MIMEHeader)
	plainHeader.Set("Content-Type", "text/plain; charset=UTF-8")
	plainHeader.Set("Content-Transfer-Encoding", "quoted-printable")
	plainPart, err := writer.CreatePart(plainHeader)
	if err != nil {
		return err
	}
	plainEncoder := quotedprintable.NewWriter(plainPart)
	if _, err := io.WriteString(plainEncoder, crlfLines(body)); err != nil {
		return err
	}
	if err := plainEncoder.Close(); err != nil {
		return err
	}
	htmlHeader := make(textproto.MIMEHeader)
	htmlHeader.Set("Content-Type", "text/html; charset=UTF-8")
	htmlHeader.Set("Content-Transfer-Encoding", "quoted-printable")
	htmlPart, err := writer.CreatePart(htmlHeader)
	if err != nil {
		return err
	}
	markup := "<!doctype html><html><body><pre>" + html.EscapeString(body) + "</pre></body></html>"
	if len(htmlBody) != 0 && htmlBody[0] != "" {
		markup = htmlBody[0]
	}
	htmlEncoder := quotedprintable.NewWriter(htmlPart)
	if _, err := io.WriteString(htmlEncoder, crlfLines(markup)); err != nil {
		return err
	}
	return htmlEncoder.Close()
}

func crlfLines(value string) string {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	return strings.ReplaceAll(value, "\n", "\r\n")
}

func smtpTLSConfig(host string) *tls.Config {
	settings := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return settings
	}
	address = address.Unmap()
	privateRelay := address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(address)
	if privateRelay {
		settings.InsecureSkipVerify = true
	}
	return settings
}
