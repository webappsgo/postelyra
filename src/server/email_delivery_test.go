package server

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestSendTemplatedEmailRequiresSMTPReadinessButNotReferenceFQDN(t *testing.T) {
	setEmailTestConfigPath(t)
	s := &Server{cfg: &config.Config{}}
	settings := s.cfg.Server.Notifications.Email
	if err := s.sendTemplatedEmail(context.Background(), settings, "test", "user@example.net", nil, "mail.example.net"); err == nil || !strings.Contains(err.Error(), "SMTP transport is not ready") {
		t.Fatalf("send with unready SMTP error = %v", err)
	}
	s.cfg.Server.Notifications.Email.Enabled = true
	if err := s.sendTemplatedEmail(context.Background(), s.cfg.Server.Notifications.Email, "test", "user@example.net", nil, ""); err == nil || !strings.Contains(err.Error(), "SMTP is not configured") {
		t.Fatalf("send without configured SMTP error = %v", err)
	}
}

func TestEmailTemplatesRequireOriginOnlyWhenTheyContainAbsoluteLinks(t *testing.T) {
	setEmailTestConfigPath(t)
	linkTemplate, err := loadEmailTemplate("welcome")
	if err != nil {
		t.Fatal(err)
	}
	if !missingEmailLinkOrigin(linkTemplate, map[string]string{"app_url": "", "login_url": ""}) {
		t.Fatal("welcome template accepted missing absolute-link origins")
	}
	plainTemplate, err := loadEmailTemplate("ssl_renewed")
	if err != nil {
		t.Fatal(err)
	}
	if missingEmailLinkOrigin(plainTemplate, map[string]string{"fqdn": "mail.example.net"}) {
		t.Fatal("certificate status email required an unused public URL origin")
	}
}

func setEmailTestConfigPath(t *testing.T) {
	t.Helper()
	previous := config.GetConfigPath()
	config.SetConfigPath(filepath.Join(t.TempDir(), "server.yml"))
	t.Cleanup(func() { config.SetConfigPath(previous) })
}

func TestResetAndVerificationEmailsRequireRuntimeAbsoluteLinks(t *testing.T) {
	for _, item := range []struct {
		name   string
		values map[string]string
	}{
		{name: "password_reset"},
		{name: "password_reset", values: map[string]string{"reset_link": "/server/auth/password/reset?token=secret"}},
		{name: "email_verify"},
		{name: "email_verify", values: map[string]string{"verify_link": "javascript:alert(1)"}},
	} {
		if err := validateEmailRuntimeInputs(item.name, item.values); err == nil {
			t.Errorf("runtime validation accepted unsafe %s values %#v", item.name, item.values)
		}
	}
	if err := validateEmailRuntimeInputs("password_reset", map[string]string{"reset_link": "https://mail.example.net/server/auth/password/reset?token=one-time"}); err != nil {
		t.Fatalf("valid password reset URL rejected: %v", err)
	}
}

func TestEmailEventEnabledRespectsOverrideAndDefault(t *testing.T) {
	settings := config.NotificationEmailConfig{}
	if !emailEventEnabled(settings, "scheduler_error", true) || emailEventEnabled(settings, "startup", false) {
		t.Fatal("email event defaults were not respected")
	}
	settings.Events = map[string]config.Boolean{"scheduler_error": false, "startup": true}
	if emailEventEnabled(settings, "scheduler_error", true) || !emailEventEnabled(settings, "startup", false) {
		t.Fatal("email event overrides were not respected")
	}
	if !defaultEmailEventEnabled("scheduler_error") || defaultEmailEventEnabled("startup") || defaultEmailEventEnabled("unknown") {
		t.Fatal("built-in email event defaults were not respected")
	}
}

func TestEmailTimeFormattingUsesRecipientPreferences(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Timezone = "UTC"
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(id,username,password,email) VALUES(1,'admin','hash','admin@example.test')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admin_preferences(admin_id,date_format,time_format) VALUES(1,'DD/MM/YYYY','12h')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(id,username,email,password,timezone) VALUES(1,'user','user@example.test','hash','Asia/Tokyo')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO user_preferences(user_id,date_format,time_format) VALUES(1,'YYYY-MM-DD','24h')`); err != nil {
		t.Fatal(err)
	}
	server := NewWithAuthenticator(cfg, db, nil)
	value := time.Date(2026, time.January, 2, 15, 4, 0, 0, time.UTC)
	for _, test := range []struct {
		recipient string
		date      string
		clock     string
		zone      string
	}{
		{recipient: "admin@example.test", date: "DD/MM/YYYY", clock: "12h", zone: ""},
		{recipient: "user@example.test", date: "YYYY-MM-DD", clock: "24h", zone: "Asia/Tokyo"},
	} {
		dateFormat, timeFormat, timezone := server.emailTimePreferences(context.Background(), test.recipient)
		if dateFormat != test.date || timeFormat != test.clock || timezone != test.zone {
			t.Errorf("emailTimePreferences(%q) = (%q, %q, %q)", test.recipient, dateFormat, timeFormat, timezone)
		}
		want := i18n.FormatRequestTime(value, "en", test.date, test.clock, test.zone, "UTC", false)
		got := i18n.FormatRequestTime(value, "en", dateFormat, timeFormat, timezone, "UTC", false)
		if got != want {
			t.Errorf("formatted email time = %q, want %q", got, want)
		}
	}
}

func TestEmailPreferenceEventsMatchAIMDDefaults(t *testing.T) {
	expected := map[string]bool{
		"startup": false, "shutdown": false, "backup_complete": false, "backup_failed": true,
		"ssl_expiring": true, "ssl_renewed": false, "ssl_renewal_failed": true,
		"login_alert": true, "security_alert": true, "scheduler_error": true,
		"password_changed": true, "token_regenerated": true, "update_available": false,
		"update_installed": true, "update_failed": true, "update_staged": true,
		"maintenance_entered": true, "maintenance_recovered": true,
	}
	events := emailPreferenceEvents()
	if len(events) != len(expected) {
		t.Fatalf("email preference event count = %d, want %d", len(events), len(expected))
	}
	for _, event := range events {
		want, ok := expected[event]
		if !ok || defaultEmailEventEnabled(event) != want {
			t.Errorf("default email preference for %q = %t, want %t", event, defaultEmailEventEnabled(event), want)
		}
		delete(expected, event)
	}
	if len(expected) != 0 {
		t.Fatalf("email preference events missing from UI: %v", expected)
	}
}

func TestBuildEmailMessageIncludesRFCHeadersAndAlternativeBodies(t *testing.T) {
	message, _, err := buildEmailMessage("Mail Admin ✓", "no-reply@example.net", "user@example.net", "mail.example.net", emailContent{Subject: "Welcome ✓", Body: "Hello user.\nYour account is ready."}, time.Date(2026, 11, 27, 12, 30, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	raw := string(message)
	for _, header := range []string{"From:", "To:", "Subject: =?UTF-8?", "Date: Fri, 27 Nov 2026 12:30:00 +0000", "Message-ID: <", "MIME-Version: 1.0", "Auto-Submitted: auto-generated", "multipart/alternative", "charset=UTF-8"} {
		if !strings.Contains(raw, header) {
			t.Errorf("message missing %q: %s", header, raw)
		}
	}
	if strings.Contains(strings.ToLower(raw), "bcc:") {
		t.Fatal("message unexpectedly contains Bcc")
	}
	parsed, err := mail.ReadMessage(bufio.NewReader(bytes.NewReader(message)))
	if err != nil {
		t.Fatal(err)
	}
	_, parameters, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	reader := multipart.NewReader(parsed.Body, parameters["boundary"])
	plain, err := reader.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	decodedPlain, err := io.ReadAll(quotedprintable.NewReader(plain))
	if err != nil || !strings.Contains(string(decodedPlain), "Your account is ready") {
		t.Fatalf("plain body = %q, error %v", decodedPlain, err)
	}
	if _, err := reader.NextPart(); err != nil {
		t.Fatal(err)
	}
}

func TestBuildEmailMessageIncludesEncryptedReportAttachment(t *testing.T) {
	message, _, err := buildEmailMessage("Mail Admin", "no-reply@example.net", "admin@example.net", "mail.example.net", emailContent{
		Subject:     "Encrypted security report",
		Body:        "The encrypted report is attached.",
		Attachments: []emailAttachment{{Name: "security-report.enc", ContentType: "application/octet-stream", Data: []byte{0x00, 0x01, 0xfe, 0xff}}},
	}, time.Date(2026, 11, 27, 12, 30, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	raw := string(message)
	for _, expected := range []string{"multipart/mixed", "multipart/alternative", "filename=security-report.enc", "AAH+/w=="} {
		if !strings.Contains(raw, expected) {
			t.Errorf("email with attachment is missing %q", expected)
		}
	}
}

func TestBuildEmailMessageRejectsHeaderInjectionAndEmptyBody(t *testing.T) {
	for _, test := range []struct{ name, fromName, recipient, subject, body string }{
		{name: "sender name", fromName: "admin\r\nBcc: victim@example.net", recipient: "user@example.net", subject: "Hello", body: "Body"},
		{name: "recipient", fromName: "Admin", recipient: "user@example.net\r\nBcc: victim@example.net", subject: "Hello", body: "Body"},
		{name: "subject", fromName: "Admin", recipient: "user@example.net", subject: "Hello\r\nBcc: victim@example.net", body: "Body"},
		{name: "empty body", fromName: "Admin", recipient: "user@example.net", subject: "Hello", body: " \n "},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := buildEmailMessage(test.fromName, "no-reply@example.net", test.recipient, "example.net", emailContent{Subject: test.subject, Body: test.body}, time.Now()); err == nil {
				t.Fatal("message builder accepted invalid input")
			}
		})
	}
}

func TestEmailAddressRoundTripsThroughRFC2047(t *testing.T) {
	message, _, err := buildEmailMessage("Mäil Admin", "no-reply@example.net", "user@example.net", "example.net", emailContent{Subject: "Prüfung", Body: "Text"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fromLine := strings.SplitN(string(message), "\r\n", 2)[0]
	from, err := mail.ParseAddress(strings.TrimPrefix(fromLine, "From: "))
	if err != nil || from.Name != "Mäil Admin" {
		t.Fatalf("parsed From = %#v, error %v", from, err)
	}
	if !strings.Contains(string(message), mime.QEncoding.Encode("UTF-8", "Prüfung")) {
		t.Fatal("subject is not encoded as RFC 2047")
	}
}
