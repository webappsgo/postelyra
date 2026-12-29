package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestOrganizationActivitySummaryDigestIsIdempotentAndSMTPGated(t *testing.T) {
	useEmailTemplateConfig(t)
	cfg := &config.Config{}
	cfg.Server.PublicOrigin = "http://mail.example.test"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "org-notification-digests.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(7,'owner','owner@example.test','hash',1,1)`,
		`INSERT INTO orgs(id,slug,name,owner_id) VALUES(3,'acme','Acme',7)`,
		`INSERT INTO org_members(org_id,user_id,role) VALUES(3,7,'owner')`,
		`INSERT INTO org_preferences(org_id,notify_activity_summary) VALUES(3,1)`,
		`INSERT INTO org_email_settings(org_id,email,email_verified) VALUES(3,'org-alerts@example.test',1)`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithDependencies(cfg, db, panelTestAuth{}, NewSQLPanelStore(db))
	if err := s.sendOrganizationActivitySummaries(context.Background()); err != nil {
		t.Fatalf("disabled SMTP activity summary task: %v", err)
	}
	s.dispatchOrganizationEmailNotification(context.Background(), 3, "org.member_added")
	port, messages := startRegistrationSMTP(t)
	cfg.Server.FQDN = "mail.example.test"
	cfg.Server.Notifications.Email.Enabled = true
	cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	cfg.Server.Notifications.Email.SMTP.Port = port
	cfg.Server.Notifications.Email.SMTP.TLS = "none"
	cfg.Server.Notifications.Email.From.Email = "no-reply@mail.example.test"
	s.dispatchOrganizationEmailNotification(context.Background(), 3, "org.member_added")
	activityMessage := receiveSMTPMessage(t, messages)
	if !strings.Contains(activityMessage, "A member joined the organization") || !strings.Contains(activityMessage, "org-alerts@example.test") || !strings.Contains(activityMessage, "http://mail.example.test/orgs/acme/security/audit") {
		t.Fatalf("organization activity notification = %q", activityMessage)
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE org_preferences SET use_owner_email=1 WHERE org_id=3`); err != nil {
		t.Fatal(err)
	}
	s.dispatchOrganizationEmailNotification(context.Background(), 3, "org.member_added")
	ownerMessage := receiveSMTPMessage(t, messages)
	if !strings.Contains(ownerMessage, "owner@example.test") || strings.Contains(ownerMessage, "org-alerts@example.test") {
		t.Fatalf("owner-email preference destination = %q", ownerMessage)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO org_audit_events(org_id,org_slug,event_type,actor_type,created_at) VALUES(3,'acme','org.member_added','user',?)`, time.Now().UTC().AddDate(0, 0, -8).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := s.sendOrganizationActivitySummaries(context.Background()); err != nil {
		t.Fatalf("send organization activity summary: %v", err)
	}
	summaryMessage := receiveSMTPMessage(t, messages)
	if !strings.Contains(summaryMessage, "Weekly activity summary") || !strings.Contains(summaryMessage, "owner@example.test") {
		t.Fatalf("organization activity summary = %q", summaryMessage)
	}
	if err := s.sendOrganizationActivitySummaries(context.Background()); err != nil {
		t.Fatalf("retry sent organization activity summary: %v", err)
	}
	select {
	case message := <-messages:
		t.Fatalf("duplicate activity summary was sent: %q", message)
	default:
	}
	if err := s.prepareOrganizationDigest(context.Background(), 3, 1000); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE org_notification_digests SET status='sent' WHERE org_id=3 AND period_start=1000`); err != nil {
		t.Fatal(err)
	}
	if err := s.prepareOrganizationDigest(context.Background(), 3, 1000); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := testUsersStore(t, db).QueryRow(`SELECT status FROM org_notification_digests WHERE org_id=3 AND period_start=1000`).Scan(&status); err != nil || status != "sent" {
		t.Fatalf("digest status after duplicate preparation = %q, %v", status, err)
	}
}
