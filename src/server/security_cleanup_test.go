package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/scheduler"
)

func TestSecurityCleanupDeletesOnlyClosedReportsPastRetention(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.cfg.Server.Security.Reports.RetentionDays = 365
	old := time.Now().UTC().AddDate(0, 0, -366)
	recent := time.Now().UTC().AddDate(0, 0, -364)
	for _, record := range []struct {
		id     string
		closed any
	}{{"sec_oldclosed000001", old}, {"sec_recentclosed01", recent}, {"sec_openreport0001", nil}} {
		_, err := testServerStore(t, db).Exec(`INSERT INTO security_reports (tracking_id,id_window,severity,component,status,body_enc,body_alg,token_hash,closed_at) VALUES (?,1,'low','api','received',X'01','aes-256-gcm','hash',?)`, record.id, record.closed)
		if err != nil {
			t.Fatalf("insert report %s: %v", record.id, err)
		}
	}
	if err := s.cleanupSecurityReports(context.Background()); err != nil {
		t.Fatalf("cleanupSecurityReports: %v", err)
	}
	var remaining int
	if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM security_reports`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 2 {
		t.Fatalf("remaining security reports = %d, want recent closed and open reports", remaining)
	}
	var oldCount int
	if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM security_reports WHERE tracking_id='sec_oldclosed000001'`).Scan(&oldCount); err != nil || oldCount != 0 {
		t.Fatalf("old closed report count = %d, err %v", oldCount, err)
	}
}

func TestSecurityCleanupExpiresLocalPremigrationSnapshots(t *testing.T) {
	root := t.TempDir()
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(root, "server.db")
	cfg.Paths.Backup = filepath.Join(root, "backups")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	snapshotDir := filepath.Join(cfg.Paths.Backup, "premigration")
	if err := os.MkdirAll(snapshotDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UTC().Add(-8 * 24 * time.Hour).Format("20060102T150405Z")
	expired := filepath.Join(snapshotDir, "users.db."+stamp+".db")
	unrelated := filepath.Join(snapshotDir, "unrelated.db")
	for _, path := range []string{expired, unrelated} {
		if err := os.WriteFile(path, []byte("snapshot"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithAuthenticator(cfg, db, recoveryTestAuth{})
	if err := s.cleanupSecurityReports(context.Background()); err != nil {
		t.Fatalf("cleanupSecurityReports: %v", err)
	}
	if _, err := os.Stat(expired); !os.IsNotExist(err) {
		t.Fatalf("expired snapshot stat error = %v, want not exist", err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatalf("unrelated file was changed: %v", err)
	}
}

func TestSetSchedulerRegistersDailySecurityCleanup(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	scheduled, err := scheduler.New(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(scheduled.Stop)
	s.SetScheduler(scheduled)
	task, err := scheduled.TaskStatus("security_cleanup")
	if err != nil {
		t.Fatalf("security cleanup task missing: %v", err)
	}
	if !task.Enabled || task.Schedule != "30 3 * * *" {
		t.Fatalf("security cleanup task = %#v", task)
	}
	retryTask, err := scheduled.TaskStatus("keyserver_retry")
	if err != nil {
		t.Fatalf("keyserver retry task missing: %v", err)
	}
	if !retryTask.Enabled || retryTask.Schedule != "*/15 * * * *" {
		t.Fatalf("keyserver retry task = %#v", retryTask)
	}
	ipTask, err := scheduled.TaskStatus("ip_block_cleanup")
	if err != nil {
		t.Fatalf("IP block cleanup task missing: %v", err)
	}
	if !ipTask.Enabled || ipTask.Schedule != "@every 1m" {
		t.Fatalf("IP block cleanup task = %#v", ipTask)
	}
	disabled := false
	if err := scheduled.UpdateTask("ip_block_cleanup", "@every 1m", &disabled); err == nil {
		t.Fatal("required IP block cleanup task was allowed to be disabled")
	}
}

func TestSecurityStatusNotificationContainsNoReportContent(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	key := []byte("0123456789abcdef0123456789abcdef")
	s.cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
	port, messages := startRegistrationSMTP(t)
	s.cfg.Server.FQDN = "mail.example.test"
	s.cfg.Server.Notifications.Email.Enabled = config.Boolean(true)
	s.cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	s.cfg.Server.Notifications.Email.SMTP.Port = port
	s.cfg.Server.Notifications.Email.SMTP.TLS = "none"
	s.cfg.Server.Notifications.Email.From.Name = "Postelyra"
	s.cfg.Server.Notifications.Email.From.Email = "no-reply@mail.example.test"
	contact, err := json.Marshal(map[string]string{"email": "researcher@example.test", "researcher_gpg": "secret-public-key"})
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := encryptSecurityValue(key, contact)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testServerStore(t, db).Exec(`INSERT INTO security_reports (tracking_id,id_window,severity,component,status,body_enc,body_alg,contact_enc,token_hash) VALUES ('sec_statusnotice0001',1,'high','api','received',X'01','aes-256-gcm',?,'hash')`, encrypted); err != nil {
		t.Fatal(err)
	}
	if err := s.notifySecurityReportStatus(context.Background(), "sec_statusnotice0001", "triaged"); err != nil {
		t.Fatalf("notifySecurityReportStatus: %v", err)
	}
	message := receiveSMTPMessage(t, messages)
	if !strings.Contains(message, "researcher@example.test") || !strings.Contains(message, "Triaged") || strings.Contains(message, "We confirmed the affected route.") || strings.Contains(message, "2027-01-01") || strings.Contains(message, "secret-public-key") || strings.Contains(message, "vulnerability report body") {
		t.Fatalf("security status notification is incomplete or leaked report data: %s", message)
	}
}

func TestExpiredIPBlockCleanupMarksReleaseWithoutDeletingHistory(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	store := testServerStore(t, db)
	now := time.Now().UTC().Unix()
	for _, item := range []struct {
		cidr     string
		typeName string
		expires  int64
	}{
		{"198.51.100.81/32", "temporary", now - 120},
		{"198.51.100.82/32", "extended", now - 120},
		{"198.51.100.83/32", "permanent", now - 120},
		{"198.51.100.84/32", "temporary", now + 120},
	} {
		if _, err := store.Exec(`INSERT INTO security_ip_blocks(cidr,ip,block_type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by) VALUES(?,?,?,?,?,?,?,?,?)`, item.cidr, strings.TrimSuffix(item.cidr, "/32"), item.typeName, "expiry test", now-300, item.expires, 0, false, "test"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.cleanupExpiredIPBlocks(context.Background()); err != nil {
		t.Fatalf("cleanupExpiredIPBlocks: %v", err)
	}
	for _, expected := range []struct {
		cidr     string
		released bool
	}{
		{"198.51.100.81/32", true},
		{"198.51.100.82/32", true},
		{"198.51.100.83/32", false},
		{"198.51.100.84/32", false},
	} {
		var releasedAt sql.NullInt64
		var releasedBy string
		if err := store.QueryRow(`SELECT released_at,released_by FROM security_ip_blocks WHERE cidr=?`, expected.cidr).Scan(&releasedAt, &releasedBy); err != nil {
			t.Fatalf("expired block history %s missing: %v", expected.cidr, err)
		}
		if releasedAt.Valid != expected.released || (expected.released && releasedBy != "expiry") {
			t.Fatalf("release state for %s = (%v, %q), want released=%v", expected.cidr, releasedAt.Valid, releasedBy, expected.released)
		}
	}
}
