package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestAdminNotificationCenterPersistsAndProtectsActions(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(id,username,password,enabled) VALUES(7,'panel-user','hashed',1)`); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	ctx := context.Background()
	if err := s.ensureAdminPreferences(ctx, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE admin_preferences SET notifications=? WHERE admin_id=7`, `{"webui":{"backup_complete":true}}`); err != nil {
		t.Fatal(err)
	}
	if err := s.createAdminNotification(ctx, 7, "backup_complete", "success", "Backup verification passed", "A backup passed verification.", "/server/administration/backup"); err != nil {
		t.Fatalf("create notification: %v", err)
	}
	request := func(method, path string, fields url.Values) *httptest.ResponseRecorder {
		var body strings.Reader
		if fields != nil {
			body = *strings.NewReader(fields.Encode())
		}
		httpRequest := httptest.NewRequest(method, path, &body)
		httpRequest.Header.Set("X-Test-Identity", "admin")
		httpRequest.Header.Set("Accept", "text/html")
		if method == http.MethodPost {
			httpRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, httpRequest)
		return response
	}
	centerPath := "/server/administration/panel-user/notifications"
	page := request(http.MethodGet, centerPath, nil)
	if page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), "Recent notifications") || !strings.Contains(compactJSONBody(page.Body.Bytes()), "Backup verification passed") || !strings.Contains(compactJSONBody(page.Body.Bytes()), `aria-label="Notifications, 1 unread"`) {
		t.Fatalf("notification center page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	if response := request(http.MethodPost, centerPath, url.Values{"csrf_token": {"invalid"}, "operation": {"mark-all-read"}}); response.Code != http.StatusForbidden {
		t.Fatalf("mark all with invalid CSRF = %d", response.Code)
	}
	var id string
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM admin_notifications WHERE admin_id=7`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	readPath := centerPath + "/" + id + "/read"
	if response := request(http.MethodPost, readPath, url.Values{"csrf_token": {"csrf"}}); response.Code != http.StatusSeeOther {
		t.Fatalf("mark one read = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var read bool
	if err := testUsersStore(t, db).QueryRow(`SELECT is_read FROM admin_notifications WHERE id=? AND admin_id=7`, id).Scan(&read); err != nil || !read {
		t.Fatalf("notification read state = %t, error %v", read, err)
	}
	if response := request(http.MethodPost, centerPath, url.Values{"csrf_token": {"csrf"}, "operation": {"mark-all-read"}}); response.Code != http.StatusSeeOther {
		t.Fatalf("mark all read = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if err := s.createAdminNotification(ctx, 7, "backup_failed", "error", "Backup failed", "A backup needs attention.", "/server/administration/backup"); err != nil {
		t.Fatalf("create second notification: %v", err)
	}
	if response := request(http.MethodPost, centerPath, url.Values{"csrf_token": {"csrf"}, "operation": {"clear-all"}}); response.Code != http.StatusSeeOther {
		t.Fatalf("clear all = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var count int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM admin_notifications WHERE admin_id=7`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("notifications after clear = %d, error %v", count, err)
	}
	if err := s.createAdminNotification(ctx, 7, "backup_complete", "success", "Backup verification passed", "A backup passed verification.", "//example.test"); err == nil {
		t.Fatal("accepted an external notification link")
	}
}

func TestNotifyAdminsWebUIHonorsBackupSuccessPreference(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Notifications.Policy.BackupSuccess = config.Boolean(true)
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, admin := range []struct {
		id       int
		username string
	}{{7, "first-admin"}, {8, "second-admin"}} {
		if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(id,username,password,enabled) VALUES(?,?,?,1)`, admin.id, admin.username, "hashed"); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	ctx := context.Background()
	if err := s.ensureAdminPreferences(ctx, 7); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureAdminPreferences(ctx, 8); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE admin_preferences SET notifications=? WHERE admin_id=7`, `{"webui":{"backup_complete":true}}`); err != nil {
		t.Fatal(err)
	}
	if err := s.notifyAdminsWebUI(ctx, "backup_complete", "success", "Backup completed", "The daily backup completed.", "/server/administration/backup"); err != nil {
		t.Fatalf("notify admins: %v", err)
	}
	var first, second int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM admin_notifications WHERE admin_id=7`).Scan(&first); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM admin_notifications WHERE admin_id=8`).Scan(&second); err != nil {
		t.Fatal(err)
	}
	if first != 1 || second != 0 {
		t.Fatalf("stored completion notifications = first admin %d, second admin %d", first, second)
	}
}

func TestAdminNotificationCenterEnforcesRetentionAndLimit(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Notify.RetentionDays = 1
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	ctx := context.Background()
	if err := s.ensureAdminPreferences(ctx, 7); err != nil {
		t.Fatal(err)
	}
	preferences, err := s.loadNotificationPreferences(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	if preferences.WebUI["backup_complete"] {
		t.Fatal("backup completion notifications should be disabled by default")
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admin_notifications(id,admin_id,type,title,message,link,is_read,created_at) VALUES('old',7,'info','Old','Old item','',FALSE,?)`, time.Now().Add(-48*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < adminNotificationLimit+5; index++ {
		if err := s.createAdminNotification(ctx, 7, "backup_failed", "error", "Backup failed", "A backup needs attention.", ""); err != nil {
			t.Fatalf("create notification %d: %v", index, err)
		}
	}
	items, err := s.listAdminNotifications(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != adminNotificationLimit {
		t.Fatalf("retained notification count = %d, want %d", len(items), adminNotificationLimit)
	}
	var count int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM admin_notifications WHERE admin_id=7 AND id='old'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired notification count = %d, error %v", count, err)
	}
}
