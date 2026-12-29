package server

import (
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestPrepareUserLoginAlertDetectsNewDevices(t *testing.T) {
	cfg := &config.Config{}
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
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (id,username,password,enabled) VALUES (17,'mail-user','hash',1)`); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	userID, newDevice, err := s.prepareUserLoginAlert(t.Context(), "mail-user", "192.0.2.70", "test-browser")
	if err != nil || userID != 17 || !newDevice {
		t.Fatalf("new user device detection = (%d, %t, %v)", userID, newDevice, err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO user_sessions (id,user_id,ip_address,user_agent,created_at,expires_at,last_active) VALUES ('session-hash',17,'192.0.2.70','test-browser',1,9999999999,1)`); err != nil {
		t.Fatal(err)
	}
	userID, newDevice, err = s.prepareUserLoginAlert(t.Context(), "mail-user", "192.0.2.70", "test-browser")
	if err != nil || userID != 17 || newDevice {
		t.Fatalf("known user device detection = (%d, %t, %v)", userID, newDevice, err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (id,username,password,role,is_primary,enabled) VALUES (17,'shared-name','hash','admin',1,1)`); err != nil {
		t.Fatal(err)
	}
	userID, newDevice, err = s.prepareUserLoginAlert(t.Context(), "shared-name", "198.51.100.4", "test-browser")
	if err != nil || userID != 0 || newDevice {
		t.Fatalf("admin name collision classification = (%d, %t, %v)", userID, newDevice, err)
	}
}

func TestSafeUserLoginRedirectIsScopedToUserRoutes(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		wantPath string
	}{
		{name: "default", wantPath: "/users"},
		{name: "user page", value: "/users/security?tab=2fa", wantPath: "/users/security?tab=2fa"},
		{name: "admin page", value: "/server/administration", wantPath: "/users"},
		{name: "external URL", value: "https://example.test/users", wantPath: "/users"},
		{name: "network path", value: "//example.test/users", wantPath: "/users"},
		{name: "parent path", value: "/users/../server/administration", wantPath: "/users"},
		{name: "backslash", value: `/users\..\server`, wantPath: "/users"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest("GET", "/server/auth/login?redirect="+url.QueryEscape(test.value), nil)
			if got := safeUserLoginRedirect(request); got != test.wantPath {
				t.Fatalf("safeUserLoginRedirect() = %q, want %q", got, test.wantPath)
			}
		})
	}
}
