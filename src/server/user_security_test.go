package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestUserSecurityOverviewAndMailboxLink(t *testing.T) {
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
	s := NewWithDependencies(cfg, db, panelTestAuth{}, panelTestStore{})
	request := func(path string) *httptest.ResponseRecorder {
		httpRequest := httptest.NewRequest(http.MethodGet, path, nil)
		httpRequest.Header.Set("X-Test-Identity", "user")
		httpRequest.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, httpRequest)
		return response
	}
	mailbox := request("/users")
	if mailbox.Code != http.StatusOK || !strings.Contains(compactJSONBody(mailbox.Body.Bytes()), `href="/users/security"`) {
		t.Fatalf("mailbox security entry point = %d %s", mailbox.Code, compactJSONBody(mailbox.Body.Bytes()))
	}
	security := request("/users/security")
	for _, value := range []string{"Account security", "Two-factor authentication", "Recovery keys", "Active sessions", `href="/users/security/2fa"`, `href="/users/security/recovery"`, `href="/users/security/sessions"`} {
		if security.Code != http.StatusOK || !strings.Contains(compactJSONBody(security.Body.Bytes()), value) {
			t.Fatalf("security overview missing %q: %d %s", value, security.Code, compactJSONBody(security.Body.Bytes()))
		}
	}
	localized := request("/users/security?lang=es")
	for _, value := range []string{"Seguridad de la cuenta", "Autenticación en dos pasos", "Sesiones activas"} {
		if localized.Code != http.StatusOK || !strings.Contains(compactJSONBody(localized.Body.Bytes()), value) {
			t.Fatalf("localized security overview missing %q: %d %s", value, localized.Code, compactJSONBody(localized.Body.Bytes()))
		}
	}
}
