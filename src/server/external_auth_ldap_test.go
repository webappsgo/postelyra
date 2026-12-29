package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestLDAPLoginListsOnlyEnabledProviders(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Auth.LDAP.Enabled = config.Boolean(true)
	enabled := config.Boolean(true)
	disabled := config.Boolean(false)
	cfg.Server.Auth.LDAP.Providers = []config.LDAPProviderConfig{
		{Name: "directory", DisplayName: "Work directory", Enabled: &enabled},
		{Name: "retired", DisplayName: "Retired directory", Enabled: &disabled},
	}
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	for _, test := range []struct {
		path string
		want string
		omit string
	}{
		{path: "/server/auth/login", want: "/server/auth/ldap/directory", omit: "/server/auth/ldap/retired"},
		{path: "/server/auth/ldap", want: "Work directory", omit: "Retired directory"},
		{path: "/api/v1/server/auth/ldap", want: "Work directory", omit: "Retired directory"},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		request.Header.Set("Accept", "text/html")
		if strings.HasPrefix(test.path, "/api/") {
			request.Header.Set("Accept", "application/json")
		}
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), test.want) || strings.Contains(compactJSONBody(response.Body.Bytes()), test.omit) {
			t.Fatalf("GET %s = %d %s", test.path, response.Code, compactJSONBody(response.Body.Bytes()))
		}
		if strings.HasPrefix(test.path, "/api/") && (!strings.Contains(compactJSONBody(response.Body.Bytes()), `"id":"directory"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"display_name":"Work directory"`)) {
			t.Fatalf("LDAP provider API response = %s", compactJSONBody(response.Body.Bytes()))
		}
	}
}

func TestLDAPTransportRejectsPlaintextRemoteAndDisabledProductionVerification(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Mode = "production"
	s := &Server{cfg: cfg}
	if _, err := s.dialLDAPProvider(context.Background(), config.LDAPProviderConfig{Server: "ldap://directory.example.test:389", TLSMode: "none"}); err == nil {
		t.Fatal("plaintext remote LDAP was accepted")
	}
	verify := config.Boolean(false)
	if _, err := s.dialLDAPProvider(context.Background(), config.LDAPProviderConfig{Server: "ldap://directory.example.test:389", TLSMode: "starttls", TLSVerify: &verify}); err == nil {
		t.Fatal("disabled LDAP certificate verification was accepted in production")
	}
}
