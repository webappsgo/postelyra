package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func newAllowlistTestServer(t *testing.T, usersEnabled ...bool) (*Server, *database.DB) {
	t.Helper()
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previous) })
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(directory, "server.db")
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.Security.EncryptionKey = testServerEncryptionKey
	if len(usersEnabled) > 0 {
		cfg.Server.Users.Enabled = config.Boolean(usersEnabled[0])
	}
	cfg.Server.Security.Allowlist = []config.AllowlistConfigEntry{{CIDR: "203.0.113.7/32", Description: "configured monitor"}}
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	configureServerAuditMirrorForTest(t, db)
	return NewWithAuthenticator(cfg, db, panelTestAuth{}), db
}

func allowlistAPIRequest(s *Server, method, path, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Accept", "application/json")
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	return response
}

func TestAdminAllowlistAPIListsAddsChecksAndRemovesEntries(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	base := "/api/v1/server/administration/security/allowlist"
	response := allowlistAPIRequest(server, http.MethodGet, base, "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"cidr":"203.0.113.7/32"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"added_by":"config"`) {
		t.Fatalf("GET allowlist = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodPost, base, `{"cidr":"2001:db8::4","description":" deploy host "}`)
	if response.Code != http.StatusCreated || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"cidr":"2001:db8::4/128"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"description":"deploy host"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"added_by":"panel-user"`) {
		t.Fatalf("POST allowlist = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if !server.isAllowlisted(net.ParseIP("2001:db8::4")) {
		t.Fatal("administrator-added entry did not become active")
	}
	limiter := &rejectingRateAuth{}
	server.auth = limiter
	called := false
	handler := server.allowlistMiddleware(server.rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Context().Value(allowlistedContextKey) != true {
			t.Error("administrator-added request did not receive allowlist context")
		}
	})))
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.RemoteAddr = net.JoinHostPort("2001:db8::4", "443")
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if !called || limiter.calls != 0 {
		t.Fatalf("administrator-added IP did not bypass rate limit: route=%v checks=%d", called, limiter.calls)
	}
	server.auth = panelTestAuth{}
	var storedCIDR, storedDescription, storedBy string
	if err := testServerStore(t, db).QueryRow(`SELECT cidr,description,added_by FROM security_allowlist`).Scan(&storedCIDR, &storedDescription, &storedBy); err != nil {
		t.Fatal(err)
	}
	if storedCIDR != "2001:db8::4/128" || storedDescription != "deploy host" || storedBy != "panel-user" {
		t.Fatalf("stored allowlist metadata = %q %q %q", storedCIDR, storedDescription, storedBy)
	}
	response = allowlistAPIRequest(server, http.MethodGet, base+"/check/2001:db8::4", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"allowlisted":true`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"added_by":"panel-user"`) {
		t.Fatalf("GET allowlist check = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodGet, base+"/check/192.0.2.99", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"allowlisted":false`) {
		t.Fatalf("GET nonmatching allowlist check = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodPost, base, `{"cidr":"0.0.0.0/0"}`)
	if response.Code != http.StatusBadRequest || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"error":"VALIDATION_FAILED"`) {
		t.Fatalf("POST broad allowlist prefix = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodGet, base, "")
	var listing struct {
		Data []allowlistEntryView `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &listing); err != nil {
		t.Fatalf("decode allowlist listing: %v", err)
	}
	var adminID string
	for _, entry := range listing.Data {
		if entry.AddedBy == "panel-user" {
			adminID = entry.ID
		}
	}
	if adminID == "" {
		t.Fatalf("administrator-added entry missing from listing: %#v", listing.Data)
	}
	response = allowlistAPIRequest(server, http.MethodDelete, base+"/"+adminID, "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"removed":true`) || server.isAllowlisted(net.ParseIP("2001:db8::4")) {
		t.Fatalf("DELETE allowlist = %d %s, still allowlisted=%v", response.Code, compactJSONBody(response.Body.Bytes()), server.isAllowlisted(net.ParseIP("2001:db8::4")))
	}
	response = allowlistAPIRequest(server, http.MethodDelete, base+"/config-0", "")
	if response.Code != http.StatusOK || server.isAllowlisted(net.ParseIP("203.0.113.7")) {
		t.Fatalf("DELETE configured allowlist entry = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	securityPath := filepath.Join(filepath.Dir(config.GetConfigPath()), "server.d", "security.yml")
	if _, err := os.Stat(securityPath); err != nil {
		t.Fatalf("configured entry removal did not persist security.yml: %v", err)
	}
}

func TestAdminAllowlistPageRequiresSessionAndSupportsNoJavaScriptForms(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	path := "/server/administration/security/allowlist"
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "203.0.113.7/32") || !strings.Contains(compactJSONBody(response.Body.Bytes()), `name="csrf_token"`) {
		t.Fatalf("GET allowlist page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	form := "csrf_token=csrf&operation=add&cidr=198.51.100.24&description=CI+runner"
	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(form))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Allowlist entry added.") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "198.51.100.24/32") {
		t.Fatalf("POST allowlist page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	checkPath := path + "/check"
	if !strings.Contains(response.Body.String(), `action="`+checkPath+`"`) {
		t.Fatal("allowlist check form does not use the documented POST route")
	}
	request = httptest.NewRequest(http.MethodPost, checkPath, strings.NewReader("csrf_token=csrf&operation=add&ip=198.51.100.24"))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "198.51.100.24 matches 198.51.100.24/32 (CI runner).") {
		t.Fatalf("POST allowlist check page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var entryID int64
	if err := testServerStore(t, server.db).QueryRow(`SELECT id FROM security_allowlist WHERE cidr=?`, "198.51.100.24/32").Scan(&entryID); err != nil {
		t.Fatal(err)
	}
	deletePath := path + "/admin-" + strconv.FormatInt(entryID, 10) + "/delete"
	if !strings.Contains(response.Body.String(), deletePath) {
		t.Fatal("allowlist page is missing the per-entry removal action")
	}
	request = httptest.NewRequest(http.MethodPost, deletePath, strings.NewReader("csrf_token=csrf"))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != path+"?saved=removed" || server.isAllowlisted(net.ParseIP("198.51.100.24")) {
		t.Fatalf("POST allowlist removal = %d %s, still allowlisted=%v", response.Code, response.Header().Get("Location"), server.isAllowlisted(net.ParseIP("198.51.100.24")))
	}

	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Accept", "text/html")
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated GET allowlist page = %d %s", response.Code, response.Header().Get("Location"))
	}
}

func TestAdminAllowlistChangesRefreshAcrossSharedDatabaseInstances(t *testing.T) {
	first, db := newAllowlistTestServer(t)
	second := NewWithAuthenticator(first.cfg, db, panelTestAuth{})
	cidr := "198.51.100.88/32"
	if err := first.addAdminAllowlistEntry(context.Background(), nil, cidr, "shared operations", "panel-user"); err != nil {
		t.Fatal(err)
	}
	second.allowlistMu.Lock()
	second.allowlistLoadedAt = time.Time{}
	second.allowlistMu.Unlock()
	if !second.isAllowlisted(net.ParseIP("198.51.100.88")) {
		t.Fatal("second instance did not refresh an admin-added entry from the shared database")
	}
	if err := first.removeAllowlistEntry(context.Background(), nil, "admin-1", "panel-user"); err != nil {
		t.Fatal(err)
	}
	second.allowlistMu.Lock()
	second.allowlistLoadedAt = time.Time{}
	second.allowlistMu.Unlock()
	if second.isAllowlisted(net.ParseIP("198.51.100.88")) {
		t.Fatal("second instance continued trusting an admin entry removed from the shared database")
	}
}
