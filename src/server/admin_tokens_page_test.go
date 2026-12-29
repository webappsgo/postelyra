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

func TestAdminTokensPageRotatesAndRevokesOwnToken(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.AdminPath = "administration"
	cfg.Server.Security.EncryptionKey = testServerEncryptionKey
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (id,username,password,email,role,is_primary,enabled) VALUES (7,'panel-user','hash','admin@example.test','admin',1,1)`); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})

	get := httptest.NewRequest(http.MethodGet, "/server/administration/security/tokens", nil)
	get.Header.Set("X-Test-Identity", "admin")
	get.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, get)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "No active token") {
		t.Fatalf("GET token page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO tokens (id,owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,created_at) VALUES (41,'admin',7,'panel-a','old-hash-a','adm_olda','1234','global',100),(42,'admin',7,'panel-b','old-hash-b','adm_oldb','5678','read',101),(43,'user',23,'other-owner','other-hash','usr_other','9012','read',102)`); err != nil {
		t.Fatal(err)
	}
	get = httptest.NewRequest(http.MethodGet, "/server/administration/security/tokens", nil)
	get.Header.Set("X-Test-Identity", "admin")
	get.Header.Set("Accept", "text/html")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, get)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "panel-a") || !strings.Contains(response.Body.String(), "panel-b") || strings.Contains(response.Body.String(), "other-owner") {
		t.Fatalf("GET own token inventory = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	rotate := httptest.NewRequest(http.MethodPost, "/server/administration/security/tokens/41/rotate", strings.NewReader("csrf_token=csrf"))
	rotate.Header.Set("X-Test-Identity", "admin")
	rotate.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rotate.Header.Set("Accept", "text/html")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, rotate)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/security/tokens" {
		t.Fatalf("POST rotate token = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	get = httptest.NewRequest(http.MethodGet, "/server/administration/security/tokens", nil)
	get.Header.Set("X-Test-Identity", "admin")
	get.Header.Set("Accept", "text/html")
	for _, cookie := range response.Result().Cookies() {
		get.AddCookie(cookie)
	}
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, get)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "New API token — shown once") || !strings.Contains(response.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("GET after token rotation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var tokenHash string
	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash FROM tokens WHERE id=41`).Scan(&tokenHash); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(compactJSONBody(response.Body.Bytes()), tokenHash) {
		t.Fatal("token hash was exposed on the admin page")
	}

	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash FROM tokens WHERE id=42`).Scan(&tokenHash); err != nil || tokenHash != "old-hash-b" {
		t.Fatalf("rotating token 41 changed token 42: hash=%q err=%v", tokenHash, err)
	}
	revoke := httptest.NewRequest(http.MethodPost, "/server/administration/security/tokens/41/revoke", strings.NewReader("csrf_token=csrf"))
	revoke.Header.Set("X-Test-Identity", "admin")
	revoke.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revoke.Header.Set("Accept", "text/html")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, revoke)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "API token was revoked") {
		t.Fatalf("POST revoke token = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var count int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM tokens WHERE owner_type='admin' AND owner_id=7`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("active admin token count after revocation = %d, want 1", count)
	}
	foreign := httptest.NewRequest(http.MethodPost, "/server/administration/security/tokens/43/revoke", strings.NewReader("csrf_token=csrf"))
	foreign.Header.Set("X-Test-Identity", "admin")
	foreign.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, foreign)
	if response.Code != http.StatusNotFound {
		t.Fatalf("revoke another owner's token = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM tokens WHERE id=43`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("another owner's token was changed: count=%d err=%v", count, err)
	}
}
