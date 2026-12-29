package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestTransportAPIAndAdminPageEncryptAndMaskPasswords(t *testing.T) {
	cfg := testServer().cfg
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "transport-api.db")
	cfg.Server.Security.EncryptionKey = testACMEEncryptionKey(t)
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	s := NewWithDependencies(cfg, db, panelTestAuth{}, NewSQLPanelStore(db))
	request := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", token)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	secret := "Relay-Secret value"
	created := request(http.MethodPost, "/api/v1/mail/transports", "Bearer adm_test-token", `{"domain":"relay.example.test","transport":"smtp","next_hop":"[relay.example.test]:587","username":"relay-user","password":"`+secret+`","active":true}`)
	if created.Code != http.StatusCreated || strings.Contains(compactJSONBody(created.Body.Bytes()), secret) {
		t.Fatalf("create transport = %d %s", created.Code, compactJSONBody(created.Body.Bytes()))
	}
	var encrypted string
	var id int64
	if err := testUsersStore(t, db).QueryRow(`SELECT id,password FROM mail_transports WHERE org_id=0`).Scan(&id, &encrypted); err != nil {
		t.Fatal(err)
	}
	if encrypted == secret {
		t.Fatal("transport password was persisted in plaintext")
	}
	decrypted, err := config.DecryptSecret(cfg.Server.Security.EncryptionKey, encrypted)
	if err != nil || decrypted != secret {
		t.Fatalf("decrypt saved transport credential = %q, %v", decrypted, err)
	}
	listed := request(http.MethodGet, "/api/v1/mail/transports", "Bearer adm_test-token", "")
	if listed.Code != http.StatusOK || strings.Contains(compactJSONBody(listed.Body.Bytes()), secret) || strings.Contains(compactJSONBody(listed.Body.Bytes()), encrypted) || !strings.Contains(compactJSONBody(listed.Body.Bytes()), `"password_configured":true`) {
		t.Fatalf("list transports exposed credentials: %d %s", listed.Code, compactJSONBody(listed.Body.Bytes()))
	}
	updated := request(http.MethodPut, "/api/v1/mail/transports/"+formatInt(id), "Bearer adm_test-token", `{"domain":"relay.example.test","transport":"smtp","next_hop":"[relay.example.test]:587","username":"relay-user","active":true}`)
	if updated.Code != http.StatusOK {
		t.Fatalf("update transport = %d %s", updated.Code, compactJSONBody(updated.Body.Bytes()))
	}
	page := httptest.NewRecorder()
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/mail/transports", nil)
	pageRequest.Header.Set("X-Test-Identity", "admin")
	s.router.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), "Configured") || strings.Contains(compactJSONBody(page.Body.Bytes()), secret) || strings.Contains(compactJSONBody(page.Body.Bytes()), encrypted) {
		t.Fatalf("admin transport page exposed credentials: %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	post := httptest.NewRecorder()
	form := url.Values{"csrf_token": {"csrf"}, "operation": {"delete"}, "transport_id": {formatInt(id)}, "confirm_delete": {"yes"}}
	pageRequest = httptest.NewRequest(http.MethodPost, "/server/administration/mail/transports", strings.NewReader(form.Encode()))
	pageRequest.Header.Set("X-Test-Identity", "admin")
	pageRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.router.ServeHTTP(post, pageRequest)
	if post.Code != http.StatusSeeOther || !strings.Contains(post.Header().Get("Location"), "deleted=1") {
		t.Fatalf("admin transport deletion = %d %q %s", post.Code, post.Header().Get("Location"), compactJSONBody(post.Body.Bytes()))
	}
}
