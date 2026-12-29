package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestOrganizationTokenAPILifecycleAndRoleBoundary(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "org-tokens.db")
	cfg.Server.Security.EncryptionKey = testServerEncryptionKey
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
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithDependencies(cfg, db, panelTestAuth{}, NewSQLPanelStore(db))
	tokenPageRequest := httptest.NewRequest(http.MethodGet, "/orgs/acme/tokens", nil)
	tokenPageRequest.Header.Set("X-Test-Identity", "user")
	tokenPageRequest.Header.Set("Accept", "text/html")
	tokenPageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(tokenPageResponse, tokenPageRequest)
	if tokenPageResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(tokenPageResponse.Body.Bytes()), "Organization API tokens") || !strings.Contains(compactJSONBody(tokenPageResponse.Body.Bytes()), "Token values are stored as SHA-256 hashes") {
		t.Fatalf("organization tokens page = %d %s", tokenPageResponse.Code, compactJSONBody(tokenPageResponse.Body.Bytes()))
	}
	createPageForm := "csrf_token=csrf&name=Dashboard+token&scope=read&expires_in=7d"
	createPageRequest := httptest.NewRequest(http.MethodPost, "/orgs/acme/tokens", strings.NewReader(createPageForm))
	createPageRequest.Header.Set("X-Test-Identity", "user")
	createPageRequest.Header.Set("Accept", "text/html")
	createPageRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	createPageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(createPageResponse, createPageRequest)
	if createPageResponse.Code != http.StatusSeeOther || createPageResponse.Header().Get("Location") != "/orgs/acme/tokens" {
		t.Fatalf("organization token creation page = %d %s", createPageResponse.Code, compactJSONBody(createPageResponse.Body.Bytes()))
	}
	tokenPageRequest = httptest.NewRequest(http.MethodGet, "/orgs/acme/tokens", nil)
	tokenPageRequest.Header.Set("X-Test-Identity", "user")
	tokenPageRequest.Header.Set("Accept", "text/html")
	for _, cookie := range createPageResponse.Result().Cookies() {
		tokenPageRequest.AddCookie(cookie)
	}
	createPageResponse = httptest.NewRecorder()
	s.router.ServeHTTP(createPageResponse, tokenPageRequest)
	if createPageResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(createPageResponse.Body.Bytes()), "Copy and store this token securely") || !strings.Contains(compactJSONBody(createPageResponse.Body.Bytes()), "org_") || !strings.Contains(createPageResponse.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("organization token delivery page = %d %s", createPageResponse.Code, compactJSONBody(createPageResponse.Body.Bytes()))
	}
	request := func(method, tokenID, body, bearer string) *httptest.ResponseRecorder {
		path := "/api/v1/orgs/acme/tokens"
		if tokenID != "" {
			path += "/" + tokenID
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	defaulted := request(http.MethodPost, "", `{"name":"Configured default","scope":"read"}`, "usr_rw-token")
	if defaulted.Code != http.StatusCreated || !strings.Contains(defaulted.Body.String(), `"expires_at":`) {
		t.Fatalf("omitted expiration did not use the configured default: %d %s", defaulted.Code, compactJSONBody(defaulted.Body.Bytes()))
	}
	never := request(http.MethodPost, "", `{"name":"Non-expiring","scope":"read","expires_in":"never"}`, "usr_rw-token")
	if never.Code != http.StatusUnprocessableEntity {
		t.Fatalf("non-expiring organization token = %d %s", never.Code, compactJSONBody(never.Body.Bytes()))
	}
	created := request(http.MethodPost, "", `{"name":"Build agent","scope":"agent","expires_in":"7d"}`, "usr_rw-token")
	if created.Code != http.StatusCreated {
		t.Fatalf("create organization token = %d %s", created.Code, compactJSONBody(created.Body.Bytes()))
	}
	var payload struct {
		Data organizationTokenCreated `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(payload.Data.Token, "org_") || payload.Data.Scope != "agent" || payload.Data.ID < 1 {
		t.Fatalf("created token response = %#v", payload.Data)
	}
	adminList := request(http.MethodGet, "", "", "adm_test-token")
	if adminList.Code != http.StatusForbidden || strings.Contains(compactJSONBody(adminList.Body.Bytes()), "Build agent") || strings.Contains(compactJSONBody(adminList.Body.Bytes()), payload.Data.Token) {
		t.Fatalf("server admin listed organization tokens = %d %s", adminList.Code, compactJSONBody(adminList.Body.Bytes()))
	}
	adminCreate := request(http.MethodPost, "", `{"name":"Server Admin token","scope":"read","expires_in":"7d"}`, "adm_test-token")
	if adminCreate.Code != http.StatusForbidden || strings.Contains(compactJSONBody(adminCreate.Body.Bytes()), `"token":"org_`) {
		t.Fatalf("server admin created organization token = %d %s", adminCreate.Code, compactJSONBody(adminCreate.Body.Bytes()))
	}
	var adminTokenCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM tokens WHERE owner_type='org' AND owner_id=3 AND name='Server Admin token'`).Scan(&adminTokenCount); err != nil || adminTokenCount != 0 {
		t.Fatalf("server admin token count = %d, %v", adminTokenCount, err)
	}
	digest := sha256.Sum256([]byte(payload.Data.Token))
	var storedHash string
	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash FROM tokens WHERE id=? AND owner_type='org' AND owner_id=3`, payload.Data.ID).Scan(&storedHash); err != nil || storedHash != hex.EncodeToString(digest[:]) {
		t.Fatalf("stored organization token hash = %q, %v", storedHash, err)
	}
	listed := request(http.MethodGet, "", "", "usr_rw-token")
	if listed.Code != http.StatusOK || strings.Contains(compactJSONBody(listed.Body.Bytes()), payload.Data.Token) {
		t.Fatalf("token listing leaked plaintext or failed: %d %s", listed.Code, compactJSONBody(listed.Body.Bytes()))
	}
	detail := request(http.MethodGet, jsonNumber(payload.Data.ID), "", "usr_rw-token")
	if detail.Code != http.StatusOK || strings.Contains(compactJSONBody(detail.Body.Bytes()), payload.Data.Token) {
		t.Fatalf("token detail leaked plaintext or failed: %d %s", detail.Code, compactJSONBody(detail.Body.Bytes()))
	}
	orgToken := request(http.MethodGet, "", "", "org_rw-token")
	if orgToken.Code != http.StatusForbidden {
		t.Fatalf("organization token managed organization tokens = %d %s", orgToken.Code, compactJSONBody(orgToken.Body.Bytes()))
	}
	revoked := request(http.MethodDelete, jsonNumber(payload.Data.ID), "", "usr_rw-token")
	if revoked.Code != http.StatusOK || !strings.Contains(compactJSONBody(revoked.Body.Bytes()), `"revoked":true`) {
		t.Fatalf("revoke organization token = %d %s", revoked.Code, compactJSONBody(revoked.Body.Bytes()))
	}
	invalidExpiry := request(http.MethodPost, "", `{"name":"Bad expiry","scope":"read","expires_in":"custom","expires_at":"2999-01-01T00:00:00Z"}`, "usr_rw-token")
	if invalidExpiry.Code != http.StatusUnprocessableEntity {
		t.Fatalf("custom expiration over one year = %d %s", invalidExpiry.Code, compactJSONBody(invalidExpiry.Body.Bytes()))
	}
}

func jsonNumber(value int64) string {
	return strconv.FormatInt(value, 10)
}
