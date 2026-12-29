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

func TestAdminSecurityTokenAPIListsPaginatesRotatesAndRevokes(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.AdminPath = "administration"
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
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO tokens (id,owner_type,owner_id,name,token_hash,token_prefix,scope,created_at) VALUES (11,'admin',7,'panel','old-admin-hash','adm_oldpr','global',100),(12,'user',23,'automation','old-user-hash','usr_oldpr','read',200)`); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	request := func(method, path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer adm_test-token")
		req.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	base := "/api/v1/server/administration/security/tokens"

	response := request(http.MethodGet, base+"?limit=1")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"ok":true`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"total":2`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"pages":2`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"prefix":"usr_oldpr…"`) {
		t.Fatalf("GET token inventory = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if strings.Contains(compactJSONBody(response.Body.Bytes()), "old-user-hash") || strings.Contains(compactJSONBody(response.Body.Bytes()), "token_hash") {
		t.Fatalf("GET token inventory exposed a token hash: %s", compactJSONBody(response.Body.Bytes()))
	}
	if response = request(http.MethodGet, base+"?limit=251"); response.Code != http.StatusBadRequest || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"error":"BAD_REQUEST"`) {
		t.Fatalf("GET invalid limit = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response = request(http.MethodPost, base+"/11/rotate"); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"ok":true`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"token":"`) {
		t.Fatalf("POST rotate token = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var rotatedHash, rotatedPrefix, rotatedLast4 string
	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash,token_prefix,token_last4 FROM tokens WHERE id=11`).Scan(&rotatedHash, &rotatedPrefix, &rotatedLast4); err != nil {
		t.Fatal(err)
	}
	if len(rotatedPrefix) != 8 || rotatedHash == "old-admin-hash" || rotatedLast4 == "" {
		t.Fatalf("rotated token metadata hash=%q prefix=%q last4=%q", rotatedHash, rotatedPrefix, rotatedLast4)
	}
	if response = request(http.MethodDelete, base+"/12"); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"revoked":true`) {
		t.Fatalf("DELETE token = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var count int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM tokens WHERE id=12`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("revoked token still exists: count=%d", count)
	}
}

func TestAdminSecurityTokenAPIRotationStoresOnlySHA256AndErrorsAreCanonical(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.AdminPath = "administration"
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (id,username,password,role,is_primary,enabled) VALUES (7,'panel-user','hash','admin',1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO tokens (id,owner_type,owner_id,name,token_hash,token_prefix,scope,created_at) VALUES (11,'admin',7,'panel','old-admin-hash','adm_oldpr','global',100),(12,'user',23,'user-token','old-user-hash','usr_oldpr','read',101),(13,'org',31,'org-token','old-org-hash','org_oldpr','read-write',102),(14,'owner',44,'owner-token','old-owner-hash','own_oldpr','global',103),(15,'unknown',55,'unknown-token','old-unknown-hash','bad_oldpr','read',104)`); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/tokens/11/rotate", nil)
	req.Header.Set("Authorization", "Bearer adm_test-token")
	req.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("POST rotate token = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || !body.OK || body.Data.Token == "" {
		t.Fatalf("rotation response invalid: err=%v body=%s", err, compactJSONBody(response.Body.Bytes()))
	}
	digest := sha256.Sum256([]byte(body.Data.Token))
	var storedHash string
	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash FROM tokens WHERE id=11`).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != hex.EncodeToString(digest[:]) || strings.Contains(compactJSONBody(response.Body.Bytes()), storedHash) {
		t.Fatalf("rotated token storage or response is unsafe: hash=%q response=%s", storedHash, compactJSONBody(response.Body.Bytes()))
	}
	for id, prefix := range map[int]string{12: "usr_", 13: "org_", 14: "own_"} {
		response = securityTokenAPIRequest(s, http.MethodPost, "/api/v1/server/administration/security/tokens/"+strconv.Itoa(id)+"/rotate")
		if response.Code != http.StatusOK {
			t.Fatalf("POST rotate owner type %d = %d %s", id, response.Code, compactJSONBody(response.Body.Bytes()))
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || !strings.HasPrefix(body.Data.Token, prefix) {
			t.Fatalf("rotated owner type %d token prefix = %q (error %v), want %q", id, body.Data.Token, err, prefix)
		}
		digest = sha256.Sum256([]byte(body.Data.Token))
		if err := testUsersStore(t, db).QueryRow(`SELECT token_hash FROM tokens WHERE id=?`, id).Scan(&storedHash); err != nil {
			t.Fatal(err)
		}
		if storedHash != hex.EncodeToString(digest[:]) {
			t.Fatalf("owner type %d stores hash %q, want hash of returned token", id, storedHash)
		}
	}
	if response = securityTokenAPIRequest(s, http.MethodPost, "/api/v1/server/administration/security/tokens/15/rotate"); response.Code != http.StatusConflict || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"error":"CONFLICT"`) {
		t.Fatalf("POST rotate unsupported token owner = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response = securityTokenAPIRequest(s, http.MethodDelete, "/api/v1/server/administration/security/tokens/not-an-id"); response.Code != http.StatusBadRequest || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"ok":false`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"error":"BAD_REQUEST"`) {
		t.Fatalf("DELETE invalid token ID = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response = securityTokenAPIRequest(s, http.MethodDelete, "/api/v1/server/administration/security/tokens/999"); response.Code != http.StatusNotFound || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"error":"NOT_FOUND"`) {
		t.Fatalf("DELETE missing token = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response = securityTokenAPIRequest(s, http.MethodGet, "/api/v1/server/administration/security/tokens"); response.Code != http.StatusOK {
		t.Fatalf("GET token inventory = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response = securityTokenAPIRequest(NewWithAuthenticator(cfg, db, nil), http.MethodGet, "/api/v1/server/administration/security/tokens"); response.Code != http.StatusUnauthorized || !strings.Contains(response.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("GET without authentication = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var rows int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM tokens`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 5 {
		t.Fatalf("token records after rotation and missing-item operations = %d, want 5", rows)
	}
}

func securityTokenAPIRequest(s *Server, method, path string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, nil)
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	return response
}
