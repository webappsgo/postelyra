package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestAdminProfileAPIAccessesOwnAccountData(t *testing.T) {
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
	passwordHash, err := auth.HashPassword("current password 123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (id,username,password,email,role,is_primary,enabled) VALUES (7,'panel-user',?,'admin@example.test','admin',1,1)`, passwordHash); err != nil {
		t.Fatal(err)
	}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Notifications.Email.Events = map[string]config.Boolean{"backup_complete": false}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	adminID, isNewDevice, err := s.prepareAdminLoginAlert(t.Context(), "panel-user", "192.0.2.55", "test-browser")
	if err != nil || adminID != 7 || !isNewDevice {
		t.Fatalf("new admin device detection = (%d, %t, %v)", adminID, isNewDevice, err)
	}
	if _, err := testServerStore(t, db).Exec(`INSERT INTO admin_sessions (id,admin_id,ip_address,user_agent,created_at,expires_at,last_active) VALUES ('session-hash',7,'192.0.2.55','test-browser',1,9999999999,1)`); err != nil {
		t.Fatal(err)
	}
	adminID, isNewDevice, err = s.prepareAdminLoginAlert(t.Context(), "panel-user", "192.0.2.55", "test-browser")
	if err != nil || adminID != 7 || isNewDevice {
		t.Fatalf("known admin device detection = (%d, %t, %v)", adminID, isNewDevice, err)
	}

	securityResponse := sendProfileAPIRequest(s, http.MethodGet, "/api/v1/server/administration/panel-user/profile/security", "")
	if securityResponse.Code != http.StatusServiceUnavailable || !strings.Contains(compactJSONBody(securityResponse.Body.Bytes()), "Security settings are unavailable") {
		t.Fatalf("GET security API with bearer token = %d %s", securityResponse.Code, compactJSONBody(securityResponse.Body.Bytes()))
	}

	response := sendProfileAPIRequest(s, http.MethodGet, "/api/v1/server/administration/panel-user/profile", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "admin@example.test") {
		t.Fatalf("GET profile = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	response = sendProfileAPIRequest(s, http.MethodPost, "/api/v1/server/administration/panel-user/profile/password", `{"current_password":"current password 123","new_password":"replacement password 123"}`)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("POST password = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var storedPassword string
	if err := testUsersStore(t, db).QueryRow(`SELECT password FROM admins WHERE id=7`).Scan(&storedPassword); err != nil {
		t.Fatal(err)
	}
	if valid, err := auth.VerifyPassword(storedPassword, "replacement password 123"); err != nil || !valid {
		t.Fatalf("password change stored valid hash: valid=%v err=%v", valid, err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO tokens (owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope) VALUES ('admin',7,'automation','stored-token-hash','adm_auto','last','read')`); err != nil {
		t.Fatal(err)
	}
	response = sendProfileAPIRequest(s, http.MethodGet, "/api/v1/server/administration/panel-user/profile/token", "")
	if response.Code != http.StatusNotFound {
		t.Fatalf("GET missing profile token = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = sendProfileAPIRequest(s, http.MethodPost, "/api/v1/server/administration/panel-user/profile/token", `{"current_password":"incorrect password"}`)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("POST profile token with incorrect password = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	response = sendProfileAPIRequest(s, http.MethodPost, "/api/v1/server/administration/panel-user/profile/token", `{"current_password":"replacement password 123"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("POST token = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var tokenResponse struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &tokenResponse); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tokenResponse.Data.Token, "adm_") {
		t.Fatalf("new API token = %q", tokenResponse.Data.Token)
	}
	var tokenHash, tokenPrefix string
	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash,token_prefix FROM tokens WHERE owner_type='admin' AND owner_id=7 AND name='profile'`).Scan(&tokenHash, &tokenPrefix); err != nil {
		t.Fatal(err)
	}
	if tokenHash == tokenResponse.Data.Token || tokenPrefix != tokenResponse.Data.Token[:8] {
		t.Fatal("regenerated token was not stored as a hash with its display prefix")
	}
	var unrelatedTokenCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM tokens WHERE owner_type='admin' AND owner_id=7 AND name='automation'`).Scan(&unrelatedTokenCount); err != nil || unrelatedTokenCount != 1 {
		t.Fatalf("unrelated admin token count = %d, err=%v", unrelatedTokenCount, err)
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE tokens SET scope='read',expires_at=4000000000 WHERE owner_type='admin' AND owner_id=7 AND name='profile'`); err != nil {
		t.Fatal(err)
	}
	response = sendProfileAPIRequest(s, http.MethodPost, "/api/v1/server/administration/panel-user/profile/token", `{"current_password":"replacement password 123"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("POST profile token regeneration = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var scope string
	var expiresAt int64
	if err := testUsersStore(t, db).QueryRow(`SELECT scope,expires_at FROM tokens WHERE owner_type='admin' AND owner_id=7 AND name='profile'`).Scan(&scope, &expiresAt); err != nil || scope != "read" || expiresAt != 4000000000 {
		t.Fatalf("profile token lifecycle metadata = (%q, %d), err=%v", scope, expiresAt, err)
	}

	response = sendProfileAPIRequest(s, http.MethodGet, "/api/v1/server/administration/panel-user/preferences", "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET preferences = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = sendProfileAPIRequest(s, http.MethodPatch, "/api/v1/server/administration/panel-user/preferences", `{"theme":"light"}`)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"theme":"light"`) {
		t.Fatalf("PATCH preferences = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = sendProfileAPIRequest(s, http.MethodGet, "/api/v1/server/administration/panel-user/notifications", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"ok":true`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"backup_failed":true`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"backup_complete":false`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"required":[`) {
		t.Fatalf("GET notifications = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = sendProfileAPIRequest(s, http.MethodPatch, "/api/v1/server/administration/panel-user/notifications", `{"notifications":{"webui":{"backup_complete":true},"email":{"backup_complete":true}}}`)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"login_alert":true`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"backup_complete":true`) {
		t.Fatalf("PATCH notifications = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = sendProfileAPIRequest(s, http.MethodPatch, "/api/v1/server/administration/panel-user/notifications", `{"notifications":{"webui":{"login_alert":false}}}`)
	if response.Code != http.StatusBadRequest || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"code":"VALIDATION_FAILED"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `notifications.webui.login_alert`) {
		t.Fatalf("PATCH required notification off = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var theme, notificationData string
	if err := testUsersStore(t, db).QueryRow(`SELECT theme,notifications FROM admin_preferences WHERE admin_id=7`).Scan(&theme, &notificationData); err != nil {
		t.Fatal(err)
	}
	if theme != "light" || !strings.Contains(notificationData, `"backup_complete":true`) || strings.Contains(notificationData, `"login_alert"`) {
		t.Fatalf("stored preferences = (%q, %s)", theme, notificationData)
	}

	response = sendProfileAPIRequest(s, http.MethodPatch, "/api/v1/server/administration/panel-user/profile", `{"username":"new-name"}`)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "new-name") {
		t.Fatalf("PATCH profile = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func sendProfileAPIRequest(s *Server, method, path, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	return response
}
