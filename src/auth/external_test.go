package auth

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestCompleteExternalLoginRecordsProviderOnSession(t *testing.T) {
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
	result, err := execUsersForTest(db, `INSERT INTO admins(username,password,role,enabled) VALUES('external-admin','','admin',1)`)
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	service, err := New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/saml/workforce/acs", nil)
	request.RemoteAddr = "192.0.2.19:1234"
	request = request.WithContext(WithExternalSessionMetadata(request.Context(), ExternalSessionMetadata{SAMLNameID: "subject-42", SAMLSessionIndex: "session-42"}))
	response := httptest.NewRecorder()
	login, err := service.CompleteExternalLogin(response, request, "admin", adminID, "saml:workforce")
	if err != nil || login.Principal.ID != adminID || login.Token != "" || login.Requires2FA {
		t.Fatalf("CompleteExternalLogin = (%#v, %v)", login, err)
	}
	cookie := response.Result().Cookies()
	if len(cookie) == 0 || cookie[0].Name != service.adminCookie {
		t.Fatalf("external login did not issue admin session cookie: %#v", cookie)
	}
	var source, samlNameID, samlSessionIndex string
	if err := queryServerForTest(db, `SELECT source,saml_name_id,saml_session_index FROM admin_sessions`).Scan(&source, &samlNameID, &samlSessionIndex); err != nil || source != "saml:workforce" || samlNameID != "subject-42" || samlSessionIndex != "session-42" {
		t.Fatalf("stored external session mapping = (%q,%q,%q), %v", source, samlNameID, samlSessionIndex, err)
	}
	userResult, err := execUsersForTest(db, `INSERT INTO users(username,password,role,enabled) VALUES('external-user','','user',1)`)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := userResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	userRequest := httptest.NewRequest(http.MethodGet, "/server/auth/ldap/directory", nil)
	userRequest.RemoteAddr = request.RemoteAddr
	userLogin, err := service.CompleteExternalLogin(httptest.NewRecorder(), userRequest, "user", userID, "ldap:directory")
	if err != nil || userLogin.Principal.ID != userID || userLogin.Principal.Kind != "user" {
		t.Fatalf("external user login = (%#v, %v)", userLogin, err)
	}
	if err := queryUsersForTest(db, `SELECT source FROM user_sessions`).Scan(&source); err != nil || source != "ldap:directory" {
		t.Fatalf("stored external user session source = %q, %v", source, err)
	}
	if _, err := service.CompleteExternalLogin(httptest.NewRecorder(), request, "admin", adminID, "unknown:corp"); err == nil {
		t.Fatal("external login accepted an unsupported provider source")
	}
}

func TestExternalSourceSurvivesMFACompletion(t *testing.T) {
	service, db, adminID, recoveryCodes := newPartialMFATestService(t)
	request := httptest.NewRequest(http.MethodGet, "/server/auth/saml/workforce/acs", nil)
	request.RemoteAddr = "192.0.2.21:1234"
	request = request.WithContext(WithExternalSessionMetadata(request.Context(), ExternalSessionMetadata{SAMLNameID: "subject-21", SAMLSessionIndex: "session-21"}))
	response := httptest.NewRecorder()
	login, err := service.CompleteExternalLogin(response, request, "admin", adminID, "saml:workforce")
	if err != nil || !login.Requires2FA || login.PartialToken == "" {
		t.Fatalf("external MFA challenge = (%#v, %v)", login, err)
	}
	var pendingSource string
	if err := queryUsersForTest(db, `SELECT source FROM partial_sessions`).Scan(&pendingSource); err != nil || pendingSource != "saml:workforce" {
		t.Fatalf("partial session source = %q, %v", pendingSource, err)
	}
	var pendingNameID, pendingSessionIndex string
	if err := queryUsersForTest(db, `SELECT saml_name_id,saml_session_index FROM partial_sessions`).Scan(&pendingNameID, &pendingSessionIndex); err != nil || pendingNameID != "subject-21" || pendingSessionIndex != "session-21" {
		t.Fatalf("partial session SAML mapping = (%q,%q), %v", pendingNameID, pendingSessionIndex, err)
	}
	completionRequest := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", nil)
	completionRequest.AddCookie(response.Result().Cookies()[0])
	if _, err := service.CompletePartialSession(httptest.NewRecorder(), completionRequest, "", "", recoveryCodes[0]); err != nil {
		t.Fatal(err)
	}
	var source string
	var samlNameID, samlSessionIndex string
	if err := queryServerForTest(db, `SELECT source,saml_name_id,saml_session_index FROM admin_sessions WHERE admin_id=?`, adminID).Scan(&source, &samlNameID, &samlSessionIndex); err != nil || source != "saml:workforce" || samlNameID != "subject-21" || samlSessionIndex != "session-21" {
		t.Fatalf("MFA-completed session mapping = (%q,%q,%q), %v", source, samlNameID, samlSessionIndex, err)
	}
}

func TestCompleteExternalLoginAPIIssuesBearerOrPartialToken(t *testing.T) {
	service, db, adminID, _ := newPartialMFATestService(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/saml/workforce", strings.NewReader(`{}`))
	request.RemoteAddr = "192.0.2.22:1234"
	login, err := service.CompleteExternalLogin(httptest.NewRecorder(), request, "admin", adminID, "saml:workforce")
	if err != nil || !login.Requires2FA || login.PartialToken == "" || login.Token != "" {
		t.Fatalf("external API MFA challenge = (%#v, %v)", login, err)
	}
	if _, err := execUsersForTest(db, `DELETE FROM totp_secrets WHERE user_type='admin' AND user_id=?`, adminID); err != nil {
		t.Fatal(err)
	}
	login, err = service.CompleteExternalLogin(httptest.NewRecorder(), request, "admin", adminID, "saml:workforce")
	if err != nil || login.Requires2FA || !strings.HasPrefix(login.Token, "adm_") {
		t.Fatalf("external API bearer login = (%#v, %v)", login, err)
	}
	request.Header.Set("Authorization", "Bearer "+login.Token)
	if principal, ok := service.AuthenticateAPI(request); !ok || principal.ID != adminID {
		t.Fatalf("external API token did not authenticate: principal=%#v ok=%t", principal, ok)
	}
	var tokenCount int
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM tokens WHERE owner_id=?`, adminID).Scan(&tokenCount); err != nil || tokenCount != 1 {
		t.Fatalf("external API token count = %d, %v", tokenCount, err)
	}
	var source string
	if err := queryUsersForTest(db, `SELECT source FROM tokens WHERE owner_id=?`, adminID).Scan(&source); err != nil || source != "saml:workforce" {
		t.Fatalf("external API token source = %q, %v", source, err)
	}
}
