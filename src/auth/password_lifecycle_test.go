package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestExpiredPasswordLoginCreatesRestrictedSessionAndToken(t *testing.T) {
	service, db, adminID, _ := newPartialMFATestService(t)
	service.cfg.Server.Security.Password.MaxAgeDays = 90
	if _, err := execUsersForTest(db, `UPDATE admins SET password_changed_at=NULL WHERE id=?`, adminID); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `DELETE FROM totp_secrets WHERE user_type='admin' AND user_id=?`, adminID); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"username": {"mfa-admin"}, "password": {"partial MFA admin password"}}
	request := httptest.NewRequest("POST", "/server/auth/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	if err := service.Login(response, request); err != nil {
		t.Fatalf("Login: %v", err)
	}
	request.AddCookie(response.Result().Cookies()[0])
	principal, ok := service.Authenticate(request)
	if !ok || !principal.MustChangePassword {
		t.Fatalf("expired browser login principal = %#v, authenticated=%t", principal, ok)
	}
	apiRequest := httptest.NewRequest("POST", "/api/v1/server/auth/login", nil)
	token, partial, err := service.LoginAPI(apiRequest, "mfa-admin", "partial MFA admin password")
	if err != nil || partial != "" || !strings.HasPrefix(token, "adm_") {
		t.Fatalf("expired API login = (token=%t partial=%t err=%v)", token != "", partial != "", err)
	}
	apiRequest.Header.Set("Authorization", "Bearer "+token)
	apiPrincipal, ok := service.AuthenticateAPI(apiRequest)
	if !ok || !apiPrincipal.MustChangePassword {
		t.Fatalf("expired API login principal = %#v, authenticated=%t", apiPrincipal, ok)
	}
	if err := service.CompleteRequiredPasswordChange(httptest.NewRecorder(), apiRequest, apiPrincipal); err != nil {
		t.Fatalf("clear restricted API token: %v", err)
	}
	apiPrincipal, ok = service.AuthenticateAPI(apiRequest)
	if !ok || apiPrincipal.MustChangePassword {
		t.Fatalf("updated API token principal = %#v, authenticated=%t", apiPrincipal, ok)
	}
	rotatedResponse := httptest.NewRecorder()
	if err := service.CompleteRequiredPasswordChange(rotatedResponse, request, principal); err != nil {
		t.Fatalf("rotate restricted browser session: %v", err)
	}
	rotatedRequest := httptest.NewRequest("GET", "/users", nil)
	rotatedRequest.AddCookie(rotatedResponse.Result().Cookies()[0])
	rotatedPrincipal, ok := service.Authenticate(rotatedRequest)
	if !ok || rotatedPrincipal.MustChangePassword {
		t.Fatalf("rotated browser principal = %#v, authenticated=%t", rotatedPrincipal, ok)
	}
	if _, ok := service.Authenticate(request); ok {
		t.Fatal("restricted browser session remained valid after rotation")
	}
}

func TestPendingActivationNullPasswordUsesGenericLoginFailure(t *testing.T) {
	service, db, _, _ := newPartialMFATestService(t)
	if _, err := execUsersForTest(db, `INSERT INTO users(username,email,password,account_status,enabled,verified,role_id) VALUES ('pending-activation-null','pending-activation-null@example.test',NULL,'pending_activation',1,0,(SELECT id FROM server_roles WHERE name='user'))`); err != nil {
		t.Fatalf("create pending account: %v", err)
	}
	form := url.Values{"username": {"pending-activation-null"}, "password": {"candidate password"}}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := service.Login(httptest.NewRecorder(), request); !IsInvalidCredentials(err) {
		t.Fatalf("browser login error = %v, want generic invalid credentials", err)
	}
	apiRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", nil)
	if _, _, err := service.LoginAPI(apiRequest, "pending-activation-null", "candidate password"); !IsInvalidCredentials(err) {
		t.Fatalf("API login error = %v, want generic invalid credentials", err)
	}
}

func TestPasswordChangeRevokesOtherSessionsAndKeepsCurrentBrowserSession(t *testing.T) {
	service, db, adminID, _ := newPartialMFATestService(t)
	if _, err := execUsersForTest(db, `DELETE FROM totp_secrets WHERE user_type='admin' AND user_id=?`, adminID); err != nil {
		t.Fatal(err)
	}
	login := func() (*httptest.ResponseRecorder, *http.Request) {
		form := url.Values{"username": {"mfa-admin"}, "password": {"partial MFA admin password"}}
		request := httptest.NewRequest("POST", "/server/auth/login", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		if err := service.Login(response, request); err != nil {
			t.Fatalf("Login: %v", err)
		}
		request.AddCookie(response.Result().Cookies()[0])
		return response, request
	}
	_, current := login()
	_, other := login()
	principal, ok := service.Authenticate(current)
	if !ok {
		t.Fatal("current session did not authenticate")
	}
	if err := service.RevokeOtherSessions(current.Context(), current, principal); err != nil {
		t.Fatalf("RevokeOtherSessions: %v", err)
	}
	if _, ok := service.Authenticate(current); !ok {
		t.Fatal("password change revoked the current browser session")
	}
	if _, ok := service.Authenticate(other); ok {
		t.Fatal("password change kept another browser session active")
	}
}
