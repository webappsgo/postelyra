package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
)

func TestForcedPasswordPageRestrictsRoutesAndRotatesSession(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.cfg.Server.Security.Password = config.PasswordPolicy{MinLength: 12, MaxAgeDays: 90, HistoryCount: 1}
	passwordHash, err := auth.HashPassword("Expired account password 123!")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(id,username,password,password_changed_at,temporary_password,is_primary,enabled) VALUES(7,'expired-admin',?,NULL,0,1,1)`, passwordHash); err != nil {
		t.Fatal(err)
	}
	identity, err := auth.New(db, s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.auth = identity
	login := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(url.Values{"username": {"expired-admin"}, "password": {"Expired account password 123!"}}.Encode()))
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginResponse := httptest.NewRecorder()
	if err := identity.Login(loginResponse, login); err != nil {
		t.Fatal(err)
	}
	var oldCookie *http.Cookie
	for _, cookie := range loginResponse.Result().Cookies() {
		if cookie.Name == "admin_session" {
			oldCookie = cookie
		}
	}
	if oldCookie == nil {
		t.Fatal("expired login did not create a browser session")
	}
	dashboard := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	dashboard.AddCookie(oldCookie)
	dashboardResponse := httptest.NewRecorder()
	s.router.ServeHTTP(dashboardResponse, dashboard)
	if dashboardResponse.Code != http.StatusSeeOther || dashboardResponse.Header().Get("Location") != "/server/auth/password/change-required" {
		t.Fatalf("restricted dashboard response = %d location=%q", dashboardResponse.Code, dashboardResponse.Header().Get("Location"))
	}
	form := httptest.NewRequest(http.MethodPost, "/server/auth/password/change-required", nil)
	form.AddCookie(oldCookie)
	csrf := identity.CSRFToken(form)
	values := url.Values{"csrf_token": {csrf}, "new_password": {"New account password 456!"}, "confirm_password": {"New account password 456!"}}
	form = httptest.NewRequest(http.MethodPost, "/server/auth/password/change-required", strings.NewReader(values.Encode()))
	form.AddCookie(oldCookie)
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	changed := httptest.NewRecorder()
	s.router.ServeHTTP(changed, form)
	if changed.Code != http.StatusSeeOther || changed.Header().Get("Location") != "/server/administration" {
		t.Fatalf("required password change response = %d location=%q body=%s", changed.Code, changed.Header().Get("Location"), compactJSONBody(changed.Body.Bytes()))
	}
	var newCookie *http.Cookie
	for _, cookie := range changed.Result().Cookies() {
		if cookie.Name == "admin_session" && cookie.MaxAge != -1 {
			newCookie = cookie
		}
	}
	if newCookie == nil {
		t.Fatal("successful password change did not rotate the browser session")
	}
	newRequest := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	newRequest.AddCookie(newCookie)
	principal, ok := identity.Authenticate(newRequest)
	if !ok || principal.MustChangePassword {
		t.Fatalf("rotated session principal = %#v, authenticated=%t", principal, ok)
	}
	oldRequest := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	oldRequest.AddCookie(oldCookie)
	if _, ok := identity.Authenticate(oldRequest); ok {
		t.Fatal("old restricted session remained valid after password change")
	}
}

func TestForcedPasswordAPIRestrictsAndClearsTokenInPlace(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.cfg.Server.Security.Password = config.PasswordPolicy{MinLength: 12, MaxAgeDays: 90, HistoryCount: 1}
	passwordHash, err := auth.HashPassword("Expired account password 123!")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(id,username,password,password_changed_at,temporary_password,is_primary,enabled) VALUES(7,'expired-admin',?,NULL,0,1,1)`, passwordHash); err != nil {
		t.Fatal(err)
	}
	identity, err := auth.New(db, s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.auth = identity
	loginRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", nil)
	token, partial, err := identity.LoginAPI(loginRequest, "expired-admin", "Expired account password 123!")
	if err != nil || partial != "" || token == "" {
		t.Fatalf("expired API login = token=%t partial=%t err=%v", token != "", partial != "", err)
	}
	restricted := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security", nil)
	restricted.Header.Set("Authorization", "Bearer "+token)
	restricted.Header.Set("Accept", "application/json")
	restrictedResponse := httptest.NewRecorder()
	s.router.ServeHTTP(restrictedResponse, restricted)
	if restrictedResponse.Code != http.StatusForbidden || !strings.Contains(compactJSONBody(restrictedResponse.Body.Bytes()), "PASSWORD_CHANGE_REQUIRED") {
		t.Fatalf("restricted API request = %d %s", restrictedResponse.Code, compactJSONBody(restrictedResponse.Body.Bytes()))
	}
	change := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", strings.NewReader(`{"new_password":"New account password 456!"}`))
	change.Header.Set("Authorization", "Bearer "+token)
	change.Header.Set("Content-Type", "application/json")
	change.Header.Set("Accept", "application/json")
	changed := httptest.NewRecorder()
	s.router.ServeHTTP(changed, change)
	if changed.Code != http.StatusOK || !strings.Contains(compactJSONBody(changed.Body.Bytes()), `"changed":true`) {
		t.Fatalf("required password API = %d %s", changed.Code, compactJSONBody(changed.Body.Bytes()))
	}
	principal, ok := identity.AuthenticateAPI(change)
	if !ok || principal.MustChangePassword {
		t.Fatalf("same bearer token after change = %#v, authenticated=%t", principal, ok)
	}
}
