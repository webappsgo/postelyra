package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

type userSessionTestAuthenticator struct {
	panelTestAuth
	currentExternalSession auth.ExternalSessionInfo
	logoutCalled           bool
}

func (a *userSessionTestAuthenticator) CurrentExternalSession(*http.Request) (auth.ExternalSessionInfo, bool) {
	return a.currentExternalSession, true
}

func (a *userSessionTestAuthenticator) Logout(w http.ResponseWriter, r *http.Request) error {
	a.logoutCalled = true
	for _, cookieName := range []string{"admin_session", "user_session"} {
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
	}
	return nil
}

func TestUserSessionsAPIListsAndRevokesOnlyOwnedSessions(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.Users.Enabled = config.Boolean(true)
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
	ownedID := strings.Repeat("a", 64)
	otherID := strings.Repeat("b", 64)
	for _, session := range []struct {
		id     string
		userID int
	}{{ownedID, 7}, {otherID, 8}} {
		if _, err := testUsersStore(t, db).Exec(`INSERT INTO user_sessions (id,user_id,ip_address,user_agent,created_at,expires_at,last_active) VALUES (?,?,?,?,?,?,?)`, session.id, session.userID, "192.0.2.4", "test-browser", 100, 9999999999, 200); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	apiRequest := func(method, path, token string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, nil)
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	list := apiRequest(http.MethodGet, "/api/v1/users/security/sessions", "usr_rw-token")
	if list.Code != http.StatusOK || !strings.Contains(compactJSONBody(list.Body.Bytes()), ownedID) || strings.Contains(compactJSONBody(list.Body.Bytes()), otherID) {
		t.Fatalf("list user sessions = %d %s", list.Code, compactJSONBody(list.Body.Bytes()))
	}
	adminList := apiRequest(http.MethodGet, "/api/v1/users/security/sessions", "adm_test-token")
	if adminList.Code != http.StatusForbidden {
		t.Fatalf("admin token listing user sessions = %d %s", adminList.Code, compactJSONBody(adminList.Body.Bytes()))
	}
	readOnlyDelete := apiRequest(http.MethodDelete, "/api/v1/users/security/sessions/"+ownedID, "usr_read-token")
	if readOnlyDelete.Code != http.StatusForbidden {
		t.Fatalf("read-only token revoking session = %d %s", readOnlyDelete.Code, compactJSONBody(readOnlyDelete.Body.Bytes()))
	}
	delete := apiRequest(http.MethodDelete, "/api/v1/users/security/sessions/"+ownedID, "usr_rw-token")
	if delete.Code != http.StatusOK || !strings.Contains(compactJSONBody(delete.Body.Bytes()), `"revoked":true`) {
		t.Fatalf("revoke user session = %d %s", delete.Code, compactJSONBody(delete.Body.Bytes()))
	}
	var ownerCount, otherCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_sessions WHERE id=? AND user_id=7`, ownedID).Scan(&ownerCount); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_sessions WHERE id=? AND user_id=8`, otherID).Scan(&otherCount); err != nil {
		t.Fatal(err)
	}
	if ownerCount != 0 || otherCount != 1 {
		t.Fatalf("session counts after API revoke = owner %d, other %d", ownerCount, otherCount)
	}
}

func TestUserSessionsPageRequiresCSRFAndScopesRevocation(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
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
	ownedID := strings.Repeat("c", 64)
	otherID := strings.Repeat("d", 64)
	for _, session := range []struct {
		id     string
		userID int
	}{{ownedID, 7}, {otherID, 8}} {
		if _, err := testUsersStore(t, db).Exec(`INSERT INTO user_sessions (id,user_id,ip_address,user_agent,created_at,expires_at,last_active) VALUES (?,?,?,?,?,?,?)`, session.id, session.userID, "192.0.2.4", "test-browser", 100, 9999999999, 200); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	get := httptest.NewRequest(http.MethodGet, "/users/security/sessions", nil)
	get.Header.Set("X-Test-Identity", "user")
	get.Header.Set("Accept", "text/html")
	page := httptest.NewRecorder()
	s.router.ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), "Active sessions") || !strings.Contains(compactJSONBody(page.Body.Bytes()), ownedID) || strings.Contains(compactJSONBody(page.Body.Bytes()), otherID) {
		t.Fatalf("user sessions page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	if !strings.Contains(page.Body.String(), "/users/security/sessions/"+ownedID+"/revoke") || strings.Contains(page.Body.String(), `name="session_id"`) {
		t.Fatalf("user sessions page does not render one revoke form per owned session: %s", page.Body.String())
	}
	if !strings.Contains(page.Body.String(), `href="/users/security"`) || !strings.Contains(page.Body.String(), `<h1 class="page-title">Active sessions</h1>`) || strings.Contains(page.Body.String(), `<h2 class="admin-card-heading" id="page-table-heading">Active sessions</h2>`) || !strings.Contains(page.Body.String(), "Session records") {
		t.Fatalf("user session page has an incorrect parent link or repeated heading: %s", page.Body.String())
	}
	post := func(token string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/users/security/sessions", strings.NewReader(url.Values{"csrf_token": {token}, "session_id": {ownedID}}.Encode()))
		request.Header.Set("X-Test-Identity", "user")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	if response := post("invalid"); response.Code != http.StatusForbidden {
		t.Fatalf("session revoke without CSRF = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := post("csrf"); response.Code != http.StatusSeeOther {
		t.Fatalf("session revoke with CSRF = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var ownerCount, otherCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_sessions WHERE id=? AND user_id=7`, ownedID).Scan(&ownerCount); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_sessions WHERE id=? AND user_id=8`, otherID).Scan(&otherCount); err != nil {
		t.Fatal(err)
	}
	if ownerCount != 0 || otherCount != 1 {
		t.Fatalf("session counts after HTML revoke = owner %d, other %d", ownerCount, otherCount)
	}
}

func TestUserSessionsPageLogsOutWhenCurrentSessionIsRevoked(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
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
	currentID := strings.Repeat("e", 64)
	now := time.Now().UTC().Unix()
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO user_sessions (id,user_id,ip_address,user_agent,created_at,expires_at,last_active) VALUES (?,?,?,?,?,?,?)`, currentID, 7, "192.0.2.4", "test-browser", now, now+3600, now); err != nil {
		t.Fatal(err)
	}
	authenticator := &userSessionTestAuthenticator{currentExternalSession: auth.ExternalSessionInfo{
		Principal: auth.Principal{ID: 7, Username: "panel-user", Kind: "user"},
		SessionID: currentID,
	}}
	s := NewWithAuthenticator(cfg, db, authenticator)
	request := httptest.NewRequest(http.MethodPost, "/users/security/sessions", strings.NewReader(url.Values{
		"csrf_token": {"csrf"}, "session_id": {currentID},
	}.Encode()))
	request.Header.Set("X-Test-Identity", "user")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("revoking current session = %d %q", response.Code, response.Header().Get("Location"))
	}
	if response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("revoking current session Clear-Site-Data = %q", response.Header().Get("Clear-Site-Data"))
	}
	if !strings.Contains(strings.Join(response.Header().Values("Set-Cookie"), "\n"), "user_session=") {
		t.Fatalf("revoking current session did not expire its cookie: %#v", response.Header().Values("Set-Cookie"))
	}
	if !authenticator.logoutCalled {
		t.Fatal("revoking the current session did not clear active session cookies")
	}
	var remaining int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_sessions WHERE id=?`, currentID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("current session count after revocation = %d", remaining)
	}
}

func TestUserSessionsAPIExpiresCookieWhenRevokingCurrentSession(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.APIVersion = "v1"
	cfg.Server.Users.Enabled = config.Boolean(true)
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
	currentID := strings.Repeat("f", 64)
	now := time.Now().UTC().Unix()
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO user_sessions (id,user_id,ip_address,created_at,expires_at,last_active) VALUES (?,?,?,?,?,?)`, currentID, 7, "192.0.2.4", now, now+3600, now); err != nil {
		t.Fatal(err)
	}
	authenticator := &userSessionTestAuthenticator{currentExternalSession: auth.ExternalSessionInfo{
		Principal: auth.Principal{ID: 7, Username: "panel-user", Kind: "user"},
		SessionID: currentID,
	}}
	s := NewWithAuthenticator(cfg, db, authenticator)
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/users/security/sessions/"+currentID, nil)
	request.Header.Set("Authorization", "Bearer usr_rw-token")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "active-cookie"})
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("revoke current session API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("revoke current session API Clear-Site-Data = %q", response.Header().Get("Clear-Site-Data"))
	}
	if !strings.Contains(strings.Join(response.Header().Values("Set-Cookie"), "\n"), "user_session=") {
		t.Fatalf("revoke current session API did not expire its cookie: %#v", response.Header().Values("Set-Cookie"))
	}
	if !authenticator.logoutCalled {
		t.Fatal("revoke current session API did not clear active session cookies")
	}
}
