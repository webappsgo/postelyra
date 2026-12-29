package auth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestIsInvalidCredentialsDistinguishesOperationalErrors(t *testing.T) {
	if !IsInvalidCredentials(errInvalidCredentials) {
		t.Fatal("generic credential failure was not identified")
	}
	if IsInvalidCredentials(errors.New("database unavailable")) {
		t.Fatal("operational error was classified as an invalid credential")
	}
}

func TestSessionCookieAuthenticationCSRFAndLogout(t *testing.T) {
	config := &config.Config{}
	config.Server.Database.Driver = "sqlite"
	config.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO admins(id,username,password,role,enabled) VALUES(1,'owner','test-hash','admin',1)`); err != nil {
		t.Fatal(err)
	}
	s := &Service{
		db: db, cookieKey: []byte(strings.Repeat("c", 32)), csrfKey: []byte(strings.Repeat("s", 32)),
		adminCookie: "admin_session", userCookie: "user_session", adminMaxAge: time.Hour, userMaxAge: time.Hour,
		adminIdle: time.Hour, userIdle: time.Hour,
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/login", nil)
	r.RemoteAddr = "192.0.2.9:1234"
	identity := account{id: 1, username: "owner", role: "admin", enabled: true, typeName: "admin"}
	if err := s.createSession(w, r, identity); err != nil {
		t.Fatalf("createSession: %v", err)
	}
	cookies := w.Result().Cookies()
	var sessionCookie *http.Cookie
	for _, cookie := range cookies {
		if cookie.Name == "admin_session" {
			sessionCookie = cookie
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie attributes are unsafe: %#v", cookies)
	}
	r.AddCookie(sessionCookie)
	rawID, validCookie := s.verifyCookie(sessionCookie.Value)
	if !validCookie {
		t.Fatal("created session cookie did not verify")
	}
	var sessionCount int
	if err := db.ReadServer(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM admin_sessions WHERE id = ?", hashSessionID(rawID)).Scan(&sessionCount)
	}); err != nil || sessionCount != 1 {
		t.Fatalf("created session count = %d, err %v", sessionCount, err)
	}
	var storedID string
	if err := db.ReadServer(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRowContext(context.Background(), "SELECT id FROM admin_sessions LIMIT 1").Scan(&storedID)
	}); err != nil || storedID != hashSessionID(rawID) {
		t.Fatalf("stored session ID = %q, expected %q, err %v", storedID, hashSessionID(rawID), err)
	}
	secondSessionResponse := httptest.NewRecorder()
	if err := s.createSession(secondSessionResponse, httptest.NewRequest("POST", "/login", nil), identity); err != nil {
		t.Fatalf("create second session: %v", err)
	}
	var secondSessionExpiry int64
	if err := db.ReadServer(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRowContext(context.Background(), "SELECT expires_at FROM admin_sessions ORDER BY created_at DESC, rowid DESC LIMIT 1").Scan(&secondSessionExpiry)
	}); err != nil {
		t.Fatal(err)
	}
	if remaining := time.Until(time.Unix(secondSessionExpiry, 0)); remaining < 59*time.Minute || remaining > time.Hour {
		t.Fatalf("session lifetime changed based on request data = %v; want configured one hour", remaining)
	}
	if principal, _, ok := s.lookupSession(r, "admin", rawID); !ok {
		t.Fatalf("created session row did not resolve: principal=%#v", principal)
	}
	principal, ok := s.Authenticate(r)
	if !ok || principal.ID != 1 || principal.Username != "owner" || principal.Kind != "admin" {
		t.Fatalf("Authenticate = (%#v, %v)", principal, ok)
	}
	token := s.CSRFToken(r)
	if !s.ValidateCSRF(r, token) || s.ValidateCSRF(r, token+"x") || s.ValidateCSRF(httptest.NewRequest("POST", "/", nil), token) {
		t.Fatal("CSRF token should validate only for its original identity")
	}
	badRequest := httptest.NewRequest("GET", "/", nil)
	tampered := "0" + sessionCookie.Value[1:]
	if tampered == sessionCookie.Value {
		tampered = "1" + sessionCookie.Value[1:]
	}
	badRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: tampered})
	if _, ok := s.Authenticate(badRequest); ok {
		t.Fatal("tampered session cookie authenticated")
	}
	logout := httptest.NewRecorder()
	if err := s.Logout(logout, r); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, ok := s.Authenticate(r); ok {
		t.Fatal("revoked session still authenticated")
	}
}

func TestOperatorTokenLoginCreatesPersistentServerAdminSession(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Token = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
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
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO admins(id,username,password,role,is_primary,enabled) VALUES(1,'owner','test-hash','admin',1,1)`); err != nil {
		t.Fatal(err)
	}
	service, err := New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !service.operatorTokenSet || service.operatorTokenHash != sha256.Sum256([]byte(cfg.Server.Token)) {
		t.Fatal("operator token was not cached as a hash")
	}
	var primaryAdminCount int
	if err := db.ReadUsers(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM admins WHERE is_primary=1`).Scan(&primaryAdminCount)
	}); err != nil || primaryAdminCount != 1 {
		t.Fatalf("primary Server Admin rows = %d, err %v", primaryAdminCount, err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader("server_token="+cfg.Server.Token))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.RemoteAddr = "192.0.2.4:4567"
	response := httptest.NewRecorder()
	if err := service.Login(response, request); err != nil {
		t.Fatalf("Login with operator token: %v", err)
	}
	request.AddCookie(response.Result().Cookies()[0])
	principal, ok := service.Authenticate(request)
	if !ok || principal.Kind != "admin" || principal.ID != 1 || principal.Username != "owner" {
		t.Fatalf("operator login principal = %#v, authenticated = %v", principal, ok)
	}
	var method string
	if err := db.ReadServer(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRowContext(context.Background(), `SELECT auth_method FROM admin_sessions`).Scan(&method)
	}); err != nil || method != "server_token" {
		t.Fatalf("stored admin session method = %q, err %v", method, err)
	}

	bad := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader("server_token=invalid"))
	bad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := service.Login(httptest.NewRecorder(), bad); !IsInvalidCredentials(err) {
		t.Fatalf("invalid operator token error = %v", err)
	}
	mixed := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(fmt.Sprintf("server_token=%s&username=owner&password=ignored", cfg.Server.Token)))
	mixed.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := service.Login(httptest.NewRecorder(), mixed); !IsInvalidCredentials(err) {
		t.Fatalf("mixed credential error = %v", err)
	}
}

func TestDurationAndPrincipalSerialization(t *testing.T) {
	for value, want := range map[string]time.Duration{"1d": 24 * time.Hour, "2w": 14 * 24 * time.Hour, "15m": 15 * time.Minute} {
		got, err := parseDuration(value)
		if err != nil || got != want {
			t.Errorf("parseDuration(%q) = %v, %v; want %v", value, got, err, want)
		}
	}
	for _, value := range []string{"0d", "-1w", "bad"} {
		if _, err := parseDuration(value); err == nil {
			t.Errorf("parseDuration(%q) accepted invalid duration", value)
		}
	}
	encoded, err := MarshalPrincipal(Principal{ID: 7, Username: "member", Role: "member", OrgID: 4})
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal(encoded, &result); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"password", "token", "kind"} {
		if _, exists := result[forbidden]; exists {
			t.Errorf("MarshalPrincipal exposed %q", forbidden)
		}
	}
}
