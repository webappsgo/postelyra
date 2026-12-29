package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

type recoveryTestAuth struct{ panelTestAuth }

func (recoveryTestAuth) AllowRateRequest(*http.Request, string, int, time.Duration) (bool, int64, error) {
	return true, 0, nil
}

func newRecoveryTestServer(t *testing.T) (*Server, *database.DB) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.PublicOrigin = "https://mail.example.test"
	cfg.Server.Users.Enabled = config.Boolean(true)
	cfg.Server.Users.Roles.Available = []string{"admin", "moderator", "user"}
	cfg.Server.Users.Roles.Default = "user"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.RateLimit.Auth.PasswordReset.Requests = 3
	cfg.Server.RateLimit.Auth.PasswordReset.Window = 3600
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	return NewWithAuthenticator(cfg, db, recoveryTestAuth{}), db
}

func TestPasswordResetAPIUsesGenericResponseAndRemovesUndeliveredToken(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	hash, err := auth.HashPassword("recovery test password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,enabled) VALUES ('mail-user','user@example.test',?,1)`, hash); err != nil {
		t.Fatal(err)
	}
	s.cfg.Server.Notifications.Email.Enabled = config.Boolean(true)
	request := func(identifier string) *httptest.ResponseRecorder {
		body := `{"identifier":"` + identifier + `"}`
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/forgot", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, r)
		return w
	}
	known := request("user@example.test")
	unknown := request("missing@example.test")
	if known.Code != http.StatusAccepted || unknown.Code != known.Code || compactJSONBody(known.Body.Bytes()) != compactJSONBody(unknown.Body.Bytes()) {
		t.Fatalf("reset request responses differ: known=(%d %s), unknown=(%d %s)", known.Code, compactJSONBody(known.Body.Bytes()), unknown.Code, compactJSONBody(unknown.Body.Bytes()))
	}
	var count int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM password_resets`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("reset rows = %d, err=%v", count, err)
	}
}

func TestRecoveryAPIsStayGenericWhenEmailIsUnavailable(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	for _, route := range []struct {
		path string
		body string
	}{
		{"/api/v1/server/auth/password/forgot", `{"identifier":"person@example.test"}`},
		{"/api/v1/server/auth/username/forgot", `{"email":"person@example.test"}`},
	} {
		request := httptest.NewRequest(http.MethodPost, route.path, strings.NewReader(route.body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusAccepted || !strings.Contains(compactJSONBody(response.Body.Bytes()), "If an account matches") {
			t.Fatalf("%s returned %d %s", route.path, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
	var resetCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM password_resets`).Scan(&resetCount); err != nil || resetCount != 0 {
		t.Fatalf("unavailable email created %d password reset rows, err=%v", resetCount, err)
	}
}

func TestPasswordResetIsSingleUseAndInvalidatesSessions(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.cfg.Server.Notifications.Email.Enabled = config.Boolean(true)
	forgotPage := httptest.NewRecorder()
	s.router.ServeHTTP(forgotPage, httptest.NewRequest(http.MethodGet, "/server/auth/password/forgot", nil))
	if forgotPage.Code != http.StatusOK || !strings.Contains(compactJSONBody(forgotPage.Body.Bytes()), `name="identifier"`) {
		t.Fatalf("password forgot page = %d %s", forgotPage.Code, compactJSONBody(forgotPage.Body.Bytes()))
	}
	forgotPost := httptest.NewRequest(http.MethodPost, "/server/auth/password/forgot", strings.NewReader("identifier=admin%40example.test"))
	forgotPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	forgotPostResponse := httptest.NewRecorder()
	s.router.ServeHTTP(forgotPostResponse, forgotPost)
	if forgotPostResponse.Code != http.StatusForbidden {
		t.Fatalf("forgot form without CSRF = %d, want %d", forgotPostResponse.Code, http.StatusForbidden)
	}
	invalidLink := httptest.NewRequest(http.MethodGet, "/server/auth/password/reset?token=an-invalid-one-time-token-value", nil)
	invalidResponse := httptest.NewRecorder()
	s.router.ServeHTTP(invalidResponse, invalidLink)
	if invalidResponse.Code != http.StatusNotFound {
		t.Fatalf("invalid reset link GET = %d, want 404", invalidResponse.Code)
	}
	if invalidResponse.Header().Get("Referrer-Policy") != "no-referrer" || invalidResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("reset link response headers: Referrer-Policy=%q Cache-Control=%q", invalidResponse.Header().Get("Referrer-Policy"), invalidResponse.Header().Get("Cache-Control"))
	}
	originalHash, err := auth.HashPassword("original recovery password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := testUsersStore(t, db).Exec(`INSERT INTO admins (username,email,password,enabled) VALUES ('reset-admin','admin@example.test',?,1)`, originalHash)
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testServerStore(t, db).Exec(`INSERT INTO admin_sessions (id,admin_id,ip_address,user_agent,created_at,expires_at,last_active) VALUES ('session-hash',?,'192.0.2.1','test',1,9999999999,1)`, adminID); err != nil {
		t.Fatal(err)
	}
	token := "one-time-password-reset-token-for-test"
	digest := sha256.Sum256([]byte(token))
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO password_resets (token_hash,user_type,user_id,created_at,expires_at) VALUES (?,'admin',?,?,?)`, hex.EncodeToString(digest[:]), adminID, time.Now().Unix(), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := s.consumePasswordReset(context.Background(), token, "replacement recovery password"); err != nil {
		t.Fatalf("consumePasswordReset: %v", err)
	}
	var encoded string
	if err := testUsersStore(t, db).QueryRow(`SELECT password FROM admins WHERE id=?`, adminID).Scan(&encoded); err != nil {
		t.Fatal(err)
	}
	if valid, err := auth.VerifyPassword(encoded, "replacement recovery password"); err != nil || !valid {
		t.Fatalf("reset password verification = valid:%t err:%v", valid, err)
	}
	var sessions int
	if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM admin_sessions WHERE admin_id=?`, adminID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("remaining admin sessions = %d, err=%v", sessions, err)
	}
	if err := s.consumePasswordReset(context.Background(), token, "another replacement password"); err == nil {
		t.Fatal("consumed reset token was accepted a second time")
	}
}

func TestPasswordResetAPIConsumesTokenAndChangesPassword(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	originalHash, err := auth.HashPassword("original api recovery password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := testUsersStore(t, db).Exec(`INSERT INTO admins (username,email,password,enabled) VALUES ('api-reset-admin','api-reset@example.test',?,1)`, originalHash)
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	token := "one-time-api-password-reset-token"
	digest := sha256.Sum256([]byte(token))
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO password_resets (token_hash,user_type,user_id,created_at,expires_at) VALUES (?,'admin',?,?,?)`, hex.EncodeToString(digest[:]), adminID, time.Now().Unix(), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/reset", strings.NewReader(`{"token":"`+token+`","new_password":"replacement api password"}`))
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	response := request()
	if response.Code != http.StatusOK {
		t.Fatalf("password reset API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var encoded string
	if err := testUsersStore(t, db).QueryRow(`SELECT password FROM admins WHERE id=?`, adminID).Scan(&encoded); err != nil {
		t.Fatal(err)
	}
	if valid, err := auth.VerifyPassword(encoded, "replacement api password"); err != nil || !valid {
		t.Fatalf("reset API password verification = valid:%t err:%v", valid, err)
	}
	if replay := request(); replay.Code != http.StatusNotFound {
		t.Fatalf("password reset API replay = %d %s, want an invalid-token response", replay.Code, compactJSONBody(replay.Body.Bytes()))
	}
}

func TestUsernameReminderSendsOnlyToMatchingVerifiedAccounts(t *testing.T) {
	useEmailTemplateConfig(t)
	s, db := newRecoveryTestServer(t)
	port, messages := startRegistrationSMTP(t)
	s.cfg.Server.FQDN = "mail.example.test"
	s.cfg.Server.Notifications.Email.Enabled = config.Boolean(true)
	s.cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	s.cfg.Server.Notifications.Email.SMTP.Port = port
	s.cfg.Server.Notifications.Email.SMTP.TLS = "none"
	s.cfg.Server.Notifications.Email.From.Name = "Postelyra"
	s.cfg.Server.Notifications.Email.From.Email = "no-reply@mail.example.test"
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,enabled,verified) VALUES ('reminder-user','reminder@example.test','not-used',1,1)`); err != nil {
		t.Fatal(err)
	}
	request := func(email string) *httptest.ResponseRecorder {
		body := `{"email":"` + email + `"}`
		r := httptest.NewRequest(http.MethodPost, "http://mail.example.test/api/v1/server/auth/username/forgot", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, r)
		return response
	}
	known := request("reminder@example.test")
	unknown := request("missing@example.test")
	if known.Code != http.StatusAccepted || unknown.Code != known.Code || compactJSONBody(known.Body.Bytes()) != compactJSONBody(unknown.Body.Bytes()) || strings.Contains(compactJSONBody(known.Body.Bytes()), "reminder-user") {
		t.Fatalf("username reminder responses reveal account existence: known=(%d %s), unknown=(%d %s)", known.Code, compactJSONBody(known.Body.Bytes()), unknown.Code, compactJSONBody(unknown.Body.Bytes()))
	}
	message := receiveSMTPMessage(t, messages)
	if !strings.Contains(strings.ReplaceAll(message, "=\r\n", ""), "reminder-user") {
		t.Fatalf("username reminder email omitted the username: %s", message)
	}
	select {
	case message := <-messages:
		t.Fatalf("unknown address received a reminder email: %s", message)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestUsernameReminderPageHidesEmailFormWithoutSMTP(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/auth/username/forgot", nil)
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Email features require SMTP configuration") || strings.Contains(compactJSONBody(response.Body.Bytes()), `name="email"`) {
		t.Fatalf("username reminder page without SMTP = %d, email form visible or guidance missing: %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
