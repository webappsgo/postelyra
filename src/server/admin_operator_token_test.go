package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestOperatorTokenRotationPersistsAndRevokesOnlyOperatorSessions(t *testing.T) {
	const oldToken = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  admin_path: administration\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })

	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Token = oldToken
	cfg.Server.Security.EncryptionKey = testServerEncryptionKey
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
	password := "operator-token-rotation-test-password"
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (id,username,password,enabled,is_primary) VALUES (1,'primary-admin',?,1,1)`, hash); err != nil {
		t.Fatal(err)
	}
	identity, err := auth.New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	login := func(form string) []*http.Cookie {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.RemoteAddr = "192.0.2.20:1234"
		response := httptest.NewRecorder()
		if err := identity.Login(response, request); err != nil {
			t.Fatalf("login failed: %v", err)
		}
		return response.Result().Cookies()
	}
	passwordCookies := login("username=primary-admin&password=" + url.QueryEscape(password))
	_ = login("server_token=" + oldToken)
	server := NewWithDependencies(cfg, db, identity, nil)
	csrfRequest := httptest.NewRequest(http.MethodPost, "/", nil)
	for _, cookie := range passwordCookies {
		csrfRequest.AddCookie(cookie)
	}
	fields := url.Values{
		"current_password": {password},
		"csrf_token":       {identity.CSRFToken(csrfRequest)},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/security/token/regenerate", strings.NewReader(fields.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "text/html")
	for _, cookie := range passwordCookies {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/security" {
		t.Fatalf("operator-token rotation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	securityPage := httptest.NewRequest(http.MethodGet, "/server/administration/security", nil)
	securityPage.Header.Set("Accept", "text/html")
	for _, cookie := range passwordCookies {
		securityPage.AddCookie(cookie)
	}
	for _, cookie := range response.Result().Cookies() {
		securityPage.AddCookie(cookie)
	}
	pageResponse := httptest.NewRecorder()
	server.router.ServeHTTP(pageResponse, securityPage)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("operator-token delivery page = %d %s", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}
	body := pageResponse.Body.String()
	if strings.Contains(body, oldToken) || !strings.Contains(body, "Copy and store this operator token now") {
		t.Fatal("rotation page exposed the old token or omitted the one-time disclosure")
	}
	newToken := cfg.Server.Token
	if !config.ValidOperatorToken(newToken) || newToken == oldToken || strings.Count(body, newToken) != 1 {
		t.Fatal("rotation did not display and install a valid replacement token")
	}
	var passwordSessions, operatorSessions int
	if err := db.ReadServerRow(t.Context(), `SELECT COUNT(*) FROM admin_sessions WHERE auth_method='password'`, nil, &passwordSessions); err != nil {
		t.Fatal(err)
	}
	if err := db.ReadServerRow(t.Context(), `SELECT COUNT(*) FROM admin_sessions WHERE auth_method='server_token'`, nil, &operatorSessions); err != nil {
		t.Fatal(err)
	}
	if passwordSessions != 1 || operatorSessions != 0 {
		t.Fatalf("remaining admin sessions: password=%d operator=%d", passwordSessions, operatorSessions)
	}
	if identity.VerifyOperatorToken(oldToken) || !identity.VerifyOperatorToken(newToken) {
		t.Fatal("rotation did not immediately replace the active operator credential")
	}
	if _, ok := identity.Authenticate(request); !ok {
		t.Fatal("password-authenticated session did not remain usable after rotation")
	}
	stored, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), "secrets.yml"))
	if err != nil || !strings.Contains(string(stored), newToken) {
		t.Fatalf("rotated token not persisted to secrets.yml: err=%v", err)
	}
}
