package server

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func enableDirectUserRoutes(s *Server) {
	s.cfg.Server.Users.Enabled = config.Boolean(true)
	s.router.Get("/server/administration/users", s.handleAdminUsersPage)
	s.router.Post("/server/administration/users", s.handleAdminUsersPage)
	registerAdminUserCreationRoutes(s.apiRoutes, s)
}

func TestDirectUserActivationReturnsOnlyHashedTokenAndConsumesOnce(t *testing.T) {
	t.Setenv("DOMAIN", "")
	server, db := newAllowlistTestServer(t)
	enableDirectUserRoutes(server)
	server.cfg.Server.PublicOrigin = "https://mail.example.test"
	result, err := server.createDirectAdminUser(t.Context(), Principal{ID: 1, Kind: "admin", Username: "operator"}, adminUserCreateRequest{Username: "direct-user", Email: "direct@example.test"})
	if err != nil {
		t.Fatalf("create direct user: %v", err)
	}
	if result.Status != "pending_activation" || result.Delivery != "unavailable" || result.ActivationURL == nil {
		t.Fatalf("create result = %#v", result)
	}
	parsed, err := url.Parse(*result.ActivationURL)
	if err != nil || parsed.Host != "mail.example.test" || !strings.HasPrefix(parsed.Path, "/server/auth/activate/") {
		t.Fatalf("activation URL = %q err=%v", *result.ActivationURL, err)
	}
	token := strings.TrimPrefix(parsed.Path, "/server/auth/activate/")
	digest := sha256.Sum256([]byte(token))
	var storedHash string
	var used sql.NullInt64
	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash,used_at FROM user_activations WHERE user_id=?`, result.ID).Scan(&storedHash, &used); err != nil || storedHash != hex.EncodeToString(digest[:]) || used.Valid {
		t.Fatalf("activation storage hash=%q used=%#v err=%v", storedHash, used, err)
	}
	var password sql.NullString
	var status string
	if err := testUsersStore(t, db).QueryRow(`SELECT password,account_status FROM users WHERE id=?`, result.ID).Scan(&password, &status); err != nil || password.Valid || status != "pending_activation" {
		t.Fatalf("pending account password=%#v status=%q err=%v", password, status, err)
	}
	request := httptest.NewRequest(http.MethodGet, parsed.Path, nil)
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("activation GET = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT used_at FROM user_activations WHERE user_id=?`, result.ID).Scan(&used); err != nil || used.Valid {
		t.Fatalf("activation GET consumed token: used=%#v err=%v", used, err)
	}
	ctx, username, email, err := server.activateDirectUser(t.Context(), token, "direct activation password")
	if err != nil || ctx != result.ID || username != "direct-user" || email != "direct@example.test" {
		t.Fatalf("activate result id=%d username=%q email=%q err=%v", ctx, username, email, err)
	}
	var verified int
	if err := testUsersStore(t, db).QueryRow(`SELECT account_status,verified,used_at FROM users JOIN user_activations ON user_activations.user_id=users.id WHERE users.id=?`, result.ID).Scan(&status, &verified, &used); err != nil || status != "active" || verified != 1 || !used.Valid {
		t.Fatalf("activated account status=%q used=%#v err=%v", status, used, err)
	}
	if _, _, _, err := server.activateDirectUser(t.Context(), token, "direct activation password"); err == nil {
		t.Fatal("activation token was accepted more than once")
	}
}

func TestDirectUserCreationRequiresConfiguredActivationOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "")
	server, db := newAllowlistTestServer(t)
	enableDirectUserRoutes(server)
	server.cfg.Server.PublicOrigin = ""
	_, err := server.createDirectAdminUser(t.Context(), Principal{ID: 1, Kind: "admin", Username: "operator"}, adminUserCreateRequest{Username: "no-origin", Email: "no-origin@example.test"})
	if !errors.Is(err, errPublicOriginRequired) {
		t.Fatalf("creation without origin error = %v", err)
	}
	var users, tokens int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM users WHERE username='no-origin'`).Scan(&users); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_activations`).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	if users != 0 || tokens != 0 {
		t.Fatalf("origin failure created %d users and %d activation tokens", users, tokens)
	}
}

func TestDirectUserCreationEmailsActivationAndHidesURLOnSuccess(t *testing.T) {
	useEmailTemplateConfig(t)
	server, _ := newAllowlistTestServer(t)
	port, messages := startRegistrationSMTP(t)
	enableDirectUserRoutes(server)
	server.cfg.Server.PublicOrigin = "https://mail.example.test"
	server.cfg.Server.FQDN = "mail.example.test"
	server.cfg.Server.Notifications.Email.Enabled = config.Boolean(true)
	server.cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	server.cfg.Server.Notifications.Email.SMTP.Port = port
	server.cfg.Server.Notifications.Email.SMTP.TLS = "none"
	server.cfg.Server.Notifications.Email.From.Name = "Postelyra"
	server.cfg.Server.Notifications.Email.From.Email = "no-reply@mail.example.test"
	result, err := server.createDirectAdminUser(t.Context(), Principal{ID: 1, Kind: "admin", Username: "operator"}, adminUserCreateRequest{Username: "emailed-user", Email: "emailed@example.test", Role: "moderator"})
	if err != nil {
		t.Fatalf("create direct user: %v", err)
	}
	if result.Delivery != "sent" || result.ActivationURL != nil || result.Status != "pending_activation" {
		t.Fatalf("email delivery result = %#v", result)
	}
	message := receiveSMTPMessage(t, messages)
	if !strings.Contains(message, "https://mail.example.test/server/auth/activate/") || !strings.Contains(message, "emailed@example.test") || !strings.Contains(message, "expires in 24 hours") {
		t.Fatalf("activation email omitted required link or identity: %q", message)
	}
}

func TestDirectUserCreateAPIContract(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	enableDirectUserRoutes(server)
	server.cfg.Server.PublicOrigin = "https://mail.example.test"
	request := allowlistAPIRequest(server, http.MethodPost, "/api/v1/server/administration/users", `{"username":"api-direct-user","email":"api-direct@example.test"}`)
	if request.Code != http.StatusCreated {
		t.Fatalf("direct user API create = %d %s", request.Code, compactJSONBody(request.Body.Bytes()))
	}
	var envelope struct {
		Data adminUserCreateResponse `json:"data"`
	}
	if err := json.Unmarshal(request.Body.Bytes(), &envelope); err != nil || envelope.Data.ID < 1 || envelope.Data.Status != "pending_activation" || envelope.Data.ActivationURL == nil || envelope.Data.Delivery != "unavailable" {
		t.Fatalf("direct user API response = %#v err=%v", envelope, err)
	}
	if strings.Contains(compactJSONBody(request.Body.Bytes()), "api-direct@example.test") {
		t.Fatalf("direct user API exposed the full email address: %s", compactJSONBody(request.Body.Bytes()))
	}
}

func TestDirectUserListAPIIsPaginated(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	enableDirectUserRoutes(server)
	server.cfg.Server.PublicOrigin = "https://mail.example.test"
	for _, username := range []string{"page-user-one", "page-user-two"} {
		if _, err := server.createDirectAdminUser(t.Context(), Principal{ID: 1, Kind: "admin", Username: "operator"}, adminUserCreateRequest{Username: username, Email: username + "@example.test"}); err != nil {
			t.Fatalf("create %s: %v", username, err)
		}
	}
	response := allowlistAPIRequest(server, http.MethodGet, "/api/v1/server/administration/users?page=2&limit=1", "")
	body := compactJSONBody(response.Body.Bytes())
	if response.Code != http.StatusOK || !strings.Contains(body, `"pagination":{"limit":1,"page":2,"pages":2,"total":2}`) || !strings.Contains(body, `"items":[`) {
		t.Fatalf("paginated direct user list = %d %s", response.Code, body)
	}
	invalid := allowlistAPIRequest(server, http.MethodGet, "/api/v1/server/administration/users?limit=251", "")
	if invalid.Code != http.StatusBadRequest || !strings.Contains(compactJSONBody(invalid.Body.Bytes()), "INVALID_PAGINATION") {
		t.Fatalf("invalid direct user pagination = %d %s", invalid.Code, compactJSONBody(invalid.Body.Bytes()))
	}
	legacy := allowlistAPIRequest(server, http.MethodGet, "/api/v1/server/administration/users?offset=1", "")
	if legacy.Code != http.StatusBadRequest || !strings.Contains(compactJSONBody(legacy.Body.Bytes()), "INVALID_PAGINATION") {
		t.Fatalf("legacy direct user pagination = %d %s", legacy.Code, compactJSONBody(legacy.Body.Bytes()))
	}
}
