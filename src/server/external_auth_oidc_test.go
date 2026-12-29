package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestOIDCStartUsesDiscoveryPKCEStateAndNonce(t *testing.T) {
	var issuer string
	metadata := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 issuer,
			"authorization_endpoint": issuer + "/authorize",
			"token_endpoint":         issuer + "/token",
			"jwks_uri":               issuer + "/keys",
		})
	}))
	defer metadata.Close()
	issuer = metadata.URL

	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	enabled := config.Boolean(true)
	cfg.Server.Auth.OIDC.Enabled = enabled
	cfg.Server.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "corp", Enabled: &enabled, Issuer: issuer, ClientID: "mail", ClientSecret: "client-secret", Scopes: []string{"openid", "profile"}, DiscoveryCacheTTL: "1h"}}
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	request := httptest.NewRequest(http.MethodGet, "/server/auth/oidc/corp", nil)
	request.Host = "mail.example.test"
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusFound {
		t.Fatalf("OIDC start = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	redirect, err := url.Parse(response.Header().Get("Location"))
	issuerURL, issuerErr := url.Parse(issuer)
	if err != nil || issuerErr != nil || redirect.Host != issuerURL.Host || redirect.Path != "/authorize" {
		t.Fatalf("authorization redirect = %q, %v", response.Header().Get("Location"), err)
	}
	query := redirect.Query()
	if query.Get("response_type") != "code" || query.Get("state") == "" || query.Get("nonce") == "" || query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") == "" {
		t.Fatalf("authorization request omitted a required OIDC control: %v", query)
	}
	callback, err := url.Parse(query.Get("redirect_uri"))
	if err != nil || callback.Host != "mail.example.test" || callback.Path != "/server/auth/oidc/corp/callback" {
		t.Fatalf("OIDC redirect URI = %q, %v", query.Get("redirect_uri"), err)
	}
	var savedProvider string
	var expiresAt int64
	if err := testUsersStore(t, db).QueryRow(`SELECT provider,expires_at FROM external_auth_transactions WHERE state_hash=?`, externalValueHash(query.Get("state"))).Scan(&savedProvider, &expiresAt); err != nil || savedProvider != "oidc:corp" || expiresAt <= time.Now().Unix() {
		t.Fatalf("OIDC transaction = %q %d, %v", savedProvider, expiresAt, err)
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/oidc/corp", nil)
	apiRequest.Host = "mail.example.test"
	apiRequest.Header.Set("Accept", "application/json")
	apiResponse := httptest.NewRecorder()
	s.router.ServeHTTP(apiResponse, apiRequest)
	var apiBody struct {
		Data struct {
			RedirectURL string `json:"redirect_url"`
			RequestID   string `json:"request_id"`
		} `json:"data"`
	}
	if apiResponse.Code != http.StatusOK || json.Unmarshal(apiResponse.Body.Bytes(), &apiBody) != nil || apiBody.Data.RequestID == "" {
		t.Fatalf("OIDC API start = %d %s", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()))
	}
	apiRedirect, err := url.Parse(apiBody.Data.RedirectURL)
	if err != nil || apiRedirect.Query().Get("state") == "" || apiRedirect.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("OIDC API redirect = %q, %v", apiBody.Data.RedirectURL, err)
	}
	var apiRequestHash, apiProvider string
	if err := testUsersStore(t, db).QueryRow(`SELECT api_request_hash,provider FROM external_auth_transactions WHERE state_hash=?`, externalValueHash(apiRedirect.Query().Get("state"))).Scan(&apiRequestHash, &apiProvider); err != nil || apiRequestHash != externalValueHash(apiBody.Data.RequestID) || apiProvider != "oidc:corp" {
		t.Fatalf("OIDC API transaction binding = %q %q, %v", apiRequestHash, apiProvider, err)
	}
	poll := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/oidc/corp/callback", strings.NewReader(`{"request_id":"`+apiBody.Data.RequestID+`"}`))
	poll.Header.Set("Content-Type", "application/json")
	poll.Header.Set("Accept", "application/json")
	pollResponse := httptest.NewRecorder()
	s.router.ServeHTTP(pollResponse, poll)
	if pollResponse.Code != http.StatusAccepted || !strings.Contains(compactJSONBody(pollResponse.Body.Bytes()), `"status":"pending"`) {
		t.Fatalf("OIDC API exchange while browser is pending = %d %s", pollResponse.Code, compactJSONBody(pollResponse.Body.Bytes()))
	}
	deniedCallback := httptest.NewRequest(http.MethodGet, "/server/auth/oidc/corp/callback?state="+url.QueryEscape(apiRedirect.Query().Get("state"))+"&error=access_denied", nil)
	deniedCallback.Host = "mail.example.test"
	deniedResponse := httptest.NewRecorder()
	s.router.ServeHTTP(deniedResponse, deniedCallback)
	if deniedResponse.Code != http.StatusUnauthorized {
		t.Fatalf("denied OIDC browser callback = %d %s", deniedResponse.Code, compactJSONBody(deniedResponse.Body.Bytes()))
	}
	repeatedPending := httptest.NewRecorder()
	repeatedPendingRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/oidc/corp/callback", strings.NewReader(`{"request_id":"`+apiBody.Data.RequestID+`"}`))
	repeatedPendingRequest.Header.Set("Content-Type", "application/json")
	repeatedPendingRequest.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(repeatedPending, repeatedPendingRequest)
	if repeatedPending.Code != http.StatusBadRequest {
		t.Fatalf("OIDC exchange after provider denial = %d %s", repeatedPending.Code, compactJSONBody(repeatedPending.Body.Bytes()))
	}
	time.Sleep(5500 * time.Millisecond)
	failedPoll := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/oidc/corp/callback", strings.NewReader(`{"request_id":"`+apiBody.Data.RequestID+`"}`))
	failedPoll.Header.Set("Content-Type", "application/json")
	failedPoll.Header.Set("Accept", "application/json")
	failedPollResponse := httptest.NewRecorder()
	s.router.ServeHTTP(failedPollResponse, failedPoll)
	if failedPollResponse.Code != http.StatusBadRequest {
		t.Fatalf("OIDC API exchange after provider denial = %d %s", failedPollResponse.Code, compactJSONBody(failedPollResponse.Body.Bytes()))
	}
}

func TestExternalOIDCAccountResolutionRequiresAdminMappingAndSyncsUserRole(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Users.Enabled = config.Boolean(true)
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(username,password,role,enabled,source,external_id) VALUES('sso-admin','','admin',1,'oidc:corp','subject-admin')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(username,password,role,enabled,source,external_id) VALUES('sso-user','','user',1,'oidc:corp','subject-user')`); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: cfg, db: db}
	provider := config.OIDCProviderConfig{AdminGroups: []string{"server-admins"}, RoleMapping: map[string][]string{"moderator": {"support"}, "user": {"employees"}}}
	kind, id, err := s.resolveExternalOIDCAccount(t.Context(), nil, provider, "oidc:corp", "subject-admin", []string{"employees"})
	if err == nil || kind != "" || id != 0 {
		t.Fatalf("unmapped admin groups resolved to %q/%d: %v", kind, id, err)
	}
	kind, id, err = s.resolveExternalOIDCAccount(t.Context(), nil, provider, "oidc:corp", "subject-admin", []string{"server-admins"})
	if err != nil || kind != "admin" || id != 1 {
		t.Fatalf("mapped admin identity = %q/%d, %v", kind, id, err)
	}
	kind, id, err = s.resolveExternalOIDCAccount(t.Context(), nil, provider, "oidc:corp", "subject-user", []string{"support"})
	if err != nil || kind != "user" || id != 1 {
		t.Fatalf("mapped user identity = %q/%d, %v", kind, id, err)
	}
	var role, groups string
	if err := testUsersStore(t, db).QueryRow(`SELECT server_roles.name,users.groups FROM users JOIN server_roles ON server_roles.id=users.role_id WHERE users.id=?`, id).Scan(&role, &groups); err != nil || role != "moderator" || !strings.Contains(groups, "support") {
		t.Fatalf("synced user role/groups = %q/%q, %v", role, groups, err)
	}
}

func TestExternalOIDCStateCanOnlyBeConsumedOnce(t *testing.T) {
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
	state := "unpredictable-state-value"
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO external_auth_transactions(state_hash,provider,nonce,code_verifier,expires_at,created_at) VALUES(?,?,?,?,?,?)`, externalValueHash(state), "oidc:corp", "nonce", strings.Repeat("v", 43), time.Now().Add(time.Minute).Unix(), time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	s := &Server{db: db}
	transaction, err := s.consumeExternalOIDCTransaction(t.Context(), state, "corp")
	if err != nil || transaction.Nonce != "nonce" || transaction.CodeVerifier != strings.Repeat("v", 43) {
		t.Fatalf("consume OIDC transaction = %#v, %v", transaction, err)
	}
	if _, err := s.consumeExternalOIDCTransaction(t.Context(), state, "corp"); err == nil {
		t.Fatal("OIDC transaction was accepted twice")
	}
}

func TestExternalOIDCUsernameNormalizationAndProvisioning(t *testing.T) {
	if got := normalizeExternalUsername("@person@example.test", "fallback"); got != "person" {
		t.Fatalf("normalized email username = %q", got)
	}
	if got := normalizeExternalUsername("", "member@example.test"); got != "member" {
		t.Fatalf("email fallback username = %q", got)
	}
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Users.Enabled = config.Boolean(true)
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	secret, err := randomExternalValue(32)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO external_auth_pre_sessions(token_hash,provider,external_id,account_kind,username_candidate,email,display_name,groups,role,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, externalValueHash(secret), "oidc:corp", "subject-1", "user", "external1", "member@example.test", "Member", `[]`, "user", time.Now().Add(time.Minute).Unix(), time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	pre := externalOIDCPreSession{TokenHash: externalValueHash(secret), Provider: "oidc:corp", ExternalID: "subject-1", AccountKind: "user", Email: "member@example.test", DisplayName: "Member", Groups: `[]`, Role: "user", ExpiresAt: time.Now().Add(time.Minute).Unix()}
	kind, id, err := s.createExternalOIDCAccount(t.Context(), pre, "external1")
	if err != nil || kind != "user" || id < 1 {
		t.Fatalf("create external account = %q, %d, %v", kind, id, err)
	}
	var source, externalID, username string
	if err := testUsersStore(t, db).QueryRow(`SELECT source,external_id,username FROM users WHERE id=?`, id).Scan(&source, &externalID, &username); err != nil || source != "oidc:corp" || externalID != "subject-1" || username != "external1" {
		t.Fatalf("created external account identity = %q %q %q, %v", source, externalID, username, err)
	}
	var remaining int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM external_auth_pre_sessions WHERE token_hash=?`, externalValueHash(secret)).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("pre-auth session remained after account creation: %d, %v", remaining, err)
	}
}
