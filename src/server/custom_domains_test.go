package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

type customDomainLifecycleAuth struct {
	orgID int64
}

func (customDomainLifecycleAuth) UserHasPermission(context.Context, int64, string) (bool, error) {
	return true, nil
}

func (a customDomainLifecycleAuth) Authenticate(r *http.Request) (Principal, bool) {
	switch r.Header.Get("X-Test-Identity") {
	case "user":
		return Principal{ID: 7, Kind: "user", Username: "panel-user", OrgID: a.orgID}, true
	case "other-user":
		return Principal{ID: 8, Kind: "user", Username: "other-user"}, true
	case "admin":
		return Principal{ID: 1, Kind: "admin", Username: "operator", Role: "admin"}, true
	default:
		return Principal{}, false
	}
}

func (a customDomainLifecycleAuth) AuthenticateAPI(r *http.Request) (Principal, bool) {
	switch r.Header.Get("Authorization") {
	case "Bearer domain-user-token":
		return Principal{ID: 7, Kind: "user", Username: "panel-user", OrgID: a.orgID, Scope: "read-write"}, true
	case "Bearer domain-user-read-token":
		return Principal{ID: 7, Kind: "user", Username: "panel-user", OrgID: a.orgID, Scope: "read"}, true
	case "Bearer domain-other-user-token":
		return Principal{ID: 8, Kind: "user", Username: "other-user", Scope: "read-write"}, true
	case "Bearer domain-org-token":
		return Principal{ID: a.orgID, OrgID: a.orgID, Kind: "org", Username: "example-org", Scope: "read-write"}, true
	case "Bearer domain-admin-token":
		return Principal{ID: 1, Kind: "admin", Username: "operator", Role: "admin", Scope: "global"}, true
	default:
		return Principal{}, false
	}
}

func (customDomainLifecycleAuth) Login(http.ResponseWriter, *http.Request) error  { return nil }
func (customDomainLifecycleAuth) Logout(http.ResponseWriter, *http.Request) error { return nil }
func (customDomainLifecycleAuth) SetupRequired() (bool, error)                    { return false, nil }
func (customDomainLifecycleAuth) VerifySetupToken(string) error                   { return nil }
func (customDomainLifecycleAuth) CompleteSetup(http.ResponseWriter, *http.Request, SetupInput) (SetupResult, error) {
	return SetupResult{}, nil
}
func (customDomainLifecycleAuth) CSRFToken(*http.Request) string { return "csrf" }
func (customDomainLifecycleAuth) ValidateCSRF(_ *http.Request, token string) bool {
	return token == "csrf"
}

func TestCustomDomainRoutesEnforceOwnerScopeAndInputRules(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "custom-domain-routes.db")
	enabled := config.Boolean(true)
	cfg.Server.Features.CustomDomains.AllowApex = &enabled
	cfg.Server.Features.CustomDomains.AllowSubdomain = &enabled
	cfg.Server.Features.CustomDomains.VerificationTTL = "24h"
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (id,username,email,password) VALUES (7,'panel-user','user@example.net','hash'),(8,'other-user','other@example.net','hash')`); err != nil {
		t.Fatal(err)
	}
	store := NewSQLPanelStore(db)
	if err := store.CreateOrganization(context.Background(), Principal{ID: 7, Kind: "user"}, "Example Org", "example-org"); err != nil {
		t.Fatal(err)
	}
	org, err := store.GetOrganization(context.Background(), Principal{ID: 7, Kind: "user"}, "example-org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO org_members (org_id,user_id,role) VALUES (?,8,'member')`, org.ID); err != nil {
		t.Fatal(err)
	}
	server := NewWithDependencies(cfg, db, customDomainLifecycleAuth{orgID: org.ID}, store)

	request := func(method, path, body, identity, bearer, contentType string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if identity != "" {
			req.Header.Set("Accept", "text/html")
		} else {
			req.Header.Set("Accept", "application/json")
		}
		if identity != "" {
			req.Header.Set("X-Test-Identity", identity)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, req)
		return response
	}
	api := func(method, path, body, token string) *httptest.ResponseRecorder {
		return request(method, path, body, "", token, "application/json")
	}

	form := url.Values{"csrf_token": {"invalid"}, "domain": {"user.example.net"}}
	if response := request(http.MethodPost, "/users/domains/add", form.Encode(), "user", "", "application/x-www-form-urlencoded"); response.Code != http.StatusForbidden {
		t.Fatalf("user domain form without valid CSRF = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	form.Set("csrf_token", "csrf")
	if response := request(http.MethodPost, "/users/domains/add", form.Encode(), "user", "", "application/x-www-form-urlencoded"); response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/domains/user.example.net" {
		t.Fatalf("user domain form create = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodGet, "/users/domains/add", "", "user", "", ""); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `action="/users/domains/add"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `name="domain"`) {
		t.Fatalf("user custom-domain add form = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodGet, "/users/domains/user.example.net/ssl", "", "user", "", ""); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `action="/users/domains/user.example.net/ssl/renew"`) {
		t.Fatalf("user custom-domain SSL page lacks renewal form = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodPost, "/users/domains/user.example.net/ssl/renew", "", "user", "", "application/x-www-form-urlencoded"); response.Code != http.StatusForbidden {
		t.Fatalf("user SSL renewal without valid CSRF = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodGet, "/users/domains/user.example.net/delete", "", "user", "", ""); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `action="/users/domains/user.example.net/delete"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `name="csrf_token"`) {
		t.Fatalf("user custom-domain delete confirmation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodGet, "/users/domains/user.example.net/delete", "", "other-user", "", ""); response.Code != http.StatusNotFound {
		t.Fatalf("other user sees custom-domain delete confirmation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodGet, "/users/domains/user.example.net", "", "other-user", "", ""); response.Code != http.StatusNotFound {
		t.Fatalf("other user reads owned domain page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	if response := api(http.MethodPost, "/api/v1/users/domains", `{"domain":"invalid domain"}`, "domain-user-token"); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid user domain = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := api(http.MethodPost, "/api/v1/users/domains", `{"domain":"read-only.example.net"}`, "domain-user-read-token"); response.Code != http.StatusForbidden {
		t.Fatalf("read-only token creates domain = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := api(http.MethodPost, "/api/v1/users/domains", `{"domain":"unknown.example.net","extra":true}`, "domain-user-token"); response.Code != http.StatusBadRequest {
		t.Fatalf("custom-domain API accepts unknown fields = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := api(http.MethodPost, "/api/v1/users/domains", `{"domain":"other.example.net"}`, "domain-other-user-token"); response.Code != http.StatusCreated {
		t.Fatalf("other user creates own domain = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := api(http.MethodGet, "/api/v1/users/domains/other.example.net", "", "domain-user-token"); response.Code != http.StatusNotFound {
		t.Fatalf("user reads another user's domain = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	sslPath := "/api/v1/users/domains/other.example.net/ssl"
	if response := api(http.MethodPost, sslPath, `{"challenge":"auto","unexpected":true}`, "domain-other-user-token"); response.Code != http.StatusBadRequest || strings.Contains(compactJSONBody(response.Body.Bytes()), "DOMAIN_NOT_VERIFIED") {
		t.Fatalf("custom-domain SSL API accepts unknown fields = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := api(http.MethodPost, sslPath, `{"challenge":"auto"} {}`, "domain-other-user-token"); response.Code != http.StatusBadRequest || strings.Contains(compactJSONBody(response.Body.Bytes()), "DOMAIN_NOT_VERIFIED") {
		t.Fatalf("custom-domain SSL API accepts trailing JSON = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := api(http.MethodPost, sslPath, `{"challenge":"auto"}`, "domain-other-user-token"); strings.Contains(compactJSONBody(response.Body.Bytes()), `"code":"INVALID_REQUEST"`) {
		t.Fatalf("valid custom-domain SSL request was rejected as malformed = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	orgPath := "/api/v1/orgs/example-org/domains"
	if response := request(http.MethodGet, "/orgs/example-org/domains/add", "", "user", "", ""); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `action="/orgs/example-org/domains/add"`) {
		t.Fatalf("organization custom-domain add form = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	orgForm := url.Values{"csrf_token": {"invalid"}, "domain": {"web.org.example.net"}}
	if response := request(http.MethodPost, "/orgs/example-org/domains/add", orgForm.Encode(), "user", "", "application/x-www-form-urlencoded"); response.Code != http.StatusForbidden {
		t.Fatalf("organization domain form without valid CSRF = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	orgForm.Set("csrf_token", "csrf")
	if response := request(http.MethodPost, "/orgs/example-org/domains/add", orgForm.Encode(), "user", "", "application/x-www-form-urlencoded"); response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/orgs/example-org/domains/web.org.example.net" {
		t.Fatalf("organization domain form create = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := api(http.MethodPost, orgPath, `{"domain":"org.example.net"}`, "domain-user-token"); response.Code != http.StatusCreated || !strings.Contains(compactJSONBody(response.Body.Bytes()), "_verify.org.example.net") {
		t.Fatalf("organization owner creates domain = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodGet, "/orgs/example-org/domains/org.example.net/ssl", "", "user", "", ""); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `action="/orgs/example-org/domains/org.example.net/ssl/renew"`) {
		t.Fatalf("organization custom-domain SSL page lacks renewal form = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodPost, "/orgs/example-org/domains/org.example.net/ssl/renew", "", "user", "", "application/x-www-form-urlencoded"); response.Code != http.StatusForbidden {
		t.Fatalf("organization SSL renewal without valid CSRF = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := api(http.MethodGet, orgPath, "", "domain-user-token"); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "org.example.net") {
		t.Fatalf("organization owner lists domains = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := api(http.MethodGet, orgPath, "", "domain-org-token"); response.Code != http.StatusForbidden {
		t.Fatalf("organization token lists owner/admin-only domains = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := api(http.MethodGet, orgPath, "", "domain-other-user-token"); response.Code != http.StatusForbidden {
		t.Fatalf("organization member lists owner/admin-only domains = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodGet, "/orgs/example-org/domains", "", "other-user", "", ""); response.Code != http.StatusNotFound {
		t.Fatalf("organization member opens owner/admin-only domain page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodGet, "/orgs/example-org/domains/org.example.net/delete", "", "user", "", ""); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `action="/orgs/example-org/domains/org.example.net/delete"`) {
		t.Fatalf("organization custom-domain delete confirmation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	if response := api(http.MethodGet, "/api/v1/server/administration/domains", "", "domain-admin-token"); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "org.example.net") {
		t.Fatalf("admin lists all owners' domains = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := api(http.MethodDelete, "/api/v1/server/administration/domains/org.example.net", "", "domain-admin-token"); response.Code != http.StatusOK {
		t.Fatalf("admin deletes organization domain = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := api(http.MethodGet, "/api/v1/orgs/example-org/domains/org.example.net", "", "domain-org-token"); response.Code != http.StatusForbidden {
		t.Fatalf("organization member domain lookup = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	item, err := server.domains.Get(context.Background(), "user", 8, "other.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`DROP TABLE custom_domain_audit`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`DROP TABLE custom_domains`); err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	server.renderCustomDomainWithVerification(page, httptest.NewRequest(http.MethodGet, "/users/domains/other.example.net", nil), context.Background(), "user", 8, item, "/users/domains")
	if page.Code != http.StatusServiceUnavailable {
		t.Fatalf("custom-domain page ignored verification-token read failure: %d %s", page.Code, page.Body.String())
	}
}
