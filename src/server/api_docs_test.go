package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestAPIDocumentationRoutesAndAliasParity(t *testing.T) {
	s := testServer()
	for _, path := range []string{"/server/docs/swagger", "/server/docs/graphql"} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Accept", "text/html")
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/html") {
			t.Errorf("GET %s = %d %q", path, response.Code, response.Header().Get("Content-Type"))
		}
	}
	canonical := httptest.NewRecorder()
	canonicalRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil)
	canonicalRequest.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(canonical, canonicalRequest)
	alias := httptest.NewRecorder()
	aliasRequest := httptest.NewRequest(http.MethodGet, "/api/swagger", nil)
	aliasRequest.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(alias, aliasRequest)
	if canonical.Code != http.StatusOK || alias.Code != canonical.Code || compactJSONBody(alias.Body.Bytes()) != compactJSONBody(canonical.Body.Bytes()) || alias.Header().Get("Content-Type") != canonical.Header().Get("Content-Type") {
		t.Fatalf("OpenAPI alias differs from canonical: canonical=%d alias=%d", canonical.Code, alias.Code)
	}
	var document struct {
		OpenAPI string                    `json:"openapi"`
		Paths   map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(canonical.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if document.OpenAPI != "3.1.0" || document.Paths["/api/v1"] == nil || document.Paths["/api/v1/mail/domains"] == nil || document.Paths["/api/v1/server/graphql"] == nil {
		t.Fatalf("OpenAPI route inventory missing expected paths: %v", document.Paths)
	}
	if document.Paths["/api/v1/server/administration/security/auth/oidc/providers"] != nil {
		t.Fatal("OpenAPI document must not expose operator-only provider management routes")
	}
	for _, path := range []string{"/api/v1/orgs", "/api/v1/orgs/{slug}", "/api/v1/orgs/{slug}/settings", "/api/v1/orgs/{slug}/members", "/api/v1/orgs/{slug}/members/{member_id}", "/api/v1/orgs/{slug}/invites", "/api/v1/orgs/{slug}/invites/{invite_id}"} {
		if document.Paths[path] == nil {
			t.Errorf("OpenAPI Org route is missing: %s", path)
			continue
		}
		for method, value := range document.Paths[path] {
			operation, ok := value.(map[string]any)
			if !ok || operation["x-mounted-when"] != "PART 35 Organizations enabled" {
				t.Errorf("OpenAPI Org route %s %s lacks PART 35 mounting metadata: %#v", method, path, value)
			}
		}
	}
	tokenPath := document.Paths["/api/v1/users/tokens"]
	if tokenPath == nil {
		t.Fatal("OpenAPI user-token collection route is missing")
	}
	createOperation, ok := tokenPath["post"].(map[string]any)
	if !ok {
		t.Fatal("OpenAPI user-token create operation is missing")
	}
	requestBody, ok := createOperation["requestBody"].(map[string]any)
	if !ok {
		t.Fatal("OpenAPI user-token create request schema is missing")
	}
	requestContent := requestBody["content"].(map[string]any)["application/json"].(map[string]any)
	requestSchema := requestContent["schema"].(map[string]any)
	requestProperties := requestSchema["properties"].(map[string]any)
	if requestProperties["name"] == nil || requestProperties["scope"] == nil || requestProperties["expires_in"] == nil || requestProperties["expires_at"] == nil {
		t.Fatalf("OpenAPI user-token request fields are incomplete: %v", requestProperties)
	}
	sslOperation, ok := document.Paths["/api/v1/users/domains/{domain}/ssl"]["post"].(map[string]any)
	if !ok {
		t.Fatal("OpenAPI user custom-domain SSL operation is missing")
	}
	sslRequest := sslOperation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["properties"].(map[string]any)
	if sslRequest["challenge"] == nil || sslRequest["provider"] == nil || sslRequest["credentials"] == nil {
		t.Fatalf("OpenAPI custom-domain SSL request fields are incomplete: %v", sslRequest)
	}
	sslResponse := sslOperation["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["properties"].(map[string]any)["data"].(map[string]any)["properties"].(map[string]any)
	if sslResponse["ssl_status"] == nil || sslResponse["ssl_expires_at"] == nil {
		t.Fatalf("OpenAPI custom-domain SSL response fields are incomplete: %v", sslResponse)
	}
	responses := createOperation["responses"].(map[string]any)
	responseContent := responses["201"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	responseSchema := responseContent["schema"].(map[string]any)["properties"].(map[string]any)
	responseData := responseSchema["data"].(map[string]any)["properties"].(map[string]any)
	if responseData["token"] == nil {
		t.Fatalf("OpenAPI create response does not document one-time token value: %v", responseData)
	}
	query := httptest.NewRecorder()
	queryRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ listMailForwards(parameters:{org_id:\"3\"}) }"}`))
	queryRequest.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(query, queryRequest)
	queryBody := compactJSONBody(query.Body.Bytes())
	if query.Code != http.StatusOK || !strings.Contains(queryBody, "Cannot query field") || !strings.Contains(queryBody, "listMailForwards") {
		t.Fatalf("protected GraphQL read was not excluded from the public schema: %d %s", query.Code, queryBody)
	}
	root := httptest.NewRecorder()
	rootRequest := httptest.NewRequest(http.MethodGet, "/api/v1", nil)
	rootRequest.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(root, rootRequest)
	if root.Code != http.StatusOK || !strings.Contains(root.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("GET API root = %d %q", root.Code, root.Header().Get("Content-Type"))
	}
	rootSlash := httptest.NewRecorder()
	s.router.ServeHTTP(rootSlash, httptest.NewRequest(http.MethodGet, "/api/v1/", nil))
	if rootSlash.Code != http.StatusMovedPermanently || rootSlash.Header().Get("Location") != "/api/v1" {
		t.Fatalf("GET trailing API root = %d %q", rootSlash.Code, rootSlash.Header().Get("Location"))
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		requestPath := "/api/v1/server/graphql"
		body := strings.NewReader(`{"query":"{ serverAbout { name } }"}`)
		if method == http.MethodGet {
			requestPath += "?query=%7B%20serverAbout%20%7B%20name%20%7D%20%7D"
			body = strings.NewReader("")
		}
		request := httptest.NewRequest(method, requestPath, body)
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"name":"postelyra"`) {
			t.Errorf("%s GraphQL route = %d %s", method, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
	for _, operation := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/server/graphql?query=%7B%20serverAbout%20%7B%20name%20%7D%20%7D", ""},
		{http.MethodPost, "/api/v1/server/graphql", `{"query":"{ serverAbout { name } }"}`},
	} {
		canonicalRequest := httptest.NewRequest(operation.method, operation.path, strings.NewReader(operation.body))
		canonicalRequest.Header.Set("Accept", "application/json")
		aliasPath := strings.Replace(operation.path, "/api/v1/server/graphql", "/api/graphql", 1)
		aliasRequest := httptest.NewRequest(operation.method, aliasPath, strings.NewReader(operation.body))
		aliasRequest.Header.Set("Accept", "application/json")
		canonicalResponse, aliasResponse := httptest.NewRecorder(), httptest.NewRecorder()
		s.router.ServeHTTP(canonicalResponse, canonicalRequest)
		s.router.ServeHTTP(aliasResponse, aliasRequest)
		if aliasResponse.Code != canonicalResponse.Code || aliasResponse.Header().Get("Content-Type") != canonicalResponse.Header().Get("Content-Type") || compactJSONBody(aliasResponse.Body.Bytes()) != compactJSONBody(canonicalResponse.Body.Bytes()) {
			t.Errorf("GraphQL alias %s parity failed: canonical=%d alias=%d", operation.method, canonicalResponse.Code, aliasResponse.Code)
		}
	}
}

func TestTextBrowsersReceiveServerRenderedAPIDocumentationFallbacks(t *testing.T) {
	s := testServer()
	for _, test := range []struct {
		path     string
		toolJS   string
		contains []string
	}{
		{
			path:   "/server/docs/swagger",
			toolJS: "/static/js/docs-swagger.js",
			contains: []string{
				"<h1 class=\"page-title\">Swagger API reference</h1>",
				"class=\"page-lead\"",
				"API operations",
				"/api/v1/server/swagger",
			},
		},
		{
			path:   "/server/docs/graphql",
			toolJS: "/static/js/docs-graphql.js",
			contains: []string{
				"<h1 class=\"page-title\">GraphQL explorer</h1>",
				"class=\"page-lead\"",
				"method=\"get\" action=\"/api/v1/server/graphql\"",
				"name=\"query\"",
				"GraphQL endpoint",
			},
		},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		request.Header.Set("Accept", "text/html")
		request.Header.Set("User-Agent", "Lynx/2.8.9")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		body := response.Body.String()
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("text-browser GET %s = %d %q", test.path, response.Code, response.Header().Get("Content-Type"))
		}
		if strings.Contains(body, test.toolJS) {
			t.Errorf("text-browser GET %s loaded the tool initializer", test.path)
		}
		for _, expected := range test.contains {
			if !strings.Contains(body, expected) {
				t.Errorf("text-browser GET %s omitted %q", test.path, expected)
			}
		}
	}
}

func TestGraphiQLBootstrapPrecedesVendorAndPreservesStrictCSP(t *testing.T) {
	s := testServer()
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/docs/graphql", nil)
	request.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GraphiQL page status = %d", response.Code)
	}
	policy := response.Header().Get("Content-Security-Policy")
	if policy == "" || strings.Contains(policy, "'unsafe-eval'") {
		t.Fatalf("GraphiQL page must retain strict Content-Security-Policy, got %q", policy)
	}
	body := response.Body.String()
	bootstrap := strings.Index(body, "/static/js/docs-graphql.js")
	vendor := strings.Index(body, "/static/vendor/graphiql/graphiql.min.js")
	if bootstrap < 0 || vendor < 0 || bootstrap > vendor {
		t.Fatalf("GraphiQL startup must register before its vendored scripts: bootstrap=%d vendor=%d", bootstrap, vendor)
	}
	source, err := webFiles.ReadFile("static/js/docs-graphql.js")
	if err != nil {
		t.Fatalf("read GraphiQL startup script: %v", err)
	}
	if !strings.Contains(string(source), "window.regeneratorRuntime = window.regeneratorRuntime || {};") || !strings.Contains(string(source), "DOMContentLoaded") {
		t.Fatal("GraphiQL startup must provide the CSP-safe runtime bootstrap and mount after vendor scripts load")
	}
}

func TestSwaggerUIDisablesExternalValidator(t *testing.T) {
	source, err := webFiles.ReadFile("static/js/docs-swagger.js")
	if err != nil {
		t.Fatalf("read Swagger UI startup script: %v", err)
	}
	if !strings.Contains(string(source), "validatorUrl: null") || strings.Contains(string(source), "validator.swagger.io") {
		t.Fatal("Swagger UI must disable its remote validator to avoid external requests blocked by the server CSP")
	}
}

func TestAPISpecSnapshotsAreGeneratedFromRegisteredRoutes(t *testing.T) {
	s := testServer()
	openAPI, graphQL, err := s.APISpecSnapshots()
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(openAPI, &document); err != nil {
		t.Fatalf("generated OpenAPI snapshot is invalid JSON: %v", err)
	}
	paths, _ := document["paths"].(map[string]any)
	if paths["/api/v1/server/healthz"] == nil {
		t.Fatal("generated OpenAPI snapshot does not include the public health route")
	}
	for _, required := range []string{"health: Health", "checks: [HealthCheck!]", "stats: [HealthStat!]"} {
		if !strings.Contains(string(graphQL), required) {
			t.Errorf("generated GraphQL snapshot does not contain %q", required)
		}
	}
}

func TestOpenAPIDocumentOmitsDisabledExternalAuthRoutesAndLabelsEnabledOnes(t *testing.T) {
	newDocument := func(cfg *config.Config) map[string]map[string]any {
		server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil)
		request.Header.Set("Accept", "application/json")
		server.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("OpenAPI response = %d %s", response.Code, response.Body.String())
		}
		var document struct {
			Paths map[string]map[string]any `json:"paths"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
			t.Fatal(err)
		}
		return document.Paths
	}
	paths := newDocument(&config.Config{})
	for _, path := range []string{"/api/v1/server/auth/oidc/{provider}", "/api/v1/server/auth/ldap", "/api/v1/server/auth/saml", "/api/v1/server/auth/saml/{provider}"} {
		if paths[path] != nil {
			t.Errorf("disabled external auth route %s appears in OpenAPI", path)
		}
	}
	enabled := config.Boolean(true)
	autoGenerate := config.Boolean(true)
	cfg := &config.Config{}
	cfg.Server.Auth.OIDC.Enabled = config.Boolean(true)
	cfg.Server.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "corp", Enabled: &enabled}}
	cfg.Server.Auth.LDAP.Enabled = config.Boolean(true)
	cfg.Server.Auth.LDAP.Providers = []config.LDAPProviderConfig{{Name: "directory", Enabled: &enabled}}
	cfg.Server.Auth.SAML.Enabled = config.Boolean(true)
	cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "workforce", Enabled: &enabled, AutoGenerateCert: &autoGenerate}}
	paths = newDocument(cfg)
	for _, test := range []struct {
		path      string
		method    string
		condition string
	}{
		{"/api/v1/server/auth/oidc/{provider}", "get", "OIDC provider {provider} enabled"},
		{"/api/v1/server/auth/ldap", "get", "LDAP provider list available"},
		{"/api/v1/server/auth/saml", "get", "SAML provider list available"},
		{"/api/v1/server/auth/saml/{provider}", "get", "SAML provider {provider} enabled"},
	} {
		operation, ok := paths[test.path][test.method].(map[string]any)
		if !ok || operation["x-mounted-when"] != test.condition {
			t.Errorf("OpenAPI operation %s %s condition = %#v, want %q", test.method, test.path, operation, test.condition)
		}
	}
}
