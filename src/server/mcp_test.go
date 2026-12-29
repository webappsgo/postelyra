package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/config"
)

type mcpTestAuthenticator struct {
	rateMethods []string
	ratePaths   []string
	rateKeys    []string
}

func (mcpTestAuthenticator) Authenticate(*http.Request) (Principal, bool) { return Principal{}, false }
func (mcpTestAuthenticator) AuthenticateAPI(r *http.Request) (Principal, bool) {
	if r.Header.Get("Authorization") == "Bearer valid" && r.Header.Get("Cookie") == "" {
		return Principal{ID: 7, Kind: "user", Scope: "read"}, true
	}
	return Principal{}, false
}
func (a *mcpTestAuthenticator) AllowRateRequest(r *http.Request, key string, _ int, _ time.Duration) (bool, int64, error) {
	a.rateMethods = append(a.rateMethods, r.Method)
	a.ratePaths = append(a.ratePaths, r.URL.Path)
	a.rateKeys = append(a.rateKeys, key)
	return true, 0, nil
}
func (mcpTestAuthenticator) Login(http.ResponseWriter, *http.Request) error  { return nil }
func (mcpTestAuthenticator) Logout(http.ResponseWriter, *http.Request) error { return nil }
func (mcpTestAuthenticator) SetupRequired() (bool, error)                    { return false, nil }
func (mcpTestAuthenticator) VerifySetupToken(string) error                   { return nil }
func (mcpTestAuthenticator) CompleteSetup(http.ResponseWriter, *http.Request, SetupInput) (SetupResult, error) {
	return SetupResult{}, nil
}
func (mcpTestAuthenticator) CSRFToken(*http.Request) string          { return "" }
func (mcpTestAuthenticator) ValidateCSRF(*http.Request, string) bool { return false }

func TestMCPValidationOrderAndJSONRPCErrors(t *testing.T) {
	cors := "*"
	server := &Server{cfg: &config.Config{Server: config.ServerSettings{PublicOrigin: "https://mail.example.test"}, Web: config.WebConfig{CORS: &cors}}, auth: &mcpTestAuthenticator{}}
	tests := []struct {
		name          string
		origin        string
		authorization string
		body          string
		protocol      string
		method        string
		status        int
		code          int
	}{
		{name: "origin before bearer", origin: "https://attacker.example.test", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, status: http.StatusForbidden},
		{name: "bearer before protocol", authorization: "Bearer invalid", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, status: http.StatusUnauthorized, code: -32001},
		{name: "legacy initialize version error", authorization: "Bearer valid", body: `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, status: http.StatusBadRequest, code: -32042},
		{name: "notification missing version", authorization: "Bearer valid", body: `{"jsonrpc":"2.0","method":"notifications/cancelled"}`, status: http.StatusBadRequest, code: -32042},
		{name: "header mismatch", authorization: "Bearer valid", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`, status: http.StatusBadRequest, code: -32020},
		{name: "unknown method after headers", authorization: "Bearer valid", body: `{"jsonrpc":"2.0","id":1,"method":"unknown/method","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`, protocol: mcpProtocolVersion, method: "unknown/method", status: http.StatusNotFound, code: -32601},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(test.body))
			request.Header.Set("Origin", test.origin)
			request.Header.Set("Authorization", test.authorization)
			request.Header.Set("MCP-Protocol-Version", test.protocol)
			request.Header.Set("Mcp-Method", test.method)
			response := httptest.NewRecorder()
			server.handleMCP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d; body: %s", response.Code, test.status, response.Body.String())
			}
			if !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("Content-Type = %q", response.Header().Get("Content-Type"))
			}
			if test.code != 0 {
				var result mcpResponse
				if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
					t.Fatalf("decode JSON-RPC response: %v", err)
				}
				if result.Error == nil || result.Error.Code != test.code {
					t.Fatalf("JSON-RPC error = %#v, want code %d", result.Error, test.code)
				}
			}
		})
	}
}

func TestMCPBearerDoesNotAcceptCookies(t *testing.T) {
	server := &Server{cfg: &config.Config{}, auth: &mcpTestAuthenticator{}}
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	request.AddCookie(&http.Cookie{Name: "session", Value: "valid"})
	response := httptest.NewRecorder()
	server.handleMCP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("cookie-only MCP status = %d, want 401", response.Code)
	}
	if response.Header().Get("Mcp-Session-Id") != "" {
		t.Fatal("MCP session ID was unexpectedly returned")
	}
}

func TestMCPMethodNotAllowedIsCanonicalJSONWithAllowHeader(t *testing.T) {
	router := chi.NewRouter()
	server := &Server{cfg: &config.Config{Server: config.ServerSettings{APIVersion: "v1"}}, router: router}
	registry := api.NewRegistry(router, "v1", "admin")
	server.registerMCPRoutes(registry)
	router.MethodNotAllowed(server.handleMethodNotAllowed)
	handler := server.apiContentNegotiation(router)
	for _, path := range []string{"/api/v1/server/mcp", "/api/mcp", "/mcp"} {
		for _, method := range []string{http.MethodGet, http.MethodDelete} {
			request := httptest.NewRequest(method, path, nil)
			request.Header.Set("Accept", "text/html")
			request.Header.Set("User-Agent", "Mozilla/5.0")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			body := compactJSONBody(response.Body.Bytes())
			if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodPost || !strings.Contains(response.Header().Get("Content-Type"), "application/json") || !strings.Contains(body, `"ok":false`) || !strings.Contains(body, `"error":"METHOD_NOT_ALLOWED"`) {
				t.Errorf("%s %s response = status %d Allow %q type %q body %s", method, path, response.Code, response.Header().Get("Allow"), response.Header().Get("Content-Type"), body)
			}
		}
	}
}

func TestMCPAnnotationsAndRouteFiltering(t *testing.T) {
	if annotations := mcpAnnotations(http.MethodGet); annotations["readOnlyHint"] != true {
		t.Fatalf("GET annotations = %#v", annotations)
	}
	if annotations := mcpAnnotations(http.MethodDelete); annotations["destructiveHint"] != true || annotations["idempotentHint"] != true {
		t.Fatalf("DELETE annotations = %#v", annotations)
	}
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/mail/domains/{domain_id}", OperationID: "getDomain", Handler: http.NotFound},
		{Method: http.MethodPost, Path: "/api/{api_version}/users/tokens", OperationID: "createUserToken"},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/preferences/sync/import", OperationID: "importPreferences", CookieWrite: true},
	} {
		want := route.OperationID == "getDomain"
		if got := mcpEligibleRoute(route); got != want {
			t.Errorf("mcpEligibleRoute(%s) = %v, want %v", route.OperationID, got, want)
		}
	}
	readRoute := api.Route{Method: http.MethodGet, Auth: "token"}
	writeRoute := api.Route{Method: http.MethodPost, Auth: "token"}
	deleteRoute := api.Route{Method: http.MethodDelete, Auth: "token"}
	operatorRead := api.Route{Method: http.MethodGet, Auth: "operator"}
	for _, test := range []struct {
		principal Principal
		route     api.Route
		want      bool
	}{
		{Principal{Kind: "user", Scope: "read"}, readRoute, true},
		{Principal{Kind: "user", Scope: "read"}, writeRoute, false},
		{Principal{Kind: "user", Scope: "read-write"}, writeRoute, true},
		{Principal{Kind: "user", Scope: "read-write"}, deleteRoute, false},
		{Principal{Kind: "user", Scope: "global"}, deleteRoute, true},
		{Principal{Kind: "user", Scope: "global"}, operatorRead, false},
		{Principal{Kind: "admin", Scope: "global"}, operatorRead, true},
	} {
		if got := mcpPrincipalMayCall(test.principal, test.route); got != test.want {
			t.Errorf("scope %s, route %s/%s = %v, want %v", test.principal.Scope, test.route.Auth, test.route.Method, got, test.want)
		}
	}
}

func TestMCPOriginAllowListRejectsWildcardAsAuthorization(t *testing.T) {
	wildcard := "*"
	server := &Server{cfg: &config.Config{Server: config.ServerSettings{PublicOrigin: "https://mail.example.test"}, Web: config.WebConfig{CORS: &wildcard}}}
	if !server.mcpOriginAllowed("https://mail.example.test") {
		t.Fatal("configured public origin was rejected")
	}
	if server.mcpOriginAllowed("https://attacker.example.test") {
		t.Fatal("wildcard CORS authorized an arbitrary MCP origin")
	}
	explicit := "https://assistant.example.test"
	server.cfg.Web.CORS = &explicit
	if !server.mcpOriginAllowed("https://assistant.example.test:443") {
		t.Fatal("explicit CORS origin was rejected after normalization")
	}
}

func TestMCPRateLimitUsesToolRouteClassOnce(t *testing.T) {
	router := chi.NewRouter()
	registry := api.NewRegistry(router, "v1", "admin")
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/mail/domains", OperationID: "listMailDomains", Summary: "List domains", Auth: "token", Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})},
		{Method: http.MethodDelete, Path: "/api/{api_version}/mail/domains/{id}", OperationID: "deleteMailDomain", Summary: "Delete domain", Auth: "token", Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})},
	} {
		if err := registry.Add(route); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		name, operation, method string
		wantClass               string
	}{
		{name: "tools list", method: "tools/list", wantClass: "read"},
		{name: "GET tool", method: "tools/call", operation: "listMailDomains", wantClass: "read"},
		{name: "DELETE tool", method: "tools/call", operation: "deleteMailDomain", wantClass: "write"},
	} {
		auth := &mcpTestAuthenticator{}
		server := &Server{cfg: &config.Config{Server: config.ServerSettings{APIVersion: "v1", AdminPath: "admin"}}, router: router, apiRoutes: registry, auth: auth}
		request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		request.Header.Set("Authorization", "Bearer valid")
		request.Header.Set("Mcp-Method", test.method)
		request.Header.Set("Mcp-Name", test.operation)
		called := false
		response := httptest.NewRecorder()
		server.rateLimitMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(response, request)
		if !called || len(auth.rateMethods) != 2 {
			t.Fatalf("%s rate middleware calls=%d, handler called=%v", test.name, len(auth.rateMethods), called)
		}
		if !strings.HasSuffix(auth.rateKeys[1], ":"+test.wantClass) {
			t.Errorf("%s class rate key = %q, want suffix :%s", test.name, auth.rateKeys[1], test.wantClass)
		}
		if auth.rateMethods[0] != auth.rateMethods[1] || auth.ratePaths[0] != auth.ratePaths[1] {
			t.Errorf("%s global/class rate requests differ: methods=%v paths=%v", test.name, auth.rateMethods, auth.ratePaths)
		}
	}

	server := &Server{cfg: &config.Config{Server: config.ServerSettings{APIVersion: "v1", AdminPath: "admin"}}, router: router, apiRoutes: registry}
	for _, test := range []struct {
		name, operation, method string
		wantClass               string
	}{
		{name: "tools list", method: "tools/list", wantClass: "read"},
		{name: "GET tool", method: "tools/call", operation: "listMailDomains", wantClass: "read"},
		{name: "DELETE tool", method: "tools/call", operation: "deleteMailDomain", wantClass: "write"},
	} {
		request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		request.Header.Set("Mcp-Method", test.method)
		request.Header.Set("Mcp-Name", test.operation)
		classified := server.mcpRateLimitRequest(request)
		if got := rateLimitClass(classified); got != test.wantClass {
			t.Errorf("%s rate class = %q, want %q", test.name, got, test.wantClass)
		}
	}
	marked := httptest.NewRequest(http.MethodDelete, "/api/v1/mail/domains/1", nil)
	marked = marked.WithContext(context.WithValue(marked.Context(), mcpDispatchContextKey{}, true))
	auth := &mcpTestAuthenticator{}
	server.auth = auth
	server.rateLimitMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), marked)
	if len(auth.rateMethods) != 0 {
		t.Fatalf("internal dispatch charged rate limits again: %v", auth.rateMethods)
	}
}
