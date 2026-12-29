package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"gopkg.in/yaml.v3"
)

func newRateLimitAdminTestServer(t *testing.T) *Server {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previous) })
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.RateLimit.Read.Requests, cfg.Server.RateLimit.Read.Window = 120, 60
	cfg.Server.RateLimit.Write.Requests, cfg.Server.RateLimit.Write.Window = 10, 60
	cfg.Server.RateLimit.Health.Requests, cfg.Server.RateLimit.Health.Window = 120, 60
	cfg.Server.RateLimit.Strict.Requests, cfg.Server.RateLimit.Strict.Window = 10, 900
	cfg.Server.RateLimit.AuthFailures.Requests, cfg.Server.RateLimit.AuthFailures.Window = 5, 900
	cfg.Server.RateLimit.AuthFailures.PrefixRequests, cfg.Server.RateLimit.AuthFailures.GlobalRequests = 20, 1000
	cfg.Server.RateLimit.FileUpload.Requests, cfg.Server.RateLimit.FileUpload.Window = 10, 3600
	cfg.Server.RateLimit.GlobalBurst = 240
	return NewWithAuthenticator(cfg, nil, panelTestAuth{})
}

func TestAdminRateLimitRoutesAreRegistered(t *testing.T) {
	server := newRateLimitAdminTestServer(t)
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/ratelimit", nil)
	pageRequest.Header.Set("X-Test-Identity", "admin")
	pageRequest.Header.Set("Accept", "text/html")
	pageResponse := httptest.NewRecorder()
	server.router.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), "Rate limiting is always enabled") {
		t.Fatalf("registered rate-limit page = %d %s", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/ratelimit", nil)
	apiRequest.Header.Set("Authorization", "Bearer adm_test-token")
	apiRequest.Header.Set("Accept", "application/json")
	apiResponse := httptest.NewRecorder()
	server.router.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), `"ok":true`) {
		t.Fatalf("registered rate-limit API = %d %s", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()))
	}
}

func TestAdminRateLimitPageUpdatesPersistedPolicies(t *testing.T) {
	server := newRateLimitAdminTestServer(t)
	securityDirectory := filepath.Join(filepath.Dir(config.GetConfigPath()), "server.d")
	if err := os.MkdirAll(securityDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	securityPath := filepath.Join(securityDirectory, "security.yml")
	if err := os.WriteFile(securityPath, []byte("server:\n  mode: test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeAdminRateLimitConfig(server.currentAdminRateLimits()); err != nil {
		t.Fatalf("write rate-limit configuration: %v", err)
	}
	get := httptest.NewRequest(http.MethodGet, "/server/administration/security/ratelimit", nil)
	get.Header.Set("X-Test-Identity", "admin")
	get.Header.Set("Accept", "text/html")
	page := httptest.NewRecorder()
	server.handleAdminRateLimitPage(page, get)
	if page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), "Rate limiting is always enabled") || !strings.Contains(compactJSONBody(page.Body.Bytes()), "Global requests per window") || !strings.Contains(compactJSONBody(page.Body.Bytes()), "Failed-authentication window") {
		t.Fatalf("GET rate-limit page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}

	form := rateLimitFormValues(server.currentAdminRateLimits())
	form.Set("csrf_token", "csrf")
	form.Set("limit.read.requests", "77")
	post := httptest.NewRequest(http.MethodPost, "/server/administration/security/ratelimit", strings.NewReader(form.Encode()))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Accept", "text/html")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	server.handleAdminRateLimitPage(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/security/ratelimit?saved=1" {
		t.Fatalf("POST rate-limit page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if got := server.cfg.Server.RateLimit.Read.Requests; got != 77 {
		t.Fatalf("live read request limit = %d, want 77", got)
	}
	info, err := os.Stat(securityPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("security config mode = %v, %v; want 0600", info, err)
	}
	var document map[string]any
	data, err := os.ReadFile(securityPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	serverDocument := document["server"].(map[string]any)
	if serverDocument["mode"] != "test" {
		t.Fatalf("unrelated security configuration was lost: %#v", serverDocument)
	}
	limits := document["limit"].(map[string]any)
	read := limits["read"].(map[string]any)
	if read["requests"] != 77 || read["window"] != 60 || limits["global_burst"] != 240 {
		t.Fatalf("persisted rate limits = %#v", limits)
	}
}

func TestAdminRateLimitPageRejectsCSRFAndInvalidLimits(t *testing.T) {
	server := newRateLimitAdminTestServer(t)
	request := func(values url.Values) *httptest.ResponseRecorder {
		body := strings.NewReader(values.Encode())
		req := httptest.NewRequest(http.MethodPost, "/server/administration/security/ratelimit", body)
		req.Header.Set("X-Test-Identity", "admin")
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		server.handleAdminRateLimitPage(response, req)
		return response
	}
	invalidCSRF := rateLimitFormValues(server.currentAdminRateLimits())
	invalidCSRF.Set("csrf_token", "invalid")
	if response := request(invalidCSRF); response.Code != http.StatusForbidden {
		t.Fatalf("invalid CSRF rate-limit update = %d", response.Code)
	}
	invalidValue := rateLimitFormValues(server.currentAdminRateLimits())
	invalidValue.Set("csrf_token", "csrf")
	invalidValue.Set("limit.write.window", "0")
	if response := request(invalidValue); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid rate-limit update = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if got := server.cfg.Server.RateLimit.Write.Window; got != 60 {
		t.Fatalf("invalid update changed live value to %d", got)
	}
}

func TestAdminRateLimitAPIReadsPatchesAndValidates(t *testing.T) {
	server := newRateLimitAdminTestServer(t)
	request := func(method, body string, authorization string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/server/administration/security/ratelimit", strings.NewReader(body))
		req.Header.Set("Authorization", authorization)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		server.handleAdminRateLimitAPI(response, req)
		return response
	}
	if response := request(http.MethodGet, "", "Bearer adm_test-token"); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"ok":true`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"global_burst":240`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"settings":{"limit":`) {
		t.Fatalf("GET rate-limit API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodGet, "", "Bearer usr_rw-token"); response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden {
		t.Fatalf("user GET rate-limit API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	patch := `{"limit":{"read":{"requests":44},"file_upload":{"window":1800}}}`
	if response := request(http.MethodPatch, patch, "Bearer adm_test-token"); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"requests":44`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"window":1800`) {
		t.Fatalf("PATCH rate-limit API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if server.cfg.Server.RateLimit.Read.Requests != 44 || server.cfg.Server.RateLimit.FileUpload.Window != 1800 {
		t.Fatalf("PATCH did not update live rate-limit settings: %#v", server.cfg.Server.RateLimit)
	}
	if response := request(http.MethodPatch, `{"limit":{"strict":{"requests":0}}}`, "Bearer adm_test-token"); response.Code != http.StatusUnprocessableEntity || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"ok":false`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"error":"VALIDATION_FAILED"`) {
		t.Fatalf("invalid PATCH rate-limit API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodPatch, `{"limit":{"read":{"requests":5}},"unsupported":true}`, "Bearer adm_test-token"); response.Code != http.StatusBadRequest {
		t.Fatalf("unknown-field PATCH rate-limit API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var payload struct {
		OK   bool `json:"ok"`
		Data any  `json:"data"`
	}
	if err := json.Unmarshal(request(http.MethodGet, "", "Bearer adm_test-token").Body.Bytes(), &payload); err != nil || !payload.OK || payload.Data == nil {
		t.Fatalf("rate-limit API response payload = %#v, %v", payload, err)
	}
}

func rateLimitFormValues(settings adminRateLimitSettings) url.Values {
	return url.Values{
		"limit.read.requests": {strconv.Itoa(settings.Read.Requests)}, "limit.read.window": {strconv.Itoa(settings.Read.Window)},
		"limit.write.requests": {strconv.Itoa(settings.Write.Requests)}, "limit.write.window": {strconv.Itoa(settings.Write.Window)},
		"limit.health.requests": {strconv.Itoa(settings.Health.Requests)}, "limit.health.window": {strconv.Itoa(settings.Health.Window)},
		"limit.strict.requests": {strconv.Itoa(settings.Strict.Requests)}, "limit.strict.window": {strconv.Itoa(settings.Strict.Window)},
		"limit.auth_failures.requests": {strconv.Itoa(settings.AuthFailures.Requests)}, "limit.auth_failures.window": {strconv.Itoa(settings.AuthFailures.Window)},
		"limit.auth_failures.prefix_requests": {strconv.Itoa(settings.AuthFailures.PrefixRequests)}, "limit.auth_failures.global_requests": {strconv.Itoa(settings.AuthFailures.GlobalRequests)},
		"limit.file_upload.requests": {strconv.Itoa(settings.FileUpload.Requests)}, "limit.file_upload.window": {strconv.Itoa(settings.FileUpload.Window)},
		"limit.global_burst": {strconv.Itoa(settings.GlobalBurst)},
	}
}
