package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestSecurityPolicyAdminEditsSanitizedPublicPolicy(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Token = "adm_test-token"
	cfg.Server.Database.Driver = "sqlite"
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  app_name: test\n"), 0600); err != nil {
		t.Fatalf("write server configuration: %v", err)
	}
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	get := func(path string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Accept", "text/html")
		request.Header.Set("X-Test-Identity", "admin")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	defaultPolicy := get("/server/security/policy")
	if defaultPolicy.Code != http.StatusOK || !strings.Contains(compactJSONBody(defaultPolicy.Body.Bytes()), "Safe harbor") || !strings.Contains(compactJSONBody(defaultPolicy.Body.Bytes()), "90 days") {
		t.Fatalf("public default policy = %d %s", defaultPolicy.Code, compactJSONBody(defaultPolicy.Body.Bytes()))
	}
	adminPage := get("/server/administration/security/policy")
	if adminPage.Code != http.StatusOK || !strings.Contains(compactJSONBody(adminPage.Body.Bytes()), "Policy markdown") || !strings.Contains(compactJSONBody(adminPage.Body.Bytes()), "csrf_token") || !strings.Contains(compactJSONBody(adminPage.Body.Bytes()), "/security/thanks") || !strings.Contains(compactJSONBody(adminPage.Body.Bytes()), "/security/reports") || !strings.Contains(compactJSONBody(adminPage.Body.Bytes()), "/security/policy/reset") {
		t.Fatalf("admin policy page = %d %s", adminPage.Code, compactJSONBody(adminPage.Body.Bytes()))
	}
	post := func(fields url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/server/administration/security/policy", strings.NewReader(fields.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("X-Test-Identity", "admin")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	if response := post(url.Values{"csrf_token": {"bad"}, "policy": {"# Unsafe"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("policy write without valid CSRF = %d", response.Code)
	}
	customPolicy := "# Custom policy\n\n<script>alert(1)</script>\n\nReport at [security](/server/security)."
	response := post(url.Values{"csrf_token": {"csrf"}, "policy": {customPolicy}})
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/security/policy?saved=1" {
		t.Fatalf("save policy = %d %q %s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
	loadedConfig, err := config.LoadFiles(configPath)
	if err != nil || loadedConfig.Web.Security.Policy != customPolicy {
		t.Fatalf("saved policy file value = %q, error %v", loadedConfig.Web.Security.Policy, err)
	}
	public := get("/server/security/policy")
	if public.Code != http.StatusOK || !strings.Contains(compactJSONBody(public.Body.Bytes()), "Custom policy") || strings.Contains(compactJSONBody(public.Body.Bytes()), "<script>") || !strings.Contains(compactJSONBody(public.Body.Bytes()), "/server/security") {
		t.Fatalf("public custom policy was not safely rendered: %d %s", public.Code, compactJSONBody(public.Body.Bytes()))
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/security/policy", nil)
	apiResponse := httptest.NewRecorder()
	s.router.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), "Custom policy") {
		t.Fatalf("security policy API did not reflect the edited page: %d %s", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()))
	}
	adminPolicy := sendProfileAPIRequest(s, http.MethodGet, "/api/v1/server/administration/security/policy", "")
	if adminPolicy.Code != http.StatusOK || !strings.Contains(compactJSONBody(adminPolicy.Body.Bytes()), `"is_default":false`) {
		t.Fatalf("admin policy API GET = %d %s", adminPolicy.Code, compactJSONBody(adminPolicy.Body.Bytes()))
	}
	updated := sendProfileAPIRequest(s, http.MethodPut, "/api/v1/server/administration/security/policy", `{"policy":"# API policy"}`)
	if updated.Code != http.StatusOK || !strings.Contains(compactJSONBody(updated.Body.Bytes()), "API policy") {
		t.Fatalf("admin policy API PUT = %d %s", updated.Code, compactJSONBody(updated.Body.Bytes()))
	}
	reset := httptest.NewRequest(http.MethodPost, "/server/administration/security/policy/reset", strings.NewReader("csrf_token=csrf"))
	reset.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reset.Header.Set("X-Test-Identity", "admin")
	reset.Header.Set("Accept", "text/html")
	resetResponse := httptest.NewRecorder()
	s.router.ServeHTTP(resetResponse, reset)
	if resetResponse.Code != http.StatusSeeOther || resetResponse.Header().Get("Location") != "/server/administration/security/policy?reset=1" {
		t.Fatalf("admin policy web reset = %d %q", resetResponse.Code, resetResponse.Header().Get("Location"))
	}
	apiReset := sendProfileAPIRequest(s, http.MethodDelete, "/api/v1/server/administration/security/policy", "")
	if apiReset.Code != http.StatusOK || !strings.Contains(compactJSONBody(apiReset.Body.Bytes()), `"is_default":true`) {
		t.Fatalf("admin policy API DELETE = %d %s", apiReset.Code, compactJSONBody(apiReset.Body.Bytes()))
	}
	loadedConfig, err = config.LoadFiles(configPath)
	if err != nil || loadedConfig.Web.Security.Policy != "" {
		t.Fatalf("reset policy file value = %q, error %v", loadedConfig.Web.Security.Policy, err)
	}
}
