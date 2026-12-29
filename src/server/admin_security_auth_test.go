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
)

func TestAdminAuthPageSavesComplianceEnforcedPasswordPolicy(t *testing.T) {
	s := newRateLimitAdminTestServer(t)
	s.cfg.Server.Compliance = map[string]bool{"hipaa": true}
	get := httptest.NewRequest(http.MethodGet, "/server/administration/security/auth", nil)
	get.Header.Set("X-Test-Identity", "admin")
	get.Header.Set("Accept", "text/html")
	page := httptest.NewRecorder()
	s.router.ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), `name="min_length"`) {
		t.Fatalf("auth policy page = %d", page.Code)
	}
	form := url.Values{
		"csrf_token": {"csrf"}, "min_length": {"8"}, "require_uppercase": {"false"},
		"require_lowercase": {"false"}, "require_number": {"false"}, "require_special": {"false"},
		"max_age_days": {"0"}, "history_count": {"0"},
	}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/security/auth", strings.NewReader(form.Encode()))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "saved=1") {
		t.Fatalf("save auth policy = %d location=%q", response.Code, response.Header().Get("Location"))
	}
	want := config.PasswordPolicy{MinLength: 12, RequireUppercase: true, RequireNumber: true, RequireSpecial: true, MaxAgeDays: 90, HistoryCount: 12}
	if got := s.cfg.Server.Security.Password; got != want {
		t.Fatalf("saved compliance-enforced policy = %#v, want %#v", got, want)
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(config.GetConfigPath()), "server.d", "security.yml"))
	if err != nil || !strings.Contains(string(data), "min_length: 12") || !strings.Contains(string(data), "history_count: 12") {
		t.Fatalf("saved policy file = %q, %v", data, err)
	}
}

func TestAdminAuthSettingsAPIReadsAndUpdatesPasswordPolicy(t *testing.T) {
	s := newRateLimitAdminTestServer(t)
	path := "/api/v1/server/administration/security/auth"
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"min_length":8`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"oidc":{"configured":0,"enabled":false}`) {
		t.Fatalf("GET auth settings = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	body := `{"min_length":14,"require_uppercase":true,"require_lowercase":true,"require_number":true,"require_special":true,"max_age_days":120,"history_count":16}`
	patch := httptest.NewRequest(http.MethodPatch, path, strings.NewReader(body))
	patch.Header.Set("Authorization", "Bearer adm_test-token")
	patch.Header.Set("Accept", "application/json")
	patch.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	s.router.ServeHTTP(updated, patch)
	if updated.Code != http.StatusOK || s.cfg.Server.Security.Password.MinLength != 14 || s.cfg.Server.Security.Password.HistoryCount != 16 {
		t.Fatalf("PATCH auth settings = %d state=%#v", updated.Code, s.cfg.Server.Security.Password)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(t.TempDir() + "/server.yml")
	t.Cleanup(func() { config.SetConfigPath(previousPath) })
	familyPatch := httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"providers":{"oidc":{"enabled":true}}}`))
	familyPatch.Header.Set("Authorization", "Bearer adm_test-token")
	familyPatch.Header.Set("Accept", "application/json")
	familyPatch.Header.Set("Content-Type", "application/json")
	familyResponse := httptest.NewRecorder()
	s.router.ServeHTTP(familyResponse, familyPatch)
	if familyResponse.Code != http.StatusOK || !bool(s.cfg.Server.Auth.OIDC.Enabled) || !strings.Contains(compactJSONBody(familyResponse.Body.Bytes()), `"enabled":true`) {
		t.Fatalf("PATCH auth provider family = %d state=%#v body=%s", familyResponse.Code, s.cfg.Server.Auth.OIDC, compactJSONBody(familyResponse.Body.Bytes()))
	}
}
