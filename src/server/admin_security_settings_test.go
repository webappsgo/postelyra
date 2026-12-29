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

func TestAdminSecuritySettingsPageAndAPIUpdateSecurityControls(t *testing.T) {
	s := newRateLimitAdminTestServer(t)
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/settings", nil)
	pageRequest.Header.Set("X-Test-Identity", "admin")
	pageRequest.Header.Set("Accept", "text/html")
	page := httptest.NewRecorder()
	s.router.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), `name="security.account_lockout.soft_lock_attempts"`) || !strings.Contains(compactJSONBody(page.Body.Bytes()), `name="limit.auth_failures.prefix_requests"`) {
		t.Fatalf("GET security settings page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	form := url.Values{
		"csrf_token": {"csrf"}, "security.ip_block.enabled": {"true"}, "security.ip_block.escalation": {"false"},
		"security.ip_block.first_duration": {"7200"}, "security.ip_block.max_duration": {"432000"},
		"security.account_lockout.soft_lock_attempts": {"4"}, "security.account_lockout.soft_lock_window": {"1200"}, "security.account_lockout.soft_lock_duration": {"1200"},
		"security.account_lockout.hard_lock_attempts": {"9"}, "security.account_lockout.hard_lock_window": {"7200"}, "security.account_lockout.hard_lock_duration": {"7200"},
		"security.account_lockout.permanent_lock_attempts": {"14"}, "security.account_lockout.permanent_lock_window": {"172800"},
		"server.admin_path": {"administration"}, "web.cors": {"*"}, "web.csp.enabled": {"true"}, "web.hsts.enabled": {"true"}, "web.hsts.max_age_seconds": {"63072000"},
		"limit.read.requests": {"121"}, "limit.read.window": {"61"}, "limit.write.requests": {"11"}, "limit.write.window": {"61"}, "limit.health.requests": {"121"}, "limit.health.window": {"61"},
		"limit.strict.requests": {"11"}, "limit.strict.window": {"901"}, "limit.auth_failures.requests": {"6"}, "limit.auth_failures.window": {"901"}, "limit.auth_failures.prefix_requests": {"21"}, "limit.auth_failures.global_requests": {"1001"},
		"limit.file_upload.requests": {"11"}, "limit.file_upload.window": {"3601"}, "limit.global_burst": {"241"},
	}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/security/settings", strings.NewReader(form.Encode()))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	posted := httptest.NewRecorder()
	s.router.ServeHTTP(posted, post)
	if posted.Code != http.StatusSeeOther {
		t.Fatalf("POST security settings = %d %s", posted.Code, compactJSONBody(posted.Body.Bytes()))
	}
	settingsFile := filepath.Join(filepath.Dir(config.GetConfigPath()), "server.d", "security.yml")
	data, err := os.ReadFile(settingsFile)
	if err != nil || !strings.Contains(string(data), "soft_lock_attempts: 4") || !strings.Contains(string(data), "limit:") || !strings.Contains(string(data), "requests: 121") {
		t.Fatalf("saved security settings = %q, %v", data, err)
	}
	if s.cfg.Server.Security.AccountLockout.HardLockAttempts != 9 || !bool(*s.cfg.Server.Security.IPBlock.Enabled) {
		t.Fatalf("runtime security settings were not updated: %#v", config.SecurityControlsFromConfig(s.cfg))
	}
	webFile := filepath.Join(filepath.Dir(config.GetConfigPath()), "server.d", "web.yml")
	webData, err := os.ReadFile(webFile)
	if err != nil || !strings.Contains(string(webData), "admin_path: administration") || !strings.Contains(string(webData), "csp:") || !strings.Contains(string(webData), "max_age_seconds: 63072000") {
		t.Fatalf("saved web security settings = %q, %v", webData, err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/security/settings", strings.NewReader(`{"server":{"admin_path":"admin-panel"},"security":{"ip_block":{"enabled":true,"escalation":true,"first_duration":10800,"max_duration":518400},"account_lockout":{"soft_lock_attempts":5,"soft_lock_window":1800,"soft_lock_duration":1800,"hard_lock_attempts":10,"hard_lock_window":10800,"hard_lock_duration":10800,"permanent_lock_attempts":15,"permanent_lock_window":259200}},"limit":{"read":{"requests":240}},"web":{"cors":"https://example.test","csp":{"enabled":false},"hsts":{"enabled":true,"max_age_seconds":0}}}`))
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"admin_path":"admin-panel"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"csp":{"enabled":false}`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"max_age_seconds":0`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"requests":240`) {
		t.Fatalf("PATCH security settings = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if !strings.Contains(compactJSONBody(response.Body.Bytes()), `"limit":{"read":{"requests":240`) {
		t.Fatalf("PATCH response did not return nested canonical settings: %s", compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminSecuritySettingsAPIPatchRejectsUnknownAndInvalidLimitValues(t *testing.T) {
	for _, test := range []struct {
		name   string
		body   string
		status int
	}{
		{name: "unknown key", body: `{"limit":{"read":{"unknown":1}}}`, status: http.StatusBadRequest},
		{name: "invalid count", body: `{"limit":{"read":{"requests":0}}}`, status: http.StatusUnprocessableEntity},
		{name: "invalid window", body: `{"limit":{"file_upload":{"window":86401}}}`, status: http.StatusUnprocessableEntity},
		{name: "non limit key", body: `{"limit":{"max_body_size":"1MB"}}`, status: http.StatusBadRequest},
		{name: "invalid admin path", body: `{"server":{"admin_path":"../bad"}}`, status: http.StatusUnprocessableEntity},
		{name: "invalid CORS origin", body: `{"web":{"cors":"javascript:alert(1)"}}`, status: http.StatusUnprocessableEntity},
		{name: "negative HSTS age", body: `{"web":{"hsts":{"max_age_seconds":-1}}}`, status: http.StatusUnprocessableEntity},
		{name: "unknown security setting", body: `{"security":{"reports":{"retention_days":10}}}`, status: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newRateLimitAdminTestServer(t)
			request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/security/settings", strings.NewReader(test.body))
			request.Header.Set("Authorization", "Bearer adm_test-token")
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			s.router.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("PATCH status = %d, want %d: %s", response.Code, test.status, compactJSONBody(response.Body.Bytes()))
			}
		})
	}
}
