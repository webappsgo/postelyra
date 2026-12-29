package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAdminURLSettingsAPIContractAndValidation(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	get := allowlistAPIRequest(server, http.MethodGet, "/api/v1/server/administration/url/settings", "")
	if get.Code != http.StatusOK || !strings.Contains(compactJSONBody(get.Body.Bytes()), `"ok":true`) || !strings.Contains(compactJSONBody(get.Body.Bytes()), `"detected_domains":[]`) {
		t.Fatalf("GET URL settings = %d %s", get.Code, compactJSONBody(get.Body.Bytes()))
	}
	patch := allowlistAPIRequest(server, http.MethodPatch, "/api/v1/server/administration/url/settings", `{"settings":{"url_detection":{"learning":false,"min_samples":4},"server":{"public_origin":"https://mail.example.com"}}}`)
	body := compactJSONBody(patch.Body.Bytes())
	if patch.Code != http.StatusOK || !strings.Contains(body, `"learning":false`) || !strings.Contains(body, `"min_samples":4`) || !strings.Contains(body, `"public_origin":"https://mail.example.com"`) {
		t.Fatalf("PATCH URL settings = %d %s", patch.Code, body)
	}
	unknown := allowlistAPIRequest(server, http.MethodPatch, "/api/v1/server/administration/url/settings", `{"settings":{"url_detection":{"detected_domains":[]}}}`)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("PATCH readonly URL settings = %d %s, want 400", unknown.Code, compactJSONBody(unknown.Body.Bytes()))
	}
	invalid := allowlistAPIRequest(server, http.MethodPatch, "/api/v1/server/administration/url/settings", `{"settings":{"server":{"public_origin":"http://public.example.com"}}}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH invalid public origin = %d %s, want 422", invalid.Code, compactJSONBody(invalid.Body.Bytes()))
	}
}

func TestInferURLWildcardRequiresDistinctHosts(t *testing.T) {
	if got := inferURLWildcard([]string{"main.example.net"}, nil); got != "" {
		t.Fatalf("single explicit host inferred wildcard %q", got)
	}
	if got := inferURLWildcard([]string{"api.example.net", "mail.example.net"}, nil); got != "*.example.net" {
		t.Fatalf("distinct subdomains inferred wildcard %q, want *.example.net", got)
	}
}

func TestAdminURLPageRendersAndSavesWithCSRF(t *testing.T) {
	t.Setenv("DOMAIN", "mail.example.com")
	server, _ := newAllowlistTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/url", nil)
	request.Host = "mail.example.com"
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Detected domains") || !strings.Contains(response.Body.String(), "Fixed public origin") || !strings.Contains(response.Body.String(), "Links are built as http") {
		t.Fatalf("GET URL page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	post := func(token string) *httptest.ResponseRecorder {
		values := url.Values{
			"csrf_token": {token}, "learning": {"false"}, "min_samples": {"4"},
			"sample_window": {"10m"}, "log_changes": {"false"}, "live_reload": {"true"},
			"public_origin": {"https://public.example.com"},
		}
		request := httptest.NewRequest(http.MethodPost, "/server/administration/url", strings.NewReader(values.Encode()))
		request.Host = "mail.example.com"
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Accept", "text/html")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, request)
		return response
	}
	if invalid := post("invalid"); invalid.Code != http.StatusForbidden {
		t.Fatalf("POST URL page with invalid CSRF = %d", invalid.Code)
	}
	saved := post("csrf")
	if saved.Code != http.StatusOK || !strings.Contains(saved.Body.String(), "URL detection settings were saved.") {
		t.Fatalf("POST URL page with valid CSRF = %d %s", saved.Code, compactJSONBody(saved.Body.Bytes()))
	}
	if bool(server.cfg.Server.URLDetection.Learning) || server.cfg.Server.URLDetection.MinSamples != 4 || server.cfg.Server.PublicOrigin != "https://public.example.com" {
		t.Fatalf("URL page save did not update active settings: %#v", server.cfg.Server.URLDetection)
	}
	if got, ok := server.BuildStartupURL("/verify"); !ok || got != "https://mail.example.com/verify" {
		t.Fatalf("URL resolver did not refresh after page save: (%q, %v)", got, ok)
	}
}
