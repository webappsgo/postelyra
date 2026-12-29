package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestAdminSSLRenewalPageAndAPIEnforceCertificateSource(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	server, _ := newAllowlistTestServer(t)
	server.setGlobalTLSCertificate(nil, "system")
	pagePath := "/server/administration/ssl"
	page := httptest.NewRecorder()
	pageRequest := httptest.NewRequest(http.MethodGet, "http://example.com"+pagePath, nil)
	pageRequest.Header.Set("X-Test-Identity", "admin")
	pageRequest.Header.Set("Accept", "text/html")
	server.router.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `action="`+pagePath+`/renew"`) {
		t.Fatalf("SSL page lacks renewal action: %d %s", page.Code, page.Body.String())
	}
	apiPath := "/api/v1/server/administration/ssl/renew"
	apiResponse := allowlistAPIRequest(server, http.MethodPost, apiPath, "")
	if apiResponse.Code != http.StatusConflict || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), "system") {
		t.Fatalf("system certificate API renewal = %d %s", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()))
	}
	formPath := pagePath + "/renew"
	missingCSRF := httptest.NewRequest(http.MethodPost, "http://example.com"+formPath, strings.NewReader(""))
	missingCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	missingCSRF.Header.Set("X-Test-Identity", "admin")
	missingCSRFResponse := httptest.NewRecorder()
	server.router.ServeHTTP(missingCSRFResponse, missingCSRF)
	if missingCSRFResponse.Code != http.StatusForbidden {
		t.Fatalf("renewal form without CSRF = %d %s", missingCSRFResponse.Code, missingCSRFResponse.Body.String())
	}
	form := httptest.NewRequest(http.MethodPost, "http://example.com"+formPath, strings.NewReader("csrf_token=csrf"))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	form.Header.Set("X-Test-Identity", "admin")
	formResponse := httptest.NewRecorder()
	server.router.ServeHTTP(formResponse, form)
	if formResponse.Code != http.StatusConflict || !strings.Contains(formResponse.Body.String(), "system") {
		t.Fatalf("system certificate page renewal = %d %s", formResponse.Code, formResponse.Body.String())
	}
	server.setGlobalTLSCertificate(nil, "managed")
	server.cfg.Server.SSL.LetsEncryptSettings = &config.LetsEncryptConfig{Enabled: config.Boolean(true)}
	apiResponse = allowlistAPIRequest(server, http.MethodPost, apiPath, "")
	if apiResponse.Code != http.StatusBadGateway || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), `"error":"RENEWAL_FAILED"`) || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), `"error_class":"acme_error"`) {
		t.Fatalf("unavailable managed certificate renewal = %d %s", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()))
	}
}

func TestNormalizedGlobalCertificateSource(t *testing.T) {
	for _, test := range []struct {
		source string
		want   string
	}{{"managed", "app"}, {"system", "system"}, {"local", "user"}, {"explicit", "user"}, {"", "none"}} {
		if got := normalizedGlobalCertificateSource(test.source); got != test.want {
			t.Errorf("normalizedGlobalCertificateSource(%q) = %q, want %q", test.source, got, test.want)
		}
	}
}
