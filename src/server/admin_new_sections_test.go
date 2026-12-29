package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewAdminSectionsRenderAndExposeReadAPIs(t *testing.T) {
	s := newRateLimitAdminTestServer(t)
	for _, route := range []string{
		"/server/administration/security",
		"/server/administration/privacy",
		"/server/administration/tracking",
		"/server/administration/web",
		"/server/administration/web/robots",
		"/server/administration/web/security",
		"/server/administration/web/well-known",
		"/server/administration/security/auth",
		"/server/administration/security/settings",
		"/server/administration/security/auth/oidc",
		"/server/administration/security/auth/ldap",
		"/server/administration/security/auth/saml",
		"/server/administration/compliance",
	} {
		request := httptest.NewRequest(http.MethodGet, route, nil)
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/html") {
			t.Errorf("GET %s = %d %s", route, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
	for _, route := range []string{
		"/api/v1/server/administration/privacy",
		"/api/v1/server/administration/notifications",
		"/api/v1/server/administration/web",
		"/api/v1/server/administration/web/robots",
		"/api/v1/server/administration/web/security",
		"/api/v1/server/administration/web/well-known",
		"/api/v1/server/administration/security/settings",
		"/api/v1/server/administration/compliance",
	} {
		request := httptest.NewRequest(http.MethodGet, route, nil)
		request.Header.Set("Authorization", "Bearer adm_test-token")
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Errorf("GET %s = %d %s", route, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
	readOnlyWellKnown := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/web/well-known", strings.NewReader(`{"contact":["mailto:security@example.test"],"expires":"2027-01-01T00:00:00Z"}`))
	readOnlyWellKnown.Header.Set("Authorization", "Bearer adm_test-token")
	readOnlyWellKnown.Header.Set("Content-Type", "application/json")
	readOnlyResponse := httptest.NewRecorder()
	s.router.ServeHTTP(readOnlyResponse, readOnlyWellKnown)
	if readOnlyResponse.Code != http.StatusMethodNotAllowed {
		t.Errorf("PATCH read-only well-known metadata = %d %s", readOnlyResponse.Code, compactJSONBody(readOnlyResponse.Body.Bytes()))
	}
}

func TestUnavailableExternalAuthRoutesAndUsernameConfirmationProtection(t *testing.T) {
	s := newRateLimitAdminTestServer(t)
	for _, test := range []struct {
		method string
		route  string
		status int
	}{
		{http.MethodGet, "/server/auth/oidc/corporate", http.StatusNotFound},
		{http.MethodGet, "/server/auth/oidc/corporate/callback", http.StatusNotFound},
		{http.MethodGet, "/server/auth/ldap", http.StatusOK},
		{http.MethodPost, "/server/auth/ldap/corporate", http.StatusUnauthorized},
		{http.MethodGet, "/server/auth/saml/corporate", http.StatusNotFound},
		{http.MethodPost, "/server/auth/saml/corporate/acs", http.StatusNotFound},
		{http.MethodGet, "/server/auth/saml/corporate/metadata", http.StatusNotFound},
		{http.MethodPost, "/server/auth/external/username", http.StatusForbidden},
		{http.MethodGet, "/server/auth/external/username", http.StatusUnauthorized},
		{http.MethodGet, "/api/v1/server/auth/oidc/corporate", http.StatusNotFound},
		{http.MethodGet, "/api/v1/server/auth/ldap", http.StatusOK},
		{http.MethodPost, "/api/v1/server/auth/ldap/corporate", http.StatusUnauthorized},
		{http.MethodGet, "/api/v1/server/auth/saml/corporate", http.StatusNotFound},
		{http.MethodPost, "/api/v1/server/auth/saml/corporate/exchange", http.StatusNotFound},
	} {
		request := httptest.NewRequest(test.method, test.route, nil)
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Errorf("%s %s = %d %s", test.method, test.route, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
}
