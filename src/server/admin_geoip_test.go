package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestAdminGeoIPAPIRequiresAdminAndPersistsValidatedSettings(t *testing.T) {
	server := newRateLimitAdminTestServer(t)
	unauthorized := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network/geoip", nil)
	unauthorized.Header.Set("Accept", "application/json")
	unauthorizedResponse := httptest.NewRecorder()
	server.router.ServeHTTP(unauthorizedResponse, unauthorized)
	if unauthorizedResponse.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GeoIP API = %d %s", unauthorizedResponse.Code, compactJSONBody(unauthorizedResponse.Body.Bytes()))
	}

	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network/geoip", nil)
	get.Header.Set("Authorization", "Bearer adm_test-token")
	get.Header.Set("Accept", "application/json")
	getResponse := httptest.NewRecorder()
	server.router.ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(getResponse.Body.Bytes()), `"unknown_behavior":"allow"`) {
		t.Fatalf("GeoIP API GET = %d %s", getResponse.Code, compactJSONBody(getResponse.Body.Bytes()))
	}

	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network/geoip", strings.NewReader(`{"deny_countries":["cn","RU"],"allow_countries":[],"unknown_behavior":"block","tor_behavior":"allow","content_restrictions":{},"presets":{"Test list":["us","CA"]}}`))
	patch.Header.Set("Authorization", "Bearer adm_test-token")
	patch.Header.Set("Content-Type", "application/json")
	patch.Header.Set("Accept", "application/json")
	patchResponse := httptest.NewRecorder()
	server.router.ServeHTTP(patchResponse, patch)
	if patchResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(patchResponse.Body.Bytes()), `"deny_countries":["CN","RU"]`) {
		t.Fatalf("GeoIP API PATCH = %d content-type %q body %q", patchResponse.Code, patchResponse.Header().Get("Content-Type"), compactJSONBody(patchResponse.Body.Bytes()))
	}
	if got := server.cfg.Server.GeoIP.UnknownBehavior; got != "block" {
		t.Fatalf("live unknown-location policy = %q, want block", got)
	}

	invalid := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network/geoip", strings.NewReader(`{"deny_countries":["invalid"]}`))
	invalid.Header.Set("Authorization", "Bearer adm_test-token")
	invalid.Header.Set("Content-Type", "application/json")
	invalid.Header.Set("Accept", "application/json")
	invalidResponse := httptest.NewRecorder()
	server.router.ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusBadRequest {
		t.Fatalf("invalid GeoIP API PATCH = %d %s", invalidResponse.Code, compactJSONBody(invalidResponse.Body.Bytes()))
	}
}

func TestAdminGeoIPUpdateActionRequiresCSRF(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodPost, "/server/administration/network/geoip/update", strings.NewReader("csrf_token=invalid"))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("GeoIP update without a valid CSRF token = %d, want %d: %s", response.Code, http.StatusForbidden, compactJSONBody(response.Body.Bytes()))
	}
}
