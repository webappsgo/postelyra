package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateAdminRouteRequiresDeclaredSectionsOrAdminNames(t *testing.T) {
	for _, route := range []string{
		"/server/administration",
		"/server/administration/search",
		"/server/administration/mail/domains",
		"/server/administration/{admin_username}/profile",
	} {
		if err := validateAdminRoute("/server/administration", route); err != nil {
			t.Errorf("validateAdminRoute(%q) = %v", route, err)
		}
	}
	if err := validateAdminRoute("/server/administration", "/server/administration/misc/page"); err == nil {
		t.Fatal("accepted an undeclared admin section")
	}
}

func TestRegisteredAdminRoutesRejectUndeclaredSections(t *testing.T) {
	if err := validateRegisteredAdminRoutes([]string{
		"/healthz",
		"/server/administration",
		"/server/administration/{admin_username}/profile",
		"/server/administration/security/tokens",
	}, "/server/administration"); err != nil {
		t.Fatalf("valid registered routes rejected: %v", err)
	}
	if err := validateRegisteredAdminRoutes([]string{
		"/server/administration/misc/page",
	}, "/server/administration"); err == nil {
		t.Fatal("accepted a registered route under an undeclared section")
	}
	if server := New(nil, nil); server.cfg.Server.AdminPath != "administration" {
		t.Fatalf("empty admin path default = %q", server.cfg.Server.AdminPath)
	}

	server := NewWithAuthenticator(testServer().cfg, nil, panelTestAuth{})
	registered := make([]string, 0)
	for _, route := range server.router.Routes() {
		registered = append(registered, route.Pattern)
	}
	if err := validateRegisteredAdminRoutes(registered, "/server/administration"); err != nil {
		t.Fatalf("server registered a nonconforming admin route: %v", err)
	}
}

func TestAdminSearchPageFindsMailPagesAndLogSearch(t *testing.T) {
	s := NewWithAuthenticator(testServer().cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/search?q=queue", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("search page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	for _, expected := range []string{"Search administration", "/server/administration/mail/queue", "/server/administration/logs?search=queue"} {
		if !strings.Contains(compactJSONBody(response.Body.Bytes()), expected) {
			t.Errorf("search results are missing %q", expected)
		}
	}
}

func TestAdminSearchPageRejectsOverlongQueries(t *testing.T) {
	s := NewWithAuthenticator(testServer().cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/search?q="+strings.Repeat("a", 201), nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("overlong search query = %d, want %d", response.Code, http.StatusBadRequest)
	}
}

func TestAdminFirewallPageLinksDedicatedSecurityControls(t *testing.T) {
	s := NewWithAuthenticator(testServer().cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/firewall", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("firewall page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	for _, expected := range []string{"/security/blocked-ips", "/security/allowlist", "/security/locked-accounts", "/security/ratelimit"} {
		if !strings.Contains(compactJSONBody(response.Body.Bytes()), expected) {
			t.Errorf("firewall page is missing %q", expected)
		}
	}
}

func TestAdminGeoIPPageRendersUnavailableManagerState(t *testing.T) {
	s := NewWithAuthenticator(testServer().cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/network/geoip", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GeoIP page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	for _, expected := range []string{"GeoIP", "All databases are unavailable"} {
		if !strings.Contains(compactJSONBody(response.Body.Bytes()), expected) {
			t.Errorf("GeoIP page is missing %q", expected)
		}
	}
}
