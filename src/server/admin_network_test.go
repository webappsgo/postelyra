package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminNetworkPageAndAPI(t *testing.T) {
	server := newRateLimitAdminTestServer(t)
	server.cfg.Server.Address = "127.0.0.1"
	server.cfg.Server.Port = 8080
	page := httptest.NewRequest(http.MethodGet, "/server/administration/network", nil)
	page.Header.Set("X-Test-Identity", "admin")
	page.Header.Set("Accept", "text/html")
	pageResponse := httptest.NewRecorder()
	server.router.ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), `name="server.trusted_proxies"`) {
		t.Fatalf("network page = %d %s", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}
	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network", nil)
	get.Header.Set("Authorization", "Bearer adm_test-token")
	get.Header.Set("Accept", "application/json")
	getResponse := httptest.NewRecorder()
	server.router.ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(getResponse.Body.Bytes()), `"trusted_proxies":[]`) {
		t.Fatalf("network API GET = %d %s", getResponse.Code, compactJSONBody(getResponse.Body.Bytes()))
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network", strings.NewReader(`{"address":"0.0.0.0","port":8081,"trusted_proxies":["10.0.0.0/8"]}`))
	patch.Header.Set("Authorization", "Bearer adm_test-token")
	patch.Header.Set("Content-Type", "application/json")
	patch.Header.Set("Accept", "application/json")
	patchResponse := httptest.NewRecorder()
	server.router.ServeHTTP(patchResponse, patch)
	if patchResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(patchResponse.Body.Bytes()), `"restart_required":true`) {
		t.Fatalf("network API PATCH = %d %s", patchResponse.Code, compactJSONBody(patchResponse.Body.Bytes()))
	}
	if server.cfg.Server.Address != "0.0.0.0" || server.cfg.Server.Port != 8081 || !server.restartPending() {
		t.Fatalf("network settings were not applied: %#v", server.cfg.Server)
	}
}
