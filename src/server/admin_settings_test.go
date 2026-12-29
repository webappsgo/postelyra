package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestAdminSettingsPageAndAPIUpdatePersistedConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  app_name: postelyra\n  address: '[::]'\n  port: 64580\n  admin_path: administration\n  mode: production\n  timezone: UTC\ndb:\n  driver: sqlite\n  name: ':memory:'\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFiles(configPath)
	if err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})

	sslRequest := httptest.NewRequest(http.MethodGet, "/server/administration/ssl", nil)
	sslRequest.Header.Set("X-Test-Identity", "admin")
	sslRequest.Header.Set("Accept", "text/html")
	sslResponse := httptest.NewRecorder()
	s.router.ServeHTTP(sslResponse, sslRequest)
	if sslResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(sslResponse.Body.Bytes()), "SSL/TLS") || !strings.Contains(compactJSONBody(sslResponse.Body.Bytes()), "Certificate status") || !strings.Contains(compactJSONBody(sslResponse.Body.Bytes()), "name=\"current_password\"") {
		t.Fatalf("SSL status page = %d %s", sslResponse.Code, compactJSONBody(sslResponse.Body.Bytes()))
	}
	sslForm := url.Values{"csrf_token": {"csrf"}, "enabled": {"false"}, "email": {""}, "challenge": {"http-01"}, "staging": {"false"}, "dns_provider": {""}}
	sslPost := httptest.NewRequest(http.MethodPost, "/server/administration/ssl", strings.NewReader(sslForm.Encode()))
	sslPost.Header.Set("X-Test-Identity", "admin")
	sslPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sslPostResponse := httptest.NewRecorder()
	s.router.ServeHTTP(sslPostResponse, sslPost)
	if sslPostResponse.Code != http.StatusSeeOther || sslPostResponse.Header().Get("Location") != "/server/administration/ssl?saved=1&restart=1" {
		t.Fatalf("SSL form update = %d location=%q body=%s", sslPostResponse.Code, sslPostResponse.Header().Get("Location"), compactJSONBody(sslPostResponse.Body.Bytes()))
	}

	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/settings", nil)
	pageRequest.Header.Set("X-Test-Identity", "admin")
	pageRequest.Header.Set("Accept", "text/html")
	pageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), "name=\"app_name\"") || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), "name=\"timezone\"") {
		t.Fatalf("settings page = %d %s", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}

	form := url.Values{
		"csrf_token": {"csrf"}, "app_name": {"Mail Operations"}, "fqdn": {"mx.example.test"},
		"address": {"127.0.0.1"}, "port": {"64581,8443"}, "mode": {"debug"}, "timezone": {"UTC"}, "daemonize": {"false"}, "pidfile": {"true"},
	}
	postRequest := httptest.NewRequest(http.MethodPost, "/server/administration/settings", strings.NewReader(form.Encode()))
	postRequest.Header.Set("X-Test-Identity", "admin")
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postResponse := httptest.NewRecorder()
	s.router.ServeHTTP(postResponse, postRequest)
	if postResponse.Code != http.StatusSeeOther || postResponse.Header().Get("Location") != "/server/administration/settings?saved=1&restart=1" {
		t.Fatalf("settings form update = %d location=%q body=%s", postResponse.Code, postResponse.Header().Get("Location"), compactJSONBody(postResponse.Body.Bytes()))
	}

	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/settings", nil)
	apiRequest.Header.Set("Authorization", "Bearer adm_test-token")
	apiRequest.Header.Set("Accept", "application/json")
	apiResponse := httptest.NewRecorder()
	s.router.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), `"restart_required":true`) || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), `"app_name":"Mail Operations"`) || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), `"https_port":8443`) {
		t.Fatalf("settings API = %d %s", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()))
	}
	sslAPI := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/ssl", nil)
	sslAPI.Header.Set("Authorization", "Bearer adm_test-token")
	sslAPI.Header.Set("Accept", "application/json")
	sslAPIResponse := httptest.NewRecorder()
	s.router.ServeHTTP(sslAPIResponse, sslAPI)
	if sslAPIResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(sslAPIResponse.Body.Bytes()), `"challenge":"http-01"`) || strings.Contains(compactJSONBody(sslAPIResponse.Body.Bytes()), "dns_credentials\":\"operator") {
		t.Fatalf("SSL settings API = %d %s", sslAPIResponse.Code, compactJSONBody(sslAPIResponse.Body.Bytes()))
	}
	sslPatch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/ssl", strings.NewReader(`{"challenge":"dns-01","dns_provider":"rfc2136","dns_credentials":{"DNSUPDATE_NAMESERVER":"127.0.0.1:53"}}`))
	sslPatch.Header.Set("Authorization", "Bearer adm_test-token")
	sslPatch.Header.Set("Accept", "application/json")
	sslPatch.Header.Set("Content-Type", "application/json")
	sslPatchResponse := httptest.NewRecorder()
	s.router.ServeHTTP(sslPatchResponse, sslPatch)
	if sslPatchResponse.Code != http.StatusBadRequest || strings.Contains(compactJSONBody(sslPatchResponse.Body.Bytes()), "127.0.0.1") {
		t.Fatalf("SSL DNS credentials were accepted on the general settings route: %d %s", sslPatchResponse.Code, compactJSONBody(sslPatchResponse.Body.Bytes()))
	}
	dnsCredentialsAPI := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/ssl/dns-credentials", nil)
	dnsCredentialsAPI.Header.Set("Authorization", "Bearer adm_test-token")
	dnsCredentialsResponse := httptest.NewRecorder()
	s.router.ServeHTTP(dnsCredentialsResponse, dnsCredentialsAPI)
	if dnsCredentialsResponse.Code != http.StatusOK || strings.Contains(compactJSONBody(dnsCredentialsResponse.Body.Bytes()), "127.0.0.1") {
		t.Fatalf("DNS credentials status API = %d %s", dnsCredentialsResponse.Code, compactJSONBody(dnsCredentialsResponse.Body.Bytes()))
	}
	patchRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/settings", strings.NewReader(`{"fqdn":"api.example.test"}`))
	patchRequest.Header.Set("Authorization", "Bearer adm_test-token")
	patchRequest.Header.Set("Accept", "application/json")
	patchRequest.Header.Set("Content-Type", "application/json")
	patchResponse := httptest.NewRecorder()
	s.router.ServeHTTP(patchResponse, patchRequest)
	if patchResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(patchResponse.Body.Bytes()), `"fqdn":"api.example.test"`) || !strings.Contains(compactJSONBody(patchResponse.Body.Bytes()), `"restart_required":true`) {
		t.Fatalf("PATCH settings API = %d %s", patchResponse.Code, compactJSONBody(patchResponse.Body.Bytes()))
	}

	infoRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	infoRequest.Header.Set("Accept", "application/json")
	infoResponse := httptest.NewRecorder()
	s.router.ServeHTTP(infoResponse, infoRequest)
	var health healthResponse
	if err := json.Unmarshal(infoResponse.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health response %q: %v", compactJSONBody(infoResponse.Body.Bytes()), err)
	}
	if !health.PendingRestart || len(health.RestartReason) != 4 || !strings.Contains(strings.Join(health.RestartReason, ","), "SSL/ACME settings changed") {
		t.Fatalf("pending restart health data = %#v", health)
	}
	updated, err := os.ReadFile(configPath)
	secretData, secretErr := os.ReadFile(filepath.Join(filepath.Dir(configPath), "secrets.yml"))
	if err != nil || secretErr != nil || !strings.Contains(string(updated), "name: Mail Operations") || !strings.Contains(string(updated), "port: \"64581,8443\"") || strings.Contains(string(updated), "127.0.0.1:53") || !strings.Contains(string(secretData), "encryption_key:") {
		t.Fatalf("updated configuration = %s secrets=%s err=%v secret_err=%v", updated, secretData, err, secretErr)
	}
}
