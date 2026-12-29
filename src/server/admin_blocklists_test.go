package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/blocklist"
	"github.com/webappsgo/postelyra/src/config"
)

func TestSaveBlocklistConfigPersistsAndUpdatesRuntimeManager(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	settings := config.DefaultBlocklistConfig()
	manager, err := blocklist.NewManager(t.TempDir(), settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := NewWithAuthenticator(&config.Config{}, nil, panelTestAuth{})
	server.blocklists = manager
	settings.Enabled = false
	settings.RejectMessage = "Blocked by the server policy"
	if err := server.saveBlocklistConfig(settings); err != nil {
		t.Fatalf("save blocklist config: %v", err)
	}
	if got := manager.Config(); got.Enabled || got.RejectMessage != settings.RejectMessage {
		t.Fatalf("runtime blocklist config = %#v", got)
	}
	encoded, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(encoded), "Blocked by the server policy") {
		t.Fatalf("persisted blocklist config = %s, err=%v", encoded, err)
	}
}

func TestAdminBlocklistsPageRendersAccessibleNoJSControls(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	manager, err := blocklist.NewManager(t.TempDir(), config.DefaultBlocklistConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	server.blocklists = manager
	request := httptest.NewRequest(http.MethodGet, "/server/administration/network/blocklists", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	body := compactJSONBody(response.Body.Bytes())
	for _, expected := range []string{`aria-current="page"`, `method="post"`, `method="get"`, `name="csrf_token"`, `action="/server/administration/network/blocklists/sources"`, `action="/server/administration/network/blocklists/update"`, `firehol_level1`, `always active`} {
		if !strings.Contains(body, expected) {
			t.Errorf("blocklists page is missing %q", expected)
		}
	}
}

func TestAdminBlocklistHTMLActionsMatchDocumentedPaths(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	want := map[string]bool{
		"POST /server/administration/network/blocklists":                     false,
		"POST /server/administration/network/blocklists/update":              false,
		"POST /server/administration/network/blocklists/update/{id}":         false,
		"POST /server/administration/network/blocklists/sources":             false,
		"POST /server/administration/network/blocklists/sources/{id}":        false,
		"POST /server/administration/network/blocklists/sources/{id}/remove": false,
	}
	if err := chi.Walk(server.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		key := method + " " + route
		if _, ok := want[key]; ok {
			want[key] = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for route, found := range want {
		if !found {
			t.Errorf("documented blocklist action is not mounted: %s", route)
		}
	}
}

func TestAdminBlocklistsPageRejectsInvalidCSRF(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	manager, err := blocklist.NewManager(t.TempDir(), config.DefaultBlocklistConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	server.blocklists = manager
	request := httptest.NewRequest(http.MethodPost, "/server/administration/network/blocklists", strings.NewReader("operation=settings&csrf_token=invalid"))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("POST without valid CSRF = %d", response.Code)
	}
}

func TestBlocklistPatchDecodersValidateEverySupportedField(t *testing.T) {
	settings := config.DefaultBlocklistConfig()
	patch := map[string]json.RawMessage{
		"enabled": json.RawMessage(`false`), "auto_update": json.RawMessage(`false`),
		"action": json.RawMessage(`"reject"`), "reject_message": json.RawMessage(`"Blocked by policy"`),
		"log_blocked": json.RawMessage(`false`),
	}
	if err := decodeBlocklistSettingsPatch(patch, &settings); err != nil {
		t.Fatalf("valid settings patch: %v", err)
	}
	if settings.Enabled || settings.AutoUpdate || settings.LogBlocked || settings.Action != "reject" {
		t.Fatalf("settings patch was not applied: %#v", settings)
	}
	if err := decodeBlocklistSettingsPatch(map[string]json.RawMessage{"unknown": json.RawMessage(`true`)}, &settings); err == nil {
		t.Fatal("unknown settings field was accepted")
	}
	if err := decodeBlocklistSettingsPatch(map[string]json.RawMessage{"enabled": json.RawMessage(`"yes"`)}, &settings); err == nil {
		t.Fatal("invalid boolean setting was accepted")
	}
	source := config.BlocklistSourceConfig{ID: "custom", Type: "ip", URL: "https://lists.example.test/ips.txt", Format: "plain", Enabled: true}
	if err := decodeBlocklistSourcePatch(map[string]json.RawMessage{"enabled": json.RawMessage(`false`), "url": json.RawMessage(`"https://mirror.example.test/ips.txt"`)}, &source); err != nil {
		t.Fatalf("valid source patch: %v", err)
	}
	if source.Enabled || source.URL != "https://mirror.example.test/ips.txt" {
		t.Fatalf("source patch was not applied: %#v", source)
	}
	if err := decodeBlocklistSourcePatch(map[string]json.RawMessage{"unknown": json.RawMessage(`true`)}, &source); err == nil {
		t.Fatal("unknown source field was accepted")
	}
}

func TestDecodeBlocklistJSONAndCSRFPolicy(t *testing.T) {
	for _, test := range []struct {
		name   string
		body   string
		status int
	}{
		{name: "malformed", body: `{`, status: http.StatusBadRequest},
		{name: "trailing value", body: `{} {}`, status: http.StatusBadRequest},
		{name: "unknown field", body: `{"enabled":true,"other":1}`, status: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(test.body))
			response := httptest.NewRecorder()
			var target struct {
				Enabled bool `json:"enabled"`
			}
			if decodeBlocklistJSON(response, request, &target) || response.Code != test.status {
				t.Fatalf("decodeBlocklistJSON = accepted=%v status=%d", response.Code == http.StatusOK, response.Code)
			}
		})
	}
	request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"enabled":true}`))
	if !decodeBlocklistJSON(httptest.NewRecorder(), request, &struct {
		Enabled bool `json:"enabled"`
	}{}) {
		t.Fatal("valid blocklist JSON was rejected")
	}
	s := NewWithAuthenticator(&config.Config{}, nil, panelTestAuth{})
	request = httptest.NewRequest(http.MethodPatch, "/", nil)
	if blocklistAPICSRFAllowed(s, request) {
		t.Fatal("request without CSRF or authorization was accepted")
	}
	request.Header.Set("X-CSRF-Token", "csrf")
	if !blocklistAPICSRFAllowed(s, request) {
		t.Fatal("valid CSRF token was rejected")
	}
	request.Header.Set("Authorization", "Bearer token")
	request.Header.Del("X-CSRF-Token")
	if !blocklistAPICSRFAllowed(s, request) {
		t.Fatal("API token request was required to carry browser CSRF")
	}
}

func TestAdminBlocklistAPIRoutesAreRegisteredAndAdminOnly(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	want := map[string]bool{
		"GET /api/{api_version}/server/{admin_path}/network/blocklists":                 false,
		"PATCH /api/{api_version}/server/{admin_path}/network/blocklists":               false,
		"POST /api/{api_version}/server/{admin_path}/network/blocklists/sources":        false,
		"PATCH /api/{api_version}/server/{admin_path}/network/blocklists/sources/{id}":  false,
		"DELETE /api/{api_version}/server/{admin_path}/network/blocklists/sources/{id}": false,
		"POST /api/{api_version}/server/{admin_path}/network/blocklists/update":         false,
		"POST /api/{api_version}/server/{admin_path}/network/blocklists/update/{id}":    false,
		"GET /api/{api_version}/server/{admin_path}/network/blocklists/stats":           false,
		"GET /api/{api_version}/server/{admin_path}/network/blocklists/check/{ip}":      false,
	}
	for _, route := range server.apiRoutes.Routes() {
		key := route.Method + " " + route.Path
		if _, expected := want[key]; !expected {
			continue
		}
		if route.Auth != "operator" || route.Listed || route.Handler == nil {
			t.Errorf("invalid blocklist API policy: %+v", route)
		}
		want[key] = true
	}
	for route, found := range want {
		if !found {
			t.Errorf("blocklist route missing from API registry: %s", route)
		}
	}
}

func TestAdminBlocklistsAPIRequiresAdminAndReportsStatistics(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	manager, err := blocklist.NewManager(t.TempDir(), config.DefaultBlocklistConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	server.blocklists = manager
	request := func(authorization string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network/blocklists", nil)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		req.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, req)
		return response
	}
	if response := request(""); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated blocklist API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response := request("Bearer adm_test-token")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"enabled":true`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `firehol_level1`) {
		t.Fatalf("authenticated blocklist API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestBlocklistHealthChecksAppearInJSONAndSSRHealthPage(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	manager, err := blocklist.NewManager(t.TempDir(), config.DefaultBlocklistConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	server.blocklists = manager
	response := server.buildHealthResponse(context.Background(), "degraded", "ok", "ok", "ok", "ok", false, nil, "en")
	if response.Checks.Datasets["blocklist_firehol_level1"] != "degraded" {
		t.Fatalf("health snapshot omitted the built-in source: %+v", response.Checks.Datasets)
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"blocklist_firehol_level1":"degraded"`) {
		t.Fatalf("JSON health response omitted blocklist check: %s", encoded)
	}
	page := server.healthPage(httptest.NewRequest(http.MethodGet, "/server/healthz", nil), response)
	found := false
	for _, card := range page.Cards {
		if card.ID != "checks" {
			continue
		}
		for _, field := range card.Fields {
			if field.Label == "Check: blocklist_firehol_level1" && field.Value == "Degraded" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("SSR health page omitted the translated blocklist status row")
	}
}

func TestBlocklistAPIRejectsInvalidMutationsAndUnknownSources(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	manager, err := blocklist.NewManager(t.TempDir(), config.DefaultBlocklistConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	server.blocklists = manager
	base := "/api/v1/server/administration/network/blocklists"
	request := func(method, path, body string) *httptest.ResponseRecorder {
		return allowlistAPIRequest(server, method, path, body)
	}
	for _, test := range []struct {
		name, method, path, body string
		status                   int
	}{
		{name: "stats", method: http.MethodGet, path: base + "/stats", status: http.StatusOK},
		{name: "invalid address", method: http.MethodGet, path: base + "/check/not-an-ip", status: http.StatusBadRequest},
		{name: "invalid settings", method: http.MethodPatch, path: base, body: `{"action":"ignore"}`, status: http.StatusBadRequest},
		{name: "invalid source", method: http.MethodPost, path: base + "/sources", body: `{"id":"Bad Name","type":"ip","url":"http://example.test/list"}`, status: http.StatusBadRequest},
		{name: "non-https source", method: http.MethodPost, path: base + "/sources", body: `{"id":"custom","type":"ip","url":"http://example.test/list"}`, status: http.StatusBadRequest},
		{name: "immutable built-in", method: http.MethodPatch, path: base + "/sources/firehol_level1", body: `{}`, status: http.StatusForbidden},
		{name: "remove built-in", method: http.MethodDelete, path: base + "/sources/firehol_level1", status: http.StatusForbidden},
		{name: "unknown source patch", method: http.MethodPatch, path: base + "/sources/missing", body: `{"enabled":false}`, status: http.StatusNotFound},
		{name: "unknown source delete", method: http.MethodDelete, path: base + "/sources/missing", status: http.StatusNotFound},
		{name: "unknown source update", method: http.MethodPost, path: base + "/update/missing", status: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := request(test.method, test.path, test.body)
			if response.Code != test.status {
				t.Fatalf("%s %s = %d %s, want %d", test.method, test.path, response.Code, compactJSONBody(response.Body.Bytes()), test.status)
			}
		})
	}
}

func TestBlocklistDropAbortsWhenResponseCannotBeHijacked(t *testing.T) {
	settings := config.DefaultBlocklistConfig()
	settings.Enabled = true
	settings.Action = "drop"
	manager, err := blocklist.NewManager(t.TempDir(), settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := NewWithAuthenticator(&config.Config{}, nil, panelTestAuth{})
	server.blocklists = manager
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	defer func() {
		if recovered := recover(); recovered != http.ErrAbortHandler {
			t.Fatalf("non-hijackable drop panic = %v, want http.ErrAbortHandler", recovered)
		}
		if response.Body.Len() != 0 {
			t.Fatalf("non-hijackable drop wrote a response: %s", compactJSONBody(response.Body.Bytes()))
		}
	}()
	server.blocklistDenied(response, request, []string{"test-list"}, "192.0.2.1/32", "192.0.2.1")
}
