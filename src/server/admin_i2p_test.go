package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestAdminI2PPageRequiresCSRFAndKeepsInvalidValues(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.I2P = config.DefaultI2PConfig()
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	post := func(values url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/server/administration/network/i2p", strings.NewReader(values.Encode()))
		req.Header.Set("X-Test-Identity", "admin")
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		server.handleAdminI2PPage(response, req)
		return response
	}
	invalidCSRF := url.Values{"operation": {"save"}, "csrf_token": {"invalid"}}
	if response := post(invalidCSRF); response.Code != http.StatusForbidden {
		t.Fatalf("I2P update without valid CSRF = %d", response.Code)
	}
	invalid := url.Values{
		"operation": {"save"}, "csrf_token": {"csrf"}, "enabled": {"true"},
		"expose": {"true"}, "binary": {""}, "sam_address": {"127.0.0.1:7656"},
		"virtual_port": {"70000"}, "inbound_length": {"3"}, "outbound_length": {"3"},
		"inbound_quantity": {"5"}, "outbound_quantity": {"5"}, "signature_type": {"7"},
		"bootstrap_timeout": {"300"},
	}
	response := post(invalid)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(compactJSONBody(response.Body.Bytes()), `value="70000"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `aria-invalid="true"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `role="alert"`) {
		t.Fatalf("invalid I2P form did not preserve and flag the value: %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if cfg.Server.I2P.VirtualPort != 80 {
		t.Fatalf("invalid I2P form changed live configuration to port %d", cfg.Server.I2P.VirtualPort)
	}
}

func TestAdminI2PAPIAuthorizesAndValidatesWithoutSaving(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.I2P = config.DefaultI2PConfig()
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	request := func(authorization, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/network/i2p/validate", strings.NewReader(body))
		req.Header.Set("Authorization", authorization)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, req)
		return response
	}
	validSettings := `{"enabled":true,"expose":false,"binary":"","sam_address":"127.0.0.1:7656","virtual_port":80,"inbound_length":0,"outbound_length":7,"inbound_quantity":1,"outbound_quantity":16,"signature_type":0,"bootstrap_timeout":600}`
	if response := request("", validSettings); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated I2P API validation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response := request("Bearer adm_test-token", validSettings)
	var validation struct {
		Data struct {
			Valid bool `json:"valid"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &validation); err != nil || response.Code != http.StatusOK || !validation.Data.Valid {
		t.Fatalf("valid I2P API validation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if cfg.Server.I2P.InboundLength != 3 || cfg.Server.I2P.SignatureType != 7 {
		t.Fatalf("validation-only API changed live I2P settings: %+v", cfg.Server.I2P)
	}
	invalid := strings.Replace(validSettings, `"virtual_port":80`, `"virtual_port":0`, 1)
	response = request("Bearer adm_test-token", invalid)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"valid":false`) {
		t.Fatalf("invalid I2P API validation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminI2PPageRendersNoJSFormAndSidebarCurrentState(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.I2P = config.DefaultI2PConfig()
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	req := httptest.NewRequest(http.MethodGet, "/server/administration/network/i2p", nil)
	req.Header.Set("X-Test-Identity", "admin")
	req.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, req)
	body := compactJSONBody(response.Body.Bytes())
	for _, required := range []string{`href="/server/administration/network/i2p"`, `aria-current="page"`, `method="post"`, `name="csrf_token"`, `Enable I2P`, `formaction="/server/administration/network/i2p/validate"`, `action="/server/administration/network/i2p/restart"`, `action="/server/administration/network/i2p/regenerate"`, `pattern="REGENERATE"`} {
		if !strings.Contains(body, required) {
			t.Errorf("I2P page is missing %q", required)
		}
	}
}

func TestAdminI2PHTMLValidationDoesNotSaveSettings(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.I2P = config.DefaultI2PConfig()
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	originalPort := cfg.Server.I2P.VirtualPort
	values := url.Values{
		"csrf_token": {"csrf"}, "enabled": {"true"}, "expose": {"false"}, "binary": {""},
		"sam_address": {"127.0.0.1:7656"}, "virtual_port": {"81"}, "inbound_length": {"3"},
		"outbound_length": {"3"}, "inbound_quantity": {"5"}, "outbound_quantity": {"5"},
		"signature_type": {"7"}, "bootstrap_timeout": {"300"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/network/i2p/validate", strings.NewReader(values.Encode()))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "I2P settings are valid") {
		t.Fatalf("valid I2P HTML validation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if cfg.Server.I2P.VirtualPort != originalPort {
		t.Fatalf("validation changed configured I2P port to %d", cfg.Server.I2P.VirtualPort)
	}
}

func TestI2PAPIContractRoutesAreRegistered(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	want := map[string]bool{
		"GET /api/{api_version}/server/{admin_path}/network/i2p":             false,
		"PATCH /api/{api_version}/server/{admin_path}/network/i2p":           false,
		"POST /api/{api_version}/server/{admin_path}/network/i2p/validate":   false,
		"POST /api/{api_version}/server/{admin_path}/network/i2p/regenerate": false,
		"POST /api/{api_version}/server/{admin_path}/network/i2p/restart":    false,
	}
	for _, route := range server.apiRoutes.Routes() {
		key := route.Method + " " + route.Path
		if _, expected := want[key]; expected {
			if route.Auth != "operator" || route.Listed || route.Handler == nil {
				t.Errorf("I2P API route has incorrect access metadata: %+v", route)
			}
			want[key] = true
		}
	}
	for route, found := range want {
		if !found {
			t.Errorf("I2P API route is not registered: %s", route)
		}
	}
}
