package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestMetricsServiceRoutesRequireTheirOwnBearerTokens(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: sqlite\n  name: ':memory:'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	for _, test := range []struct {
		path    string
		service string
	}{
		{path: "/server/metrics", service: "prometheus"},
		{path: "/metrics", service: "prometheus"},
		{path: "/api/metrics", service: "prometheus"},
		{path: "/api/v1/server/metrics", service: "prometheus"},
		{path: "/server/metrics/grafana", service: "grafana"},
		{path: "/metrics/loki", service: "loki"},
	} {
		t.Run(test.path, func(t *testing.T) {
			unauthorized := httptest.NewRecorder()
			server.router.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, test.path, nil))
			if unauthorized.Code != http.StatusUnauthorized {
				t.Fatalf("unauthenticated metrics request = %d, want 401", unauthorized.Code)
			}
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Authorization", "Bearer "+cfg.Server.Metrics.Auth.Tokens[test.service])
			response := httptest.NewRecorder()
			server.router.ServeHTTP(response, request)
			if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("authorized metrics request = %d, cache=%q, body=%s", response.Code, response.Header().Get("Cache-Control"), compactJSONBody(response.Body.Bytes()))
			}
			if test.service == "loki" && (!strings.Contains(compactJSONBody(response.Body.Bytes()), `"state":"disabled"`) || strings.Contains(compactJSONBody(response.Body.Bytes()), "token")) {
				t.Fatalf("Loki status response includes unexpected data: %s", compactJSONBody(response.Body.Bytes()))
			}
		})
	}
	wrongService := httptest.NewRequest(http.MethodGet, "/server/metrics/grafana", nil)
	wrongService.Header.Set("Authorization", "Bearer "+cfg.Server.Metrics.Auth.Tokens["prometheus"])
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, wrongService)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("Prometheus token accessed Grafana metrics: %d", response.Code)
	}
}

func TestMetricsRoutesRespectDisabledSettings(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: sqlite\n  name: ':memory:'\nserver:\n  metrics:\n    root:\n      enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.Server.Metrics.Auth.Tokens["prometheus"])
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled root alias = %d, want 404", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.Server.Metrics.Auth.Tokens["prometheus"])
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("canonical metrics endpoint = %d, body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	cfg.Server.Metrics.Enabled = false
	server.initializeMetrics("")
	request = httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled metrics endpoint = %d, want 404", response.Code)
	}
}
