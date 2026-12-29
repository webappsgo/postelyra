package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAdminMetricsSettingsPageMasksCredentialsAndShowsScrapeURL(t *testing.T) {
	server := testServer()
	server.auth = panelTestAuth{}
	settings := metricsAdminPageSettings{
		Enabled: true, RootAliasesEnabled: true, IncludeSystem: true, IncludeRuntime: true,
		PrometheusTokenPresent: true, GrafanaTokenPresent: true,
	}
	handler := server.adminMetricsSettingsHandler(func(context.Context) (metricsAdminPageSettings, error) {
		return settings, nil
	}, func(context.Context, metricsAdminPageUpdate) error {
		t.Fatal("GET invoked the update callback")
		return nil
	})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/metrics", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `value="xxxxx"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), "/metrics") {
		t.Fatalf("metrics settings page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if strings.Contains(compactJSONBody(response.Body.Bytes()), "actual-prometheus-token") || strings.Contains(compactJSONBody(response.Body.Bytes()), "actual-grafana-token") {
		t.Fatal("metrics settings page exposed a bearer token")
	}
}

func TestAdminMetricsSettingsPageValidatesAndPersistsWithoutExposingTokens(t *testing.T) {
	server := testServer()
	server.auth = panelTestAuth{}
	settings := metricsAdminPageSettings{Enabled: true, RootAliasesEnabled: true}
	var saved metricsAdminPageUpdate
	saveCalls := 0
	handler := server.adminMetricsSettingsHandler(func(context.Context) (metricsAdminPageSettings, error) {
		return settings, nil
	}, func(_ context.Context, update metricsAdminPageUpdate) error {
		saved = update
		saveCalls++
		return nil
	})
	post := func(values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/server/administration/metrics", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("X-Test-Identity", "admin")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	invalid := url.Values{"csrf_token": {"csrf"}, "enabled": {"sometimes"}}
	if response := post(invalid); response.Code != http.StatusBadRequest || saveCalls != 0 {
		t.Fatalf("invalid boolean response = %d, save calls=%d", response.Code, saveCalls)
	}
	valid := url.Values{
		"csrf_token": {"csrf"}, "enabled": {"false"}, "root_aliases_enabled": {"false"},
		"include_system": {"false"}, "include_runtime": {"true"}, "allow_unauthenticated": {"false"},
		"prometheus_token": {"xxxxx"}, "grafana_token": {""},
	}
	response := post(valid)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/metrics?saved=1" {
		t.Fatalf("valid update response = %d, location=%q", response.Code, response.Header().Get("Location"))
	}
	if saveCalls != 1 || saved.Enabled || saved.RootAliasesEnabled || saved.IncludeSystem || !saved.IncludeRuntime || saved.AllowUnauthenticated {
		t.Fatalf("saved metrics settings = %#v, calls=%d", saved, saveCalls)
	}
	if saved.PrometheusToken != "" || saved.RotatePrometheus || saved.GrafanaToken != "" || !saved.RotateGrafana {
		t.Fatalf("token updates did not preserve the masked token and rotate the blank token: %#v", saved)
	}
}

func TestAdminMetricsSettingsPageRejectsMissingIdentityAndCSRF(t *testing.T) {
	server := testServer()
	server.auth = panelTestAuth{}
	handler := server.adminMetricsSettingsHandler(func(context.Context) (metricsAdminPageSettings, error) {
		return metricsAdminPageSettings{}, nil
	}, func(context.Context, metricsAdminPageUpdate) error {
		t.Fatal("unauthorized request invoked the update callback")
		return nil
	})
	for _, test := range []struct {
		name       string
		identity   string
		csrf       string
		wantStatus int
	}{
		{name: "missing identity", csrf: "csrf", wantStatus: http.StatusForbidden},
		{name: "missing csrf", identity: "admin", wantStatus: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := url.Values{"csrf_token": {test.csrf}}
			request := httptest.NewRequest(http.MethodPost, "/server/administration/metrics", strings.NewReader(values.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if test.identity != "" {
				request.Header.Set("X-Test-Identity", test.identity)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("response = %d, want %d", response.Code, test.wantStatus)
			}
		})
	}
}
