package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestDebugError500RequiresOperatorBearerAndUsesErrorRenderer(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Debug = config.Boolean(true)
	cfg.Server.Token = "adm_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
	s := New(cfg, nil)

	unauthorized := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/debug/error500", nil)
	request.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(unauthorized, request)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated debug request status = %d, want 401", unauthorized.Code)
	}
	if strings.Contains(unauthorized.Body.String(), "Internal Server Error") {
		t.Fatal("unauthenticated debug request reached the error renderer")
	}

	response := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/debug/error500", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("authorized debug error status = %d, want 500", response.Code)
	}
	if response.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("error content type = %q", response.Header().Get("Content-Type"))
	}
	if !strings.Contains(response.Body.String(), "Internal Server Error") || !strings.Contains(response.Body.String(), "theme-") {
		t.Fatal("debug error did not use the themed HTML error renderer")
	}
	for _, forbidden := range []struct{ label, value string }{
		{label: "goroutine details", value: "goroutine"},
		{label: "runtime stack implementation", value: "runtime.Stack"},
		{label: "operator credential", value: cfg.Server.Token},
	} {
		if strings.Contains(response.Body.String(), forbidden.value) {
			t.Fatalf("debug error response exposed %s", forbidden.label)
		}
	}
}

func TestDebugRoutesAreAbsentWhenDisabled(t *testing.T) {
	s := New(&config.Config{}, nil)
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/debug/error500", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("debug-disabled route status = %d, want 404", response.Code)
	}
}

func TestEveryDebugEndpointRequiresOperatorBearer(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Debug = config.Boolean(true)
	cfg.Server.Token = "adm_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
	s := New(cfg, nil)
	paths := []string{
		"/debug/pprof", "/debug/pprof/heap", "/debug/pprof/goroutine", "/debug/pprof/allocs",
		"/debug/pprof/block", "/debug/pprof/mutex", "/debug/pprof/threadcreate", "/debug/pprof/cmdline",
		"/debug/pprof/profile", "/debug/pprof/symbol", "/debug/pprof/trace", "/debug/vars",
		"/debug/config", "/debug/routes", "/debug/cache", "/debug/db", "/debug/scheduler",
		"/debug/memory", "/debug/goroutines", "/debug/error500", "/debug/components",
	}
	for _, path := range paths {
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusUnauthorized {
			t.Errorf("unauthenticated %s status = %d, want 401", path, response.Code)
		}
	}
	for _, route := range []string{"/debug/error500", "/debug/config"} {
		response := httptest.NewRecorder()
		queryKey := "token"
		if route == "/debug/config" {
			queryKey = "access_token"
		}
		target := route + "?" + queryKey + "=" + cfg.Server.Token
		s.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, target, nil))
		if response.Code != http.StatusUnauthorized {
			t.Errorf("query credential on %s status = %d, want 401", route, response.Code)
		}
	}
	wrong := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/debug/error500", nil)
	request.Header.Set("Authorization", "Bearer adm_wrongwrongwrongwrongwrongwrong")
	s.router.ServeHTTP(wrong, request)
	if wrong.Code != http.StatusUnauthorized {
		t.Fatalf("wrong operator token status = %d, want 401", wrong.Code)
	}
}

func TestDebugComponentsRendersCatalogAcrossThemesAndDirections(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Debug = config.Boolean(true)
	cfg.Server.Token = "adm_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
	s := New(cfg, nil)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/debug/components", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
	request.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authorized component gallery status = %d, want 200", response.Code)
	}
	body := response.Body.String()
	for _, expected := range []string{
		"data-theme=\"light\" dir=\"ltr\"", "data-theme=\"light\" dir=\"rtl\"",
		"data-theme=\"dark\" dir=\"ltr\"", "data-theme=\"dark\" dir=\"rtl\"",
		"data-component=\"button\"", "btn-xl", "aria-busy=\"true\"",
		"data-component=\"input\"", "aria-invalid=\"true\"", "data-component=\"toggle\"",
		"data-component=\"tile\"", "badge-warning", "data-component=\"toast\"",
		"data-component=\"modal\"", "data-component=\"table\"", "data-component=\"navigation\"",
		"data-component-gallery", "data-gallery-modal-open", "data-gallery-modal-closing",
		"data-gallery-modal-close", "data-gallery-indeterminate", "data-size=\"sm\"", "data-size=\"md\"", "data-size=\"lg\"", "data-size=\"xl\"",
		"data-component=\"header\"", "data-component=\"footer\"", "data-component=\"hub-list\"",
		"data-component=\"hub-link\"", "data-state=\"default\"", "data-state=\"hover\"", "data-state=\"focus\"",
		"data-component=\"info-list\"", "data-component=\"empty-state\"",
		"data-component=\"site-banner\"", "data-component=\"icon\"",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("component gallery missing %q", expected)
		}
	}
	if strings.Contains(body, "components_unavailable") || strings.Contains(body, "Component gallery unavailable") {
		t.Fatal("component gallery still reports itself unavailable")
	}
	if !strings.Contains(body, "<header class=\"site-header\"") || !strings.Contains(body, "<footer class=\"site-footer\"") || !strings.Contains(body, "method=\"dialog\"") {
		t.Fatal("component gallery did not render the shared page shell")
	}

	for language, title := range map[string]string{
		"en": "Component gallery", "es": "Galería de componentes", "fr": "Galerie de composants",
		"de": "Komponentengalerie", "it": "Galleria dei componenti", "ar": "معرض المكوّنات",
	} {
		localized := httptest.NewRecorder()
		request = httptest.NewRequest(http.MethodGet, "/debug/components?lang="+language, nil)
		request.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
		s.router.ServeHTTP(localized, request)
		if localized.Code != http.StatusOK || !strings.Contains(localized.Body.String(), title) {
			t.Errorf("component gallery language %s did not render localized title %q", language, title)
		}
	}
}
