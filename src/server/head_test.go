package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/config"
)

func TestHeadAwareHandlerPreservesHeadersAndSuppressesCookiesAndBody(t *testing.T) {
	observedMethod := ""
	marked := false
	handler := headAwareHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observedMethod = r.Method
		marked = api.IsImplicitHead(r)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "rotated"})
		if _, err := w.Write([]byte("representation")); err != nil {
			t.Errorf("write response body: %v", err)
		}
	}))

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodHead, "/resource", nil))
	if response.Code != http.StatusOK || response.Body.Len() != 0 {
		t.Fatalf("HEAD response = %d %q", response.Code, response.Body.String())
	}
	if response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || response.Header().Get("Content-Length") != "14" {
		t.Fatalf("HEAD representation headers = %#v", response.Header())
	}
	if response.Header().Get("Set-Cookie") != "" {
		t.Fatalf("HEAD unexpectedly set a cookie: %#v", response.Header().Values("Set-Cookie"))
	}
	if observedMethod != http.MethodGet || !marked {
		t.Fatalf("dispatched request method=%q implicit-head=%v", observedMethod, marked)
	}
}

func TestPageCanonicalUsesConfiguredOriginAndRequestPath(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.SEO.Canonical = "https://canonical.example"
	s := NewWithDependencies(cfg, nil, nil, nil)
	r := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	data := pageData{}
	s.applyPageBranding(r, &data)
	if data.Canonical != "https://canonical.example/server/about" {
		t.Fatalf("canonical URL = %q", data.Canonical)
	}
}
