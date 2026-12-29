package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPRedirectUsesAllowedHostsAndPreservesRequests(t *testing.T) {
	t.Setenv("MODE", "development")
	t.Setenv("DOMAIN", "mail.example.com,www.example.com")
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Forwarded-Path", r.URL.RequestURI())
		w.WriteHeader(http.StatusNoContent)
	})
	handler := httpRedirectHandler(next, "mail.example.com", 8443)
	for _, test := range []struct {
		name, requestHost, remote string
		method                    string
		wantStatus                int
		wantLocation              string
	}{
		{name: "allowed alias", requestHost: "www.example.com:8080", remote: "203.0.113.8:1234", method: http.MethodPost, wantStatus: http.StatusPermanentRedirect, wantLocation: "https://www.example.com:8443/submit?next=%2Fmail"},
		{name: "forged host", requestHost: "attacker.example", remote: "203.0.113.8:1234", method: http.MethodGet, wantStatus: http.StatusPermanentRedirect, wantLocation: "https://mail.example.com:8443/path?x=1"},
		{name: "loopback", requestHost: "attacker.example", remote: "127.0.0.1:1234", method: http.MethodGet, wantStatus: http.StatusNoContent},
		{name: "acme", requestHost: "attacker.example", remote: "203.0.113.8:1234", method: http.MethodGet, wantStatus: http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := "/path?x=1"
			switch test.name {
			case "allowed alias":
				path = "/submit?next=%2Fmail"
			case "acme":
				path = "/.well-known/acme-challenge/key"
			}
			request := httptest.NewRequest(test.method, "http://"+test.requestHost+path, nil)
			request.RemoteAddr = test.remote
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.wantStatus || test.wantLocation != "" && response.Header().Get("Location") != test.wantLocation {
				t.Fatalf("response = %d location %q", response.Code, response.Header().Get("Location"))
			}
			if test.name == "acme" && response.Header().Get("X-Forwarded-Path") != path {
				t.Fatalf("ACME request path = %q, want %q", response.Header().Get("X-Forwarded-Path"), path)
			}
			if test.wantStatus == http.StatusPermanentRedirect && request.Method != test.method {
				t.Fatalf("redirect changed request method to %q", request.Method)
			}
			if strings.Contains(response.Header().Get("Location"), "attacker.example") {
				t.Fatal("redirect trusted an unconfigured host")
			}
		})
	}
}

func TestHTTPRedirectPreservesOverlayHTTPRequests(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := httpRedirectHandler(next, "mail.example.test", 443, func(*http.Request) bool { return true })
	request := httptest.NewRequest(http.MethodGet, "http://mail.example.test/server/help", nil)
	request.RemoteAddr = "203.0.113.8:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Header().Get("Location") != "" {
		t.Fatalf("overlay request = %d location=%q", response.Code, response.Header().Get("Location"))
	}
}

func TestMaskedTokenIncludesStoredLastFourCharacters(t *testing.T) {
	if got, want := maskedToken("usr_abcd", "wxyz"), "usr_abcd"+strings.Repeat("•", 24)+"wxyz"; got != want {
		t.Fatalf("maskedToken() = %q, want %q", got, want)
	}
}
