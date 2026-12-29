package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClusterJoinPrimaryURLUsesResolvedHTTPSOrigin(t *testing.T) {
	tests := []struct {
		name      string
		origin    string
		host      string
		httpsPort int
		want      string
	}{
		{name: "configured HTTPS origin", origin: "https://mail.example.test", want: "https://mail.example.test"},
		{name: "HTTP origin uses configured HTTPS port", origin: "http://mail.example.test:8080", httpsPort: 8443, want: "https://mail.example.test:8443"},
		{name: "request host fallback", host: "mail.example.test", want: "https://mail.example.test"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := testServer()
			server.cfg.Server.PublicOrigin = test.origin
			server.cfg.Server.HTTPSPort = test.httpsPort
			request := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
			if test.host != "" {
				request.Host = test.host
			}
			if got := server.clusterJoinPrimaryURL(request); got != test.want {
				t.Fatalf("clusterJoinPrimaryURL() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestGlobalACMEDomainHelpersAndHTTPFallback(t *testing.T) {
	server := testServer()
	if got := server.primaryGlobalACMEDomain(); got != "" {
		t.Fatalf("empty primary ACME domain = %q", got)
	}
	server.setGlobalACMEDomains([]string{"Example.COM:443", "second.example.test"})
	if got := server.primaryGlobalACMEDomain(); got != "Example.COM:443" {
		t.Fatalf("primary ACME domain = %q", got)
	}
	if !server.isGlobalACMEDomain("example.com") || server.isGlobalACMEDomain("other.example.test") {
		t.Fatal("global ACME domain matching did not normalize the host")
	}

	called := false
	fallback := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
	response := httptest.NewRecorder()
	server.httpACMEHandler(fallback).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/.well-known/acme-challenge/test", nil))
	if !called {
		t.Fatal("HTTP ACME handler did not invoke the fallback")
	}
}
