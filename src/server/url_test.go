package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestBuildURLUsesTrustedProxyAndValidatedDomain(t *testing.T) {
	t.Setenv("DOMAIN", "example.com,www.example.com")
	s := testServer()
	s.cfg.Server.TrustedProxies = []string{"10.0.0.0/8"}
	s.cfg.Server.Port = 8080
	r := httptest.NewRequest("GET", "http://internal:8080/", nil)
	r.RemoteAddr = "10.1.2.3:44321"
	r.Host = "internal:8080"
	r.Header.Set("X-Forwarded-Host", "public.example.com")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Port", "443")
	r.Header.Set("X-Forwarded-Prefix", "/postelyra")
	if got, want := s.BuildURL(r, "/server/security"), "https://public.example.com/postelyra/server/security"; got != want {
		t.Fatalf("trusted proxy URL = %q, want %q", got, want)
	}
}

func TestBuildAbsoluteURLRejectsMissingRequest(t *testing.T) {
	server := &Server{cfg: &config.Config{}}
	if got, ok := server.BuildAbsoluteURL(nil, "/verify"); ok || got != "" {
		t.Fatalf("BuildAbsoluteURL() = (%q, %v), want unresolved", got, ok)
	}
}

func TestBuildAbsoluteURLReturnsValidatedRequestOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "example.test")
	cfg := &config.Config{}
	cfg.Server.Port = 8443
	server := &Server{cfg: cfg}
	request := httptest.NewRequest(http.MethodGet, "https://example.test:8443/path", nil)
	request.Host = "example.test:8443"
	got, ok := server.BuildAbsoluteURL(request, "/verify")
	if !ok || got != "https://example.test:8443/verify" {
		t.Fatalf("BuildAbsoluteURL() = (%q, %v)", got, ok)
	}
}

func TestNormalizeDomainEntryCleansAndValidatesValues(t *testing.T) {
	for input, want := range map[string]string{
		"https://MyApp.com/path?x=1#top": "myapp.com",
		"myapp.com:8443/health":          "myapp.com",
		"myapp.com.":                     "myapp.com",
	} {
		got, ok := normalizeDomainEntry(input)
		if !ok || got != want {
			t.Errorf("normalizeDomainEntry(%q) = %q, %v; want %q", input, got, ok, want)
		}
	}
	for _, input := range []string{"ftp://example.com", "https://user@example.com", "not a host"} {
		if _, ok := normalizeDomainEntry(input); ok {
			t.Errorf("normalizeDomainEntry(%q) accepted an invalid value", input)
		}
	}
}

func TestObserveLearnedOriginStoresSchemeAndRequiresSamples(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	server, db := newAllowlistTestServer(t)
	server.cfg.Server.TrustedProxies = []string{"10.0.0.0/8"}
	server.cfg.Server.URLDetection = config.URLDetectionConfig{Learning: config.Boolean(true), MinSamples: 2, SampleWindow: "5m", LiveReload: config.Boolean(true)}
	request := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	request.RemoteAddr = "10.1.2.3:44321"
	request.Header.Set("X-Forwarded-Host", "mail.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	server.observeLearnedOrigin(request)
	var scheme string
	var samples int
	if err := testServerStore(t, db).QueryRow(`SELECT scheme,sample_count FROM learned_origins WHERE host='mail.example.com'`).Scan(&scheme, &samples); err != nil {
		t.Fatal(err)
	}
	if scheme != "https" || samples != 1 || len(server.detectedURLDomains()) != 0 {
		t.Fatalf("first learned-origin sample = %q, %d, detected %v", scheme, samples, server.detectedURLDomains())
	}
	if len(server.learnedURLDomains()) != 0 {
		t.Fatalf("host below the sample threshold entered the resolver: %v", server.learnedURLDomains())
	}
	if _, err := testServerStore(t, db).Exec(`UPDATE learned_origins SET sampled_at=? WHERE host='mail.example.com'`, time.Now().Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	server.observeLearnedOrigin(request)
	if err := testServerStore(t, db).QueryRow(`SELECT sample_count FROM learned_origins WHERE host='mail.example.com'`).Scan(&samples); err != nil {
		t.Fatal(err)
	}
	detected := strings.Join(server.detectedURLDomains(), ",")
	if samples != 2 || detected != "mail.example.com" {
		t.Fatalf("learned-origin samples = %d, detected %q", samples, detected)
	}
	if got := strings.Join(server.learnedURLDomains(), ","); got != "mail.example.com" {
		t.Fatalf("live-reloaded resolver domains = %q", got)
	}
	if got := server.generatedLinkBaseURL(); got != "https://example.com" {
		t.Fatalf("generated link origin did not use the learned proxy scheme: %q", got)
	}
	server.cfg.Server.URLDetection.LiveReload = config.Boolean(false)
	request.Header.Set("X-Forwarded-Host", "api.example.com")
	server.observeLearnedOrigin(request)
	if _, err := testServerStore(t, db).Exec(`UPDATE learned_origins SET sampled_at=? WHERE host='api.example.com'`, time.Now().Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	server.observeLearnedOrigin(request)
	if got := strings.Join(server.learnedURLDomains(), ","); got != "mail.example.com" {
		t.Fatalf("disabled live reload changed the cached resolver: %q", got)
	}
	server.refreshURLResolver()
	if got := strings.Join(server.learnedURLDomains(), ","); got != "api.example.com,mail.example.com" {
		t.Fatalf("manual resolver refresh did not load learned hosts: %q", got)
	}
}

func TestGeneratedLinkOriginUsesFixedConfiguredOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "request.example.test")
	server := testServer()
	server.cfg.Server.PublicOrigin = "https://fixed.example.test:8443"
	server.cfg.Server.BaseURL = "/mail"
	if got, want := server.generatedLinkBaseURL(), "https://fixed.example.test:8443/mail"; got != want {
		t.Fatalf("generated link origin = %q, want %q", got, want)
	}
}

func TestBuildURLIgnoresUntrustedForwardedHeadersAndRejectsHostInjection(t *testing.T) {
	t.Setenv("DOMAIN", "example.com,www.example.com")
	s := testServer()
	s.cfg.Server.TrustedProxies = []string{"10.0.0.0/8"}
	s.cfg.Server.Port = 8080
	r := httptest.NewRequest("GET", "http://attacker.invalid/", nil)
	r.RemoteAddr = "192.0.2.10:54321"
	r.Host = "attacker.invalid"
	r.Header.Set("X-Forwarded-Host", "forwarded.attacker.invalid")
	r.Header.Set("X-Forwarded-Proto", "https")
	if got, want := s.BuildURL(r, "/server/security"), "http://example.com:8080/server/security"; got != want {
		t.Fatalf("untrusted host URL = %q, want %q", got, want)
	}
}

func TestBuildURLAllowsDirectHostOnlyWhenDomainIsUnset(t *testing.T) {
	t.Setenv("DOMAIN", "")
	s := testServer()
	s.cfg.Server.Port = 8080
	r := httptest.NewRequest("GET", "https://public.example.net/", nil)
	if got, want := s.BuildURL(r, "/server/security"), "https://public.example.net:8080/server/security"; got != want {
		t.Fatalf("direct request URL = %q, want %q", got, want)
	}
}

func TestBuildURLAllowsLoopbackOriginInDevelopmentMode(t *testing.T) {
	t.Setenv("DOMAIN", "")
	s := testServer()
	s.cfg.Server.Mode = "debug"
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:64580/", nil)
	if got, want := s.BuildURL(r, "/server/auth/passkey/challenge"), "http://127.0.0.1:64580/server/auth/passkey/challenge"; got != want {
		t.Fatalf("loopback development URL = %q, want %q", got, want)
	}
}
