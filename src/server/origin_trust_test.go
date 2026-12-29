package server

import (
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestOwnOriginUsesConfiguredDomainAndListener(t *testing.T) {
	t.Setenv("MODE", "development")
	t.Setenv("DOMAIN", "mail.example.com")
	s := &Server{cfg: &config.ServerConfig{}}
	s.cfg.Server.Port = 8080
	if !s.isOwnOrigin("http://mail.example.com:8080") {
		t.Fatal("configured DOMAIN and listener origin was rejected")
	}
	if s.isOwnOrigin("http://attacker.example.com:8080") {
		t.Fatal("request-controlled hostname was trusted as an own origin")
	}
}

func TestOwnOriginUsesFixedPublicOriginWithoutHostFallback(t *testing.T) {
	t.Setenv("DOMAIN", "")
	s := &Server{cfg: &config.ServerConfig{}}
	s.cfg.Server.Port = 8080
	s.cfg.Server.PublicOrigin = "https://mail.example.test:8443"
	if !s.isOwnOrigin(s.cfg.Server.PublicOrigin) {
		t.Fatal("configured public origin was rejected")
	}
	if s.isOwnOrigin("http://evil.example.test:8080") {
		t.Fatal("request Host origin was trusted when only public_origin is configured")
	}
}

func TestNormalizedOriginRejectsNonOriginComponents(t *testing.T) {
	for _, value := range []string{"https://user@example.test", "https://example.test/path", "https://example.test?x=1", "https://example.test#fragment"} {
		if got, ok := normalizedOrigin(value); ok {
			t.Errorf("normalizedOrigin(%q) = %q, true", value, got)
		}
	}
}
