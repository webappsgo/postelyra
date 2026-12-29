package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateURLDetectionSettingsPersistsAndReloads(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	settings := URLDetectionSettings{Learning: false, MinSamples: 7, SampleWindow: "10m", LogChanges: false, LiveReload: true, PublicOrigin: "https://mail.example.com:8443"}
	if err := UpdateURLDetectionSettings(settings); err != nil {
		t.Fatalf("UpdateURLDetectionSettings: %v", err)
	}
	loaded, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("LoadFiles: %v", err)
	}
	got := loaded.Server.URLDetection
	if bool(got.Learning) || got.MinSamples != 7 || got.SampleWindow != "10m" || bool(got.LogChanges) || !bool(got.LiveReload) || loaded.Server.PublicOrigin != settings.PublicOrigin {
		t.Fatalf("reloaded URL detection settings = %#v, origin %q", got, loaded.Server.PublicOrigin)
	}
}

func TestValidatePublicOrigin(t *testing.T) {
	for _, value := range []string{"", "https://example.com", "http://127.0.0.1:8080", "http://service.onion"} {
		if err := ValidatePublicOriginForMode(value, "development"); err != nil {
			t.Errorf("ValidatePublicOrigin(%q): %v", value, err)
		}
	}
	for _, value := range []string{"https://user@example.com", "https://example.com/path", "https://example.com?q=x", "http://example.com", "ftp://example.com"} {
		if err := ValidatePublicOriginForMode(value, "development"); err == nil {
			t.Errorf("ValidatePublicOrigin(%q) accepted invalid origin", value)
		}
	}
}

func TestCertificateDomainsUseDOMAINNotReferenceFQDN(t *testing.T) {
	t.Setenv("DOMAIN", "https://mail.example.test/path,mail2.example.test:8443")
	got := CertificateDomainsForMode(nil, "development")
	if len(got) != 2 || got[0] != "mail.example.test" || got[1] != "mail2.example.test" {
		t.Fatalf("CertificateDomains() = %#v", got)
	}
}

func TestCertificateDomainsFallBackToResolvedHostnameWithoutDOMAIN(t *testing.T) {
	t.Setenv("DOMAIN", "")
	hostname, _ := os.Hostname()
	want, ok := NormalizeDomainEntryForMode(hostname, "development")
	if !ok || !validFQDN(want) {
		return
	}
	got := CertificateDomainsForMode(nil, "development")
	if len(got) != 1 || got[0] != want {
		t.Fatalf("CertificateDomains() = %#v, want resolved hostname %q", got, want)
	}
}

func TestNormalizeDomainEntry(t *testing.T) {
	for input, want := range map[string]string{
		" mail.example.test. ":          "mail.example.test",
		"https://Mail.Example.test/x":   "mail.example.test",
		"mail.example.test:8443/health": "mail.example.test",
	} {
		got, ok := NormalizeDomainEntry(input)
		if !ok || got != want {
			t.Errorf("NormalizeDomainEntry(%q) = %q, %v; want %q", input, got, ok, want)
		}
	}
	for _, input := range []string{"", "user@mail.example.test", "127.0.0.1", "ftp://mail.example.test", "not a host"} {
		if got, ok := NormalizeDomainEntry(input); ok {
			t.Errorf("NormalizeDomainEntry(%q) = %q, true; want invalid", input, got)
		}
	}
}

func TestIsValidHostEnforcesModeAndOverlayRules(t *testing.T) {
	for _, host := range []string{"api.example.com", "mail.example.co.uk"} {
		if !IsValidHost(host, false, "postelyra") {
			t.Errorf("production rejected public hostname %q", host)
		}
	}
	for _, host := range []string{"localhost", "dev.local", "app.test", "192.168.1.1", "single"} {
		if IsValidHost(host, false, "postelyra") {
			t.Errorf("production accepted %q", host)
		}
	}
	for _, host := range []string{"localhost", "dev.local", "app.test", "postelyra", "mail.example.com", "service.onion"} {
		if !IsValidHost(host, true, "postelyra") {
			t.Errorf("development rejected %q", host)
		}
	}
	for _, host := range []string{"192.168.1.1", "single", "devbox"} {
		if IsValidHost(host, true, "postelyra") {
			t.Errorf("development accepted %q", host)
		}
	}
	for _, input := range []string{"service.onion", "service.i2p", "service.exit", "app.test"} {
		if _, ok := NormalizeDomainEntryForMode(input, "production"); ok {
			t.Errorf("production DOMAIN accepted %q", input)
		}
	}
}
