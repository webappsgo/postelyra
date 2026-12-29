package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestTrackingProviderRenderingAndConsentGate(t *testing.T) {
	for _, test := range []struct {
		name      string
		settings  config.TrackingSettings
		want      string
		wantBody  bool
		available bool
	}{
		{name: "disabled", settings: config.TrackingSettings{Type: "none"}},
		{name: "unknown provider", settings: config.TrackingSettings{Type: "unknown"}},
		{name: "legacy google", settings: config.TrackingSettings{Type: "google", ID: "UA-123-4"}, want: "analytics.js", wantBody: true, available: true},
		{name: "google tag", settings: config.TrackingSettings{Type: "google", ID: "G-ABC123"}, want: "googletagmanager.com", wantBody: true, available: true},
		{name: "matomo", settings: config.TrackingSettings{Type: "matomo", ID: "12", URL: "https://analytics.example.test/"}, want: "matomo.php", wantBody: true, available: true},
		{name: "piwik alias", settings: config.TrackingSettings{Type: "piwik", ID: "7", URL: "https://analytics.example.test"}, want: "setSiteId", wantBody: true, available: true},
		{name: "owa", settings: config.TrackingSettings{Type: "owa", ID: "site", URL: "https://analytics.example.test/"}, want: "owa.tracker-combined-min.js", wantBody: true, available: true},
		{name: "hosted fathom", settings: config.TrackingSettings{Type: "fathom", ID: "site"}, want: "cdn.usefathom.com", available: true},
		{name: "self hosted fathom", settings: config.TrackingSettings{Type: "fathom", ID: "site", URL: "https://analytics.example.test/"}, want: "tracker.js", available: true},
		{name: "hosted plausible", settings: config.TrackingSettings{Type: "plausible", ID: "example.test"}, want: "plausible.io", available: true},
		{name: "self hosted plausible", settings: config.TrackingSettings{Type: "plausible", ID: "example.test", URL: "https://analytics.example.test/"}, want: "/js/script.js", available: true},
		{name: "umami", settings: config.TrackingSettings{Type: "umami", ID: "site", URL: "https://analytics.example.test"}, want: "data-website-id", available: true},
		{name: "simple analytics", settings: config.TrackingSettings{Type: "simple"}, want: "simpleanalyticscdn.com", available: true},
		{name: "cloudflare", settings: config.TrackingSettings{Type: "cloudflare", ID: `id' onload='alert(1)`}, want: "data-cf-beacon", available: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			provider, ok := trackingProviderFor(test.settings)
			if ok != test.available {
				t.Fatalf("provider availability = %t, want %t", ok, test.available)
			}
			if test.want != "" && !strings.Contains(provider.tags+provider.body, test.want) {
				t.Errorf("provider output omitted %q: %+v", test.want, provider)
			}
			if (provider.body != "") != test.wantBody {
				t.Errorf("provider inline body present = %t, want %t", provider.body != "", test.wantBody)
			}
			if test.settings.Type == "cloudflare" && strings.Contains(provider.tags, "onload='alert(1)'") {
				t.Errorf("provider ID was not escaped: %s", provider.tags)
			}
		})
	}

	encoded := trackingJSString("quote\" and <tag>")
	var decoded string
	if err := json.Unmarshal([]byte(encoded), &decoded); err != nil || decoded != "quote\" and <tag>" {
		t.Fatalf("tracking JS string = %q, decoded %q, err=%v", encoded, decoded, err)
	}

	privacy := config.DefaultPrivacySettings()
	privacy.Cookies.Analytics.Enabled = true
	server := &Server{cfg: &config.Config{Server: config.ServerSettings{Privacy: privacy}}}
	server.cfg.Server.Tracking.Type = "simple"
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"analytics":true,"timestamp":1}`)})
	tags, noscript := server.trackingMarkup(request)
	if !strings.Contains(string(tags), "simpleanalyticscdn.com") || !strings.Contains(string(noscript), "<noscript>") {
		t.Fatalf("consented tracking output = %q, %q", tags, noscript)
	}
	request = httptest.NewRequest(http.MethodGet, "/", nil)
	tags, noscript = server.trackingMarkup(request)
	if tags != "" || noscript != "" {
		t.Fatalf("tracking loaded without consent: %q, %q", tags, noscript)
	}
}

func TestClusterConfigWriteFailsClosedWhenRemoteDBHandleIsUnavailable(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  tracking:\n    type: none\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "postgresql"
	s := &Server{cfg: cfg}
	if err := s.saveTrackingSettings(config.TrackingSettings{Type: "none"}, "admin"); !errors.Is(err, database.ErrClusterConfigUnavailable) {
		t.Fatalf("saveTrackingSettings() error = %v, want unavailable cluster database", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "server.d")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unavailable cluster write created server.d: %v", err)
	}
}
