package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func useEmptyPageContentConfig(t *testing.T) {
	t.Helper()
	previous := config.GetConfigPath()
	config.SetConfigPath(filepath.Join(t.TempDir(), "server.yml"))
	t.Cleanup(func() { config.SetConfigPath(previous) })
}

func TestAboutPageUsesBrandingAndProjectDetails(t *testing.T) {
	useEmptyPageContentConfig(t)
	s := testServer()
	s.cfg.Server.AppName = "Mail Platform"
	s.cfg.Server.Branding.Title = "Mail Operations"
	s.cfg.Server.Branding.Tagline = "Mail without guesswork"
	s.cfg.Server.Branding.Description = "Operate Postfix and Dovecot with tenant-scoped controls."
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /server/about = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if got := countVisibleHeadings(body, "h1"); got != 1 {
		t.Errorf("about page has %d h1 elements, want 1", got)
	}
	for _, expected := range []string{
		`<main id="main-content"`,
		`<header class="page-header`,
		`<h1 class="page-title">About Mail Operations</h1>`,
		"About Mail Operations",
		"Mail without guesswork",
		"Operate Postfix and Dovecot with tenant-scoped controls.",
		"Submit transactional email",
		"Manage system and virtual mailbox users",
		`<section class="section-card" aria-labelledby="about-version-heading"><h2 id="about-version-heading">Version</h2>`,
		"privacy aliases",
		"https://github.com/webappsgo/postelyra",
		"https://webappsgo-postelyra.readthedocs.io/en/latest/",
		`<a href="https://db-ip.com/">IP Geolocation by DB-IP</a>`,
		`aria-labelledby="about-links-heading"`,
		`aria-labelledby="about-features-heading"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("about page is missing %q", expected)
		}
	}
	if strings.Contains(body, `data-install-action`) || strings.Contains(body, `id="install"`) {
		t.Error("about page contains the Help-only install section or action")
	}
}

func TestPublicHelpPageUsesProjectGuidanceAndHelpSections(t *testing.T) {
	useEmptyPageContentConfig(t)
	s := testServer()
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/help", nil)
	request.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /server/help = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if got := countVisibleHeadings(body, "h1"); got != 1 {
		t.Errorf("help page has %d h1 elements, want 1", got)
	}
	for _, expected := range []string{
		`<main id="main-content"`,
		`class="page-header"`,
		`class="section-card"`,
		"Getting started",
		"/api/v1/server/about",
		"Features",
		"<code>mail:send</code>",
		`id="install"`,
		`data-install-action hidden`,
		"Safari on iOS",
		"/server/docs/swagger",
		"/server/docs/graphql",
		"Frequently asked questions",
		"Troubleshooting",
		"More help",
		"/server/help/mcp",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("help page is missing %q", expected)
		}
	}
	if strings.Contains(body, "curl https://api.example.com") || strings.Contains(body, "YOUR_API_KEY") {
		t.Error("help page contains generic API placeholder content")
	}
}
