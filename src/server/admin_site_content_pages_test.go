package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestValidateSiteAnnouncement(t *testing.T) {
	valid := siteAnnouncement{ID: "maintenance_1", Type: "warning", Title: "Maintenance", Message: "A short notice", Start: "2026-12-03T10:00:00Z", End: "2026-12-03T11:00:00Z", Dismissible: true}
	if err := validateSiteAnnouncement(valid, nil); err != nil {
		t.Fatalf("valid announcement rejected: %v", err)
	}
	if err := validateSiteAnnouncement(valid, []siteAnnouncement{valid}); err == nil {
		t.Fatal("duplicate announcement ID was accepted")
	}
	invalid := valid
	invalid.Type = "notice"
	if err := validateSiteAnnouncement(invalid, nil); err == nil {
		t.Fatal("unsupported announcement type was accepted")
	}
	invalid = valid
	invalid.End = "2026-12-03T09:00:00Z"
	if err := validateSiteAnnouncement(invalid, nil); err == nil {
		t.Fatal("end before start was accepted")
	}
	invalid = valid
	invalid.Start = "2026-12-03T11:00:00+01:00"
	if err := validateSiteAnnouncement(invalid, nil); err == nil {
		t.Fatal("non-UTC start time was accepted")
	}
}

func TestSiteAnnouncementVisibilityAndDismissal(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	previous := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previous) })
	now := time.Now().UTC()
	items := []siteAnnouncement{
		{ID: "first", Type: "info", Title: "First", Message: "Visible", Dismissible: true},
		{ID: "future", Type: "warning", Title: "Future", Message: "Hidden", Start: now.Add(time.Hour).Format(time.RFC3339)},
		{ID: "expired", Type: "error", Title: "Expired", Message: "Hidden", End: now.Add(-time.Hour).Format(time.RFC3339)},
	}
	if err := writeSiteAnnouncements(siteAnnouncements{Enabled: true, Messages: items}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	if got := activeSiteAnnouncements(request); len(got) != 1 || got[0].ID != "first" {
		t.Fatalf("active announcements = %#v", got)
	}

	server := &Server{cfg: testServer().cfg}
	form := url.Values{"csrf_token": {"token"}, "id": {"first"}}
	dismiss := httptest.NewRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader(form.Encode()))
	dismiss.Host = "example.test"
	dismiss.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	dismiss.Header.Set("Referer", "http://example.test/server/about?section=contact")
	dismiss.AddCookie(&http.Cookie{Name: "postelyra_csrf", Value: "token"})
	response := httptest.NewRecorder()
	server.handleAnnouncementDismiss(response, dismiss)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/about?section=contact" {
		t.Fatalf("dismiss response = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "dismissed_announcements" || cookies[0].Value != "first" || !cookies[0].HttpOnly || cookies[0].Path != "/" {
		t.Fatalf("dismissal cookie = %#v", cookies)
	}
	request.AddCookie(cookies[0])
	if got := activeSiteAnnouncements(request); len(got) != 0 {
		t.Fatalf("dismissed announcement is still visible: %#v", got)
	}
}

func TestSanitizeFooterHTML(t *testing.T) {
	if got := sanitizeFooterHTML(" \n\t "); got != "" {
		t.Fatalf("whitespace-only footer content = %q, want empty", got)
	}
	got := sanitizeFooterHTML(`<div class="legal"><strong>Terms</strong><script>alert(1)</script><a href="javascript:alert(2)" onclick="alert(3)">link</a><img src="https://example.test/logo.png" onerror="alert(4)"></div>`)
	for _, forbidden := range []string{"<script", "javascript:", "onclick", "onerror", "alert("} {
		if strings.Contains(got, forbidden) {
			t.Errorf("sanitized footer retained %q: %s", forbidden, got)
		}
	}
	for _, allowed := range []string{`<div class="legal">`, "<strong>Terms</strong>", `<img src="https://example.test/logo.png">`} {
		if !strings.Contains(got, allowed) {
			t.Errorf("sanitized footer omitted %q: %s", allowed, got)
		}
	}
}

func TestSiteContentConfigRoundTrip(t *testing.T) {
	previous := config.GetConfigPath()
	configPath := filepath.Join(t.TempDir(), "config.yml")
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previous) })

	announcement := siteAnnouncement{ID: "release", Type: "info", Title: "Release", Message: "New version", Dismissible: true}
	if err := writeSiteAnnouncements(siteAnnouncements{Enabled: true, Messages: []siteAnnouncement{announcement}}); err != nil {
		t.Fatalf("write announcements: %v", err)
	}
	got, err := readSiteAnnouncements()
	if err != nil {
		t.Fatalf("read announcements: %v", err)
	}
	if !got.Enabled || len(got.Messages) != 1 || got.Messages[0] != announcement {
		t.Fatalf("announcement round trip = %#v", got)
	}

	footer := "<p>Site footer</p>"
	if err := writeBrandingFooter(footer); err != nil {
		t.Fatalf("write footer: %v", err)
	}
	gotFooter, err := readBrandingFooter()
	if err != nil {
		t.Fatalf("read footer: %v", err)
	}
	if gotFooter != footer {
		t.Fatalf("footer round trip = %q, want %q", gotFooter, footer)
	}
	for _, name := range []string{"web.yml", "branding.yml"} {
		info, err := os.Stat(filepath.Join(filepath.Dir(configPath), "server.d", name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("%s permissions = %o, want 600", name, info.Mode().Perm())
		}
	}
}
