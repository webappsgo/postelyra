package server

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func currentTrackingSettings(s *Server) config.TrackingSettings {
	tracking := s.cfg.Server.Tracking
	return config.TrackingSettings{Type: tracking.Type, ID: tracking.ID, URL: tracking.URL}
}

func (s *Server) saveTrackingSettings(settings config.TrackingSettings, actor string) error {
	if !s.clusterConfigMode() {
		return config.UpdateTrackingSettings(settings)
	}
	candidate, err := cloneConfig(s.cfg)
	if err != nil {
		return err
	}
	candidate.Server.Tracking.Type = strings.ToLower(strings.TrimSpace(settings.Type))
	candidate.Server.Tracking.ID = strings.TrimSpace(settings.ID)
	candidate.Server.Tracking.URL = strings.TrimSuffix(strings.TrimSpace(settings.URL), "/")
	return s.persistClusterConfigSnapshot(context.Background(), candidate, actor)
}

func (s *Server) handleAdminTrackingPage(w http.ResponseWriter, r *http.Request) {
	settings := currentTrackingSettings(s)
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/test") {
			if err := testTrackingEndpoint(r.Context(), settings.URL); err != nil {
				message = "The analytics endpoint could not be reached."
			} else {
				message = "The analytics endpoint is reachable."
			}
		} else {
			settings = config.TrackingSettings{Type: strings.TrimSpace(r.FormValue("type")), ID: strings.TrimSpace(r.FormValue("site_id")), URL: strings.TrimSpace(r.FormValue("url"))}
			if err := config.ValidateTrackingSettings(settings); err != nil {
				message = err.Error()
			} else if err := s.saveTrackingSettings(settings, authenticatedAdmin(s, r)); err != nil {
				s.writeFailure(w, r, http.StatusInternalServerError, "Tracking settings could not be saved.")
				return
			} else {
				settings.Type = strings.ToLower(strings.TrimSpace(settings.Type))
				settings.ID = strings.TrimSpace(settings.ID)
				settings.URL = strings.TrimSuffix(strings.TrimSpace(settings.URL), "/")
				s.cfg.Server.Tracking.Type = settings.Type
				s.cfg.Server.Tracking.ID = settings.ID
				s.cfg.Server.Tracking.URL = settings.URL
				principal, _ := s.auth.Authenticate(r)
				s.auditRequest(r, "server.tracking_updated", principal.Username, map[string]any{"keys": []string{"server.tracking.type", "server.tracking.id", "server.tracking.url"}})
				message = "Tracking settings were saved."
			}
		}
	}
	lead := "Analytics is disabled."
	if settings.Type != "" && settings.Type != "none" {
		lead = "Analytics provider: " + settings.Type
	}
	preview := trackingPreview(settings)
	data := adminPageData{
		Title: "Tracking", Lead: lead, SectionTitle: "Analytics settings", Message: message,
		Fields: []pageField{{Label: "Preview", Value: preview}},
		Form: &adminForm{Action: r.URL.Path, Submit: "Save tracking settings", Fields: []adminFormField{
			{Name: "type", Label: "Analytics type", Value: settings.Type, Options: auditOptions(settings.Type, []string{"", "none", "google", "matomo", "piwik", "owa", "fathom", "plausible", "umami", "simple", "cloudflare"})},
			{Name: "site_id", Label: "Tracking/Site ID", Value: settings.ID},
		}},
		SecondaryForm: &adminForm{Action: "/server/" + s.cfg.Server.AdminPath + "/tracking/test", Submit: "Test connection"},
	}
	if trackingURLVisible(settings.Type) {
		data.Form.Fields = append(data.Form.Fields, adminFormField{Name: "url", Label: "Analytics URL", Type: "url", Value: settings.URL})
	}
	s.renderAdminPage(w, r, data)
}

func trackingURLVisible(provider string) bool {
	switch provider {
	case "google", "simple", "cloudflare", "none", "":
		return false
	}
	return true
}

func trackingPreview(settings config.TrackingSettings) string {
	if settings.Type == "" || settings.Type == "none" {
		return "Tracking is disabled."
	}
	script := "/server/tracking.js"
	if settings.Type == "fathom" {
		script = "https://cdn.usefathom.com/script.js"
	}
	if settings.Type == "plausible" {
		script = "https://plausible.io/js/script.js"
	}
	if settings.Type == "simple" {
		script = "https://scripts.simpleanalyticscdn.com/latest.js"
	}
	if settings.Type == "cloudflare" {
		script = "https://static.cloudflareinsights.com/beacon.min.js"
	}
	return "<script async src=\"" + script + "\"></script>\n<script async src=\"/server/tracking.js\"></script>"
}

func testTrackingEndpoint(ctx context.Context, rawURL string) error {
	parsed, err := url.ParseRequestURI(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
		return http.ErrNotSupported
	}
	resolver := net.DefaultResolver
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ResponseHeaderTimeout: 5 * time.Second, TLSHandshakeTimeout: 5 * time.Second}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, http.ErrNotSupported
		}
		for _, ip := range ips {
			if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				return nil, http.ErrNotSupported
			}
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
	}
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return http.ErrNotSupported
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode >= http.StatusBadRequest {
		return http.ErrNotSupported
	}
	return nil
}
