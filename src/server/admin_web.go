package server

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

func (s *Server) currentWebSettings() config.WebSettings {
	cors := "*"
	if s.cfg.Web.CORS != nil {
		cors = *s.cfg.Web.CORS
	}
	robots := s.cfg.Web.Robots
	if len(robots.Allow) == 0 {
		robots.Allow = []string{"/"}
	}
	if len(robots.Deny) == 0 {
		robots.Deny = []string{"/api/", "/server/auth/", "/server/preferences", "/server/" + s.cfg.Server.AdminPath, "/users/", "/orgs/"}
	}
	cspEnabled, hstsEnabled, hstsMaxAge := true, true, 63072000
	if s.cfg.Web.CSP.Enabled != nil {
		cspEnabled = bool(*s.cfg.Web.CSP.Enabled)
	}
	if s.cfg.Web.HSTS.Enabled != nil {
		hstsEnabled = bool(*s.cfg.Web.HSTS.Enabled)
	}
	if s.cfg.Web.HSTS.MaxAgeSeconds != nil {
		hstsMaxAge = *s.cfg.Web.HSTS.MaxAgeSeconds
	}
	return config.WebSettings{AdminPath: s.cfg.Server.AdminPath, CORS: cors, CSPEnabled: cspEnabled, HSTSEnabled: hstsEnabled, HSTSMaxAgeSeconds: hstsMaxAge, Robots: robots, Security: s.cfg.Web.Security, SecurityContactEmail: s.cfg.Server.Contact.Security.Email, RootHealthz: bool(s.cfg.Server.Healthz.Root.Enabled)}
}

func (s *Server) saveWebSettings(settings config.WebSettings) error {
	if s.clusterConfigMode() {
		candidate, err := cloneConfig(s.cfg)
		if err != nil {
			return err
		}
		candidate.Web.CORS = &settings.CORS
		cspEnabled, hstsEnabled := config.Boolean(settings.CSPEnabled), config.Boolean(settings.HSTSEnabled)
		candidate.Web.CSP.Enabled = &cspEnabled
		candidate.Web.HSTS.Enabled = &hstsEnabled
		candidate.Web.HSTS.MaxAgeSeconds = &settings.HSTSMaxAgeSeconds
		candidate.Server.AdminPath = settings.AdminPath
		candidate.Web.Robots = settings.Robots
		candidate.Web.Security = settings.Security
		candidate.Server.Contact.Security.Email = settings.SecurityContactEmail
		candidate.Server.Healthz.Root.Enabled = config.Boolean(settings.RootHealthz)
		return s.persistClusterConfigSnapshot(context.Background(), candidate, "admin")
	}
	return config.UpdateWebSettings(settings)
}

func (s *Server) handleAdminWebPage(w http.ResponseWriter, r *http.Request) {
	settings := s.currentWebSettings()
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		settings.CORS = strings.TrimSpace(r.FormValue("cors"))
		settings.RootHealthz = formBool(r, "root_healthz_enabled")
		if err := s.saveWebSettings(settings); err != nil {
			message = err.Error()
		} else {
			s.applyWebSettings(settings)
			principal, _ := s.auth.Authenticate(r)
			s.auditRequest(r, "config.updated", principal.Username, map[string]any{"keys": []string{"web.cors", "server.healthz.root.enabled"}})
			message = "Web settings were saved."
		}
	}
	settings = s.currentWebSettings()
	data := adminPageData{
		Title: "Web Settings", Lead: "Configure browser origin access, crawler rules, security.txt, and well-known entries.",
		SectionTitle: "Web settings", Message: message,
		Fields: []pageField{{Label: "CORS preview", Value: corsPreview(s, settings.CORS)}, {Label: "Health alias", Value: "The /healthz alias maps directly to /server/healthz and never redirects."}},
		Cards:  []pageCard{{ID: "robots", Title: "robots.txt", Body: []string{"Configure allow and deny paths."}, URL: "/server/" + s.cfg.Server.AdminPath + "/web/robots"}, {ID: "security", Title: "security.txt", Body: []string{"Configure the vulnerability reporting contact and expiration."}, URL: "/server/" + s.cfg.Server.AdminPath + "/web/security"}, {ID: "well-known", Title: "Well-known entries", Body: []string{"Preview supported well-known resources. Entries are served by their owning features."}, URL: "/server/" + s.cfg.Server.AdminPath + "/web/well-known"}},
		Form:   &adminForm{Action: r.URL.Path, Submit: "Save web settings", Fields: []adminFormField{{Name: "cors", Label: "CORS origins", Value: settings.CORS}, {Name: "root_healthz_enabled", Label: "Enable root /healthz alias", Type: "checkbox", Checked: settings.RootHealthz}}},
	}
	s.renderAdminPage(w, r, data)
}

func (s *Server) handleAdminWebRobotsPage(w http.ResponseWriter, r *http.Request) {
	settings := s.currentWebSettings()
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		settings.Robots.Allow = splitLines(r.FormValue("allow"))
		settings.Robots.Deny = splitLines(r.FormValue("deny"))
		if err := s.saveWebSettings(settings); err != nil {
			message = err.Error()
		} else {
			s.applyWebSettings(settings)
			message = "robots.txt settings were saved."
		}
	}
	preview := renderRobotsConfig(s, settings.Robots, r)
	s.renderAdminPage(w, r, adminPageData{Title: "robots.txt", Lead: "Configure the paths exposed to crawlers.", SectionTitle: "robots.txt settings", Message: message, Fields: []pageField{{Label: "Preview", Value: preview}}, Form: &adminForm{Action: r.URL.Path, Submit: "Save robots.txt settings", Fields: []adminFormField{{Name: "allow", Label: "Allow paths (one per line)", Type: "textarea", Value: strings.Join(settings.Robots.Allow, "\n")}, {Name: "deny", Label: "Deny paths (one per line)", Type: "textarea", Value: strings.Join(settings.Robots.Deny, "\n")}}}})
}

func (s *Server) handleAdminWebSecurityPage(w http.ResponseWriter, r *http.Request) {
	settings := s.currentWebSettings()
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		settings.Security.ReportURL = strings.TrimSpace(r.FormValue("report_url"))
		settings.Security.Expires = strings.TrimSpace(r.FormValue("expires"))
		settings.SecurityContactEmail = strings.TrimSpace(r.FormValue("email"))
		if err := s.saveWebSettings(settings); err != nil {
			message = err.Error()
		} else {
			s.applyWebSettings(settings)
			message = "security.txt settings were saved."
		}
	}
	preview := s.securityTextPreview(r, settings.Security, settings.SecurityContactEmail)
	s.renderAdminPage(w, r, adminPageData{Title: "security.txt", Lead: "Configure the public coordinated disclosure contact and expiration.", SectionTitle: "security.txt settings", Message: message, Fields: []pageField{{Label: "Preview", Value: preview}}, Form: &adminForm{Action: r.URL.Path, Submit: "Save security.txt settings", Fields: []adminFormField{{Name: "email", Label: "Security contact email", Type: "email", Value: settings.SecurityContactEmail}, {Name: "report_url", Label: "Security report URL", Type: "url", Value: settings.Security.ReportURL}, {Name: "expires", Label: "Expires", Type: "date", Value: settings.Security.Expires}}}})
}

func (s *Server) handleAdminWebWellKnownPage(w http.ResponseWriter, r *http.Request) {
	rows := [][]string{{"security.txt", "/.well-known/security.txt", "Required", "Generated or operator override"}, {"llms.txt", "/.well-known/llms.txt", "Required", "Generated or operator override"}, {"pgp-key.asc", "/.well-known/pgp-key.asc", "Feature-gated", "Dynamic"}}
	cards := []pageCard{}
	for _, name := range []string{"security.txt", "llms.txt", "pgp-key.asc"} {
		cards = append(cards, pageCard{ID: "preview-" + strings.ReplaceAll(name, ".", "-"), Title: "Preview " + name, URL: "/api/" + s.apiVersion() + "/server/" + s.cfg.Server.AdminPath + "/web/well-known/preview/" + url.PathEscape(name)})
	}
	s.renderAdminPage(w, r, adminPageData{Title: "Well-known entries", Lead: "Supported resources are read-only metadata here and are configured by their owning features. Unknown names return 404; no directory listing is available.", SectionTitle: "Supported entries", Headers: []string{"Entry", "Path", "Availability", "Source"}, Rows: rows, Cards: cards})
}

func (s *Server) handleAdminWebAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "UNAUTHORIZED", "message": "Authentication is required."})
		return
	}
	settings := s.currentWebSettings()
	path := strings.TrimPrefix(r.URL.Path, "/api/"+s.apiVersion()+"/server/"+s.cfg.Server.AdminPath+"/web")
	switch path {
	case "", "/":
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": settings, "well_known": supportedWellKnown(), "root_healthz_enabled": settings.RootHealthz}})
			return
		}
		var input struct {
			CORS        *string `json:"cors"`
			RootHealthz *bool   `json:"root_healthz_enabled"`
		}
		if !decodeProfileJSON(w, r, &input) {
			writeWebValidationError(w)
			return
		}
		if input.CORS != nil {
			settings.CORS = *input.CORS
		}
		if input.RootHealthz != nil {
			settings.RootHealthz = *input.RootHealthz
		}
		if err := s.saveWebSettings(settings); err != nil {
			writeWebValidationError(w)
			return
		}
		s.applyWebSettings(settings)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": settings, "restart_required": false}})
	case "/robots":
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings.Robots})
			return
		}
		var input config.RobotsConfig
		if !decodeProfileJSON(w, r, &input) || config.ValidateRobots(input) != nil {
			writeWebValidationError(w)
			return
		}
		settings.Robots = input
		if err := s.saveWebSettings(settings); err != nil {
			writeWebValidationError(w)
			return
		}
		s.applyWebSettings(settings)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings.Robots})
	case "/robots/preview":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"content": renderRobotsConfig(s, settings.Robots, r)}})
	case "/security":
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"security": settings.Security, "contact_email": settings.SecurityContactEmail}})
			return
		}
		var input struct {
			ReportURL    *string `json:"report_url"`
			Expires      *string `json:"expires"`
			ContactEmail *string `json:"contact_email"`
		}
		if !decodeProfileJSON(w, r, &input) {
			writeWebValidationError(w)
			return
		}
		if input.ReportURL != nil {
			settings.Security.ReportURL = *input.ReportURL
		}
		if input.Expires != nil {
			settings.Security.Expires = *input.Expires
		}
		if input.ContactEmail != nil {
			settings.SecurityContactEmail = *input.ContactEmail
		}
		if err := s.saveWebSettings(settings); err != nil {
			writeWebValidationError(w)
			return
		}
		s.applyWebSettings(settings)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"security": settings.Security, "contact_email": settings.SecurityContactEmail}})
	case "/security/preview":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"content": s.securityTextPreview(r, settings.Security, settings.SecurityContactEmail)}})
	case "/well-known":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"entries": supportedWellKnown()}})
	default:
		if strings.HasPrefix(path, "/well-known/preview/") {
			name := chi.URLParam(r, "name")
			if name == "" {
				name = filepath.Base(path)
			}
			if !supportedWellKnownName(name) {
				writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "The well-known entry was not found."})
				return
			}
			recorder := httptest.NewRecorder()
			previewRequest := r.Clone(r.Context())
			switch name {
			case "security.txt":
				s.handleSecurityTxt(recorder, previewRequest)
			case "llms.txt":
				s.handleLLMSTxt(recorder, previewRequest)
			case "pgp-key.asc":
				s.handlePGPPublicKey(recorder, previewRequest)
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"name": name, "body": recorder.Body.String()}})
			return
		}
		http.NotFound(w, r)
	}
}

func (s *Server) applyWebSettings(settings config.WebSettings) {
	adminPathChanged := s.cfg.Server.AdminPath != settings.AdminPath
	s.cfg.Server.AdminPath = settings.AdminPath
	s.cfg.Web.CORS = &settings.CORS
	cspEnabled, hstsEnabled := config.Boolean(settings.CSPEnabled), config.Boolean(settings.HSTSEnabled)
	s.cfg.Web.CSP.Enabled = &cspEnabled
	s.cfg.Web.HSTS.Enabled = &hstsEnabled
	s.cfg.Web.HSTS.MaxAgeSeconds = &settings.HSTSMaxAgeSeconds
	s.cfg.Web.Robots = settings.Robots
	s.cfg.Web.Security = settings.Security
	s.cfg.Server.Contact.Security.Email = settings.SecurityContactEmail
	s.cfg.Server.Healthz.Root.Enabled = config.Boolean(settings.RootHealthz)
	if adminPathChanged {
		s.refreshRoutes()
	}
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		s.observeLearnedOrigin(r)
		setting := s.currentWebSettings().CORS
		origins, wildcard, explicit := s.resolveCORSOrigins(setting)
		allowed := origin != "" && (wildcard || containsOrigin(origins, origin))
		mcpEndpoint := s.isMCPPath(r.URL.Path)
		if mcpEndpoint && origin != "" {
			allowed = s.mcpOriginAllowed(origin)
			wildcard = false
			explicit = false
		}
		if !mcpEndpoint && !explicit && len(origins) == 0 {
			wildcard = true
			allowed = origin != ""
		}
		if allowed {
			if wildcard {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Add("Vary", "Origin")
				if explicit && configuredCORSOrigin(setting, origin) {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, X-Requested-With, Authorization, X-CSRF-Token, X-XSRF-Token, MCP-Protocol-Version, Mcp-Method, Mcp-Name")
			w.Header().Set("Access-Control-Max-Age", "86400")
		}
		if r.Method == http.MethodOptions && origin != "" {
			if !allowed {
				if mcpEndpoint {
					writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "ORIGIN_NOT_ALLOWED", "message": "The request Origin is not allowed."})
				} else {
					http.Error(w, "CORS origin is not allowed", http.StatusForbidden)
				}
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) resolveCORSOrigins(setting string) ([]string, bool, bool) {
	setting = strings.TrimSpace(setting)
	if setting == "" {
		return nil, false, true
	}
	origins := []string{}
	if setting != "*" {
		for _, origin := range strings.Split(setting, ",") {
			if normalized := normalizeCORSOrigin(origin); normalized != "" {
				origins = append(origins, normalized)
			}
		}
	}
	for _, domain := range configuredDomains() {
		origins = append(origins, "https://"+domain)
	}
	for _, host := range s.learnedURLDomains() {
		origins = append(origins, "https://"+host)
	}
	origins = uniqueStrings(origins)
	if len(origins) == 0 {
		return nil, true, false
	}
	return origins, false, setting != "*"
}

func (s *Server) observeLearnedOrigin(r *http.Request) {
	peer := requestPeer(r)
	if !bool(s.cfg.Server.URLDetection.Learning) || peer == nil || !addressTrusted(peer, s.cfg.Server.TrustedProxies) || s.db == nil || !s.db.HasServerStore() {
		return
	}
	host, port, ok := validURLHost(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]))
	if !ok || net.ParseIP(host) != nil || !validDomain(host) {
		return
	}
	domains := configuredDomains()
	if len(domains) > 1 || len(domains) == 1 && !strings.HasSuffix(host, "."+domains[0]) {
		return
	}
	if port == "443" {
		port = ""
	}
	normalized := strings.ToLower(strings.TrimSuffix(host, "."))
	if port != "" {
		normalized = net.JoinHostPort(normalized, port)
	}
	now := time.Now().UTC().Unix()
	window, err := time.ParseDuration(s.cfg.Server.URLDetection.SampleWindow)
	if err != nil || window < time.Second {
		window = 5 * time.Minute
	}
	minSamples := s.cfg.Server.URLDetection.MinSamples
	if minSamples < 1 {
		minSamples = 3
	}
	scheme := trustedProxyScheme(r)
	var query string
	switch s.db.Driver() {
	case "mysql":
		query = `INSERT INTO learned_origins(host,scheme,first_seen,observed_at,sample_count,sampled_at,source) VALUES(?,?,?,?,1,?,'trusted_proxy') ON DUPLICATE KEY UPDATE scheme=COALESCE(VALUES(scheme),scheme), sample_count=IF(VALUES(observed_at)-sampled_at>=60,IF(VALUES(observed_at)-first_seen>=?,1,sample_count+1),sample_count), first_seen=IF(VALUES(observed_at)-first_seen>=?,VALUES(observed_at),first_seen), sampled_at=IF(VALUES(observed_at)-sampled_at>=60,VALUES(observed_at),sampled_at), observed_at=IF(VALUES(observed_at)-observed_at>=60,VALUES(observed_at),observed_at)`
	default:
		query = `INSERT INTO learned_origins(host,scheme,first_seen,observed_at,sample_count,sampled_at,source) VALUES(?,?,?,?,1,?,'trusted_proxy') ON CONFLICT(host) DO UPDATE SET scheme=COALESCE(excluded.scheme,learned_origins.scheme), sample_count=CASE WHEN excluded.observed_at-learned_origins.sampled_at>=60 THEN CASE WHEN excluded.observed_at-learned_origins.first_seen>=? THEN 1 ELSE learned_origins.sample_count+1 END ELSE learned_origins.sample_count END, first_seen=CASE WHEN excluded.observed_at-learned_origins.first_seen>=? THEN excluded.observed_at ELSE learned_origins.first_seen END, sampled_at=CASE WHEN excluded.observed_at-learned_origins.sampled_at>=60 THEN excluded.observed_at ELSE learned_origins.sampled_at END, observed_at=CASE WHEN excluded.observed_at-learned_origins.observed_at>=60 THEN excluded.observed_at ELSE learned_origins.observed_at END`
	}
	writeErr := s.db.WriteServer(r.Context(), func(tx *sql.Tx) error {
		var previousSamples int
		if err := tx.QueryRowContext(r.Context(), s.profileQuery(`SELECT sample_count FROM learned_origins WHERE host=?`), normalized).Scan(&previousSamples); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.ExecContext(r.Context(), s.profileQuery(query), normalized, nullableString(scheme), now, now, now, int64(window.Seconds()), int64(window.Seconds())); err != nil {
			return err
		}
		var currentSamples int
		if err := tx.QueryRowContext(r.Context(), s.profileQuery(`SELECT sample_count FROM learned_origins WHERE host=?`), normalized).Scan(&currentSamples); err != nil {
			return err
		}
		if previousSamples < minSamples && currentSamples >= minSamples && bool(s.cfg.Server.URLDetection.LogChanges) {
			logger.Info("trusted proxy domain reached the configured learning threshold: " + normalized)
		}
		if _, err := tx.ExecContext(r.Context(), `DELETE FROM learned_origins WHERE observed_at<?`, now-30*24*60*60); err != nil {
			return err
		}
		_, err := tx.ExecContext(r.Context(), `DELETE FROM learned_origins WHERE host NOT IN (SELECT host FROM learned_origins ORDER BY observed_at DESC LIMIT 1000)`)
		return err
	})
	if writeErr == nil && bool(s.cfg.Server.URLDetection.LiveReload) {
		s.refreshURLResolver()
	}
}

func trustedProxyScheme(r *http.Request) string {
	for _, value := range strings.Split(r.Header.Get("X-Forwarded-Proto"), ",") {
		scheme := strings.ToLower(strings.TrimSpace(value))
		if scheme == "http" || scheme == "https" {
			return scheme
		}
	}
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl"))) {
	case "on", "true", "1":
		return "https"
	case "off", "false", "0":
		return "http"
	}
	scheme := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Url-Scheme")))
	if scheme == "http" || scheme == "https" {
		return scheme
	}
	return ""
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func containsOrigin(values []string, value string) bool {
	for _, candidate := range values {
		if strings.EqualFold(candidate, value) {
			return true
		}
	}
	return false
}
func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

func normalizeCORSOrigin(value string) string {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return ""
	}
	return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host)
}

func configuredCORSOrigin(setting, origin string) bool {
	for _, candidate := range strings.Split(setting, ",") {
		if normalized := normalizeCORSOrigin(candidate); normalized != "" && strings.EqualFold(normalized, origin) {
			return true
		}
	}
	return false
}

func (s *Server) apiVersion() string {
	if s.cfg.Server.APIVersion != "" {
		return s.cfg.Server.APIVersion
	}
	return "v1"
}

func writeWebValidationError(w http.ResponseWriter) {
	writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "The web settings request is invalid."})
}

func corsPreview(s *Server, value string) string {
	if value == "" {
		return "No CORS response headers; same-origin requests only."
	}
	origins, wildcard, _ := s.resolveCORSOrigins(value)
	if wildcard {
		return "Access-Control-Allow-Origin: *\nAccess-Control-Allow-Methods: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS\nAccess-Control-Allow-Headers: Content-Type, Accept, X-Requested-With, Authorization, X-CSRF-Token, X-XSRF-Token, MCP-Protocol-Version, Mcp-Method, Mcp-Name\nAccess-Control-Max-Age: 86400"
	}
	lines := []string{}
	for _, origin := range origins {
		line := "Origin: " + origin + "\nAccess-Control-Allow-Origin: " + origin
		if configuredCORSOrigin(value, origin) {
			line += "\nAccess-Control-Allow-Credentials: true"
		}
		line += "\nAccess-Control-Allow-Methods: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS\nAccess-Control-Allow-Headers: Content-Type, Accept, X-Requested-With, Authorization, X-CSRF-Token, X-XSRF-Token, MCP-Protocol-Version, Mcp-Method, Mcp-Name\nAccess-Control-Max-Age: 86400"
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n\n")
}

func splitLines(value string) []string {
	result := []string{}
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			result = append(result, line)
		}
	}
	return result
}

func renderRobotsConfig(s *Server, settings config.RobotsConfig, r *http.Request) string {
	var out strings.Builder
	out.WriteString("User-agent: *\n")
	for _, path := range settings.Allow {
		out.WriteString("Allow: " + path + "\n")
	}
	for _, path := range settings.Deny {
		out.WriteString("Disallow: " + path + "\n")
	}
	out.WriteString("Sitemap: " + s.BuildURL(r, "/sitemap.xml") + "\n")
	return out.String()
}

func (s *Server) securityTextPreview(r *http.Request, security config.WebSecurityConfig, email string) string {
	if body, ok := s.wellKnownOverride("security.txt"); ok {
		return string(body)
	}
	lines := []string{}
	if s.torRequestHost(r) == "" {
		reportURL := security.ReportURL
		if reportURL == "" {
			reportURL = "https://github.com/webappsgo/postelyra/security/advisories/new"
		}
		lines = append(lines, "Contact: "+reportURL)
	}
	if s.contactEnabled() {
		id, err := s.securityIDAt(time.Now().UTC().Unix() / securityIDWindowSeconds)
		if err == nil {
			lines = append(lines, "Contact: "+s.BuildURL(r, "/server/contact?security_id="+id))
		}
	}
	if email != "" {
		lines = append(lines, "Contact: mailto:"+email)
	}
	lines = append(lines, "Policy: "+s.BuildURL(r, "/server/security/policy"), "Expires: "+configuredSecurityExpiry(time.Now(), security.Expires).Format("2006-01-02T15:04:05Z"))
	if s.torRequestHost(r) == "" {
		if public, metadata, err := s.securityKeypairPublic(r.Context()); err == nil && len(public) > 0 {
			lines = append(lines, "# Fingerprint: "+metadata.Fingerprint, "Encryption: "+s.BuildURL(r, "/.well-known/pgp-key.asc"))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func configuredSecurityExpiry(now time.Time, configured string) time.Time {
	configured = strings.TrimSpace(configured)
	if configured == "" || configured == "{1year}" {
		return now.UTC().AddDate(1, 0, 0)
	}
	if parsed, err := time.Parse(time.RFC3339, configured); err == nil {
		return parsed.UTC()
	}
	if parsed, err := time.Parse("2006-01-02", configured); err == nil {
		return parsed.UTC()
	}
	return now.UTC().AddDate(1, 0, 0)
}

func supportedWellKnown() []map[string]any {
	return []map[string]any{{"name": "security.txt", "path": "/.well-known/security.txt", "availability": "required", "source": "generated_or_operator_override"}, {"name": "llms.txt", "path": "/.well-known/llms.txt", "availability": "required", "source": "generated_or_operator_override"}, {"name": "pgp-key.asc", "path": "/.well-known/pgp-key.asc", "availability": "feature_gated", "source": "dynamic"}}
}

func supportedWellKnownName(name string) bool {
	return name == "security.txt" || name == "llms.txt" || name == "pgp-key.asc"
}
