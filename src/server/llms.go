package server

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

func (s *Server) handleLLMSTxt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	if body, ok := s.wellKnownOverride("llms.txt"); ok {
		writeResponse(w, body)
		return
	}
	base := s.BuildURL(r, "/api/"+s.apiVersion())
	var out strings.Builder
	fmt.Fprintf(&out, "# %s\n> %s\n\n## API\nBase URL: %s\n", s.cfg.Server.AppName, "A web administration panel for managing mail infrastructure and tenants.", base)
	if s.cfg.Server.Users.Enabled {
		out.WriteString("Authentication: Bearer token (create via POST /api/" + s.apiVersion() + "/users/tokens)\n")
	} else {
		out.WriteString("Authentication: none for public endpoints\n")
	}
	out.WriteString("Rate limit: " + fmt.Sprint(s.cfg.Server.RateLimit.Read.Requests) + " requests/minute\n")
	out.WriteString("\n## Endpoints\n")
	endpoints := []string{}
	for _, route := range s.activeRouteSnapshot().apiRoutes.Routes() {
		if !route.Listed || strings.Contains(route.Path, "{admin_path}") || strings.Contains(route.Path, "/metrics") || strings.Contains(route.Path, "/server/swagger") || strings.Contains(route.Path, "/server/graphql") {
			continue
		}
		endpoint := strings.ReplaceAll(route.Path, "{api_version}", s.apiVersion())
		endpoint = strings.TrimPrefix(endpoint, "/api/"+s.apiVersion())
		endpoints = append(endpoints, "- "+route.Method+" "+endpoint+" - "+strings.TrimSpace(route.Summary))
	}
	endpoints = append(endpoints, "- GET /server/healthz - Health check (no auth)", "- GET /server/about - Server information (no auth)")
	sort.Strings(endpoints)
	for _, endpoint := range uniqueStrings(endpoints) {
		out.WriteString(endpoint + "\n")
	}
	out.WriteString("\n## Capabilities\n- Mail server administration\n")
	if s.cfg.Server.Users.Enabled {
		out.WriteString("- User accounts and mailbox administration\n")
	}
	if s.cfg.Server.Orgs.Creation.Mode != "disabled" {
		out.WriteString("- Organization tenancy\n")
	}
	if s.cfg.Server.Tor.Expose {
		out.WriteString("- Tor access\n")
	}
	if email := strings.TrimSpace(s.cfg.Server.Contact.General.Email); email != "" {
		out.WriteString("\n## Contact\nAPI issues: mailto:" + email + "\n")
	}
	if email := strings.TrimSpace(s.cfg.Server.Contact.Security.Email); email != "" {
		if !strings.Contains(out.String(), "## Contact") {
			out.WriteString("\n## Contact\n")
		}
		out.WriteString("Security: mailto:" + email + "\n")
	}
	writeResponse(w, []byte(out.String()))
}
