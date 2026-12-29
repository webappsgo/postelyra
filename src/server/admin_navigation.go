package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

var validAdminRootPaths = map[string]bool{
	"": true, "about": true, "admins": true, "agents": true, "announcements": true, "backup": true,
	"branding": true, "breaches": true, "cluster": true, "compliance": true, "database": true,
	"domains": true, "email": true, "footer": true, "info": true, "logs": true,
	"mail": true, "maintenance": true, "metrics": true, "moderation": true, "network": true,
	"nodes": true, "notifications": true, "notify": true, "orgs": true, "pages": true,
	"privacy": true, "proxy": true, "reports": true, "restart": true, "roles": true, "scheduler": true,
	"search": true, "security": true, "seo": true, "settings": true, "setup": true,
	"ssl": true, "stats": true, "status": true, "tracking": true, "update": true,
	"updates": true, "url": true, "users": true, "web": true,
}

func validateAdminRoute(adminRoot, routePath string) error {
	root := strings.TrimSuffix(adminRoot, "/")
	if routePath == root || routePath == root+"/" {
		return nil
	}
	prefix := root + "/"
	if !strings.HasPrefix(routePath, prefix) {
		return nil
	}
	relative := strings.TrimPrefix(routePath, prefix)
	firstSegment := strings.SplitN(relative, "/", 2)[0]
	if firstSegment == "{admin_username}" || validAdminRootPaths[firstSegment] {
		return nil
	}
	return fmt.Errorf("invalid admin route %q: use an admin section or {admin_username} route", routePath)
}

func validateRegisteredAdminRoutes(routes []string, adminRoot string) error {
	for _, routePath := range routes {
		if err := validateAdminRoute(adminRoot, routePath); err != nil {
			return err
		}
	}
	return nil
}

type adminSearchEntry struct {
	path        string
	titleKey    string
	description string
}

func (s *Server) handleAdminSearchPage(w http.ResponseWriter, r *http.Request) {
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if len([]rune(query)) > 200 || strings.ContainsRune(query, '\x00') {
		s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(i18n.LangFromRequest(r), "errors.bad_request"))
		return
	}
	lang := i18n.LangFromRequest(r)
	root := "/server/" + s.cfg.Server.AdminPath
	entries := []adminSearchEntry{
		{path: root, titleKey: "server_admin.nav.dashboard", description: "server_admin.search.dashboard"},
		{path: root + "/settings", titleKey: "server_admin.nav.settings", description: "server_admin.search.settings"},
		{path: root + "/database", titleKey: "server_admin.nav.database", description: "server_admin.search.database"},
		{path: root + "/branding", titleKey: "server_admin.nav.branding", description: "server_admin.search.branding"},
		{path: root + "/email", titleKey: "server_admin.nav.email", description: "server_admin.search.email"},
		{path: root + "/network", titleKey: "server_admin.nav.network", description: "server_admin.search.network"},
		{path: root + "/ssl", titleKey: "server_admin.nav.ssl", description: "server_admin.search.ssl"},
		{path: root + "/scheduler", titleKey: "server_admin.nav.scheduler", description: "server_admin.search.scheduler"},
		{path: root + "/logs", titleKey: "server_admin.nav.logs", description: "server_admin.search.logs"},
		{path: root + "/logs/settings", titleKey: "server_admin.nav.logs", description: "server_admin.search.logs"},
		{path: root + "/logs/audit", titleKey: "server_admin.nav.logs", description: "server_admin.search.logs"},
		{path: root + "/backup", titleKey: "server_admin.nav.backup", description: "server_admin.search.backup"},
		{path: root + "/maintenance", titleKey: "server_admin.nav.maintenance", description: "server_admin.search.maintenance"},
		{path: root + "/info", titleKey: "server_admin.nav.info", description: "server_admin.search.info"},
		{path: root + "/metrics", titleKey: "server_admin.metrics.title", description: "server_admin.metrics.lead"},
		{path: root + "/security/auth", titleKey: "server_admin.nav.authentication", description: "server_admin.search.authentication"},
		{path: root + "/security/tokens", titleKey: "server_admin.nav.api_tokens", description: "server_admin.search.api_tokens"},
		{path: root + "/security/ratelimit", titleKey: "server_admin.nav.rate_limits", description: "server_admin.search.rate_limits"},
		{path: root + "/security/allowlist", titleKey: "server_admin.nav.allowlist", description: "server_admin.search.allowlist"},
		{path: root + "/security/firewall", titleKey: "server_admin.nav.firewall", description: "server_admin.search.firewall"},
		{path: root + "/security/blocked-ips", titleKey: "security_admin.ip_blocks.title", description: "security_admin.ip_blocks.lead"},
		{path: root + "/security/locked-accounts", titleKey: "security_admin.locked_accounts.title", description: "security_admin.locked_accounts.lead"},
		{path: root + "/security/policy", titleKey: "server_admin.search.security_policy_title", description: "server_admin.search.security_policy"},
		{path: root + "/security/reports", titleKey: "server_admin.search.security_reports_title", description: "server_admin.search.security_reports"},
		{path: root + "/mail/domains", titleKey: "server_admin.nav.domains", description: "server_admin.search.domains"},
		{path: root + "/mail/services", titleKey: "server_admin.nav.mail_services", description: "server_admin.search.mail_services"},
		{path: root + "/mail/queue", titleKey: "server_admin.nav.mail_queue", description: "server_admin.search.mail_queue"},
		{path: root + "/mail/logs", titleKey: "server_admin.nav.mail_logs", description: "server_admin.search.mail_logs"},
		{path: root + "/mail/stats", titleKey: "server_admin.nav.mail_stats", description: "server_admin.search.mail_stats"},
		{path: root + "/network/geoip", titleKey: "server_admin.nav.geoip", description: "server_admin.search.geoip"},
		{path: root + "/orgs", titleKey: "server_admin.nav.organizations", description: "server_admin.search.organizations"},
		{path: root + "/users", titleKey: "server_admin.nav.users", description: "server_admin.search.users"},
	}
	if s.db != nil && s.db.ClusterConfigEnabled() {
		entries = append(entries, adminSearchEntry{path: root + "/nodes", titleKey: "server_admin.nav.nodes", description: "server_admin.search.nodes"})
	}
	cards := make([]pageCard, 0, len(entries)+1)
	if query != "" {
		needle := strings.ToLower(query)
		for _, entry := range entries {
			title := i18n.Translate(lang, entry.titleKey)
			description := i18n.Translate(lang, entry.description)
			if strings.Contains(strings.ToLower(title+" "+description+" "+entry.path), needle) {
				cards = append(cards, pageCard{ID: "search-" + strings.TrimPrefix(entry.path, root), Title: title, Body: []string{description}, URL: entry.path})
			}
		}
		cards = append(cards, pageCard{
			ID: "search-logs", Title: i18n.Translate(lang, "server_admin.search.logs_result_title"),
			Body: []string{i18n.Translate(lang, "server_admin.search.logs_result_body")},
			URL:  root + "/logs?search=" + url.QueryEscape(query),
		})
	}
	message := ""
	if query == "" {
		message = i18n.Translate(lang, "server_admin.search.enter_query")
	} else if len(cards) == 1 {
		message = i18n.Translate(lang, "server_admin.search.no_results")
	}
	s.renderAdminPage(w, r, adminPageData{
		Title:        i18n.Translate(lang, "server_admin.search.title"),
		Lead:         i18n.Translate(lang, "server_admin.search.lead"),
		SectionTitle: i18n.Translate(lang, "server_admin.search.results"),
		Message:      message,
		Form:         &adminForm{Action: r.URL.Path, Submit: i18n.Translate(lang, "server_admin.search.submit"), Fields: []adminFormField{{Name: "q", Label: i18n.Translate(lang, "server_admin.search.query"), Value: query, Type: "search", Required: true}}},
		Cards:        cards,
	})
}
