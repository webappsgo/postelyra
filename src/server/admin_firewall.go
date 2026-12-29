package server

import (
	"net/http"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

func (s *Server) handleAdminFirewall(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	root := "/server/" + s.cfg.Server.AdminPath
	cards := []pageCard{
		{ID: "firewall-blocked-ips", Title: i18n.Translate(lang, "security_admin.ip_blocks.title"), Body: []string{i18n.Translate(lang, "security_admin.ip_blocks.lead")}, URL: root + "/security/blocked-ips"},
		{ID: "firewall-allowlist", Title: i18n.Translate(lang, "server_admin.nav.allowlist"), Body: []string{i18n.Translate(lang, "server_admin.firewall.allowlist")}, URL: root + "/security/allowlist"},
		{ID: "firewall-locked-accounts", Title: i18n.Translate(lang, "security_admin.locked_accounts.title"), Body: []string{i18n.Translate(lang, "security_admin.locked_accounts.lead")}, URL: root + "/security/locked-accounts"},
		{ID: "firewall-rate-limits", Title: i18n.Translate(lang, "server_admin.nav.rate_limits"), Body: []string{i18n.Translate(lang, "server_admin.firewall.rate_limits")}, URL: root + "/security/ratelimit"},
	}
	s.renderAdminPage(w, r, adminPageData{
		Title:        i18n.Translate(lang, "server_admin.firewall.title"),
		Lead:         i18n.Translate(lang, "server_admin.firewall.lead"),
		SectionTitle: i18n.Translate(lang, "server_admin.firewall.sections"),
		Cards:        cards,
	})
}
