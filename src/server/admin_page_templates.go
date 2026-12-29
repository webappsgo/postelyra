package server

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
	"sync"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

type adminPageTemplateRoute struct {
	pattern string
	file    string
}

var adminPageTemplateRoutes = []adminPageTemplateRoute{
	{pattern: "/", file: "admin_dashboard"},
	{pattern: "/admins", file: "admin_admins"},
	{pattern: "/admins/invite", file: "admin_admin_invite"},
	{pattern: "/agents", file: "admin_agents"},
	{pattern: "/agents/add", file: "admin_agents_add"},
	{pattern: "/agents/*", file: "admin_agent_detail"},
	{pattern: "/search", file: "admin_search"},
	{pattern: "/settings", file: "admin_settings"},
	{pattern: "/database", file: "admin_settings"},
	{pattern: "/url", file: "admin_url"},
	{pattern: "/security/auth", file: "admin_security_auth"},
	{pattern: "/security/auth/ldap", file: "admin_auth_ldap"},
	{pattern: "/security/auth/ldap/new", file: "admin_auth_ldap_new"},
	{pattern: "/security/auth/ldap/*", file: "admin_auth_ldap_provider"},
	{pattern: "/security/auth/oidc", file: "admin_auth_oidc"},
	{pattern: "/security/auth/oidc/new", file: "admin_auth_oidc_new"},
	{pattern: "/security/auth/oidc/*", file: "admin_auth_oidc_provider"},
	{pattern: "/security/auth/saml", file: "admin_auth_saml"},
	{pattern: "/security/auth/saml/new", file: "admin_auth_saml_new"},
	{pattern: "/security/auth/saml/*", file: "admin_auth_saml_provider"},
	{pattern: "/security/settings", file: "admin_security_settings"},
	{pattern: "/network", file: "admin_network"},
	{pattern: "/branding", file: "admin_branding"},
	{pattern: "/email", file: "admin_email"},
	{pattern: "/email/templates", file: "admin_email_templates"},
	{pattern: "/email/templates/*", file: "admin_email_template"},
	{pattern: "/info", file: "admin_info"},
	{pattern: "/stats", file: "admin_stats"},
	{pattern: "/metrics", file: "admin_metrics"},
	{pattern: "/announcements", file: "admin_announcements"},
	{pattern: "/footer", file: "admin_footer"},
	{pattern: "/pages", file: "admin_pages"},
	{pattern: "/pages/*/preview", file: "admin_page_preview"},
	{pattern: "/pages/*", file: "admin_page_detail"},
	{pattern: "/logs", file: "admin_logs"},
	{pattern: "/logs/settings", file: "admin_settings"},
	{pattern: "/logs/audit", file: "admin_logs_audit"},
	{pattern: "/logs/security/fail2ban", file: "admin_log_fail2ban"},
	{pattern: "/logs/*", file: "admin_log_type"},
	{pattern: "/compliance", file: "admin_compliance"},
	{pattern: "/compliance/report/*", file: "admin_compliance_report"},
	{pattern: "/compliance/breaches", file: "admin_compliance_breaches"},
	{pattern: "/compliance/breaches/*/investigate", file: "admin_compliance_breach_investigate"},
	{pattern: "/compliance/breaches/*", file: "admin_compliance_breach"},
	{pattern: "/backup", file: "admin_backup"},
	{pattern: "/backup/restore", file: "admin_backup"},
	{pattern: "/tracking", file: "admin_tracking"},
	{pattern: "/privacy", file: "admin_privacy"},
	{pattern: "/notifications", file: "admin_notification_policy"},
	{pattern: "/web", file: "admin_web"},
	{pattern: "/web/robots", file: "admin_web_robots"},
	{pattern: "/web/security", file: "admin_web_security"},
	{pattern: "/web/well-known", file: "admin_web_well_known"},
	{pattern: "/ssl", file: "admin_ssl"},
	{pattern: "/scheduler", file: "admin_scheduler"},
	{pattern: "/updates", file: "admin_updates"},
	{pattern: "/nodes", file: "admin_nodes"},
	{pattern: "/nodes/add", file: "admin_nodes_add"},
	{pattern: "/nodes/add/join", file: "admin_nodes_add"},
	{pattern: "/nodes/settings", file: "admin_nodes_settings"},
	{pattern: "/nodes/remove", file: "admin_nodes_remove"},
	{pattern: "/nodes/*", file: "admin_node_detail"},
	{pattern: "/network/tor", file: "admin_tor"},
	{pattern: "/network/i2p", file: "admin_i2p"},
	{pattern: "/network/blocklists", file: "admin_blocklists"},
	{pattern: "/network/geoip", file: "admin_geoip"},
	{pattern: "/moderation/orgs/invites", file: "admin_moderation_org_invites"},
	{pattern: "/moderation/orgs/new", file: "admin_moderation_org_create"},
	{pattern: "/moderation/orgs/*", file: "admin_moderation_org_detail"},
	{pattern: "/moderation/orgs", file: "admin_moderation_orgs"},
	{pattern: "/moderation/users/*", file: "admin_moderation_user_detail"},
	{pattern: "/moderation/users", file: "admin_moderation_users"},
	{pattern: "/*/profile/email", file: "admin_profile_email"},
	{pattern: "/*/profile/token/existing", file: "admin_profile_token"},
	{pattern: "/*/profile/token", file: "admin_profile_token"},
	{pattern: "/*/profile/security/totp/setup", file: "admin_profile_totp"},
	{pattern: "/*/profile/security/totp/verify", file: "admin_profile_totp"},
	{pattern: "/*/profile/security/recovery-keys/ack", file: "admin_profile_totp"},
	{pattern: "/*/profile/security/passkey/setup", file: "admin_profile_passkey"},
	{pattern: "/*/profile/security/passkey/register", file: "admin_profile_passkey"},
	{pattern: "/*/profile/security/passkey/*", file: "admin_profile_passkey"},
	{pattern: "/*/profile/security", file: "admin_profile_security"},
	{pattern: "/*/profile", file: "admin_profile"},
	{pattern: "/*/preferences", file: "admin_preferences"},
	{pattern: "/*/notifications", file: "admin_notifications"},
	{pattern: "/security", file: "admin_security_overview"},
	{pattern: "/security/ratelimit", file: "admin_security_ratelimit"},
	{pattern: "/security/allowlist/check", file: "admin_security_allowlist"},
	{pattern: "/security/allowlist", file: "admin_security_allowlist"},
	{pattern: "/security/firewall", file: "admin_security_firewall"},
	{pattern: "/security/blocked-ips", file: "admin_security_blocked_ips"},
	{pattern: "/security/blocked-ips/*", file: "admin_security_blocked_ip_detail"},
	{pattern: "/security/locked-accounts", file: "admin_security_locked_accounts"},
	{pattern: "/security/tokens", file: "admin_security_tokens"},
	{pattern: "/security/tokens/*/*", file: "admin_security_tokens"},
	{pattern: "/security/keypair", file: "admin_security_keypair"},
	{pattern: "/security/encryption", file: "admin_security_encryption"},
	{pattern: "/security/policy", file: "admin_security_policy"},
	{pattern: "/security/reports/*", file: "admin_security_report_detail"},
	{pattern: "/security/reports", file: "admin_security_reports"},
	{pattern: "/security/thanks", file: "admin_security_thanks"},
	{pattern: "/domains", file: "admin_domains"},
	{pattern: "/domains/audit", file: "admin_domains_audit"},
	{pattern: "/domains/*", file: "admin_domain_detail"},
	{pattern: "/proxy/routes", file: "admin_proxy_routes"},
	{pattern: "/proxy/routes/*", file: "admin_proxy_route_detail"},
	{pattern: "/mail/domains", file: "admin_mail_domains"},
	{pattern: "/mail/relay-domains", file: "admin_mail_relay_domains"},
	{pattern: "/mail/domains/*/dkim", file: "admin_mail_domain_dkim"},
	{pattern: "/mail/transports", file: "admin_mail_transports"},
	{pattern: "/mail/queue", file: "admin_mail_queue"},
	{pattern: "/mail/logs", file: "admin_mail_logs"},
	{pattern: "/mail/stats", file: "admin_mail_stats"},
	{pattern: "/mail/aliases", file: "mail_aliases"},
	{pattern: "/mail/migrations/procmail", file: "mail_procmail_import"},
	{pattern: "/mail/graphs", file: "mail_graphs"},
	{pattern: "/mail/reports", file: "mail_reports"},
	{pattern: "/mail/diagnostics", file: "mail_diagnostics"},
	{pattern: "/mail/services", file: "admin_mail_services"},
	{pattern: "/mail/domains/aliases", file: "admin_mail_domain_aliases"},
	{pattern: "/mail/users", file: "admin_mail_users"},
	{pattern: "/users", file: "admin_users"},
	{pattern: "/users/invites", file: "admin_user_invites"},
	{pattern: "/users/roles/*", file: "admin_user_role_detail"},
	{pattern: "/users/roles", file: "admin_user_roles"},
	{pattern: "/orgs", file: "admin_orgs"},
	{pattern: "/setup", file: "admin_setup"},
	{pattern: "/maintenance", file: "admin_maintenance"},
	{pattern: "/restart", file: "admin_restart"},
}

var adminPageTemplateCache sync.Map

func adminPageTemplateForPath(adminRoot, requestPath string) (string, bool) {
	adminRoot = strings.TrimSuffix(adminRoot, "/")
	if adminRoot == "" || (requestPath != adminRoot && !strings.HasPrefix(requestPath, adminRoot+"/")) {
		return "", false
	}
	relativePath := strings.TrimPrefix(requestPath, adminRoot)
	if relativePath == "" {
		relativePath = "/"
	}
	if relativePath != "/" {
		relativePath = strings.TrimSuffix(relativePath, "/")
	}
	for _, route := range adminPageTemplateRoutes {
		if adminPageTemplatePathMatches(route.pattern, relativePath) {
			return route.file, true
		}
	}
	return "", false
}

func adminPageTemplatePathMatches(pattern, requestPath string) bool {
	patternParts := splitAdminTemplatePath(pattern)
	pathParts := splitAdminTemplatePath(requestPath)
	if len(patternParts) != len(pathParts) {
		return false
	}
	for index, part := range patternParts {
		if part != "*" && part != pathParts[index] {
			return false
		}
	}
	return true
}

func splitAdminTemplatePath(value string) []string {
	trimmed := strings.Trim(value, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func adminPageTemplate(name string) (*template.Template, error) {
	for _, route := range adminPageTemplateRoutes {
		if route.file != name {
			continue
		}
		if cached, ok := adminPageTemplateCache.Load(name); ok {
			return cached.(*template.Template), nil
		}
		var parsed *template.Template
		parsed = template.New("admin-page").Funcs(template.FuncMap{
			"tr":           i18n.Translate,
			"asset":        assetURL,
			"hasPrefix":    strings.HasPrefix,
			"internalURL":  safeInternalURL,
			"shellContext": shellTemplateContext,
			"renderContent": func(templateName string, data any) (template.HTML, error) {
				if parsed == nil {
					return "", fmt.Errorf("admin page template is not initialized")
				}
				var rendered bytes.Buffer
				if err := parsed.ExecuteTemplate(&rendered, templateName, data); err != nil {
					return "", err
				}
				return template.HTML(rendered.String()), nil
			},
			"dict": func(values ...any) (map[string]any, error) {
				if len(values)%2 != 0 {
					return nil, fmt.Errorf("template dictionary requires key-value pairs")
				}
				result := make(map[string]any, len(values)/2)
				for index := 0; index < len(values); index += 2 {
					key, ok := values[index].(string)
					if !ok {
						return nil, fmt.Errorf("template dictionary key must be a string")
					}
					result[key] = values[index+1]
				}
				return result, nil
			},
		})
		pageFile := "template/admin/" + name + ".tmpl"
		parsed, err := parsed.ParseFS(webFiles, "template/layout/base.tmpl", "template/layout/admin.tmpl", "template/partial/*.tmpl", "template/partial/*/*.tmpl", pageFile)
		if err != nil {
			return nil, err
		}
		actual, _ := adminPageTemplateCache.LoadOrStore(name, parsed)
		return actual.(*template.Template), nil
	}
	return nil, fmt.Errorf("unknown admin page template %q", name)
}
