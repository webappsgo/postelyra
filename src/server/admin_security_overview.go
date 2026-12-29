package server

import (
	"context"
	"net/http"
	"net/url"
)

func (s *Server) handleAdminSecurityOverview(w http.ResponseWriter, r *http.Request) {
	var principal Principal
	if s.auth != nil {
		principal, _ = s.auth.Authenticate(r)
	}
	data := s.adminSecurityOverviewData(r, principal, "", "", http.StatusOK)
	if principal.Kind == "admin" {
		pagePath := "/server/" + s.cfg.Server.AdminPath + "/security"
		if token, ok := s.consumeDeliveryView(w, r, "admin", principal.ID, pagePath); ok {
			data = s.adminSecurityOverviewData(r, principal, "Copy and store this operator token now. It will not be shown again.", token, http.StatusOK)
			w.Header().Set("Cache-Control", "no-store")
		}
	}
	s.renderAdminPage(w, r, data)
}

func (s *Server) adminSecurityOverviewData(r *http.Request, principal Principal, message, oneTimeToken string, status int) adminPageData {
	root := "/server/" + s.cfg.Server.AdminPath
	data := adminPageData{
		Title: "Security", Lead: "Review server security controls and open the page that manages each control.",
		SectionTitle: "Security controls", Message: message, StatusCode: status, Principal: principal,
		Cards: []pageCard{
			{ID: "settings", Title: "Security settings", Body: []string{"Review security controls and authentication policy."}, URL: root + "/security/settings"},
			{ID: "authentication", Title: "Authentication", Body: []string{"Password, MFA, session, and provider policy."}, URL: root + "/security/auth"},
			{ID: "rate-limits", Title: "Rate limits", Body: []string{"Request and authentication rate limits."}, URL: root + "/security/ratelimit"},
			{ID: "allowlist", Title: "Allowlist", Body: []string{"Trusted IP addresses and networks."}, URL: root + "/security/allowlist"},
			{ID: "firewall", Title: "Firewall", Body: []string{"Current IP blocking status."}, URL: root + "/security/firewall"},
			{ID: "blocked-ips", Title: "Blocked IPs", Body: []string{"Review and manage blocked addresses."}, URL: root + "/security/blocked-ips"},
			{ID: "locked-accounts", Title: "Locked accounts", Body: []string{"Review and unlock accounts after verifying the request."}, URL: root + "/security/locked-accounts"},
			{ID: "tokens", Title: "API tokens", Body: []string{"Review and revoke your own administrator tokens."}, URL: root + "/security/tokens"},
			{ID: "geoip", Title: "GeoIP", Body: []string{"Country-based access policy."}, URL: root + "/network/geoip"},
		},
	}
	if oneTimeToken != "" {
		data.Fields = []pageField{{Label: "New operator token — shown once", Value: oneTimeToken}}
		data.OneTimeToken = oneTimeToken
		return data
	}
	token := s.cfg.Server.Token
	masked := "Unavailable"
	if len(token) >= 8 {
		masked = maskedToken(token[:8], token[len(token)-4:])
	}
	data.Fields = []pageField{{Label: "Operator token", Value: masked}}
	reader, ok := s.auth.(interface {
		CurrentAdminSessionAuthMethod(*http.Request) (string, bool)
		TOTPStatus(context.Context, int64) (bool, int, error)
	})
	if !ok || principal.ID < 1 {
		return data
	}
	method, ok := reader.CurrentAdminSessionAuthMethod(r)
	if !ok {
		return data
	}
	form := adminForm{Heading: "Regenerate operator token", Action: root + "/security/token/regenerate", Submit: "Regenerate token"}
	if method == "server_token" {
		form.Fields = append(form.Fields, adminFormField{Name: "server_token", Label: "Current operator token", Type: "password", Required: true})
	} else {
		form.Fields = append(form.Fields, adminFormField{Name: "current_password", Label: "Current password", Type: "password", Required: true})
	}
	totpEnabled, _, err := reader.TOTPStatus(r.Context(), principal.ID)
	if err != nil {
		return data
	}
	passkeyCount := 0
	if s.db == nil || usersRow(r.Context(), s.db, s.profileQuery(`SELECT COUNT(*) FROM passkeys WHERE user_type='admin' AND user_id=? AND state='active'`), principal.ID).Scan(&passkeyCount) != nil {
		return data
	}
	if totpEnabled {
		form.Fields = append(form.Fields, adminFormField{Name: "totp_code", Label: "Authenticator code", Type: "text", Pattern: "[0-9]{6}"})
	}
	if passkeyCount > 0 {
		form.PasskeyChallengeURL = root + "/" + url.PathEscape(principal.Username) + "/profile/security/reauthenticate/passkey/challenge"
		form.Fields = append(form.Fields,
			adminFormField{Name: "second_factor_type", Type: "hidden"},
			adminFormField{Name: "second_factor_proof", Type: "hidden"},
			adminFormField{Name: "challenge_id", Type: "hidden"},
		)
	}
	data.AdditionalForms = []adminForm{form}
	return data
}
