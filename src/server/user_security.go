package server

import (
	"context"
	"net/http"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

type userTOTPStatusReader interface {
	UserTOTPStatus(context.Context, int64) (bool, int, error)
}

func (s *Server) handleUserSecurity(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	tr := func(key string) string { return i18n.Translate(lang, "user_security."+key) }
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, tr("unavailable"))
		return
	}
	fields := []pageField{{Label: tr("password"), Value: tr("password_help")}, {Label: tr("sessions"), Value: tr("sessions_help")}}
	passkeyCount := 0
	if manager, ok := s.auth.(passkeyManager); ok {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		passkeys, err := manager.Passkeys(ctx, "user", principal.ID)
		cancel()
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, tr("passkey_unavailable"))
			return
		}
		passkeyCount = len(passkeys)
	}
	passkeyStatus := tr("not_enabled")
	if passkeyCount > 0 {
		passkeyStatus = i18n.TranslateFormat(lang, "user_security.passkey_count", map[string]string{"count": formatInt(int64(passkeyCount))})
	}
	fields = append(fields, pageField{Label: tr("passkeys"), Value: passkeyStatus})
	if manager, ok := s.auth.(userTOTPStatusReader); ok {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		enabled, remaining, err := manager.UserTOTPStatus(ctx, principal.ID)
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, tr("mfa_unavailable"))
			return
		}
		status := tr("not_enabled")
		if enabled {
			status = tr("enabled")
		}
		fields = append(fields, pageField{Label: tr("mfa"), Value: status})
		if enabled {
			fields = append(fields, pageField{Label: tr("keys_remaining"), Value: formatInt(int64(remaining))})
		}
	} else {
		fields = append(fields, pageField{Label: tr("mfa"), Value: tr("status_unavailable")})
	}
	s.renderPage(w, r, "about", pageData{
		Title: tr("title"), Lead: tr("lead"), SectionTitle: tr("section"), Fields: fields,
		Cards: []pageCard{
			{ID: "password", Title: tr("password"), Body: []string{tr("password_help")}, URL: "/users/security/password"},
			{ID: "two-factor", Title: tr("mfa"), Body: []string{tr("mfa_help")}, URL: "/users/security/2fa"},
			{ID: "passkeys", Title: tr("passkeys"), Body: []string{tr("passkeys_help")}, URL: "/users/security/passkeys"},
			{ID: "recovery", Title: tr("recovery"), Body: []string{tr("recovery_help")}, URL: "/users/security/recovery"},
			{ID: "sessions", Title: tr("sessions"), Body: []string{tr("sessions_help")}, URL: "/users/security/sessions"},
		},
	})
}
