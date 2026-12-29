package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/logger"
)

func (s *Server) handleAdminPasswordPage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.adminSelfPrincipal(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "site.profile_password."+key) }
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, translate("form_expired"))
		return
	}
	currentPassword := r.FormValue("current_password")
	newPassword := r.FormValue("new_password")
	if newPassword != r.FormValue("confirm_password") {
		s.writeFailure(w, r, http.StatusBadRequest, translate("mismatch"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	status, message, err := s.changeAdminPassword(ctx, principal, currentPassword, newPassword)
	if err != nil {
		key := "could_not_change"
		switch status {
		case http.StatusBadRequest:
			key = "validation"
			if strings.Contains(message, "used recently") {
				key = "reused"
			}
		case http.StatusUnauthorized:
			key = "current_password_incorrect"
		}
		s.writeFailure(w, r, status, translate(key))
		return
	}
	if revoker, ok := s.auth.(interface {
		RevokeOtherSessions(context.Context, *http.Request, Principal) error
	}); ok && revoker.RevokeOtherSessions(ctx, r, principal) != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, translate("changed_sessions_failed"))
		return
	}
	s.auditRequest(r, "admin.password_changed", principal.Username, map[string]interface{}{"ip": profileClientIP(r)})
	if err := s.notifyAdminEmailTo(ctx, principal.ID, "password_changed", map[string]string{"recipient_username": principal.Username, "method": "direct", "ip": profileClientIP(r)}); err != nil {
		logger.Warn("failed to send admin password-change notification")
	}
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/"+principal.Username+"/profile?password_changed=1", http.StatusSeeOther)
}
