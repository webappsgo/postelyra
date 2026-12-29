package server

import (
	"net/http"
	"strings"
)

func (s *Server) passwordChangeRequiredMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.auth == nil {
			next.ServeHTTP(w, r)
			return
		}
		var principal Principal
		var authenticated bool
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if checker, ok := s.auth.(sideEffectFreeAPIAuthenticator); ok {
				principal, authenticated = checker.AuthenticateAPICheck(r)
			} else {
				principal, authenticated = s.auth.AuthenticateAPI(r)
			}
		} else {
			principal, authenticated = s.auth.Authenticate(r)
		}
		if !authenticated || !principal.MustChangePassword || allowedForcedPasswordPath(r) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeBearerError(w, http.StatusForbidden, "PASSWORD_CHANGE_REQUIRED", "Change your password before continuing.", "Bearer")
			return
		}
		http.Redirect(w, r, "/server/auth/password/change-required", http.StatusSeeOther)
	})
}

func allowedForcedPasswordPath(r *http.Request) bool {
	if r.URL.Path == "/server/auth/logout" && r.Method == http.MethodPost {
		return true
	}
	if r.URL.Path == "/server/auth/password/change-required" && (r.Method == http.MethodGet || r.Method == http.MethodPost) {
		return true
	}
	return strings.HasPrefix(r.URL.Path, "/api/") && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/server/auth/password/change-required")
}
