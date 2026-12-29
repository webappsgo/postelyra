package server

import (
	"net/http"
)

type sideEffectFreeAPIAuthenticator interface {
	AuthenticateAPICheck(*http.Request) (Principal, bool)
}

func (s *Server) handleAuthCheck(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequestCheck(r)
	if !ok {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A valid bearer token is required.", `Bearer`)
		return
	}
	kind := principal.Kind
	switch kind {
	case "admin":
		kind = "operator"
	case "org":
		kind = "owner"
	case "user":
	default:
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A valid bearer token is required.", `Bearer`)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"kind": kind}})
}
