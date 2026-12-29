package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

func organizationSlugFromPath(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 2 && parts[0] == "orgs" {
		if parts[1] == "new" || parts[1] == "invite" {
			return ""
		}
		return parts[1]
	}
	if len(parts) >= 4 && parts[0] == "api" && parts[2] == "orgs" {
		if parts[3] == "invite" {
			return ""
		}
		return parts[3]
	}
	return ""
}

func apiRouteRequiresAuthentication(s *Server, r *http.Request) bool {
	routes := s.activeRouteSnapshot().apiRoutes
	if routes == nil {
		return false
	}
	apiVersion := s.cfg.Server.APIVersion
	if apiVersion == "" {
		apiVersion = "v1"
	}
	actual := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	for _, route := range routes.Routes() {
		methodMatches := route.Method == r.Method || r.Method == http.MethodHead && route.Method == http.MethodGet
		if route.Auth == "none" || !methodMatches {
			continue
		}
		path := strings.ReplaceAll(route.Path, "{api_version}", apiVersion)
		path = strings.ReplaceAll(path, "{admin_path}", s.cfg.Server.AdminPath)
		pattern := strings.Split(strings.Trim(path, "/"), "/")
		if len(pattern) != len(actual) {
			continue
		}
		matches := true
		for index, segment := range pattern {
			if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
				continue
			}
			if segment != actual[index] {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
	}
	return false
}

func (s *Server) activeOrganizationMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slug := organizationSlugFromPath(r.URL.Path)
		if strings.Contains(r.URL.Path, "/security/audit") && s.auth != nil {
			var principal Principal
			var ok bool
			if strings.HasPrefix(r.URL.Path, "/api/") {
				principal, ok = s.auth.AuthenticateAPI(r)
			} else {
				principal, ok = s.auth.Authenticate(r)
			}
			if ok && principal.Kind == "admin" {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), apiPrincipalContextKey{}, principal)))
				return
			}
		}
		if slug == "" && strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Query().Get("org_id") != "" {
			id, err := strconv.ParseInt(r.URL.Query().Get("org_id"), 10, 64)
			if err != nil || id < 1 {
				s.writeOrganizationUnavailable(w, r)
				return
			}
			if s.db == nil || !s.db.HasUsersStore() {
				next.ServeHTTP(w, r)
				return
			}
			var status string
			err = usersRow(r.Context(), s.db, s.profileQuery(`SELECT status FROM orgs WHERE id=?`), id).Scan(&status)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					s.writeOrganizationUnavailable(w, r)
					return
				}
				s.writeOrganizationCheckUnavailable(w, r)
				return
			}
			if status != "active" {
				s.writeOrganizationUnavailable(w, r)
				return
			}
			if s.organizationMFARequired(w, r, "", id) {
				return
			}
		}
		if slug == "" {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && apiRouteRequiresAuthentication(s, r) {
			if s.auth == nil {
				next.ServeHTTP(w, r)
				return
			}
			if _, ok := s.auth.AuthenticateAPI(r); !ok {
				next.ServeHTTP(w, r)
				return
			}
		}
		if s.db == nil || !s.db.HasUsersStore() {
			next.ServeHTTP(w, r)
			return
		}
		var status string
		err := usersRow(r.Context(), s.db, s.profileQuery(`SELECT status FROM orgs WHERE slug=?`), slug).Scan(&status)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				s.writeOrganizationUnavailable(w, r)
				return
			}
			s.writeOrganizationCheckUnavailable(w, r)
			return
		}
		if status != "active" {
			s.writeOrganizationUnavailable(w, r)
			return
		}
		if s.organizationMFARequired(w, r, slug, 0) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) organizationMFARequired(w http.ResponseWriter, r *http.Request, slug string, orgID int64) bool {
	if s.auth == nil || s.db == nil || !s.db.HasUsersStore() {
		return false
	}
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == "/orgs/"+slug {
		return false
	}
	var principal Principal
	var authenticated bool
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if !apiRouteRequiresAuthentication(s, r) {
			return false
		}
		principal, authenticated = s.auth.AuthenticateAPI(r)
	} else {
		principal, authenticated = s.auth.Authenticate(r)
	}
	if !authenticated || principal.Kind != "user" || principal.ID < 1 {
		return false
	}
	ctx := r.Context()
	var required, isMember int
	query := `SELECT COALESCE(p.require_2fa,0),(SELECT COUNT(*) FROM org_members m WHERE m.org_id=o.id AND m.user_id=?) FROM orgs o LEFT JOIN org_preferences p ON p.org_id=o.id WHERE o.slug=?`
	arg := any(slug)
	if orgID > 0 {
		query = `SELECT COALESCE(p.require_2fa,0),(SELECT COUNT(*) FROM org_members m WHERE m.org_id=o.id AND m.user_id=?) FROM orgs o LEFT JOIN org_preferences p ON p.org_id=o.id WHERE o.id=?`
		if err := usersRow(ctx, s.db, s.profileQuery(query), principal.ID, orgID).Scan(&required, &isMember); err != nil {
			s.writeOrganizationCheckUnavailable(w, r)
			return true
		}
	} else if err := usersRow(ctx, s.db, s.profileQuery(query), principal.ID, arg).Scan(&required, &isMember); err != nil {
		s.writeOrganizationCheckUnavailable(w, r)
		return true
	}
	if isMember == 0 {
		return false
	}
	if required == 0 {
		return false
	}
	var factors int
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT (SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=? AND state='active') + (SELECT COUNT(*) FROM passkeys WHERE user_type='user' AND user_id=? AND state='active')`), principal.ID, principal.ID).Scan(&factors); err != nil {
		s.writeOrganizationCheckUnavailable(w, r)
		return true
	}
	if factors > 0 {
		return false
	}
	message := "Two-factor authentication is required for this organization. Set it up at /users/security."
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeBearerError(w, http.StatusForbidden, "ORG_2FA_REQUIRED", message, "")
	} else {
		s.writeFailure(w, r, http.StatusForbidden, message)
	}
	return true
}

func (s *Server) writeOrganizationCheckUnavailable(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization access could not be checked.", "")
		return
	}
	s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization access could not be checked.")
}

func (s *Server) writeOrganizationUnavailable(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Organization resource not found.", "")
		return
	}
	s.writeFailure(w, r, http.StatusNotFound, "Organization resource not found.")
}
