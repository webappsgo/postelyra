package server

import (
	"context"
	"net/http"
	"strings"
	"time"
)

type regularUserPermissionChecker interface {
	UserHasPermission(context.Context, int64, string) (bool, error)
}

func (s *Server) regularUserPermissionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !regularUserResourcePath(r.URL.Path, s.apiBasePath()) || publicOrganizationProfile(r, s.apiBasePath()) || s.auth == nil {
			next.ServeHTTP(w, r)
			return
		}
		principal, authenticated := s.auth.Authenticate(r)
		if strings.HasPrefix(r.URL.Path, s.apiBasePath()+"/") {
			principal, authenticated = s.auth.AuthenticateAPI(r)
		}
		if !authenticated || principal.Kind != "user" {
			next.ServeHTTP(w, r)
			return
		}
		permission := requiredRegularUserPermission(r, organizationCreationMode(s.cfg.Server.Orgs.Creation.Mode))
		if permission == "" {
			next.ServeHTTP(w, r)
			return
		}
		checker, ok := s.auth.(regularUserPermissionChecker)
		if !ok {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Role permissions are unavailable.")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		allowed, err := checker.UserHasPermission(ctx, principal.ID, permission)
		cancel()
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Role permissions are unavailable.")
			return
		}
		if !allowed {
			s.writeFailure(w, r, http.StatusForbidden, "Your role does not allow this action.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func publicOrganizationProfile(r *http.Request, apiBase string) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	path := r.URL.Path
	for _, prefix := range []string{"/orgs/", apiBase + "/orgs/"} {
		if strings.HasPrefix(path, prefix) && !strings.Contains(strings.TrimPrefix(path, prefix), "/") {
			return true
		}
	}
	return false
}

func regularUserResourcePath(path, apiBase string) bool {
	for _, prefix := range []string{"/users", "/orgs", apiBase + "/users", apiBase + "/orgs", apiBase + "/mail"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

func requiredRegularUserPermission(r *http.Request, organizationMode string) string {
	path := r.URL.Path
	basePath := path
	if index := strings.Index(basePath, "/users/"); index >= 0 {
		basePath = basePath[index:]
	}
	if index := strings.Index(basePath, "/orgs"); index >= 0 && strings.HasPrefix(path, "/api/") {
		basePath = basePath[index:]
	}
	if (r.Method == http.MethodPost || r.Method == http.MethodPatch || r.Method == http.MethodPut || r.Method == http.MethodDelete) && selfServiceUserPath(basePath) {
		return ""
	}
	if organizationScopedResourcePath(path) {
		return ""
	}
	if r.Method == http.MethodPost && (basePath == "/orgs" || basePath == "/orgs/new") && (organizationMode == "open" || organizationMode == "invite") {
		return ""
	}
	if r.Method == http.MethodPost && (strings.HasSuffix(path, "/reauthenticate") || strings.HasSuffix(path, "/reauthenticate/passkey/challenge") || strings.HasSuffix(path, "/security/audit/export")) {
		return "read"
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		return "read"
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return "write"
	case http.MethodDelete:
		return "delete"
	default:
		return ""
	}
}

func organizationScopedResourcePath(path string) bool {
	organizationPath := path
	if strings.HasPrefix(path, "/api/") {
		index := strings.Index(path, "/orgs/")
		if index < 0 {
			return false
		}
		organizationPath = path[index:]
	} else if !strings.HasPrefix(path, "/orgs/") {
		return false
	}
	parts := strings.Split(strings.Trim(organizationPath, "/"), "/")
	return len(parts) >= 3 && parts[0] == "orgs" && parts[1] != "new" && parts[1] != "invite"
}

func selfServiceUserPath(path string) bool {
	for _, prefix := range []string{"/users/settings", "/users/security", "/users/tokens", "/users/notifications", "/users/data/export", "/users/data/delete", "/users/consents"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}
