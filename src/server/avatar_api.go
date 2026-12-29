package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/avatar"
	"github.com/webappsgo/postelyra/src/paths"
)

type avatarTypeRequest struct {
	Type string `json:"type"`
}

type avatarResponse struct {
	Type string            `json:"type"`
	URLs map[string]string `json:"urls"`
}

func (s *Server) avatarDirectory() string {
	if s.applicationPaths != nil && s.applicationPaths.Data != "" {
		return filepath.Join(s.applicationPaths.Data, "avatars")
	}
	return filepath.Join(paths.GetDefaultPaths().Data, "avatars")
}

func (s *Server) registerAvatarRoutes(registry *api.Registry) {
	if !bool(s.cfg.Server.Users.Enabled) {
		return
	}
	path := "/api/{api_version}/users/avatar"
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: path, OperationID: "getUserAvatar", Summary: "Get the authenticated user's avatar", Auth: "token", Listed: true, Response: avatarResponse{}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserAvatarAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: path, OperationID: "uploadUserAvatar", Summary: "Upload the authenticated user's raster avatar", Auth: "token", Listed: true, RequestContentType: "multipart/form-data", RequestSchema: map[string]any{"type": "object", "properties": map[string]any{"file": map[string]string{"type": "string", "format": "binary"}}, "required": []string{"file"}}, Response: avatarResponse{}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserAvatarAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPatch, Path: path, OperationID: "updateUserAvatar", Summary: "Choose Gravatar or the uploaded user avatar", Auth: "token", Listed: true, Request: avatarTypeRequest{}, Response: avatarResponse{}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserAvatarAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodDelete, Path: path, OperationID: "resetUserAvatar", Summary: "Reset the user's avatar to Gravatar", Auth: "token", Listed: true, Response: avatarResponse{}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserAvatarAPI)})
	if s.db != nil && s.db.HasUsersStore() {
		path = "/api/{api_version}/orgs/{slug}/avatar"
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete} {
			handler := guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationAvatarAPI)
			auth := "token"
			if method == http.MethodGet {
				handler = s.handleOrganizationAvatarAPI
				auth = "none"
			}
			route := api.Route{Method: method, Path: path, OperationID: map[string]string{http.MethodGet: "getOrganizationAvatar", http.MethodPost: "uploadOrganizationAvatar", http.MethodPatch: "updateOrganizationAvatar", http.MethodDelete: "resetOrganizationAvatar"}[method], Summary: "Manage the organization avatar", Auth: auth, Listed: true, Response: avatarResponse{}, MountedWhen: "PART 35 Organizations enabled", Handler: handler}
			switch method {
			case http.MethodPost:
				route.RequestContentType = "multipart/form-data"
				route.RequestSchema = map[string]any{"type": "object", "properties": map[string]any{"file": map[string]string{"type": "string", "format": "binary"}}, "required": []string{"file"}}
			case http.MethodPatch:
				route.Request = avatarTypeRequest{}
			}
			addAPIRoute(registry, route)
		}
	}
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/uploads/avatars/{owner_type}_{owner_id}_{size}.png", OperationID: "serveAvatarVariant", Summary: "Serve an authorized generated avatar variant", Auth: "none", Listed: false, Handler: s.handleAvatarVariant})
}

func (s *Server) handleUserAvatarAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "user" || principal.ID < 1 || s.db == nil {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource could not be found.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Avatar storage is unavailable.", "")
		return
	}
	if err := s.avatarAPIAction(ctx, w, r, "user", principal.ID); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Avatar storage is unavailable.", "")
	}
}

func (s *Server) handleOrganizationAvatarAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok && s.auth != nil {
		principal, ok = s.auth.Authenticate(r)
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource could not be found.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var id int64
	var visibility string
	memberID := int64(0)
	principalKind := ""
	if ok {
		memberID, principalKind = principal.ID, principal.Kind
	}
	err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT o.id,o.visibility FROM orgs o WHERE o.slug=? AND (o.visibility='public' AND ?='GET' OR (?='user' AND EXISTS (SELECT 1 FROM org_members m WHERE m.org_id=o.id AND m.user_id=?)))`), chi.URLParam(r, "slug"), r.Method, principalKind, memberID).Scan(&id, &visibility)
	if err != nil {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource could not be found.", "")
		return
	}
	if r.Method != http.MethodGet {
		var role string
		if !ok || principal.Kind != "user" || usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT role FROM org_members WHERE org_id=? AND user_id=?`), id, principal.ID).Scan(&role) != nil || (role != "owner" && role != "admin") {
			writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Organization owner access is required.", "")
			return
		}
	}
	if err := s.avatarAPIAction(ctx, w, r, "org", id); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Avatar storage is unavailable.", "")
	}
}

func (s *Server) avatarAPIAction(ctx context.Context, w http.ResponseWriter, r *http.Request, ownerType string, ownerID int64) error {
	var kind, email, storedURL string
	table := "users"
	emailColumn := "COALESCE(email,'')"
	if ownerType == "org" {
		table = "orgs"
		emailColumn = "COALESCE((SELECT email FROM users WHERE users.id=orgs.owner_id),'')"
	}
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COALESCE(avatar_type,'gravatar'),`+emailColumn+`,COALESCE(avatar_url,'') FROM `+table+` WHERE id=?`), ownerID).Scan(&kind, &email, &storedURL); err != nil {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource could not be found.", "")
		return nil
	}
	expectedURL := fmt.Sprintf("/uploads/avatars/%s_%d_original.png", ownerType, ownerID)
	if kind == "upload" && storedURL != expectedURL {
		kind, storedURL = "gravatar", ""
	}
	switch r.Method {
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, avatar.MaxUploadBytes+(1<<16))
		if err := r.ParseMultipartForm(avatar.MaxUploadBytes); err != nil {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Avatar upload must contain one raster image no larger than 2 MB.", "")
			return nil
		}
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Avatar upload must contain a file field.", "")
			return nil
		}
		defer func() { _ = file.Close() }()
		data, err := io.ReadAll(io.LimitReader(file, avatar.MaxUploadBytes+1))
		if err != nil || len(data) > avatar.MaxUploadBytes {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Avatar upload must be no larger than 2 MB.", "")
			return nil
		}
		variants, err := avatar.Process(data)
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Avatar must be a supported raster image at least 64 by 64 pixels.", "")
			return nil
		}
		if err := ensurePrivateAssetDirectory(s.avatarDirectory()); err != nil {
			return err
		}
		for _, variant := range variants {
			name := fmt.Sprintf("%s_%d_%s.png", ownerType, ownerID, variant.Name)
			path := filepath.Join(s.avatarDirectory(), name)
			temporary, err := os.CreateTemp(s.avatarDirectory(), ".avatar-*.png")
			if err != nil {
				return err
			}
			temporaryPath := temporary.Name()
			if err := temporary.Chmod(0o600); err != nil {
				_ = temporary.Close()
				_ = os.Remove(temporaryPath)
				return err
			}
			if _, err := temporary.Write(variant.PNG); err != nil {
				_ = temporary.Close()
				_ = os.Remove(temporaryPath)
				return err
			}
			if err := temporary.Close(); err != nil {
				_ = os.Remove(temporaryPath)
				return err
			}
			if err := os.Rename(temporaryPath, path); err != nil {
				_ = os.Remove(temporaryPath)
				return err
			}
		}
		storedURL = expectedURL
		if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE `+table+` SET avatar_type='upload',avatar_url=?,updated_at=? WHERE id=?`), storedURL, time.Now().UTC().Unix(), ownerID); err != nil {
			return err
		}
		kind = "upload"
	case http.MethodPatch:
		var request avatarTypeRequest
		if decodeStrictJSON(r, &request) != nil || (request.Type != "gravatar" && request.Type != "upload") || (request.Type == "upload" && storedURL == "") {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Avatar type must be gravatar or an existing upload.", "")
			return nil
		}
		if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE `+table+` SET avatar_type=?,updated_at=? WHERE id=?`), request.Type, time.Now().UTC().Unix(), ownerID); err != nil {
			return err
		}
		kind = request.Type
	case http.MethodDelete:
		if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE `+table+` SET avatar_type='gravatar',avatar_url=NULL,updated_at=? WHERE id=?`), time.Now().UTC().Unix(), ownerID); err != nil {
			return err
		}
		if err := s.removeAvatarVariants(ownerType, ownerID); err != nil {
			return err
		}
		kind, storedURL = "gravatar", ""
	}
	response := avatarResponse{Type: kind, URLs: map[string]string{}}
	if kind == "upload" && storedURL != "" {
		response.URLs = avatarURLs(storedURL, "", false)
	} else {
		response.URLs = avatarURLs("", email, s.torRequestHost(r) != "")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": response})
	return nil
}

func (s *Server) handleAvatarVariant(w http.ResponseWriter, r *http.Request) {
	ownerType := chi.URLParam(r, "owner_type")
	ownerID, err := strconv.ParseInt(chi.URLParam(r, "owner_id"), 10, 64)
	variant := chi.URLParam(r, "size")
	if err != nil || ownerID < 1 || (ownerType != "user" && ownerType != "org") || !validAvatarVariant(variant) || s.db == nil || !s.db.HasUsersStore() {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var kind, visibility, storedURL string
	query := `SELECT avatar_type,visibility,COALESCE(avatar_url,'') FROM users WHERE id=?`
	if ownerType == "org" {
		query = `SELECT avatar_type,visibility,COALESCE(avatar_url,'') FROM orgs WHERE id=?`
	}
	if err := usersRow(ctx, s.db, s.profileQuery(query), ownerID).Scan(&kind, &visibility, &storedURL); err != nil || kind != "upload" || storedURL != fmt.Sprintf("/uploads/avatars/%s_%d_original.png", ownerType, ownerID) {
		http.NotFound(w, r)
		return
	}
	directoryInfo, err := os.Lstat(s.avatarDirectory())
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		http.NotFound(w, r)
		return
	}
	if visibility != "public" && !s.avatarViewerCanAccess(r, ownerType, ownerID) {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(s.avatarDirectory(), fmt.Sprintf("%s_%d_%s.png", ownerType, ownerID, variant))
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		http.NotFound(w, r)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	hash := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(hash[:]) + `"`
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("ETag", etag)
	if visibility == "public" {
		w.Header().Set("Cache-Control", "public, max-age=300")
	} else {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	http.ServeContent(w, r, filepath.Base(path), info.ModTime(), strings.NewReader(string(data)))
}

func (s *Server) avatarViewerCanAccess(r *http.Request, ownerType string, ownerID int64) bool {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok && s.auth != nil {
		principal, ok = s.auth.Authenticate(r)
	}
	if !ok {
		return false
	}
	if ownerType == "user" {
		return principal.Kind == "user" && principal.ID == ownerID
	}
	if principal.Kind != "user" {
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var exists int
	return usersRow(ctx, s.db, s.profileQuery(`SELECT 1 FROM org_members WHERE org_id=? AND user_id=?`), ownerID, principal.ID).Scan(&exists) == nil
}

func validAvatarVariant(value string) bool {
	switch value {
	case "original", "256", "128", "64", "32":
		return true
	default:
		return false
	}
}

func avatarURLs(storedURL, email string, torRequest bool) map[string]string {
	urls := make(map[string]string)
	if storedURL != "" {
		for _, size := range []string{"original", "256", "128", "64", "32"} {
			urls[size] = strings.TrimSuffix(storedURL, "original.png") + size + ".png"
		}
		return urls
	}
	if torRequest {
		return urls
	}
	hash := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	for _, size := range []int{256, 128, 64, 32} {
		urls[strconv.Itoa(size)] = fmt.Sprintf("https://www.gravatar.com/avatar/%x?s=%d&d=identicon", hash, size)
	}
	urls["original"] = fmt.Sprintf("https://www.gravatar.com/avatar/%x?s=256&d=identicon", hash)
	return urls
}

func userAvatarURLs(userID int64, avatarType, storedURL, email string, torRequest bool) map[string]string {
	if avatarType == "upload" && storedURL == fmt.Sprintf("/uploads/avatars/user_%d_original.png", userID) {
		return avatarURLs(storedURL, "", false)
	}
	if avatarType == "gravatar" {
		return avatarURLs("", email, torRequest)
	}
	return map[string]string{}
}

func (s *Server) removeAvatarVariants(ownerType string, ownerID int64) error {
	for _, size := range []string{"original", "256", "128", "64", "32"} {
		path := filepath.Join(s.avatarDirectory(), fmt.Sprintf("%s_%d_%s.png", ownerType, ownerID, size))
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
