package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/avatar"
)

func (s *Server) handleOrganizationAvatarPage(w http.ResponseWriter, r *http.Request) {
	s.handleOrganizationAvatarForm(w, r, false)
}

func (s *Server) handleOrganizationAvatarResetPage(w http.ResponseWriter, r *http.Request) {
	s.handleOrganizationAvatarForm(w, r, true)
}

func (s *Server) handleOrganizationAvatarForm(w http.ResponseWriter, r *http.Request, reset bool) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok || principal.Kind != "user" || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusUnauthorized, "Organization avatar settings are unavailable.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, avatar.MaxUploadBytes+(1<<16))
	var parseErr error
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		parseErr = r.ParseMultipartForm(avatar.MaxUploadBytes)
	} else {
		parseErr = r.ParseForm()
	}
	if parseErr != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	settings, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	if settings.Role != "owner" && settings.Role != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "Only organization owners and admins can manage the avatar.")
		return
	}
	actionRequest := r.Clone(ctx)
	if reset {
		actionRequest.Method = http.MethodDelete
	} else {
		switch r.FormValue("type") {
		case "upload":
			file, _, fileErr := r.FormFile("file")
			if fileErr != nil {
				s.writeFailure(w, r, http.StatusBadRequest, "Choose a raster image to upload.")
				return
			}
			_ = file.Close()
			actionRequest.Method = http.MethodPost
		case "gravatar":
			actionRequest.Method = http.MethodPatch
			actionRequest.Body = io.NopCloser(bytes.NewBufferString(`{"type":"gravatar"}`))
			actionRequest.ContentLength = int64(len(`{"type":"gravatar"}`))
			actionRequest.Header.Set("Content-Type", "application/json")
		default:
			s.writeFailure(w, r, http.StatusBadRequest, "Choose Gravatar or an uploaded image.")
			return
		}
	}
	response := httptest.NewRecorder()
	if err := s.avatarAPIAction(ctx, response, actionRequest, "org", settings.ID); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization avatar settings could not be saved.")
		return
	}
	if response.Code != http.StatusOK {
		s.writeFailure(w, r, response.Code, "Organization avatar settings could not be saved.")
		return
	}
	http.Redirect(w, r, "/orgs/"+settings.Slug+"/settings?avatar_updated=1", http.StatusSeeOther)
}
