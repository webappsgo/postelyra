package server

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"
)

func (s *Server) organizationIDFromPath(ctx context.Context, r *http.Request, principal Principal) (int64, error) {
	slug := chi.URLParam(r, "slug")
	if slug == "" {
		return 0, nil
	}
	if s.store == nil {
		return 0, ErrResourceNotFound
	}
	organization, err := s.store.GetOrganization(ctx, principal, slug)
	if err != nil {
		return 0, err
	}
	return organization.ID, nil
}

func mergeOrganizationID(pathID, requestID int64) (int64, error) {
	if pathID > 0 && requestID > 0 && pathID != requestID {
		return 0, ErrAccessDenied
	}
	if pathID > 0 {
		return pathID, nil
	}
	return requestID, nil
}
