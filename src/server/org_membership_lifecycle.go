package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
)

func (s *Server) handleOrganizationLeaveAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "user" || principal.ID < 1 {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "An authenticated organization member is required.", `Bearer realm="postelyra"`)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.leaveOrganization(ctx, principal, chi.URLParam(r, "slug")); err != nil {
		if errors.Is(err, errOrganizationLastOwner) {
			writeBearerError(w, http.StatusConflict, "LAST_OWNER", "Transfer organization ownership before leaving.", "")
			return
		}
		organizationAPIError(w, err)
		return
	}
	s.auditRequest(r, "org.member_left", principal.Username, map[string]any{"organization": chi.URLParam(r, "slug")})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleOrganizationLeavePage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok || principal.Kind != "user" || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusUnauthorized, "Sign in with a regular user account to leave this organization.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	if err := s.leaveOrganization(ctx, principal, slug); err != nil {
		if errors.Is(err, errOrganizationLastOwner) {
			s.writeFailure(w, r, http.StatusConflict, "Transfer organization ownership before leaving.")
			return
		}
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	s.auditRequest(r, "org.member_left", principal.Username, map[string]any{"organization": slug})
	http.Redirect(w, r, "/orgs", http.StatusSeeOther)
}

func (s *Server) leaveOrganization(ctx context.Context, principal Principal, slug string) error {
	if s.db == nil || !s.db.HasUsersStore() || principal.Kind != "user" || principal.ID < 1 {
		return ErrAccessDenied
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var orgID int64
		var role string
		err := tx.QueryRowContext(ctx, s.sqlPanelQuery(`SELECT o.id,m.role FROM orgs o JOIN org_members m ON m.org_id=o.id WHERE o.slug=? AND m.user_id=?`), slug, principal.ID).Scan(&orgID, &role)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrResourceNotFound
		}
		if err != nil {
			return err
		}
		if role == "owner" {
			return errOrganizationLastOwner
		}
		result, err := tx.ExecContext(ctx, s.sqlPanelQuery(`DELETE FROM org_members WHERE org_id=? AND user_id=? AND role<>'owner'`), orgID, principal.ID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrResourceNotFound
		}
		return insertOrganizationAuditTx(ctx, tx, s.sqlPanelQuery, orgID, slug, "org.member_left", principal, map[string]any{"target_type": "member", "target_id": principal.ID, "member_id": principal.ID})
	})
}

func (s *Server) handleOrganizationTransferAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "user" || principal.ID < 1 {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "An authenticated organization owner is required.", `Bearer realm="postelyra"`)
		return
	}
	var input struct {
		MemberID int64  `json:"member_id"`
		Password string `json:"password"`
		Confirm  string `json:"confirm"`
	}
	if err := decodeStrictJSON(r, &input); err != nil || input.MemberID < 1 {
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Ownership transfer details are invalid.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	store, ok := s.store.(*SQLPanelStore)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization ownership transfer is unavailable.", "")
		return
	}
	settings, err := store.getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if settings.Role != "owner" {
		organizationAPIError(w, ErrAccessDenied)
		return
	}
	if input.Confirm != slug {
		organizationAPIError(w, ErrInvalidRequest)
		return
	}
	var username string
	err = usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT u.username FROM org_members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? AND m.user_id=? AND m.role IN ('member','admin') AND u.enabled=1 AND u.verified=1 AND u.moderation_disabled=0`), settings.ID, input.MemberID).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		organizationAPIError(w, ErrResourceNotFound)
		return
	}
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if err := store.transferOrganizationOwnership(ctx, principal, slug, input.MemberID, input.Password); err != nil {
		organizationAPIError(w, err)
		return
	}
	s.dispatchOrganizationEmailNotification(ctx, settings.ID, "org.ownership_transferred")
	s.auditRequest(r, "org.ownership_transferred", principal.Username, map[string]any{"organization": slug, "new_owner_id": input.MemberID})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"owner": map[string]any{"member_id": input.MemberID, "username": username}}})
}

var errOrganizationLastOwner = errors.New("last organization owner cannot leave")
