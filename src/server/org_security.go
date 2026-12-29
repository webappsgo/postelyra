package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
)

type organizationSession struct {
	SessionID  string    `json:"session_id"`
	UserID     int64     `json:"user_id"`
	Username   string    `json:"username"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
}

func (s *Server) handleOrganizationSessionAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	orgID, role, err := s.loadOrgMemberActor(ctx, slug, principal)
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if principal.Kind != "user" || (role != "owner" && role != "admin") {
		organizationAPIError(w, ErrAccessDenied)
		return
	}
	sessionID := chi.URLParam(r, "session_id")
	if err := s.revokeOrganizationSession(ctx, orgID, role, sessionID); err != nil {
		organizationAPIError(w, err)
		return
	}
	s.auditOrganizationMutation(ctx, orgID, "org.member_session_ended", principal, map[string]any{"target_type": "member_session", "target_id": sessionID})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleOrganizationSessionsPage(w http.ResponseWriter, r *http.Request) {
	tr := func(key string) string {
		return i18n.Translate(i18n.LangFromRequest(r), "organization_management.security."+key)
	}
	principal, ok := s.currentUserPrincipal(r)
	if !ok || principal.Kind != "user" || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusUnauthorized, tr("unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	org, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	if org.Role != "owner" && org.Role != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, tr("forbidden"))
		return
	}
	page, perPage, err := organizationSessionsPageOptions(r)
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, tr("invalid_page"))
		return
	}
	sessions, total, err := s.listOrganizationSessions(ctx, org.ID, page, perPage)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, tr("load_failed"))
		return
	}
	cards := make([]pageCard, 0, len(sessions))
	for _, session := range sessions {
		cards = append(cards, pageCard{ID: "session-" + session.SessionID, Title: session.Username, Layout: "checks", Fields: []pageField{{Label: tr("ip_address"), Value: session.IP, StatusClass: "ip-address"}, {Label: tr("device"), Value: session.UserAgent, StatusClass: "long-string"}, {Label: tr("last_active"), Value: s.formatPageTime(r, session.LastSeenAt, false)}}, PostAction: r.URL.Path + "/" + session.SessionID + "/revoke", PostLabel: tr("end_session")})
	}
	if page > 1 {
		cards = append(cards, pageCard{ID: "sessions-previous", Title: tr("previous_page"), URL: r.URL.Path + "?page=" + strconv.Itoa(page-1) + "&per_page=" + strconv.Itoa(perPage)})
	}
	if page*perPage < total {
		cards = append(cards, pageCard{ID: "sessions-next", Title: tr("next_page"), URL: r.URL.Path + "?page=" + strconv.Itoa(page+1) + "&per_page=" + strconv.Itoa(perPage)})
	}
	message := ""
	if r.URL.Query().Get("revoked") == "1" {
		message = tr("session_revoked")
	}
	s.renderPage(w, r, "about", pageData{
		Title: tr("sessions_title"), Lead: tr("sessions_lead"),
		Parent: "/orgs/" + slug + "/security", ParentLabel: tr("section"), SectionTitle: tr("sessions_table"),
		Cards: cards, ListEmpty: tr("no_sessions"), Message: message,
		Fields: []pageField{{Label: tr("page"), Value: strconv.Itoa(page)}, {Label: tr("sessions_count"), Value: strconv.Itoa(total)}},
	})
}

func (s *Server) handleOrganizationSessionRevokePage(w http.ResponseWriter, r *http.Request) {
	tr := func(key string) string {
		return i18n.Translate(i18n.LangFromRequest(r), "organization_management.security."+key)
	}
	principal, ok := s.currentUserPrincipal(r)
	if !ok || principal.Kind != "user" || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusUnauthorized, tr("unavailable"))
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, tr("csrf"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	org, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	if err := s.revokeOrganizationSession(ctx, org.ID, org.Role, chi.URLParam(r, "session_id")); err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	s.auditOrganizationMutation(ctx, org.ID, "org.member_session_ended", principal, map[string]any{"target_type": "member_session", "target_id": chi.URLParam(r, "session_id")})
	http.Redirect(w, r, r.URL.Path[:len(r.URL.Path)-len("/"+chi.URLParam(r, "session_id")+"/revoke")] + "?revoked=1", http.StatusSeeOther)
}

func (s *Server) handleOrganizationSecurityPage(w http.ResponseWriter, r *http.Request) {
	tr := func(key string) string {
		return i18n.Translate(i18n.LangFromRequest(r), "organization_management.security."+key)
	}
	principal, ok := s.currentUserPrincipal(r)
	if !ok || principal.Kind != "user" || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusUnauthorized, tr("unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	org, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	if org.Role != "owner" && org.Role != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, tr("forbidden"))
		return
	}
	s.renderPage(w, r, "about", pageData{
		Title: tr("title"), Lead: tr("lead"),
		Parent: "/orgs/" + slug, ParentLabel: org.Name, SectionTitle: tr("section"),
		Cards: []pageCard{
			{ID: "audit", Title: tr("audit"), Body: []string{tr("audit_help")}, URL: "/orgs/" + slug + "/security/audit"},
			{ID: "sessions", Title: tr("sessions_title"), Body: []string{tr("sessions_help")}, URL: "/orgs/" + slug + "/security/sessions"},
		},
	})
}

func (s *Server) handleOrganizationSessionsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	org, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if principal.Kind != "user" || (org.Role != "owner" && org.Role != "admin") {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Only organization owners and admins can view active sessions.", "")
		return
	}
	page, perPage, err := organizationSessionsPageOptions(r)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Session pagination is invalid.", "")
		return
	}
	sessions, total, err := s.listOrganizationSessions(ctx, org.ID, page, perPage)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization sessions could not be loaded.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": sessions, "pagination": map[string]int{"page": page, "per_page": perPage, "total": total, "total_pages": (total + perPage - 1) / perPage}})
}

func organizationSessionsPageOptions(r *http.Request) (int, int, error) {
	page, perPage := 1, 25
	if raw := r.URL.Query().Get("page"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 1000000 {
			return 0, 0, ErrInvalidRequest
		}
		page = value
	}
	if raw := r.URL.Query().Get("per_page"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 100 {
			return 0, 0, ErrInvalidRequest
		}
		perPage = value
	}
	return page, perPage, nil
}

func (s *Server) listOrganizationSessions(ctx context.Context, orgID int64, page, perPage int) ([]organizationSession, int, error) {
	var total int
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM user_sessions us JOIN org_members m ON m.user_id=us.user_id WHERE m.org_id=? AND us.expires_at>?`), orgID, time.Now().UTC().Unix()).Scan(&total); err != nil {
		return nil, 0, err
	}
	offset := (page - 1) * perPage
	sessions := make([]organizationSession, 0)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT us.id,us.user_id,u.username,us.ip_address,us.user_agent,us.created_at,us.last_active FROM user_sessions us JOIN org_members m ON m.user_id=us.user_id JOIN users u ON u.id=us.user_id WHERE m.org_id=? AND us.expires_at>? ORDER BY us.last_active DESC,us.id LIMIT ? OFFSET ?`), []any{orgID, time.Now().UTC().Unix(), perPage, offset}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item organizationSession
			var storedID string
			var createdAt, lastActive int64
			if err := rows.Scan(&storedID, &item.UserID, &item.Username, &item.IP, &item.UserAgent, &createdAt, &lastActive); err != nil {
				return err
			}
			item.SessionID = organizationSessionOpaqueID(storedID)
			item.CreatedAt = time.Unix(createdAt, 0).UTC()
			item.LastSeenAt = time.Unix(lastActive, 0).UTC()
			sessions = append(sessions, item)
		}
		return rows.Err()
	})
	return sessions, total, err
}

func organizationSessionOpaqueID(storedID string) string {
	digest := sha256.Sum256([]byte(storedID))
	return base64.RawURLEncoding.EncodeToString(digest[:12])
}

func (s *Server) revokeOrganizationSession(ctx context.Context, orgID int64, actorRole, opaqueID string) error {
	if actorRole != "owner" && actorRole != "admin" {
		return ErrAccessDenied
	}
	if len(opaqueID) != 16 {
		return ErrResourceNotFound
	}
	var storedID string
	var userID int64
	var memberRole string
	matched := false
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT us.id,us.user_id,m.role FROM user_sessions us JOIN org_members m ON m.user_id=us.user_id WHERE m.org_id=? AND us.expires_at>?`), []any{orgID, time.Now().UTC().Unix()}, func(rows *sql.Rows) error {
		for rows.Next() {
			var currentID, currentRole string
			var currentUserID int64
			if err := rows.Scan(&currentID, &currentUserID, &currentRole); err != nil {
				return err
			}
			candidate := organizationSessionOpaqueID(currentID)
			if subtle.ConstantTimeCompare([]byte(candidate), []byte(opaqueID)) == 1 {
				if matched {
					return ErrResourceConflict
				}
				storedID, userID, memberRole, matched = currentID, currentUserID, currentRole, true
			}
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	if !matched {
		return ErrResourceNotFound
	}
	if actorRole == "admin" && memberRole == "owner" {
		return ErrAccessDenied
	}
	deleted, err := s.revokeUserSession(ctx, userID, storedID)
	if err != nil {
		return err
	}
	if !deleted {
		return ErrResourceNotFound
	}
	return nil
}
