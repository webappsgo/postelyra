package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
)

type orgMemberProfileResponse struct {
	MemberID          int64             `json:"member_id"`
	Username          string            `json:"username"`
	DisplayName       string            `json:"display_name,omitempty"`
	Avatar            map[string]string `json:"avatar,omitempty"`
	Role              string            `json:"role"`
	JoinedAt          time.Time         `json:"joined_at"`
	ProfileVisibility string            `json:"profile_visibility"`
}

type orgMemberCreatedResponse struct {
	ID        int64     `json:"id"`
	OrgID     int64     `json:"org_id"`
	UserID    int64     `json:"user_id"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

func orgMemberProfile(userID int64, username, displayName, avatarType, avatarURL, email, visibility string, orgVisibility int, role string, memberID, createdAt int64, torRequest bool) orgMemberProfileResponse {
	item := orgMemberProfileResponse{
		MemberID: memberID, Username: username, Role: role, JoinedAt: time.Unix(createdAt, 0).UTC(),
	}
	if visibility == "public" {
		item.DisplayName = displayName
		item.Avatar = map[string]string{"64": userAvatarURLs(userID, avatarType, avatarURL, email, torRequest)["64"]}
		if item.Avatar["64"] == "" {
			item.Avatar = nil
		}
		item.ProfileVisibility = "public"
	} else if orgVisibility != 0 {
		item.DisplayName = displayName
		item.Avatar = map[string]string{"64": userAvatarURLs(userID, avatarType, avatarURL, email, torRequest)["64"]}
		if item.Avatar["64"] == "" {
			item.Avatar = nil
		}
		item.ProfileVisibility = "org_only"
	} else {
		item.ProfileVisibility = "hidden"
	}
	return item
}

func orgMemberAPIError(w http.ResponseWriter, status int, code, message string) {
	writeBearerError(w, status, code, message, "")
}

func (s *Server) orgMemberContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 5*time.Second)
}

func (s *Server) activeOrgMemberCandidate(ctx context.Context, userID int64) (bool, error) {
	var accountStatus string
	var enabled, verified int
	err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT account_status,enabled,verified FROM users WHERE id=?`), userID).Scan(&accountStatus, &enabled, &verified)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return accountStatus == "active" && enabled == 1 && (!s.emailVerificationRequired() || verified == 1), nil
}

func (s *Server) defaultOrgMemberRole(ctx context.Context, orgID int64, actorRole string) (string, error) {
	var role string
	err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT COALESCE(default_member_role,'member') FROM org_preferences WHERE org_id=?`), orgID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		role = "member"
	} else if err != nil {
		return "", err
	}
	if role != "member" && role != "admin" {
		return "", ErrInvalidRequest
	}
	if actorRole != "owner" && role == "admin" {
		return "member", nil
	}
	return role, nil
}

func (s *Server) loadOrgMemberActor(ctx context.Context, slug string, principal Principal) (int64, string, error) {
	var orgID int64
	if s.db == nil || !s.db.HasUsersStore() {
		return 0, "", errors.New("database unavailable")
	}
	err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT id FROM orgs WHERE slug=?`), slug).Scan(&orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", ErrResourceNotFound
	}
	if err != nil {
		return 0, "", err
	}
	if principal.Kind == "org" {
		if principal.OrgID != orgID {
			return 0, "", ErrResourceNotFound
		}
		return orgID, "member", nil
	}
	if principal.Kind != "user" {
		return 0, "", ErrAccessDenied
	}
	var role string
	err = usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT role FROM org_members WHERE org_id=? AND user_id=?`), orgID, principal.ID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", ErrAccessDenied
	}
	return orgID, role, err
}

func (s *Server) handleOrgMembersAPI(w http.ResponseWriter, r *http.Request) {
	principal, authenticated := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	ctx, cancel := s.orgMemberContext(r)
	defer cancel()
	if s.db == nil || !s.db.HasUsersStore() {
		orgMemberAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization members are unavailable.")
		return
	}
	slug := chi.URLParam(r, "slug")
	if r.Method == http.MethodGet {
		if !authenticated && r.Header.Get("Authorization") != "" {
			principal, authenticated = s.apiPrincipalForRequest(r)
			if !authenticated {
				s.rejectInvalidBearer(w, r)
				return
			}
		}
		var orgID int64
		var visibility string
		var showMembers int
		err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT o.id,o.visibility,COALESCE(p.show_members,1) FROM orgs o LEFT JOIN org_preferences p ON p.org_id=o.id WHERE o.slug=?`), slug).Scan(&orgID, &visibility, &showMembers)
		if errors.Is(err, sql.ErrNoRows) {
			organizationAPIError(w, ErrResourceNotFound)
			return
		}
		if err != nil {
			organizationAPIError(w, err)
			return
		}
		member := false
		if authenticated && principal.Kind == "org" && principal.OrgID == orgID {
			member = true
		} else if authenticated && principal.Kind == "user" {
			var count int
			err = usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT COUNT(*) FROM org_members WHERE org_id=? AND user_id=?`), orgID, principal.ID).Scan(&count)
			if err != nil {
				organizationAPIError(w, err)
				return
			}
			member = count > 0
		}
		if !member && (visibility != "public" || showMembers == 0) {
			organizationAPIError(w, ErrResourceNotFound)
			return
		}
		query := `SELECT m.id,m.role,m.created_at,u.id,u.username,COALESCE(u.display_name,''),COALESCE(u.avatar_type,'gravatar'),COALESCE(u.avatar_url,''),COALESCE(u.email,''),u.visibility,u.org_visibility FROM org_members m JOIN users u ON u.id=m.user_id WHERE m.org_id=?`
		if !member {
			query += ` AND u.visibility='public'`
		}
		query += ` ORDER BY m.created_at,m.id`
		items := make([]orgMemberProfileResponse, 0)
		err = usersRows(ctx, s.db, s.sqlPanelQuery(query), []any{orgID}, func(rows *sql.Rows) error {
			for rows.Next() {
				var memberID, createdAt, userID int64
				var role, username, displayName, avatarType, avatar, email, profileVisibility string
				var orgVisibility int
				if err := rows.Scan(&memberID, &role, &createdAt, &userID, &username, &displayName, &avatarType, &avatar, &email, &profileVisibility, &orgVisibility); err != nil {
					return err
				}
				items = append(items, orgMemberProfile(userID, username, displayName, avatarType, avatar, email, profileVisibility, orgVisibility, role, memberID, createdAt, s.torRequestHost(r) != ""))
			}
			return rows.Err()
		})
		if err != nil {
			organizationAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items})
		return
	}
	if !authenticated {
		orgMemberAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	orgID, actorRole, err := s.loadOrgMemberActor(ctx, slug, principal)
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if actorRole != "owner" && actorRole != "admin" {
		organizationAPIError(w, ErrAccessDenied)
		return
	}
	if r.Method != http.MethodPost {
		orgMemberAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	var input struct {
		UserID int64  `json:"user_id"`
		Role   string `json:"role"`
	}
	if err = decodeStrictJSON(r, &input); err != nil || input.UserID < 1 {
		organizationAPIError(w, ErrInvalidRequest)
		return
	}
	if input.Role == "" {
		input.Role, err = s.defaultOrgMemberRole(ctx, orgID, actorRole)
		if err != nil {
			organizationAPIError(w, err)
			return
		}
	}
	if input.Role != "member" && input.Role != "admin" {
		organizationAPIError(w, ErrInvalidRequest)
		return
	}
	if input.Role == "admin" && actorRole != "owner" {
		organizationAPIError(w, ErrAccessDenied)
		return
	}
	active, err := s.activeOrgMemberCandidate(ctx, input.UserID)
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if !active {
		organizationAPIError(w, ErrResourceNotFound)
		return
	}
	now := time.Now().UTC()
	var id int64
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, s.sqlPanelQuery(`INSERT INTO org_members(org_id,user_id,role,created_at) VALUES(?,?,?,?) RETURNING id`), orgID, input.UserID, input.Role, now.Unix()).Scan(&id)
	})
	if err != nil {
		if isConflict(err) {
			organizationAPIError(w, ErrResourceConflict)
			return
		}
		organizationAPIError(w, err)
		return
	}
	s.auditRequest(r, "org.member_added", principal.Username, map[string]any{"org_id": orgID, "member_id": id, "user_id": input.UserID, "role": input.Role})
	s.auditOrganizationMutation(ctx, orgID, "org.member_added", principal, map[string]any{"target_type": "member", "target_id": id, "member_id": id, "user_id": input.UserID, "role": input.Role})
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": orgMemberCreatedResponse{ID: id, OrgID: orgID, UserID: input.UserID, Role: input.Role, CreatedAt: now}})
}

func (s *Server) handleOrgMemberAPI(w http.ResponseWriter, r *http.Request) {
	principal, authenticated := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !authenticated {
		orgMemberAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	ctx, cancel := s.orgMemberContext(r)
	defer cancel()
	if s.db == nil || !s.db.HasUsersStore() {
		orgMemberAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization members are unavailable.")
		return
	}
	orgID, actorRole, err := s.loadOrgMemberActor(ctx, chi.URLParam(r, "slug"), principal)
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	memberID, err := strconv.ParseInt(chi.URLParam(r, "member_id"), 10, 64)
	if err != nil || memberID < 1 {
		organizationAPIError(w, ErrResourceNotFound)
		return
	}
	var item orgMemberProfileResponse
	var createdAt int64
	var userID int64
	var displayName, avatarType, avatar, email, visibility string
	var orgVisibility int
	err = usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT m.id,m.role,m.created_at,u.id,u.username,COALESCE(u.display_name,''),COALESCE(u.avatar_type,'gravatar'),COALESCE(u.avatar_url,''),COALESCE(u.email,''),u.visibility,u.org_visibility FROM org_members m JOIN users u ON u.id=m.user_id WHERE m.id=? AND m.org_id=?`), memberID, orgID).Scan(&item.MemberID, &item.Role, &createdAt, &userID, &item.Username, &displayName, &avatarType, &avatar, &email, &visibility, &orgVisibility)
	if errors.Is(err, sql.ErrNoRows) {
		organizationAPIError(w, ErrResourceNotFound)
		return
	}
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if r.Method == http.MethodGet {
		item = orgMemberProfile(userID, item.Username, displayName, avatarType, avatar, email, visibility, orgVisibility, item.Role, memberID, createdAt, s.torRequestHost(r) != "")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
		return
	}
	if actorRole != "owner" && actorRole != "admin" {
		organizationAPIError(w, ErrAccessDenied)
		return
	}
	if item.Role == "owner" {
		organizationAPIError(w, ErrAccessDenied)
		return
	}
	switch r.Method {
	case http.MethodPatch:
		var input struct {
			Role string `json:"role"`
		}
		if err = decodeStrictJSON(r, &input); err != nil || (input.Role != "member" && input.Role != "admin") {
			organizationAPIError(w, ErrInvalidRequest)
			return
		}
		if input.Role == "admin" && actorRole != "owner" {
			organizationAPIError(w, ErrAccessDenied)
			return
		}
		result, updateErr := usersExec(ctx, s.db, s.sqlPanelQuery(`UPDATE org_members SET role=? WHERE id=? AND org_id=? AND role<>'owner'`), input.Role, memberID, orgID)
		if updateErr != nil {
			organizationAPIError(w, updateErr)
			return
		}
		count, updateErr := result.RowsAffected()
		if updateErr != nil {
			organizationAPIError(w, updateErr)
			return
		}
		if count != 1 {
			organizationAPIError(w, ErrResourceNotFound)
			return
		}
		s.auditRequest(r, "org.member_role_changed", principal.Username, map[string]any{"org_id": orgID, "member_id": memberID, "role": input.Role})
		s.auditOrganizationMutation(ctx, orgID, "org.member_role_changed", principal, map[string]any{"target_type": "member", "target_id": memberID, "member_id": memberID, "role": input.Role})
		item = orgMemberProfile(userID, item.Username, displayName, avatarType, avatar, email, visibility, orgVisibility, input.Role, memberID, createdAt, s.torRequestHost(r) != "")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
	case http.MethodDelete:
		if actorRole == "admin" && item.Role == "admin" {
			organizationAPIError(w, ErrAccessDenied)
			return
		}
		result, deleteErr := usersExec(ctx, s.db, s.sqlPanelQuery(`DELETE FROM org_members WHERE id=? AND org_id=? AND role<>'owner'`), memberID, orgID)
		if deleteErr != nil {
			organizationAPIError(w, deleteErr)
			return
		}
		count, deleteErr := result.RowsAffected()
		if deleteErr != nil {
			organizationAPIError(w, deleteErr)
			return
		}
		if count != 1 {
			organizationAPIError(w, ErrResourceNotFound)
			return
		}
		s.auditRequest(r, "org.member_removed", principal.Username, map[string]any{"org_id": orgID, "member_id": memberID})
		s.auditOrganizationMutation(ctx, orgID, "org.member_removed", principal, map[string]any{"target_type": "member", "target_id": memberID, "member_id": memberID})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"removed": true}})
	default:
		orgMemberAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}
