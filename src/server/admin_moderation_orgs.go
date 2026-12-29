package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/logger"
)

var errOrganizationModerationFilter = errors.New("invalid organization moderation filter")

type adminModerationOrgRow struct {
	ID          int64     `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Visibility  string    `json:"visibility"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	CreatedDate string    `json:"-"`
	MemberCount int       `json:"member_count"`
	DetailPath  string    `json:"-"`
}

type organizationModerationListResponse struct {
	Items      []adminModerationOrgRow `json:"items"`
	NextCursor *string                 `json:"next_cursor"`
}

type organizationModerationDetail struct {
	ID          int64     `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Visibility  string    `json:"visibility"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	Description string    `json:"description"`
	OwnerID     int64     `json:"owner_id"`
	UpdatedAt   time.Time `json:"updated_at"`
	MemberCount int       `json:"member_count"`
}

func (s *Server) listModerationOrganizations(r *http.Request) (organizationModerationListResponse, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return organizationModerationListResponse{}, errors.New("organization database unavailable")
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			return organizationModerationListResponse{}, fmt.Errorf("%w: limit", errOrganizationModerationFilter)
		}
		limit = parsed
	}
	status := r.URL.Query().Get("status")
	if status != "" && status != "active" && status != "disabled" && status != "deleted" {
		return organizationModerationListResponse{}, fmt.Errorf("%w: status", errOrganizationModerationFilter)
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	cursorID := int64(0)
	if cursor := r.URL.Query().Get("cursor"); cursor != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil {
			return organizationModerationListResponse{}, fmt.Errorf("%w: cursor", errOrganizationModerationFilter)
		}
		cursorID, err = strconv.ParseInt(string(decoded), 10, 64)
		if err != nil || cursorID < 1 {
			return organizationModerationListResponse{}, fmt.Errorf("%w: cursor", errOrganizationModerationFilter)
		}
	}
	query := `SELECT o.id,o.slug,o.name,o.visibility,o.status,o.created_at,(SELECT COUNT(*) FROM org_members m WHERE m.org_id=o.id) FROM orgs o WHERE o.id>?`
	args := []any{cursorID}
	if status != "" {
		query += ` AND o.status=?`
		args = append(args, status)
	}
	if q != "" {
		query += ` AND (LOWER(SUBSTR(o.slug,1,LENGTH(?)))=LOWER(?) OR LOWER(SUBSTR(o.name,1,LENGTH(?)))=LOWER(?))`
		args = append(args, q, q, q, q)
	}
	query += ` ORDER BY o.id LIMIT ?`
	args = append(args, limit+1)
	items := make([]adminModerationOrgRow, 0, limit+1)
	createdAt := make([]time.Time, 0, limit+1)
	err := usersRows(r.Context(), s.db, s.profileQuery(query), args, func(rows *sql.Rows) error {
		for rows.Next() {
			var row adminModerationOrgRow
			var created int64
			if err := rows.Scan(&row.ID, &row.Slug, &row.Name, &row.Visibility, &row.Status, &created, &row.MemberCount); err != nil {
				return err
			}
			row.CreatedAt = time.Unix(created, 0).UTC()
			createdAt = append(createdAt, row.CreatedAt)
			row.DetailPath = "/server/" + url.PathEscape(s.cfg.Server.AdminPath) + "/moderation/orgs/" + url.PathEscape(row.Slug)
			items = append(items, row)
		}
		return rows.Err()
	})
	if err != nil {
		return organizationModerationListResponse{}, err
	}
	for index := range items {
		items[index].CreatedDate = s.formatPageTime(r, createdAt[index], true)
	}
	var next *string
	if len(items) > limit {
		items = items[:limit]
		value := base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(items[len(items)-1].ID, 10)))
		next = &value
	}
	return organizationModerationListResponse{Items: items, NextCursor: next}, nil
}

func (s *Server) getModerationOrganization(r *http.Request, slug string) (organizationModerationDetail, error) {
	var item organizationModerationDetail
	var created, updated int64
	err := usersRow(r.Context(), s.db, s.profileQuery(`SELECT o.id,o.slug,o.name,o.visibility,o.status,o.created_at,COALESCE(o.description,''),o.owner_id,o.updated_at,(SELECT COUNT(*) FROM org_members m WHERE m.org_id=o.id) FROM orgs o WHERE o.slug=?`), slug).Scan(&item.ID, &item.Slug, &item.Name, &item.Visibility, &item.Status, &created, &item.Description, &item.OwnerID, &updated, &item.MemberCount)
	if errors.Is(err, sql.ErrNoRows) {
		return item, sql.ErrNoRows
	}
	if err != nil {
		return item, err
	}
	item.CreatedAt = time.Unix(created, 0).UTC()
	item.UpdatedAt = time.Unix(updated, 0).UTC()
	return item, nil
}

func (s *Server) handleAdminModerationOrganizationsAPI(w http.ResponseWriter, r *http.Request) {
	result, err := s.listModerationOrganizations(r)
	if err != nil {
		if errors.Is(err, errOrganizationModerationFilter) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Organization filters are invalid.", "")
		} else {
			writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Organization moderation data is unavailable.", "")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
}

type moderationCreationInvite struct {
	ID        int64     `json:"id"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
}

func (s *Server) loadModerationCreationInvites(ctx context.Context) ([]moderationCreationInvite, error) {
	items := make([]moderationCreationInvite, 0)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,label,created_at,expires_at,consumed_at,revoked_at FROM org_creation_invites ORDER BY created_at DESC LIMIT 100`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var item moderationCreationInvite
			var created int64
			var expires sql.NullInt64
			var consumed, revoked sql.NullInt64
			if err := rows.Scan(&item.ID, &item.Label, &created, &expires, &consumed, &revoked); err != nil {
				return err
			}
			item.CreatedAt = time.Unix(created, 0).UTC()
			if expires.Valid {
				item.ExpiresAt = time.Unix(expires.Int64, 0).UTC()
			}
			item.Status = "active"
			if consumed.Valid {
				item.Status = "used"
			} else if revoked.Valid {
				item.Status = "revoked"
			} else if expires.Valid && expires.Int64 <= time.Now().UTC().Unix() {
				item.Status = "expired"
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (s *Server) handleAdminModerationOrganizationInvitesAPI(w http.ResponseWriter, r *http.Request) {
	if organizationCreationMode(s.cfg.Server.Orgs.Creation.Mode) != "invite" {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Organization invite mode is not enabled.", "")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization invite storage is unavailable.", "")
		return
	}
	if r.Method == http.MethodGet {
		items, err := s.loadModerationCreationInvites(r.Context())
		if err != nil {
			writeBearerError(w, 500, "INTERNAL_ERROR", "Organization invites are unavailable.", "")
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"items": items}})
		return
	}
	var input struct {
		Label         string `json:"label"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	if err := decodeStrictJSON(r, &input); err != nil {
		writeBearerError(w, 422, "INVALID_REQUEST", "Invite details are invalid.", "")
		return
	}
	input.Label = strings.TrimSpace(input.Label)
	if len(input.Label) > 80 || strings.ContainsRune(input.Label, 0) {
		writeBearerError(w, 422, "INVALID_REQUEST", "Label must be 80 characters or fewer.", "")
		return
	}
	if input.ExpiresInDays == 0 {
		input.ExpiresInDays = 7
	}
	if input.ExpiresInDays < 1 || input.ExpiresInDays > 30 {
		writeBearerError(w, 422, "INVALID_REQUEST", "Expiry must be between 1 and 30 days.", "")
		return
	}
	code, _, err := newOrgInviteToken()
	if err != nil {
		writeBearerError(w, 500, "INTERNAL_ERROR", "Invite code could not be generated.", "")
		return
	}
	code = "ocr_" + code
	actor, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	now := time.Now().UTC()
	expires := now.Add(time.Duration(input.ExpiresInDays) * 24 * time.Hour)
	_, err = usersExec(r.Context(), s.db, s.profileQuery(`INSERT INTO org_creation_invites(token_hash,created_by,created_at,label,expires_at) VALUES(?,?,?,?,?)`), hashOrgCreationInviteCode(code), actor.ID, now.Unix(), input.Label, expires.Unix())
	if err != nil {
		writeBearerError(w, 500, "INTERNAL_ERROR", "Invite code could not be saved.", "")
		return
	}
	var id int64
	_ = usersRow(r.Context(), s.db, s.profileQuery(`SELECT id FROM org_creation_invites WHERE token_hash=?`), hashOrgCreationInviteCode(code)).Scan(&id)
	s.auditRequest(r, "org.creation_code_issued", actor.Username, map[string]any{"invite_id": id, "label": input.Label, "expires_at": expires.Unix()})
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"id": id, "code": code, "label": input.Label, "expires_at": expires.Format(time.RFC3339)}})
}

func (s *Server) handleAdminModerationOrganizationInviteAPI(w http.ResponseWriter, r *http.Request) {
	if organizationCreationMode(s.cfg.Server.Orgs.Creation.Mode) != "invite" {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Organization invite mode is not enabled.", "")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "invite_id"), 10, 64)
	if err != nil || id < 1 {
		writeBearerError(w, 404, "NOT_FOUND", "Invite not found.", "")
		return
	}
	actor, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	now := time.Now().UTC().Unix()
	result, err := usersExec(r.Context(), s.db, s.profileQuery(`UPDATE org_creation_invites SET revoked_at=? WHERE id=? AND consumed_at IS NULL AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`), now, id, now)
	if err != nil {
		writeBearerError(w, 500, "INTERNAL_ERROR", "Invite could not be revoked.", "")
		return
	}
	count, _ := result.RowsAffected()
	if count != 1 {
		writeBearerError(w, 404, "NOT_FOUND", "Active invite not found.", "")
		return
	}
	s.auditRequest(r, "org.creation_code_revoked", actor.Username, map[string]any{"invite_id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminModerationOrganizationCreatePage(w http.ResponseWriter, r *http.Request) {
	if organizationCreationMode(s.cfg.Server.Orgs.Creation.Mode) == "disabled" {
		s.writeFailure(w, r, 404, "Organization creation is disabled.")
		return
	}
	if r.Method == http.MethodPost {
		if parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, 403, "A valid CSRF token is required.")
			return
		}
		name, slug, owner := strings.TrimSpace(r.FormValue("name")), strings.TrimSpace(r.FormValue("slug")), strings.TrimSpace(r.FormValue("owner"))
		principal, ok := s.auth.Authenticate(r)
		store, storeOK := s.store.(*SQLPanelStore)
		if !ok || !storeOK || len(name) < 2 || len(name) > 100 || !validSlug(slug) || owner == "" {
			s.writeFailure(w, r, 422, "Organization details are invalid.")
			return
		}
		var ownerID int64
		err := usersRow(r.Context(), s.db, s.profileQuery(`SELECT id FROM users WHERE lower(username)=lower(?) AND enabled=1 AND verified=1 AND moderation_disabled=0`), owner).Scan(&ownerID)
		if errors.Is(err, sql.ErrNoRows) {
			s.writeFailure(w, r, 404, "An active regular-user owner was not found.")
			return
		}
		if err != nil {
			s.writeFailure(w, r, 503, "Owner data is unavailable.")
			return
		}
		if err = store.CreateOrganizationForOwner(r.Context(), principal, name, slug, ownerID); errors.Is(err, ErrResourceConflict) {
			s.writeFailure(w, r, 409, "The organization slug is already in use.")
			return
		} else if err != nil {
			s.writeFailure(w, r, 422, "Organization could not be created.")
			return
		}
		s.auditRequest(r, "org.created", principal.Username, map[string]any{"slug": slug, "owner": owner})
		http.Redirect(w, r, "/server/"+url.PathEscape(s.cfg.Server.AdminPath)+"/moderation/orgs/"+url.PathEscape(slug), http.StatusSeeOther)
		return
	}
	s.renderAdminPage(w, r, adminPageData{Title: "Create organization", Lead: "Create an organization and assign its initial owner.", SectionTitle: "Organization details", Form: &adminForm{Action: "/server/" + url.PathEscape(s.cfg.Server.AdminPath) + "/moderation/orgs", Submit: "Create organization", Fields: []adminFormField{{Name: "slug", Label: "Slug", Required: true, Pattern: "[a-z0-9][a-z0-9-]{1,62}"}, {Name: "name", Label: "Name", Required: true, Min: "2", Max: "100"}, {Name: "owner", Label: "Owner username", Required: true}}}})
}

func (s *Server) handleAdminModerationOrganizationInvitesPage(w http.ResponseWriter, r *http.Request) {
	if organizationCreationMode(s.cfg.Server.Orgs.Creation.Mode) != "invite" {
		s.writeFailure(w, r, 404, "Organization invite mode is not enabled.")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, 503, "Organization invite storage is unavailable.")
		return
	}
	if r.Method == http.MethodPost {
		if parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, 403, "A valid CSRF token is required.")
			return
		}
		label := strings.TrimSpace(r.FormValue("label"))
		days, e := strconv.Atoi(r.FormValue("expires_in_days"))
		if r.FormValue("expires_in_days") == "" {
			days = 7
		}
		if e != nil && r.FormValue("expires_in_days") != "" || len(label) > 80 || days < 1 || days > 30 {
			s.writeFailure(w, r, 422, "Label or expiry is invalid.")
			return
		}
		code, _, err := newOrgInviteToken()
		if err != nil {
			s.writeFailure(w, r, 503, "Invite code could not be generated.")
			return
		}
		code = "ocr_" + code
		p, _ := s.auth.Authenticate(r)
		now := time.Now().UTC()
		expires := now.Add(time.Duration(days) * 24 * time.Hour)
		result, err := usersExec(r.Context(), s.db, s.profileQuery(`INSERT INTO org_creation_invites(token_hash,created_by,created_at,label,expires_at) VALUES(?,?,?,?,?)`), hashOrgCreationInviteCode(code), p.ID, now.Unix(), label, expires.Unix())
		if err != nil {
			s.writeFailure(w, r, 503, "Invite code could not be saved.")
			return
		}
		id, _ := result.LastInsertId()
		s.auditRequest(r, "org.creation_code_issued", p.Username, map[string]any{"invite_id": id, "label": label, "expires_at": expires.Unix()})
		if !s.storeDeliveryView(w, r, "admin", p.ID, r.URL.Path, code) {
			_, _ = usersExec(r.Context(), s.db, s.profileQuery(`UPDATE org_creation_invites SET revoked_at=? WHERE id=?`), now.Unix(), id)
			s.writeFailure(w, r, 503, "The invite code could not be delivered. Issue another code and try again.")
			return
		}
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	items, err := s.loadModerationCreationInvites(r.Context())
	if err != nil {
		s.writeFailure(w, r, 503, "Organization invites are unavailable.")
		return
	}
	rows := make([][]string, 0, len(items))
	cards := make([]pageCard, 0, len(items))
	for _, item := range items {
		rows = append(rows, []string{strconv.FormatInt(item.ID, 10), item.Label, s.formatPageTime(r, item.CreatedAt, false), s.formatPageTime(r, item.ExpiresAt, false), item.Status})
		if item.Status == "active" {
			cards = append(cards, pageCard{ID: "invite-" + strconv.FormatInt(item.ID, 10), Title: "Revoke code " + strconv.FormatInt(item.ID, 10), PostAction: "/server/" + url.PathEscape(s.cfg.Server.AdminPath) + "/moderation/orgs/invites/" + strconv.FormatInt(item.ID, 10) + "/revoke", PostLabel: "Revoke", PostOp: "revoke", PostValue: strconv.FormatInt(item.ID, 10)})
		}
	}
	data := adminPageData{Title: "Organization creation codes", Lead: "Manage one-time codes for organization creation.", SectionTitle: "Codes", Headers: []string{"ID", "Label", "Created", "Expires", "Status"}, Rows: rows, Cards: cards, ListEmpty: "No organization codes have been issued.", Form: &adminForm{Action: r.URL.Path, Submit: "Issue code", Fields: []adminFormField{{Name: "label", Label: "Label (optional)", Max: "80"}, {Name: "expires_in_days", Label: "Expires in days", Type: "number", Value: "7", Required: true, Min: "1", Max: "30"}}}}
	if p, ok := s.auth.Authenticate(r); ok && p.Kind == "admin" {
		if code, ok := s.consumeDeliveryView(w, r, "admin", p.ID, r.URL.Path); ok {
			data.OneTimeToken = code
			data.Message = "Copy this code now. It is shown only once."
			w.Header().Set("Cache-Control", "no-store")
		}
	}
	s.renderAdminPage(w, r, data)
}

func (s *Server) handleAdminModerationOrganizationInviteRevokePage(w http.ResponseWriter, r *http.Request) {
	if parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, 403, "A valid CSRF token is required.")
		return
	}
	id, e := strconv.ParseInt(chi.URLParam(r, "invite_id"), 10, 64)
	if e != nil || id < 1 {
		s.writeFailure(w, r, 404, "Invite not found.")
		return
	}
	p, ok := s.auth.Authenticate(r)
	if !ok || p.Kind != "admin" {
		s.writeFailure(w, r, 401, "Administrator authentication is required.")
		return
	}
	now := time.Now().UTC().Unix()
	result, err := usersExec(r.Context(), s.db, s.profileQuery(`UPDATE org_creation_invites SET revoked_at=? WHERE id=? AND consumed_at IS NULL AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`), now, id, now)
	if err != nil {
		s.writeFailure(w, r, 503, "Invite could not be revoked.")
		return
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		s.writeFailure(w, r, 404, "Active invite not found.")
		return
	}
	s.auditRequest(r, "org.creation_code_revoked", p.Username, map[string]any{"invite_id": id})
	http.Redirect(w, r, "/server/"+url.PathEscape(s.cfg.Server.AdminPath)+"/moderation/orgs/invites", http.StatusSeeOther)
}

func (s *Server) handleAdminModerationOrganizationCreateAPI(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Slug  string `json:"slug"`
		Name  string `json:"name"`
		Owner string `json:"owner"`
	}
	if err := decodeStrictJSON(r, &input); err != nil || len(strings.TrimSpace(input.Name)) < 2 || len(strings.TrimSpace(input.Name)) > 100 || !validSlug(input.Slug) || strings.TrimSpace(input.Owner) == "" {
		writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Organization name, slug, and owner are required.", "")
		return
	}
	actor, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if organizationCreationMode(s.cfg.Server.Orgs.Creation.Mode) == "disabled" {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Organization creation is disabled.", "")
		return
	}
	store, ok := s.store.(*SQLPanelStore)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization storage is unavailable.", "")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, 503, "UNAVAILABLE", "Organization storage is unavailable.", "")
		return
	}
	var ownerID int64
	err := usersRow(r.Context(), s.db, s.profileQuery(`SELECT id FROM users WHERE lower(username)=lower(?) AND enabled=1 AND verified=1 AND moderation_disabled=0`), strings.TrimSpace(input.Owner)).Scan(&ownerID)
	if errors.Is(err, sql.ErrNoRows) {
		writeBearerError(w, http.StatusNotFound, "OWNER_NOT_FOUND", "An active regular-user owner was not found.", "")
		return
	}
	if err != nil {
		writeBearerError(w, 500, "INTERNAL_ERROR", "Owner data is unavailable.", "")
		return
	}
	err = store.CreateOrganizationForOwner(r.Context(), actor, strings.TrimSpace(input.Name), strings.TrimSpace(input.Slug), ownerID)
	if errors.Is(err, ErrResourceConflict) {
		writeBearerError(w, http.StatusConflict, "CONFLICT", "The organization slug is already in use.", "")
		return
	}
	if errors.Is(err, ErrInvalidRequest) || errors.Is(err, ErrAccessDenied) {
		writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Organization details are invalid.", "")
		return
	}
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Organization could not be created.", "")
		return
	}
	s.auditRequest(r, "org.created", actor.Username, map[string]any{"slug": input.Slug, "owner": strings.TrimSpace(input.Owner)})
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"slug": input.Slug, "name": strings.TrimSpace(input.Name), "owner": strings.TrimSpace(input.Owner), "status": "active"}})
}

func (s *Server) handleAdminModerationOrganizationAPI(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	if r.Method == http.MethodGet {
		item, err := s.getModerationOrganization(r, slug)
		if errors.Is(err, sql.ErrNoRows) {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Organization not found.", "")
			return
		}
		if err != nil {
			writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Organization moderation data is unavailable.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
		return
	}
	var input struct {
		Confirm bool   `json:"confirm"`
		Slug    string `json:"slug"`
		Reason  string `json:"reason"`
	}
	if err := decodeStrictJSON(r, &input); err != nil || !input.Confirm || input.Slug != slug || len(strings.TrimSpace(input.Reason)) < 10 || len(strings.TrimSpace(input.Reason)) > 500 {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Confirm deletion with the organization slug and provide a reason of 10 to 500 characters.", "")
		return
	}
	actor, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	item, err := s.moderateOrganization(r.Context(), actor, slug, "deleted", strings.TrimSpace(input.Reason))
	if errors.Is(err, sql.ErrNoRows) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Organization not found.", "")
		return
	}
	if errors.Is(err, ErrResourceConflict) {
		writeBearerError(w, http.StatusConflict, "CONFLICT", "Organization is already deleted.", "")
		return
	}
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Organization deletion could not be scheduled.", "")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"slug": item.Slug, "status": "deleted", "purge_after": time.Unix(item.DeletedAt, 0).UTC().Format(time.RFC3339)}})
}

func (s *Server) handleAdminModerationOrganizationActionAPI(w http.ResponseWriter, r *http.Request) {
	status := "disabled"
	if strings.HasSuffix(r.URL.Path, "/enable") {
		status = "active"
	}
	actor, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	item, err := s.moderateOrganization(r.Context(), actor, chi.URLParam(r, "slug"), status, "")
	if errors.Is(err, sql.ErrNoRows) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Organization not found.", "")
		return
	}
	if errors.Is(err, ErrResourceConflict) {
		writeBearerError(w, http.StatusConflict, "CONFLICT", "Deleted organizations cannot be enabled or disabled.", "")
		return
	}
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Organization status could not be updated.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"slug": item.Slug, "status": item.Status}})
}

type moderationOrgRecord struct {
	Slug, Status string
	DeletedAt    int64
}

func (s *Server) moderateOrganization(ctx context.Context, actor Principal, slug, status, reason string) (moderationOrgRecord, error) {
	var item moderationOrgRecord
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT slug,status,COALESCE(deleted_at,0) FROM orgs WHERE slug=?`), slug).Scan(&item.Slug, &item.Status, &item.DeletedAt); err != nil {
			return err
		}
		if item.Status == "deleted" {
			return ErrResourceConflict
		}
		now := time.Now().UTC().Unix()
		item.Status = status
		switch status {
		case "deleted":
			item.DeletedAt = now + 30*24*60*60
			_, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE orgs SET status='deleted',deleted_at=?,disabled_at=COALESCE(disabled_at,?),disabled_by=?,updated_at=? WHERE slug=?`), item.DeletedAt, now, actor.ID, now, slug)
			if err != nil {
				return err
			}
		case "disabled":
			_, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE orgs SET status='disabled',disabled_at=COALESCE(disabled_at,?),disabled_by=?,updated_at=? WHERE slug=?`), now, actor.ID, now, slug)
			if err != nil {
				return err
			}
		default:
			_, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE orgs SET status='active',disabled_at=NULL,disabled_by=NULL,updated_at=? WHERE slug=?`), now, slug)
			if err != nil {
				return err
			}
		}
		var orgID int64
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT id FROM orgs WHERE slug=?`), slug).Scan(&orgID); err != nil {
			return err
		}
		event := map[string]string{"disabled": "org.disabled", "active": "org.enabled", "deleted": "org.deleted"}[status]
		return insertOrganizationAuditTx(ctx, tx, s.profileQuery, orgID, slug, event, Principal{Kind: "admin", ID: actor.ID, Username: actor.Username}, map[string]any{"reason": reason, "purge_after": item.DeletedAt})
	})
	if err != nil {
		return item, err
	}
	return item, nil
}

func (s *Server) handleAdminModerationOrganizationsPage(w http.ResponseWriter, r *http.Request) {
	result, err := s.listModerationOrganizations(r)
	if err != nil {
		if errors.Is(err, errOrganizationModerationFilter) {
			s.writeFailure(w, r, http.StatusBadRequest, "Organization filters are invalid.")
		} else {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization moderation data is unavailable.")
		}
		return
	}
	page := adminPageData{Title: "Organization moderation", Lead: "Review organization status and membership totals.", ModerationOrgs: result.Items, ListEmpty: "No organizations match these filters."}
	mode := organizationCreationMode(s.cfg.Server.Orgs.Creation.Mode)
	if mode != "disabled" {
		page.Cards = append(page.Cards, pageCard{ID: "create-organization", Title: "Create organization", Body: []string{"Create an organization and assign its initial owner."}, URL: "/server/" + url.PathEscape(s.cfg.Server.AdminPath) + "/moderation/orgs/new"})
	}
	if mode == "invite" {
		page.Cards = append(page.Cards, pageCard{ID: "organization-invites", Title: "Organization creation codes", Body: []string{"Issue and revoke one-time organization creation codes."}, URL: "/server/" + url.PathEscape(s.cfg.Server.AdminPath) + "/moderation/orgs/invites"})
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleAdminModerationOrganizationPage(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	item, err := s.getModerationOrganization(r, slug)
	if errors.Is(err, sql.ErrNoRows) {
		s.writeFailure(w, r, http.StatusNotFound, "Organization not found.")
		return
	}
	if err != nil {
		logger.Warnf("organization moderation detail lookup failed: %v", err)
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization details are unavailable.")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	fields := []pageField{{Label: "Slug", Value: item.Slug}, {Label: "Name", Value: item.Name}, {Label: "Status", Value: item.Status}, {Label: "Visibility", Value: item.Visibility}, {Label: "Owner ID", Value: strconv.FormatInt(item.OwnerID, 10)}, {Label: "Members", Value: strconv.Itoa(item.MemberCount)}, {Label: "Description", Value: item.Description}}
	data := adminPageData{Title: "Organization moderation: " + item.Name, Lead: "Moderation does not expose or manage organization members.", SectionTitle: "Organization details", Fields: fields}
	if item.Status != "deleted" {
		operation := "disable"
		if item.Status == "disabled" {
			operation = "enable"
		}
		data.Form = &adminForm{Action: r.URL.Path + "/" + operation, Submit: map[string]string{"disable": "Disable organization", "enable": "Enable organization"}[operation]}
		data.SecondaryForm = &adminForm{Action: r.URL.Path + "/delete", Submit: "Schedule permanent deletion", Fields: []adminFormField{{Name: "confirm", Label: "Type the organization slug to confirm deletion: " + item.Slug, Required: true}, {Name: "reason", Label: "Reason (10 to 500 characters)", Type: "textarea", Required: true, Min: "10", Max: "500"}}}
	}
	s.renderAdminPage(w, r, data)
}

func (s *Server) handleAdminModerationOrganizationActionPage(w http.ResponseWriter, r *http.Request) {
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
		return
	}
	status := map[string]string{"disable": "disabled", "enable": "active", "delete": "deleted"}[path.Base(r.URL.Path)]
	reason := strings.TrimSpace(r.FormValue("reason"))
	if status == "" || status == "deleted" && (r.FormValue("confirm") != chi.URLParam(r, "slug") || len(reason) < 10 || len(reason) > 500) {
		s.writeFailure(w, r, http.StatusBadRequest, "Type the organization slug to confirm deletion and provide a reason of 10 to 500 characters.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusUnauthorized, "Administrator authentication is required.")
		return
	}
	_, err := s.moderateOrganization(r.Context(), principal, chi.URLParam(r, "slug"), status, reason)
	if errors.Is(err, ErrResourceConflict) {
		s.writeFailure(w, r, http.StatusConflict, "Deleted organizations cannot be changed.")
		return
	}
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization status could not be updated.")
		return
	}
	http.Redirect(w, r, "/server/"+url.PathEscape(s.cfg.Server.AdminPath)+"/moderation/orgs/"+url.PathEscape(chi.URLParam(r, "slug")), http.StatusSeeOther)
}

func (s *Server) cleanupModeratedOrganizations(ctx context.Context) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return nil
	}
	type target struct {
		id   int64
		slug string
	}
	var targets []target
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,slug FROM orgs WHERE status='deleted' AND deleted_at<=? ORDER BY id`), []any{time.Now().UTC().Unix()}, func(rows *sql.Rows) error {
		for rows.Next() {
			var value target
			if err := rows.Scan(&value.id, &value.slug); err != nil {
				return err
			}
			targets = append(targets, value)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, value := range targets {
		err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
			queries := []string{
				`DELETE FROM mail_forwards WHERE org_id=?`,
				`DELETE FROM mail_pgp_keys WHERE mailbox_id IN (SELECT id FROM mail_mailboxes WHERE org_id=?)`,
				`DELETE FROM mail_sieve_scripts WHERE mailbox_id IN (SELECT id FROM mail_mailboxes WHERE org_id=?)`,
				`DELETE FROM mail_archive_policies WHERE domain_id IN (SELECT id FROM mail_domains WHERE org_id=?) OR mailbox_id IN (SELECT id FROM mail_mailboxes WHERE org_id=?)`,
				`DELETE FROM mail_archived_messages WHERE mailbox_id IN (SELECT id FROM mail_mailboxes WHERE org_id=?)`,
				`DELETE FROM mail_dkim_keys WHERE domain_id IN (SELECT id FROM mail_domains WHERE org_id=?)`,
				`DELETE FROM mail_spf_records WHERE domain_id IN (SELECT id FROM mail_domains WHERE org_id=?)`,
				`DELETE FROM mail_dmarc_policies WHERE domain_id IN (SELECT id FROM mail_domains WHERE org_id=?)`,
				`DELETE FROM mail_aliases WHERE org_id=?`, `DELETE FROM mail_mailboxes WHERE org_id=?`, `DELETE FROM mail_domains WHERE org_id=?`,
				`DELETE FROM mail_transports WHERE org_id=?`, `DELETE FROM tokens WHERE owner_type='org' AND owner_id=?`,
				`DELETE FROM org_email_verifications WHERE org_id=?`, `DELETE FROM org_email_settings WHERE org_id=?`,
				`DELETE FROM org_notification_digests WHERE org_id=?`, `DELETE FROM org_invites WHERE org_id=?`,
				`DELETE FROM org_preferences WHERE org_id=?`, `DELETE FROM org_members WHERE org_id=?`,
				`DELETE FROM org_audit_settings WHERE org_id=?`,
				`UPDATE custom_domain_audit SET domain_id=NULL WHERE domain_id IN (SELECT id FROM custom_domains WHERE owner_type='org' AND owner_id=?)`,
				`DELETE FROM custom_domains WHERE owner_type='org' AND owner_id=?`,
				`DELETE FROM user_org_names WHERE name=? AND identity_type='org'`,
			}
			for _, query := range queries {
				arg := any(value.id)
				if strings.Contains(query, "archive_policies") {
					if _, err = tx.ExecContext(ctx, s.profileQuery(query), value.id, value.id); err != nil {
						return err
					}
					continue
				} else if strings.Contains(query, "user_org_names") {
					arg = value.slug
				}
				if _, err = tx.ExecContext(ctx, s.profileQuery(query), arg); err != nil {
					return err
				}
			}
			if _, err = tx.ExecContext(ctx, s.profileQuery(`DELETE FROM orgs WHERE id=? AND status='deleted'`), value.id); err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}
