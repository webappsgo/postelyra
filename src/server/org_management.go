package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
)

type organizationSettings struct {
	ID                int64  `json:"id"`
	OwnerID           int64  `json:"-"`
	Name              string `json:"name"`
	Slug              string `json:"slug"`
	Description       string `json:"description"`
	Website           string `json:"website"`
	Location          string `json:"location"`
	Visibility        string `json:"visibility"`
	DefaultMemberRole string `json:"default_member_role"`
	Require2FA        bool   `json:"require_2fa"`
	AllowInvites      bool   `json:"allow_invites"`
	ShowMembers       bool   `json:"show_members"`
	ShowActivity      bool   `json:"show_activity"`
	Role              string `json:"your_role,omitempty"`
}

type organizationSettingsResponse struct {
	General struct {
		Name        string `json:"name"`
		Slug        string `json:"slug"`
		Description string `json:"description"`
		Website     string `json:"website"`
		Location    string `json:"location"`
		Visibility  string `json:"visibility"`
	} `json:"general"`
	Members struct {
		DefaultRole  string `json:"default_role"`
		Require2FA   bool   `json:"require_2fa"`
		AllowInvites bool   `json:"allow_invites"`
		MemberCount  int    `json:"member_count"`
	} `json:"members"`
	Visibility struct {
		ShowMembers  bool `json:"show_members"`
		ShowActivity bool `json:"show_activity"`
	} `json:"visibility"`
	Permissions struct {
		CanEditSettings  bool `json:"can_edit_settings"`
		CanManageMembers bool `json:"can_manage_members"`
		CanManageBilling bool `json:"can_manage_billing"`
		CanDeleteOrg     bool `json:"can_delete_org"`
	} `json:"your_permissions"`
}

type organizationDangerZoneData struct {
	Action           string
	OrganizationName string
	Members          []organizationTransferMember
}

type organizationTransferMember struct {
	ID       int64
	Username string
}

func organizationSettingsPayload(item organizationSettings, memberCount int) organizationSettingsResponse {
	var response organizationSettingsResponse
	response.General.Name = item.Name
	response.General.Slug = item.Slug
	response.General.Description = item.Description
	response.General.Website = item.Website
	response.General.Location = item.Location
	response.General.Visibility = item.Visibility
	response.Members.DefaultRole = item.DefaultMemberRole
	response.Members.Require2FA = item.Require2FA
	response.Members.AllowInvites = item.AllowInvites
	response.Members.MemberCount = memberCount
	response.Visibility.ShowMembers = item.ShowMembers
	response.Visibility.ShowActivity = item.ShowActivity
	response.Permissions.CanEditSettings = item.Role == "owner" || item.Role == "admin"
	response.Permissions.CanManageMembers = response.Permissions.CanEditSettings
	response.Permissions.CanManageBilling = item.Role == "owner"
	response.Permissions.CanDeleteOrg = item.Role == "owner"
	return response
}

type organizationInvite struct {
	ID        int64     `json:"id"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
}

type organizationInviteCreated struct {
	ID        int64     `json:"id"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
	Delivery  string    `json:"delivery"`
}

var errOrgInviteDelivery = errors.New("organization invitation email delivery failed")
var errOrganizationOwnerRequires2FA = errors.New("organization owner requires a qualifying two-factor method")

func (s *SQLPanelStore) getOrganizationSettings(ctx context.Context, principal Principal, slug string) (organizationSettings, error) {
	var item organizationSettings
	var require2FA, allowInvites, showMembers, showActivity int
	err := usersRow(ctx, s.db, s.query(`SELECT o.id,o.owner_id,o.name,o.slug,COALESCE(o.description,''),COALESCE(o.website,''),COALESCE(o.location,''),o.visibility,COALESCE(p.default_member_role,'member'),COALESCE(p.require_2fa,0),COALESCE(p.allow_invites,1),COALESCE(p.show_members,1),COALESCE(p.show_activity,1),COALESCE(m.role,'') FROM orgs o LEFT JOIN org_preferences p ON p.org_id=o.id LEFT JOIN org_members m ON m.org_id=o.id AND m.user_id=? WHERE o.slug=?`), principal.ID, slug).Scan(&item.ID, &item.OwnerID, &item.Name, &item.Slug, &item.Description, &item.Website, &item.Location, &item.Visibility, &item.DefaultMemberRole, &require2FA, &allowInvites, &showMembers, &showActivity, &item.Role)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && principal.Kind == "user" && item.Role == "") {
		return organizationSettings{}, ErrResourceNotFound
	}
	if err != nil {
		return organizationSettings{}, err
	}
	switch principal.Kind {
	case "admin":
		item.Role = "admin"
	case "org":
		if principal.OrgID != item.ID {
			return organizationSettings{}, ErrResourceNotFound
		}
		item.Role = "member"
	}
	if principal.Kind != "admin" && principal.Kind != "user" && principal.Kind != "org" {
		return organizationSettings{}, ErrAccessDenied
	}
	if _, err := usersExec(ctx, s.db, s.query(`INSERT INTO org_preferences(org_id) VALUES(?) ON CONFLICT(org_id) DO NOTHING`), item.ID); err != nil {
		return organizationSettings{}, err
	}
	item.Require2FA = require2FA != 0
	item.AllowInvites = allowInvites != 0
	item.ShowMembers = showMembers != 0
	item.ShowActivity = showActivity != 0
	return item, nil
}

func (s *SQLPanelStore) saveOrganizationSettings(ctx context.Context, principal Principal, slug string, item organizationSettings) error {
	current, err := s.getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		return err
	}
	if current.Role != "owner" && current.Role != "admin" {
		return ErrAccessDenied
	}
	if current.Role == "admin" && item.DefaultMemberRole == "admin" {
		return ErrAccessDenied
	}
	if len(strings.TrimSpace(item.Name)) < 2 || len(item.Name) > 100 || len(item.Description) > 500 || (item.Visibility != "public" && item.Visibility != "private") || (item.DefaultMemberRole != "member" && item.DefaultMemberRole != "admin") {
		return ErrInvalidRequest
	}
	if website := strings.TrimSpace(item.Website); website != "" {
		parsed, parseErr := url.Parse(website)
		if parseErr != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return ErrInvalidRequest
		}
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if item.Require2FA && !current.Require2FA {
			var factors int
			if err := tx.QueryRowContext(ctx, s.query(`SELECT (SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=? AND state='active') + (SELECT COUNT(*) FROM passkeys WHERE user_type='user' AND user_id=? AND state='active')`), current.OwnerID, current.OwnerID).Scan(&factors); err != nil {
				return err
			}
			if factors == 0 {
				return errOrganizationOwnerRequires2FA
			}
		}
		if _, err := tx.ExecContext(ctx, s.query(`UPDATE orgs SET name=?,description=?,website=?,location=?,visibility=?,updated_at=? WHERE id=?`), strings.TrimSpace(item.Name), strings.TrimSpace(item.Description), strings.TrimSpace(item.Website), strings.TrimSpace(item.Location), item.Visibility, time.Now().UTC().Unix(), current.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.query(`INSERT INTO org_preferences(org_id,default_member_role,require_2fa,allow_invites,show_members,show_activity) VALUES(?,?,?,?,?,?) ON CONFLICT(org_id) DO UPDATE SET default_member_role=excluded.default_member_role,require_2fa=excluded.require_2fa,allow_invites=excluded.allow_invites,show_members=excluded.show_members,show_activity=excluded.show_activity,updated_at=?`), current.ID, item.DefaultMemberRole, item.Require2FA, item.AllowInvites, item.ShowMembers, item.ShowActivity, time.Now().UTC().Unix()); err != nil {
			return err
		}
		return insertOrganizationAuditTx(ctx, tx, s.query, current.ID, slug, "org.settings_updated", principal, map[string]any{"target_type": "settings", "target_id": "profile", "visibility": item.Visibility})
	})
}

func (s *Server) handleOrgSettingsAPI(w http.ResponseWriter, r *http.Request) {
	p, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.store == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization settings are unavailable.", "")
		return
	}
	store, ok := s.store.(*SQLPanelStore)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization settings are unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		item, err := store.getOrganizationSettings(ctx, p, chi.URLParam(r, "slug"))
		if err != nil {
			organizationAPIError(w, err)
			return
		}
		var memberCount int
		if err = usersRow(ctx, store.db, store.query(`SELECT COUNT(*) FROM org_members WHERE org_id=?`), item.ID).Scan(&memberCount); err != nil {
			organizationAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": organizationSettingsPayload(item, memberCount)})
		return
	}
	var item organizationSettings
	if err := decodeStrictJSON(r, &item); err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Settings request is invalid.", "")
		return
	}
	if err := store.saveOrganizationSettings(ctx, p, chi.URLParam(r, "slug"), item); err != nil {
		organizationAPIError(w, err)
		return
	}
	item, err := store.getOrganizationSettings(ctx, p, chi.URLParam(r, "slug"))
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	s.dispatchOrganizationEmailNotification(ctx, item.ID, "org.settings_updated")
	var memberCount int
	if err = usersRow(ctx, store.db, store.query(`SELECT COUNT(*) FROM org_members WHERE org_id=?`), item.ID).Scan(&memberCount); err != nil {
		organizationAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": organizationSettingsPayload(item, memberCount)})
}

func organizationAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrResourceNotFound):
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Organization resource not found.", "")
	case errors.Is(err, ErrResourceConflict):
		writeBearerError(w, http.StatusConflict, "CONFLICT", "An organization resource already exists.", "")
	case errors.Is(err, errOrganizationPasswordInvalid):
		writeBearerError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "The organization owner password is incorrect.", "")
	case errors.Is(err, errOrganizationOwnerRequires2FA):
		writeBearerError(w, http.StatusConflict, "OWNER_2FA_REQUIRED", "The organization owner must enroll a verified TOTP or passkey before requiring two-factor authentication.", "")
	case errors.Is(err, ErrAccessDenied):
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Organization role does not permit this action.", "")
	case errors.Is(err, ErrInvalidRequest):
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Organization settings are invalid.", "")
	default:
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Organization settings could not be saved.", "")
	}
}

func organizationAPIErrorPage(s *Server, w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrResourceNotFound):
		s.writeFailure(w, r, http.StatusNotFound, "Organization not found.")
	case errors.Is(err, ErrResourceConflict):
		s.writeFailure(w, r, http.StatusConflict, "An organization resource already exists.")
	case errors.Is(err, errOrganizationPasswordInvalid):
		s.writeFailure(w, r, http.StatusUnauthorized, "The organization owner password is incorrect.")
	case errors.Is(err, errOrganizationOwnerRequires2FA):
		s.writeFailure(w, r, http.StatusConflict, "The organization owner must enroll a verified TOTP or passkey before requiring two-factor authentication.")
	case errors.Is(err, ErrAccessDenied):
		s.writeFailure(w, r, http.StatusForbidden, "Organization role does not permit this action.")
	case errors.Is(err, ErrInvalidRequest):
		s.writeFailure(w, r, http.StatusBadRequest, "Organization settings are invalid.")
	default:
		s.writeFailure(w, r, http.StatusInternalServerError, "Organization settings could not be saved.")
	}
}

func normalizeOrgInviteEmail(value string) (string, error) {
	address, err := mail.ParseAddress(strings.TrimSpace(value))
	if err != nil || address.Address == "" || len(address.Address) > 254 || address.Address != strings.TrimSpace(value) {
		return "", ErrInvalidRequest
	}
	return strings.ToLower(address.Address), nil
}

func newOrgInviteToken() (string, string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(secret)
	digest := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(digest[:]), nil
}

func (s *SQLPanelStore) createOrgInvite(ctx context.Context, principal Principal, orgID int64, email, role, tokenHash string, expires time.Time, deliver func() error) (organizationInvite, error) {
	if principal.Kind != "user" {
		return organizationInvite{}, ErrAccessDenied
	}
	ownerRole := ""
	err := usersRow(ctx, s.db, s.query(`SELECT role FROM org_members WHERE org_id=? AND user_id=?`), orgID, principal.ID).Scan(&ownerRole)
	if errors.Is(err, sql.ErrNoRows) {
		return organizationInvite{}, ErrAccessDenied
	}
	if err != nil {
		return organizationInvite{}, err
	}
	if (ownerRole != "owner" && ownerRole != "admin") || (role == "admin" && ownerRole != "owner") {
		return organizationInvite{}, ErrAccessDenied
	}
	if role != "member" && role != "admin" {
		return organizationInvite{}, ErrInvalidRequest
	}
	var item organizationInvite
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC().Unix()
		if _, err := tx.ExecContext(ctx, s.query(`UPDATE org_invites SET pending_email=NULL WHERE org_id=? AND pending_email=? AND expires_at<=?`), orgID, email, now); err != nil {
			return err
		}
		err := tx.QueryRowContext(ctx, s.query(`INSERT INTO org_invites(org_id,email,pending_email,role,token_hash,created_by,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?) RETURNING id`), orgID, email, email, role, tokenHash, principal.ID, now, expires.Unix()).Scan(&item.ID)
		if err != nil {
			if isConflict(err) {
				return ErrResourceConflict
			}
			return err
		}
		var slug string
		if err := tx.QueryRowContext(ctx, s.query(`SELECT slug FROM orgs WHERE id=?`), orgID).Scan(&slug); err != nil {
			return err
		}
		emailHash := sha256.Sum256([]byte(strings.ToLower(email)))
		if err := insertOrganizationAuditTx(ctx, tx, s.query, orgID, slug, "org.invite_created", principal, map[string]any{"target_type": "invite", "target_id": item.ID, "email_hash": hex.EncodeToString(emailHash[:]), "role": role}); err != nil {
			return err
		}
		if deliver == nil || deliver() != nil {
			return errOrgInviteDelivery
		}
		return nil
	})
	if err != nil {
		return organizationInvite{}, err
	}
	item.Email = email
	item.Role = role
	item.ExpiresAt = expires.UTC()
	item.Status = "pending"
	return item, nil
}

func (s *Server) handleOrgInvitesAPI(w http.ResponseWriter, r *http.Request) {
	p, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization invitations are unavailable.", "")
		return
	}
	if s.store == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization invitations are unavailable.", "")
		return
	}
	org := OrganizationView{}
	err := usersRow(r.Context(), s.db, s.sqlPanelQuery(`SELECT id,name,slug,COALESCE(description,'') FROM orgs WHERE slug=?`), chi.URLParam(r, "slug")).Scan(&org.ID, &org.Name, &org.Slug, &org.Description)
	if errors.Is(err, sql.ErrNoRows) {
		organizationAPIError(w, ErrResourceNotFound)
		return
	}
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if p.Kind != "user" {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Organization role does not permit this action.", "")
		return
	}
	actorRole := ""
	err = usersRow(r.Context(), s.db, s.sqlPanelQuery(`SELECT role FROM org_members WHERE org_id=? AND user_id=?`), org.ID, p.ID).Scan(&actorRole)
	if err != nil || (actorRole != "owner" && actorRole != "admin") {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Organization role does not permit this action.", "")
		return
	}
	if r.Method == http.MethodPost && actorRole == "admin" {
		allowed, preferenceErr := s.organizationInvitesAllowed(r.Context(), org.ID)
		if preferenceErr != nil {
			organizationAPIError(w, preferenceErr)
			return
		}
		if !allowed {
			writeBearerError(w, http.StatusForbidden, "INVITES_DISABLED", "Organization invitations are disabled by the owner.", "")
			return
		}
	}
	if r.Method == http.MethodGet {
		items := make([]organizationInvite, 0)
		err = usersRows(r.Context(), s.db, s.sqlPanelQuery(`SELECT id,email,role,expires_at FROM org_invites WHERE org_id=? AND pending_email IS NOT NULL AND revoked_at IS NULL AND accepted_at IS NULL AND expires_at>? ORDER BY created_at DESC`), []any{org.ID, time.Now().UTC().Unix()}, func(rows *sql.Rows) error {
			for rows.Next() {
				var x organizationInvite
				var expiry int64
				if err := rows.Scan(&x.ID, &x.Email, &x.Role, &expiry); err != nil {
					return err
				}
				x.ExpiresAt = time.Unix(expiry, 0).UTC()
				x.Status = "pending"
				items = append(items, x)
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
	var input struct {
		Email     string  `json:"email"`
		Role      string  `json:"role"`
		ExpiresAt *string `json:"expires_at"`
	}
	if err := decodeStrictJSON(r, &input); err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Invitation request is invalid.", "")
		return
	}
	email, err := normalizeOrgInviteEmail(input.Email)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Invitation email is invalid.", "")
		return
	}
	role := input.Role
	if role == "" {
		role = "member"
	}
	defaultTTL := 7 * 24 * time.Hour
	if s.cfg != nil {
		switch s.cfg.Server.Orgs.InviteExpiration {
		case "1d":
			defaultTTL = 24 * time.Hour
		case "14d":
			defaultTTL = 14 * 24 * time.Hour
		case "30d":
			defaultTTL = 30 * 24 * time.Hour
		}
	}
	expiry := time.Now().UTC().Add(defaultTTL)
	if input.ExpiresAt != nil {
		parsed, parseErr := time.Parse(time.RFC3339, *input.ExpiresAt)
		if parseErr != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Invitation expiry must use RFC3339 UTC.", "")
			return
		}
		_, offset := parsed.Zone()
		if offset != 0 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Invitation expiry must use RFC3339 UTC.", "")
			return
		}
		expiry = parsed.UTC()
	}
	now := time.Now().UTC()
	duration := expiry.Sub(now)
	validDuration := false
	for _, allowed := range []time.Duration{24 * time.Hour, 7 * 24 * time.Hour, 14 * 24 * time.Hour, 30 * 24 * time.Hour} {
		if duration >= allowed-time.Second && duration <= allowed+time.Second {
			validDuration = true
		}
	}
	if !expiry.After(now) || duration > 30*24*time.Hour || (input.ExpiresAt != nil && !validDuration) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Invitation expiry must be in the future and within 30 days.", "")
		return
	}
	token, hash, err := newOrgInviteToken()
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	store, ok := s.store.(*SQLPanelStore)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization invitations are unavailable.", "")
		return
	}
	if err != nil || (actorRole != "owner" && actorRole != "admin") || (role == "admin" && actorRole != "owner") {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Organization role does not permit this invitation.", "")
		return
	}
	if s.cfg == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "INVITE_DELIVERY_UNAVAILABLE", "Invitation email could not be delivered.", "")
		return
	}
	inviteURL := s.BuildURL(r, "/orgs/invite/accept/"+url.PathEscape(token))
	if parsed, parseErr := url.Parse(inviteURL); parseErr != nil || parsed.Hostname() == "" {
		writeBearerError(w, http.StatusServiceUnavailable, "INVITE_DELIVERY_UNAVAILABLE", "Invitation email could not be delivered.", "")
		return
	}
	item, err := store.createOrgInvite(r.Context(), p, org.ID, email, role, hash, expiry, func() error {
		return s.sendTemplatedEmailForRequest(r.Context(), r, s.cfg.Server.Notifications.Email, "org_invite", email, map[string]string{"invite_link": inviteURL, "organization_name": org.Name})
	})
	if errors.Is(err, errOrgInviteDelivery) {
		writeBearerError(w, http.StatusServiceUnavailable, "INVITE_DELIVERY_UNAVAILABLE", "Invitation email could not be delivered.", "")
		return
	}
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"id": item.ID, "email": item.Email, "role": item.Role, "expires_at": item.ExpiresAt, "status": item.Status, "delivery": "sent"}})
}

func (s *Server) organizationInvitesAllowed(ctx context.Context, orgID int64) (bool, error) {
	var allowInvites int
	err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT COALESCE((SELECT allow_invites FROM org_preferences WHERE org_id=?),1)`), orgID).Scan(&allowInvites)
	return allowInvites != 0, err
}

func (s *Server) sqlPanelQuery(query string) string {
	if store, ok := s.store.(*SQLPanelStore); ok {
		return store.query(query)
	}
	return query
}

func (s *Server) handleOrgMemberInvitePage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok || s.db == nil || !s.db.HasUsersStore() || s.store == nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "Sign in to manage organization invitations.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	org, err := s.store.GetOrganization(ctx, principal, slug)
	if err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	var role string
	err = usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT role FROM org_members WHERE org_id=? AND user_id=?`), org.ID, principal.ID).Scan(&role)
	if err != nil || (role != "owner" && role != "admin") {
		s.writeFailure(w, r, http.StatusForbidden, "Organization role does not permit invitation management.")
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
			return
		}
		if r.FormValue("operation") == "revoke" {
			result, err := usersExec(ctx, s.db, s.sqlPanelQuery(`UPDATE org_invites SET revoked_at=?,pending_email=NULL WHERE id=? AND org_id=? AND pending_email IS NOT NULL AND accepted_at IS NULL AND revoked_at IS NULL`), time.Now().UTC().Unix(), r.FormValue("invite_id"), org.ID)
			if err != nil {
				organizationAPIErrorPage(s, w, r, err)
				return
			}
			count, err := result.RowsAffected()
			if err != nil || count != 1 {
				s.writeFailure(w, r, http.StatusNotFound, "Invitation not found.")
				return
			}
			s.auditOrganizationMutation(ctx, org.ID, "org.invite_revoked", principal, map[string]any{"target_type": "invite", "target_id": r.FormValue("invite_id")})
			http.Redirect(w, r, r.URL.Path+"?revoked=1", http.StatusSeeOther)
			return
		}
		if role == "admin" {
			allowed, preferenceErr := s.organizationInvitesAllowed(ctx, org.ID)
			if preferenceErr != nil {
				organizationAPIErrorPage(s, w, r, preferenceErr)
				return
			}
			if !allowed {
				s.writeFailure(w, r, http.StatusForbidden, "Organization invitations are disabled by the owner.")
				return
			}
		}
		email, err := normalizeOrgInviteEmail(r.FormValue("email"))
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "Enter a valid email address.")
			return
		}
		inviteRole := r.FormValue("role")
		if inviteRole == "" {
			inviteRole = "member"
		}
		if inviteRole == "admin" && role != "owner" {
			s.writeFailure(w, r, http.StatusForbidden, "Only the organization owner may invite an admin.")
			return
		}
		if inviteRole != "member" && inviteRole != "admin" {
			s.writeFailure(w, r, http.StatusBadRequest, "Choose a valid invitation role.")
			return
		}
		if s.cfg == nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Invitation email could not be delivered.")
			return
		}
		inviteURL := s.BuildURL(r, "/orgs/invite/accept/pending")
		if parsed, parseErr := url.Parse(inviteURL); parseErr != nil || parsed.Hostname() == "" {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Invitation email could not be delivered.")
			return
		}
		ttl := 7 * 24 * time.Hour
		switch s.cfg.Server.Orgs.InviteExpiration {
		case "1d":
			ttl = 24 * time.Hour
		case "14d":
			ttl = 14 * 24 * time.Hour
		case "30d":
			ttl = 30 * 24 * time.Hour
		}
		token, tokenHash, err := newOrgInviteToken()
		if err != nil {
			organizationAPIErrorPage(s, w, r, err)
			return
		}
		expires := time.Now().UTC().Add(ttl)
		store, ok := s.store.(*SQLPanelStore)
		if !ok {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Invitation storage is unavailable.")
			return
		}
		_, err = store.createOrgInvite(ctx, principal, org.ID, email, inviteRole, tokenHash, expires, func() error {
			link := s.BuildURL(r, "/orgs/invite/accept/"+url.PathEscape(token))
			return s.sendTemplatedEmailForRequest(ctx, r, s.cfg.Server.Notifications.Email, "org_invite", email, map[string]string{"invite_link": link, "organization_name": org.Name})
		})
		if errors.Is(err, errOrgInviteDelivery) {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Invitation email could not be delivered.")
			return
		}
		if err != nil {
			organizationAPIErrorPage(s, w, r, err)
			return
		}
		http.Redirect(w, r, r.URL.Path+"?created=1", http.StatusSeeOther)
		return
	}
	items := make([]pageCard, 0)
	err = usersRows(ctx, s.db, s.sqlPanelQuery(`SELECT id,email,role,expires_at FROM org_invites WHERE org_id=? AND pending_email IS NOT NULL AND revoked_at IS NULL AND accepted_at IS NULL AND expires_at>? ORDER BY created_at DESC`), []any{org.ID, time.Now().UTC().Unix()}, func(rows *sql.Rows) error {
		for rows.Next() {
			var id int64
			var email, inviteRole string
			var expiresAt int64
			if err := rows.Scan(&id, &email, &inviteRole, &expiresAt); err != nil {
				return err
			}
			lang := i18n.LangFromRequest(r)
			items = append(items, pageCard{Title: email, Body: []string{inviteRole + " · " + i18n.Translate(lang, "organization_management.invites.expires") + " " + s.formatPageTime(r, time.Unix(expiresAt, 0), false)}, Fields: []pageField{{Label: i18n.Translate(lang, "organization_management.invites.invitation"), Value: i18n.Translate(lang, "organization_management.invites.pending_status")}}, Layout: "checks", PostAction: r.URL.Path, PostLabel: i18n.Translate(lang, "organization_management.invites.revoke"), PostOp: "revoke", PostValue: formatInt(id)})
		}
		return rows.Err()
	})
	if err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "organization_management.invites."+key) }
	fields := []adminFormField{{Name: "email", Label: t("email"), Type: "email", Required: true}, {Name: "role", Label: t("role"), Options: []formOption{{Value: "member", Label: t("member"), Selected: true}}}}
	if role == "owner" {
		fields[1].Options = append(fields[1].Options, formOption{Value: "admin", Label: t("admin")})
	}
	message := ""
	if r.URL.Query().Get("created") == "1" {
		message = t("sent")
	} else if r.URL.Query().Get("revoked") == "1" {
		message = t("revoked")
	}
	s.renderPage(w, r, "about", pageData{Lang: lang, Title: t("title"), Description: t("description"), Lead: t("lead"), Parent: "/orgs/" + org.Slug + "/members", ParentLabel: t("members"), SectionTitle: t("pending_title"), Cards: items, ListEmpty: t("empty"), Message: message, Form: &adminForm{Action: r.URL.Path, Submit: t("send"), Fields: fields}})
}

func (s *Server) handleOrgInviteAPI(w http.ResponseWriter, r *http.Request) {
	p, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization invitations are unavailable.", "")
		return
	}
	if s.store == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization invitations are unavailable.", "")
		return
	}
	org := OrganizationView{}
	err := usersRow(r.Context(), s.db, s.sqlPanelQuery(`SELECT id,name,slug,COALESCE(description,'') FROM orgs WHERE slug=?`), chi.URLParam(r, "slug")).Scan(&org.ID, &org.Name, &org.Slug, &org.Description)
	if errors.Is(err, sql.ErrNoRows) {
		organizationAPIError(w, ErrResourceNotFound)
		return
	}
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if p.Kind != "user" {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Organization role does not permit this action.", "")
		return
	}
	role := ""
	err = usersRow(r.Context(), s.db, s.sqlPanelQuery(`SELECT role FROM org_members WHERE org_id=? AND user_id=?`), org.ID, p.ID).Scan(&role)
	if err != nil || (role != "owner" && role != "admin") {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Organization role does not permit this action.", "")
		return
	}
	result, err := usersExec(r.Context(), s.db, s.sqlPanelQuery(`UPDATE org_invites SET revoked_at=?,pending_email=NULL WHERE id=? AND org_id=? AND pending_email IS NOT NULL AND accepted_at IS NULL AND revoked_at IS NULL`), time.Now().UTC().Unix(), chi.URLParam(r, "invite_id"), org.ID)
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	count, err := result.RowsAffected()
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if count != 1 {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Organization invitation not found.", "")
		return
	}
	s.auditOrganizationMutation(r.Context(), org.ID, "org.invite_revoked", p, map[string]any{"target_type": "invite", "target_id": chi.URLParam(r, "invite_id")})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleOrgSettingsPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	tr := func(key string) string { return i18n.Translate(lang, "organization_management."+key) }
	principal, ok := s.currentUserPrincipal(r)
	if !ok || s.store == nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "Sign in to manage organization settings.")
		return
	}
	store, ok := s.store.(*SQLPanelStore)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization settings are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	currentSettings, err := store.getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
			return
		}
		switch r.FormValue("operation") {
		case "transfer-ownership":
			memberID, parseErr := strconv.ParseInt(r.FormValue("member_id"), 10, 64)
			if parseErr != nil || r.FormValue("confirm_transfer") != "yes" {
				s.writeFailure(w, r, http.StatusBadRequest, "Confirm the ownership transfer and choose an active organization member.")
				return
			}
			if err := store.transferOrganizationOwnership(ctx, principal, slug, memberID, r.FormValue("password")); err != nil {
				organizationAPIErrorPage(s, w, r, err)
				return
			}
			s.dispatchOrganizationEmailNotification(ctx, currentSettings.ID, "org.ownership_transferred")
			s.auditRequest(r, "org.ownership_transferred", principal.Username, map[string]any{"organization": slug, "new_owner_id": memberID})
			http.Redirect(w, r, r.URL.Path+"?transferred=1", http.StatusSeeOther)
			return
		case "delete-organization":
			err := s.deleteOrganization(ctx, store, principal, slug, r.FormValue("confirm_name"), r.FormValue("password"))
			if err != nil {
				organizationAPIErrorPage(s, w, r, err)
				return
			}
			s.auditRequest(r, "org.deleted", principal.Username, map[string]any{"organization": slug})
			http.Redirect(w, r, "/orgs", http.StatusSeeOther)
			return
		case "":
		default:
			s.writeFailure(w, r, http.StatusBadRequest, "The organization action is invalid.")
			return
		}
		require := formBool(r, "require_2fa")
		item := organizationSettings{Name: r.FormValue("name"), Description: r.FormValue("description"), Website: r.FormValue("website"), Location: r.FormValue("location"), Visibility: r.FormValue("visibility"), DefaultMemberRole: r.FormValue("default_member_role"), Require2FA: require, AllowInvites: formBool(r, "allow_invites"), ShowMembers: formBool(r, "show_members"), ShowActivity: formBool(r, "show_activity")}
		if item.Visibility == "" {
			item.Visibility = "public"
		}
		if item.DefaultMemberRole == "" {
			item.DefaultMemberRole = "member"
		}
		if err := store.saveOrganizationSettings(ctx, principal, slug, item); err != nil {
			organizationAPIErrorPage(s, w, r, err)
			return
		}
		s.dispatchOrganizationEmailNotification(ctx, currentSettings.ID, "org.settings_updated")
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	item, err := store.getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	if item.Role != "owner" && item.Role != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "Organization role does not permit settings changes.")
		return
	}
	var avatarType string
	if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT COALESCE(avatar_type,'gravatar') FROM orgs WHERE id=?`), item.ID).Scan(&avatarType); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization avatar settings are unavailable.")
		return
	}
	message := queryMessage(r, "saved", tr("saved"))
	if r.URL.Query().Get("avatar_updated") == "1" {
		message = tr("avatar_updated")
	}
	data := pageData{Lang: lang, Title: tr("title"), Description: tr("description_help"), Lead: tr("settings_lead"), Parent: "/orgs/" + item.Slug, ParentLabel: item.Name, SectionTitle: tr("title"), Message: message, Cards: []pageCard{{Title: tr("url_title"), Body: []string{tr("slug_immutable")}, Fields: []pageField{{Label: tr("slug"), Value: item.Slug}}}}, Form: &adminForm{Action: r.URL.Path, Submit: tr("save"), Fields: []adminFormField{{Name: "name", Label: tr("name"), Value: item.Name, Required: true}, {Name: "description", Label: tr("description"), Value: item.Description}, {Name: "website", Label: tr("website"), Value: item.Website, Type: "url"}, {Name: "location", Label: tr("location"), Value: item.Location}, {Name: "visibility", Label: tr("visibility"), Value: item.Visibility, Options: []formOption{{Value: "public", Label: tr("public"), Selected: item.Visibility == "public"}, {Value: "private", Label: tr("private"), Selected: item.Visibility == "private"}}}, {Name: "default_member_role", Label: tr("default_member_role"), Value: item.DefaultMemberRole, Options: []formOption{{Value: "member", Label: tr("member"), Selected: item.DefaultMemberRole == "member"}, {Value: "admin", Label: tr("admin"), Selected: item.DefaultMemberRole == "admin"}}}, {Name: "require_2fa", Label: tr("require_2fa"), Type: "checkbox", Checked: item.Require2FA}, {Name: "allow_invites", Label: tr("allow_invites"), Type: "checkbox", Checked: item.AllowInvites}, {Name: "show_members", Label: tr("show_members"), Type: "checkbox", Checked: item.ShowMembers}, {Name: "show_activity", Label: tr("show_activity"), Type: "checkbox", Checked: item.ShowActivity}}}, SecondaryForm: &adminForm{Heading: tr("avatar_heading"), Action: "/orgs/" + item.Slug + "/avatar", Submit: tr("avatar_save"), Enctype: "multipart/form-data", Fields: []adminFormField{{Name: "type", Label: tr("avatar_type"), Options: []formOption{{Value: "gravatar", Label: tr("avatar_gravatar"), Selected: avatarType == "gravatar"}, {Value: "upload", Label: tr("avatar_upload"), Selected: avatarType == "upload"}}}, {Name: "file", Label: tr("avatar_file"), Type: "file"}}}, TertiaryForm: &adminForm{Heading: tr("avatar_reset_heading"), Action: "/orgs/" + item.Slug + "/avatar/reset", Submit: tr("avatar_reset")}}
	if item.Role == "owner" {
		members, memberErr := store.listOrganizationTransferMembers(ctx, item.ID, principal.ID)
		if memberErr != nil {
			s.writeFailure(w, r, http.StatusInternalServerError, "Organization transfer options could not be loaded.")
			return
		}
		data.OrgDangerZone = &organizationDangerZoneData{Action: r.URL.Path, OrganizationName: item.Name, Members: members}
	}
	s.renderPage(w, r, "about", data)
}

func (s *Server) handleOrgInviteAcceptPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	lang := i18n.LangFromRequest(r)
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization invitation is unavailable.")
		return
	}
	token := chi.URLParam(r, "token")
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	now := time.Now().UTC().Unix()
	var inviteID, orgID int64
	var email, orgName, role string
	err := usersRow(r.Context(), s.db, s.sqlPanelQuery(`SELECT i.id,i.org_id,i.email,i.role,o.name FROM org_invites i JOIN orgs o ON o.id=i.org_id WHERE i.token_hash=? AND i.expires_at>? AND i.pending_email IS NOT NULL AND i.revoked_at IS NULL AND i.accepted_at IS NULL`), hash, now).Scan(&inviteID, &orgID, &email, &role, &orgName)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "Invitation not found.")
		return
	}
	if r.Method == http.MethodGet {
		s.renderPage(w, r, "about", pageData{Lang: lang, Title: i18n.Translate(lang, "organization_management.title"), Description: "Confirm your invitation.", Lead: "You have been invited to join " + orgName + ".", SectionTitle: i18n.Translate(lang, "organization_management.accept_invitation"), Form: &adminForm{Action: r.URL.Path, Submit: i18n.Translate(lang, "organization_management.accept_invitation")}})
		return
	}
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusUnauthorized, "Sign in to accept this invitation.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
		return
	}
	failureStatus := http.StatusInternalServerError
	failureMessage := "Invitation could not be accepted."
	err = s.db.WriteUsers(r.Context(), func(tx *sql.Tx) error {
		var userEmail string
		var verified int
		if err := tx.QueryRowContext(r.Context(), s.sqlPanelQuery(`SELECT email,verified FROM users WHERE id=?`), principal.ID).Scan(&userEmail, &verified); err != nil || verified != 1 || !strings.EqualFold(userEmail, email) {
			failureStatus, failureMessage = http.StatusForbidden, "The invitation cannot be accepted by this account."
			return errors.New("invitation account is not eligible")
		}
		if _, err := tx.ExecContext(r.Context(), s.sqlPanelQuery(`INSERT INTO org_members(org_id,user_id,role) VALUES(?,?,?)`), orgID, principal.ID, role); err != nil {
			failureStatus, failureMessage = http.StatusConflict, "Organization membership already exists."
			return err
		}
		result, err := tx.ExecContext(r.Context(), s.sqlPanelQuery(`UPDATE org_invites SET accepted_at=?,pending_email=NULL WHERE id=? AND token_hash=? AND expires_at>? AND accepted_at IS NULL AND revoked_at IS NULL`), now, inviteID, hash, now)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			failureStatus, failureMessage = http.StatusNotFound, "Invitation not found."
			return sql.ErrNoRows
		}
		var orgSlug string
		if err := tx.QueryRowContext(r.Context(), s.sqlPanelQuery(`SELECT slug FROM orgs WHERE id=?`), orgID).Scan(&orgSlug); err != nil {
			return err
		}
		return insertOrganizationAuditTx(r.Context(), tx, s.sqlPanelQuery, orgID, orgSlug, "org.invite_accepted", principal, map[string]any{"target_type": "member", "target_id": principal.ID, "member_id": principal.ID, "role": role})
	})
	if err != nil {
		s.writeFailure(w, r, failureStatus, failureMessage)
		return
	}
	s.dispatchOrganizationEmailNotification(r.Context(), orgID, "org.invite_accepted")
	http.Redirect(w, r, "/orgs", http.StatusSeeOther)
}
