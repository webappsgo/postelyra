package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

type adminInviteRecord struct {
	ID        int64
	Username  string
	Role      string
	ExpiresAt time.Time
	UseCount  int
	MaxUses   int
	RevokedAt sql.NullInt64
}

type adminInvitePageRow struct {
	Username   string
	ExpiresAt  string
	Uses       string
	Status     string
	RevokePath string
}

type adminInviteRequest struct {
	Username  string     `json:"username"`
	ExpiresAt *time.Time `json:"expires_at"`
	Role      string     `json:"role"`
}

type adminInviteData struct {
	ID        int64     `json:"id"`
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
	MaxUses   int       `json:"max_uses"`
	UseCount  int       `json:"use_count"`
	Status    string    `json:"status"`
	Code      string    `json:"code,omitempty"`
}

func maskEmail(value string) string {
	address := strings.TrimSpace(value)
	separator := strings.LastIndexByte(address, '@')
	if separator <= 0 || separator == len(address)-1 {
		return "*****"
	}
	local := address[:separator]
	if len(local) <= 2 {
		return local[:1] + "***@" + address[separator+1:]
	}
	return local[:1] + "***" + local[len(local)-1:] + "@" + address[separator+1:]
}

func registerAdminInviteRoutes(registry *api.Registry, s *Server) {
	if !bool(s.cfg.Server.Users.Enabled) {
		return
	}
	root := "/server/" + s.cfg.Server.AdminPath + "/users/invites"
	s.router.Method(http.MethodGet, root, s.requireAdmin(http.HandlerFunc(s.handleAdminUserInvitesPage)))
	s.router.Method(http.MethodGet, root+"/", s.requireAdmin(http.HandlerFunc(s.handleAdminUserInvitesPage)))
	s.router.Method(http.MethodPost, root, s.requireAdmin(http.HandlerFunc(s.handleAdminUserInvitesPage)))
	s.router.Method(http.MethodPost, root+"/{id}/revoke", s.requireAdmin(http.HandlerFunc(s.handleAdminUserInviteRevokePage)))
	s.router.Get("/server/auth/invite/user/{token}", s.handleUserInvite)
	s.router.Post("/server/auth/invite/user/{token}", s.handleUserInvite)
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/users/invites", OperationID: "listUserInvites", Summary: "List regular-user invitation links", Auth: "operator", Listed: false, Response: map[string]any{"items": []adminInviteData{}}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminUserInvitesAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/users/invites", OperationID: "createUserInvite", Summary: "Create a one-time regular-user invitation link", Auth: "operator", Listed: false, Request: adminInviteRequest{}, Response: adminInviteData{}, SuccessStatus: http.StatusCreated, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminUserInvitesAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/users/invites/{id}", OperationID: "getUserInvite", Summary: "Get regular-user invitation details", Auth: "operator", Listed: false, Response: adminInviteData{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminUserInviteAPI)},
		{Method: http.MethodDelete, Path: "/api/{api_version}/server/{admin_path}/users/invites/{id}", OperationID: "revokeUserInvite", Summary: "Revoke a regular-user invitation link", Auth: "operator", Listed: false, Response: map[string]any{"revoked": true}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminUserInviteAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/auth/invite/user/{token}", OperationID: "validateUserInvite", Summary: "Validate a regular-user invitation", Auth: "none", Listed: true, Response: map[string]any{"valid": true, "username": "invited username", "expires_at": "RFC3339 UTC"}, Handler: s.handleUserInviteAPI},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/auth/invite/user/{token}", OperationID: "acceptUserInvite", Summary: "Accept a one-time regular-user invitation", Auth: "none", Listed: true, Request: map[string]any{"email": "email address", "password": "password"}, Response: map[string]any{"id": "user ID", "username": "invited username", "email": "masked email", "status": "active or pending_verification"}, SuccessStatus: http.StatusCreated, Handler: s.handleUserInviteAPI},
	} {
		addAPIRoute(registry, route)
	}
}

func (s *Server) handleAdminUserInvitesPage(w http.ResponseWriter, r *http.Request) {
	if !bool(s.cfg.Server.Users.Enabled) {
		s.writeFailure(w, r, http.StatusNotFound, "Regular-user accounts are not enabled.")
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		principal, ok := s.auth.Authenticate(r)
		if !ok || principal.Kind != "admin" {
			s.writeFailure(w, r, http.StatusUnauthorized, "Administrator authentication is required.")
			return
		}
		var expiresAt *time.Time
		if value := strings.TrimSpace(r.FormValue("expires_at")); value != "" {
			parsed, parseErr := time.Parse(time.RFC3339, value)
			if parseErr != nil {
				s.writeFailure(w, r, http.StatusBadRequest, "Enter an RFC 3339 invitation expiration.")
				return
			}
			expiresAt = &parsed
		}
		invite, code, err := s.createUserInvite(r.Context(), principal, adminInviteRequest{Username: strings.TrimSpace(r.FormValue("username")), ExpiresAt: expiresAt, Role: strings.TrimSpace(r.FormValue("role"))})
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "The invitation could not be created. Check the username and try again.")
			return
		}
		pagePath := "/server/" + s.cfg.Server.AdminPath + "/users/invites"
		if !s.storeDeliveryView(w, r, "admin", principal.ID, pagePath, code+"|"+invite.ExpiresAt.UTC().Format(time.RFC3339)) {
			_ = s.revokeUserInvite(r.Context(), strconv.FormatInt(invite.ID, 10))
			s.writeFailure(w, r, http.StatusServiceUnavailable, "The invitation could not be delivered. Create a new invitation and try again.")
			return
		}
		s.auditRequest(r, "user.invite_created", principal.Username, map[string]any{"invite_id": invite.ID, "username": invite.Username, "expires_at": invite.ExpiresAt})
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/users/invites", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	data := s.userInvitesPageData(r, queryMessage(r, "revoked", "The invitation was revoked."))
	if principal, ok := s.auth.Authenticate(r); ok && principal.Kind == "admin" {
		pagePath := "/server/" + s.cfg.Server.AdminPath + "/users/invites"
		if value, ok := s.consumeDeliveryView(w, r, "admin", principal.ID, pagePath); ok {
			if split := strings.LastIndexByte(value, '|'); split > 0 {
				if expiresAt, err := time.Parse(time.RFC3339, value[split+1:]); err == nil {
					data.OneTimeURL = userInvitePath(value[:split])
					data.OneTimeExpires = s.formatPageTime(r, expiresAt, false)
					data.Message = "The invitation was created. Copy the one-time link now."
				}
			}
			w.Header().Set("Cache-Control", "no-store")
		}
	}
	s.renderAdminPage(w, r, data)
}

func (s *Server) userInvitesPageData(r *http.Request, message string) adminPageData {
	rows := make([]adminInvitePageRow, 0)
	invites, err := s.listUserInvites(r.Context())
	if err != nil {
		return adminPageData{Title: "User invitations", Lead: "Create single-use links for regular-user accounts.", Message: "Invitation data is temporarily unavailable.", StatusCode: http.StatusServiceUnavailable}
	}
	now := time.Now().UTC()
	for _, invite := range invites {
		status := "active"
		if invite.RevokedAt.Valid {
			status = "revoked"
		} else if invite.ExpiresAt.Before(now) {
			status = "expired"
		} else if invite.UseCount >= invite.MaxUses {
			status = "used"
		}
		rows = append(rows, adminInvitePageRow{Username: invite.Username, ExpiresAt: s.formatPageTime(r, invite.ExpiresAt, false), Uses: fmt.Sprintf("%d/%d", invite.UseCount, invite.MaxUses), Status: status, RevokePath: fmt.Sprintf("%s/%d/revoke", r.URL.Path, invite.ID)})
	}
	return adminPageData{
		Title: "User invitations", Lead: "Create single-use links for regular-user accounts. The invited person chooses their own password.",
		SectionTitle: "Create an invitation", Message: message, InviteRows: rows, ListEmpty: "No invitations have been created.",
		Form: &adminForm{Action: r.URL.Path, Submit: "Create invitation", Fields: []adminFormField{
			{Name: "username", Label: "Invited username", Required: true},
			{Name: "expires_at", Label: "Invite expiration (RFC 3339)"},
			{Name: "role", Label: "Regular-user role", Options: userInviteRoleOptions(s.cfg.Server.Users.Roles.Available)},
		}},
	}
}

func userInviteRoleOptions(roles []string) []formOption {
	if len(roles) == 0 {
		roles = []string{"admin", "moderator", "user"}
	}
	options := make([]formOption, 0, len(roles))
	for _, role := range roles {
		options = append(options, formOption{Value: role, Label: role, Selected: role == "user"})
	}
	return options
}

func (s *Server) handleAdminUserInviteRevokePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusUnauthorized, "Administrator authentication is required.")
		return
	}
	if err := s.revokeUserInvite(r.Context(), chi.URLParam(r, "id")); err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "The invitation is unavailable.")
		return
	}
	s.auditRequest(r, "user.invite_revoked", principal.Username, map[string]any{"invite_id": chi.URLParam(r, "id")})
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/users/invites?revoked=1", http.StatusSeeOther)
}

func (s *Server) handleAdminUserInvitesAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A Server Admin token is required.", `Bearer error="invalid_token"`)
		return
	}
	if !bool(s.cfg.Server.Users.Enabled) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Regular-user accounts are not enabled.", "")
		return
	}
	if r.Method == http.MethodGet {
		items, err := s.listUserInvites(r.Context())
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Invitation storage is unavailable.", "")
			return
		}
		data := make([]adminInviteData, 0, len(items))
		for _, item := range items {
			data = append(data, inviteData(item, time.Now().UTC()))
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"items": data}})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
		return
	}
	var request adminInviteRequest
	if !decodeProfileJSON(w, r, &request) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The invitation request is invalid.", "")
		return
	}
	if request.Role != "" && !s.validUserInviteRole(request.Role) {
		writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_ROLE", "The selected regular-user role is unavailable.", "")
		return
	}
	invite, code, err := s.createUserInvite(r.Context(), principal, request)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The username or expiration is invalid.", "")
		return
	}
	data := inviteData(invite, time.Now().UTC())
	data.Code = code
	s.auditRequest(r, "user.invite_created", principal.Username, map[string]any{"invite_id": invite.ID, "username": invite.Username, "expires_at": invite.ExpiresAt})
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": data})
}

func (s *Server) handleAdminUserInviteAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A Server Admin token is required.", `Bearer error="invalid_token"`)
		return
	}
	if !bool(s.cfg.Server.Users.Enabled) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Regular-user accounts are not enabled.", "")
		return
	}
	id := chi.URLParam(r, "id")
	if r.Method == http.MethodDelete {
		if err := s.revokeUserInvite(r.Context(), id); err != nil {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The invitation is unavailable.", "")
			return
		}
		s.auditRequest(r, "user.invite_revoked", principal.Username, map[string]any{"invite_id": id})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"revoked": true}})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, DELETE")
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
		return
	}
	inviteID, err := strconv.ParseInt(id, 10, 64)
	if err != nil || inviteID < 1 {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The invitation is unavailable.", "")
		return
	}
	invite, err := s.getUserInvite(r.Context(), inviteID)
	if err != nil {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The invitation is unavailable.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": inviteData(invite, time.Now().UTC())})
}

func (s *Server) createUserInvite(ctx context.Context, principal Principal, request adminInviteRequest) (adminInviteRecord, string, error) {
	if s.db == nil || !s.db.HasUsersStore() || principal.Kind != "admin" || principal.ID < 1 {
		return adminInviteRecord{}, "", errors.New("invitation storage is unavailable")
	}
	username := strings.TrimSpace(request.Username)
	if !validRegularUsername(username) || config.IsReservedIdentityName(username) {
		return adminInviteRecord{}, "", errors.New("invalid invite username")
	}
	now := time.Now().UTC()
	expires := now.Add(7 * 24 * time.Hour)
	if request.ExpiresAt != nil {
		expires = request.ExpiresAt.UTC()
	}
	if !expires.After(now) || expires.After(now.Add(7*24*time.Hour)) {
		return adminInviteRecord{}, "", errors.New("invalid invite expiration")
	}
	code, err := newOneTimeToken()
	if err != nil {
		return adminInviteRecord{}, "", err
	}
	digest := sha256.Sum256([]byte(code))
	codeHash := hex.EncodeToString(digest[:])
	role := strings.TrimSpace(request.Role)
	if role == "" {
		role = "user"
	}
	if !s.validUserInviteRole(role) {
		return adminInviteRecord{}, "", errors.New("invalid invite role")
	}
	var id int64
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT COUNT(*) FROM user_org_names WHERE name=?`), strings.ToLower(username)).Scan(&exists); err != nil {
			return err
		}
		if exists != 0 {
			return errors.New("username already exists")
		}
		var pending int
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT COUNT(*) FROM invites WHERE username=? AND revoked_at IS NULL AND expires_at>? AND use_count<max_uses`), username, now.Unix()).Scan(&pending); err != nil {
			return err
		}
		if pending > 0 {
			return errors.New("an active invite already exists for this username")
		}
		insert := s.profileQuery(`INSERT INTO invites (code,username,role,max_uses,use_count,expires_at,created_by,created_at) VALUES (?,?,?,1,0,?,?,?)`)
		if s.db.Driver() == "pgx" {
			return tx.QueryRowContext(ctx, insert+` RETURNING id`, codeHash, username, role, expires.Unix(), principal.ID, now.Unix()).Scan(&id)
		}
		result, err := tx.ExecContext(ctx, insert, codeHash, username, role, expires.Unix(), principal.ID, now.Unix())
		if err != nil {
			return err
		}
		id, err = result.LastInsertId()
		return err
	})
	if err != nil {
		return adminInviteRecord{}, "", err
	}
	return adminInviteRecord{ID: id, Username: username, Role: role, ExpiresAt: expires, MaxUses: 1}, code, nil
}

func (s *Server) validUserInviteRole(role string) bool {
	if s.cfg == nil {
		return role == "user"
	}
	for _, available := range s.cfg.Server.Users.Roles.Available {
		if role == available {
			return true
		}
	}
	return len(s.cfg.Server.Users.Roles.Available) == 0 && (role == "admin" || role == "moderator" || role == "user")
}

func (s *Server) listUserInvites(ctx context.Context) ([]adminInviteRecord, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return nil, errors.New("invitation storage is unavailable")
	}
	items := make([]adminInviteRecord, 0)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,username,role,expires_at,use_count,max_uses,revoked_at FROM invites ORDER BY created_at DESC,id DESC LIMIT 100`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var item adminInviteRecord
			var expiry int64
			if err := rows.Scan(&item.ID, &item.Username, &item.Role, &expiry, &item.UseCount, &item.MaxUses, &item.RevokedAt); err != nil {
				return err
			}
			item.ExpiresAt = time.Unix(expiry, 0).UTC()
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (s *Server) getUserInvite(ctx context.Context, id int64) (adminInviteRecord, error) {
	var item adminInviteRecord
	var expiry int64
	if s.db == nil || !s.db.HasUsersStore() || id < 1 {
		return adminInviteRecord{}, sql.ErrNoRows
	}
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT id,username,role,expires_at,use_count,max_uses,revoked_at FROM invites WHERE id=?`), id).Scan(&item.ID, &item.Username, &item.Role, &expiry, &item.UseCount, &item.MaxUses, &item.RevokedAt)
	if err != nil {
		return adminInviteRecord{}, err
	}
	item.ExpiresAt = time.Unix(expiry, 0).UTC()
	return item, nil
}

func (s *Server) revokeUserInvite(ctx context.Context, id string) error {
	inviteID, err := strconv.ParseInt(id, 10, 64)
	if err != nil || inviteID < 1 || s.db == nil || !s.db.HasUsersStore() {
		return sql.ErrNoRows
	}
	result, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE invites SET revoked_at=? WHERE id=? AND revoked_at IS NULL AND use_count<max_uses AND expires_at>?`), time.Now().UTC().Unix(), inviteID, time.Now().UTC().Unix())
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func inviteExpiryFromDuration(value string, now time.Time) (time.Time, error) {
	switch value {
	case "1h", "6h", "24h", "48h", "168h":
		duration, _ := time.ParseDuration(value)
		return now.Add(duration), nil
	default:
		return time.Time{}, errors.New("unsupported invitation expiration")
	}
}

func inviteData(item adminInviteRecord, now time.Time) adminInviteData {
	status := "active"
	if item.RevokedAt.Valid {
		status = "revoked"
	} else if !item.ExpiresAt.After(now) {
		status = "expired"
	} else if item.UseCount >= item.MaxUses {
		status = "used"
	}
	return adminInviteData{ID: item.ID, Username: item.Username, Role: item.Role, ExpiresAt: item.ExpiresAt, MaxUses: item.MaxUses, UseCount: item.UseCount, Status: status}
}

func userInvitePath(code string) string {
	return "/server/auth/invite/user/" + url.PathEscape(code)
}

func inviteCodeHash(code string) ([32]byte, string, error) {
	if len(code) < 32 || len(code) > 128 {
		return [32]byte{}, "", errors.New("invalid invitation token")
	}
	digest := sha256.Sum256([]byte(code))
	return digest, hex.EncodeToString(digest[:]), nil
}

func validRegularUsername(value string) bool {
	if len(value) < 2 || len(value) > 39 || config.IsReservedIdentityName(value) || value != strings.ToLower(value) || strings.Contains(value, "--") || strings.HasSuffix(value, "-") {
		return false
	}
	for index, char := range value {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
			return false
		}
		if index == 0 && char == '-' {
			return false
		}
	}
	return true
}

func (s *Server) handleUserInvite(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.renderUserInviteForm(w, r, token, "The form expired. Reload the page and try again.", http.StatusForbidden)
			return
		}
		if !bool(s.cfg.Server.Users.Enabled) {
			s.writeFailure(w, r, http.StatusNotFound, "This invitation is unavailable.")
			return
		}
		status, _, email, err := s.acceptUserInvite(r.Context(), r, token, strings.TrimSpace(r.FormValue("email")), r.FormValue("password"))
		if err != nil {
			s.renderUserInviteForm(w, r, token, "The account could not be created. Check the email and password, then try again.", http.StatusBadRequest)
			return
		}
		message := "Your account is ready. You can now sign in."
		if status == "pending_verification" {
			message = "Your account was created. Check " + maskEmail(email) + " for a verification message."
		}
		s.renderUserInviteForm(w, r, "", message, http.StatusOK)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if !bool(s.cfg.Server.Users.Enabled) || !s.userInviteAvailable(r.Context(), token) {
		s.writeFailure(w, r, http.StatusNotFound, "This invitation is unavailable.")
		return
	}
	s.renderUserInviteForm(w, r, token, "", http.StatusOK)
}

func (s *Server) handleUserInviteAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if !bool(s.cfg.Server.Users.Enabled) {
			writeProfileAPIError(w, http.StatusNotFound, "This invitation is unavailable.")
			return
		}
		invite, err := s.validatedUserInvite(r.Context(), chi.URLParam(r, "token"))
		if err != nil {
			writeProfileAPIError(w, http.StatusNotFound, "This invitation is unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"valid": true, "username": invite.Username, "expires_at": invite.ExpiresAt.Format(time.RFC3339)}})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if !bool(s.cfg.Server.Users.Enabled) {
		writeProfileAPIError(w, http.StatusNotFound, "This invitation is unavailable.")
		return
	}
	var request struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !decodeProfileJSON(w, r, &request) {
		writeProfileAPIError(w, http.StatusBadRequest, "Enter a valid email address and password.")
		return
	}
	status, username, email, err := s.acceptUserInvite(r.Context(), r, chi.URLParam(r, "token"), strings.TrimSpace(request.Email), request.Password)
	if err != nil {
		writeProfileAPIError(w, http.StatusNotFound, "This invitation is invalid, expired, or no longer available.")
		return
	}
	var userID int64
	if err := usersRow(r.Context(), s.db, s.profileQuery(`SELECT id FROM users WHERE username=?`), username).Scan(&userID); err != nil {
		writeProfileAPIError(w, http.StatusInternalServerError, "The account was created but could not be loaded.")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"success": true, "data": map[string]any{"id": userID, "username": username, "email": maskEmail(email), "status": status}})
}

func (s *Server) userInviteAvailable(ctx context.Context, token string) bool {
	_, err := s.validatedUserInvite(ctx, token)
	return err == nil
}

func (s *Server) validatedUserInvite(ctx context.Context, token string) (adminInviteRecord, error) {
	_, hash, err := inviteCodeHash(token)
	if err != nil || s.db == nil || !s.db.HasUsersStore() {
		return adminInviteRecord{}, sql.ErrNoRows
	}
	var invite adminInviteRecord
	var expires int64
	err = usersRow(ctx, s.db, s.profileQuery(`SELECT id,username,expires_at,use_count,max_uses,revoked_at FROM invites WHERE code=? AND revoked_at IS NULL AND expires_at>? AND use_count<max_uses`), hash, time.Now().UTC().Unix()).Scan(&invite.ID, &invite.Username, &expires, &invite.UseCount, &invite.MaxUses, &invite.RevokedAt)
	if err != nil {
		return adminInviteRecord{}, err
	}
	invite.ExpiresAt = time.Unix(expires, 0).UTC()
	return invite, nil
}

func (s *Server) acceptUserInvite(ctx context.Context, r *http.Request, token, email, password string) (string, string, string, error) {
	if s.db == nil || !s.db.HasUsersStore() || !bool(s.cfg.Server.Users.Enabled) || !validEmail(email) || !allowedRegistrationDomain(email, s.cfg.Server.Users.Registration.AllowedDomains, s.cfg.Server.Users.Registration.BlockedDomains) || config.ValidatePassword(password, s.cfg.Server.Security.Password) != nil {
		return "", "", "", errors.New("invalid invite acceptance")
	}
	digest, codeHash, err := inviteCodeHash(token)
	if err != nil {
		return "", "", "", err
	}
	email = strings.ToLower(email)
	passwordHash, err := auth.HashPassword(password)
	if err != nil {
		return "", "", "", err
	}
	now := time.Now().UTC()
	var username, role string
	var userID int64
	var verified bool
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		query := s.profileQuery(`SELECT code,username,role,expires_at,use_count,max_uses,revoked_at FROM invites WHERE code=?`)
		if s.db.Driver() == "mysql" || s.db.Driver() == "pgx" {
			query += " FOR UPDATE"
		}
		var storedHash string
		var expires int64
		var uses, maxUses int
		var revoked sql.NullInt64
		if err := tx.QueryRowContext(ctx, query, codeHash).Scan(&storedHash, &username, &role, &expires, &uses, &maxUses, &revoked); err != nil || subtle.ConstantTimeCompare([]byte(storedHash), []byte(hex.EncodeToString(digest[:]))) != 1 || expires <= now.Unix() || revoked.Valid || uses >= maxUses || !validRegularUsername(username) {
			return errors.New("invite is invalid")
		}
		verified = !s.emailVerificationRequired() || !s.emailTransportAvailable()
		enabled := verified
		if err := reserveUserOrgName(ctx, tx, s.profileQuery, username, "user"); err != nil {
			return errors.New("invite username is unavailable")
		}
		var roleID int64
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT id FROM server_roles WHERE name=?`), role).Scan(&roleID); err != nil {
			return fmt.Errorf("configured invite role is unavailable: %w", err)
		}
		insert := s.profileQuery(`INSERT INTO users (username,email,password,password_changed_at,temporary_password,role_id,enabled,verified,created_at,updated_at) VALUES (?,?,?,?,1,?,?,?,?,?)`)
		if s.db.Driver() == "pgx" {
			if err := tx.QueryRowContext(ctx, insert+` RETURNING id`, username, email, passwordHash, now.Unix(), roleID, boolInt(enabled), boolInt(verified), now.Unix(), now.Unix()).Scan(&userID); err != nil {
				return err
			}
		} else {
			result, err := tx.ExecContext(ctx, insert, username, email, passwordHash, now.Unix(), roleID, boolInt(enabled), boolInt(verified), now.Unix(), now.Unix())
			if err != nil {
				return err
			}
			userID, err = result.LastInsertId()
			if err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE invites SET use_count=use_count+1 WHERE code=? AND revoked_at IS NULL AND expires_at>? AND use_count<max_uses`), codeHash, now.Unix())
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return errors.New("invite was already used")
		}
		return nil
	})
	if err != nil {
		return "", "", "", err
	}
	if !verified {
		if err := s.sendUserVerification(ctx, r, userID, username, email); err != nil {
			if !errors.Is(err, errVerificationDeliveryUnavailable) {
				return "", "", "", fmt.Errorf("send account verification: %w", err)
			}
			if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE users SET enabled=1,verified=1,updated_at=? WHERE id=?`), time.Now().UTC().Unix(), userID); err != nil {
				return "", "", "", err
			}
			verified = true
		}
	}
	status := "active"
	if !verified {
		status = "pending_verification"
	} else {
		s.sendUserWelcome(ctx, r, username, email)
	}
	s.auditRequest(r, "user.invite_accepted", username, map[string]any{"user_id": userID, "invite_code_hash": codeHash[:8], "verified": verified})
	return status, username, email, nil
}

func (s *Server) renderUserInviteForm(w http.ResponseWriter, r *http.Request, token, message string, status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	tmpl, err := templates()
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The invitation page could not be rendered.")
		return
	}
	username := ""
	if token != "" && s.db != nil && s.db.HasUsersStore() {
		_, hash, hashErr := inviteCodeHash(token)
		if hashErr == nil {
			_ = usersRow(r.Context(), s.db, s.profileQuery(`SELECT username FROM invites WHERE code=? AND revoked_at IS NULL AND expires_at>? AND use_count<max_uses`), hash, time.Now().UTC().Unix()).Scan(&username)
		}
	}
	brandTitle := strings.TrimSpace(s.cfg.Server.Branding.Title)
	if brandTitle == "" {
		brandTitle = "postelyra"
	}
	data := pageData{Lang: i18n.LangFromRequest(r), Direction: i18n.Direction(i18n.LangFromRequest(r)), Title: "Accept invitation", Description: "Set up your regular-user account.", Lead: "Choose an email address and password for your invited account.", Message: message, StatusCode: status, Action: r.URL.Path, Token: token, Username: username, CSRF: s.csrfToken(w, r), Theme: themeFromRequest(r, s.cfg.Web.UI.Theme), Accent: s.cfg.Web.UI.Accent, RuntimeCSSURL: s.runtimeCSSURL(), BuildStamp: assetStamp(), BrandTitle: brandTitle}
	s.applySharedShellToPageData(w, r, &data)
	var out strings.Builder
	if err := tmpl.ExecuteTemplate(&out, "user-invite", data); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The invitation page could not be rendered.")
		return
	}
	body := []byte(out.String())
	setHTMLResponseHeaders(w, r, body, status)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	writeResponse(w, body)
}
