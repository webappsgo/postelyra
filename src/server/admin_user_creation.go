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

const userActivationTTL = 24 * time.Hour

var errAdminUserConflict = errors.New("user account already exists")

type adminUserCreateRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Role     string `json:"role"`
}

type adminUserCreateResponse struct {
	ID                  int64   `json:"id"`
	Username            string  `json:"username"`
	Email               string  `json:"email"`
	Status              string  `json:"status"`
	ActivationURL       *string `json:"activation_url"`
	Delivery            string  `json:"delivery"`
	Role                string  `json:"role,omitempty"`
	ActivationExpiresAt int64   `json:"-"`
}

type adminUserListItem struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
	Status   string `json:"status"`
	Role     string `json:"role"`
}

func registerAdminUserCreationRoutes(registry *api.Registry, s *Server) {
	if !bool(s.cfg.Server.Users.Enabled) {
		return
	}
	s.router.Get("/server/auth/activate/{token}", s.handleUserActivation)
	s.router.Post("/server/auth/activate/{token}", s.handleUserActivation)
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/users", OperationID: "listUsers", Summary: "List regular-user accounts", Auth: "operator", Listed: false, Response: map[string]any{"items": []adminUserListItem{}}, MountedWhen: "PART 34 Multi-User enabled", Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminUsersAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/users", OperationID: "createUser", Summary: "Create a regular-user account and issue a password activation link", Auth: "operator", Listed: false, Request: adminUserCreateRequest{}, Response: adminUserCreateResponse{}, SuccessStatus: http.StatusCreated, MountedWhen: "PART 34 Multi-User enabled", Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminUsersAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/auth/activate/{token}", OperationID: "validateUserActivation", Summary: "Validate a direct-user activation token", Auth: "none", Listed: true, Response: map[string]any{"valid": true}, MountedWhen: "PART 34 Multi-User enabled", Handler: s.handleUserActivationAPI},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/auth/activate/{token}", OperationID: "activateUserAccount", Summary: "Set a password and activate a regular-user account", Auth: "none", Listed: true, Request: map[string]any{"password": "new password"}, Response: map[string]any{"activated": true}, SuccessStatus: http.StatusOK, MountedWhen: "PART 34 Multi-User enabled", Handler: s.handleUserActivationAPI},
	} {
		addAPIRoute(registry, route)
	}
}

func (s *Server) handleAdminUsersAPI(w http.ResponseWriter, r *http.Request) {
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
		users, err := s.listDirectAdminUsers(r.Context())
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "User storage is unavailable.", "")
			return
		}
		page, limit, valid := directAdminUserPagination(r)
		if !valid {
			writeBearerError(w, http.StatusBadRequest, "INVALID_PAGINATION", "Use a page of at least 1 and a limit from 1 to 250.", "")
			return
		}
		total := len(users)
		pages := 0
		if total > 0 {
			pages = (total + limit - 1) / limit
		}
		start := total
		if page <= pages {
			start = (page - 1) * limit
		}
		end := min(start+limit, total)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"items": users[start:end]}, "pagination": map[string]int{"page": page, "limit": limit, "total": total, "pages": pages}})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
		return
	}
	var input adminUserCreateRequest
	if !decodeProfileJSON(w, r, &input) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The user request is invalid.", "")
		return
	}
	result, err := s.createDirectAdminUser(r.Context(), principal, input)
	if err != nil {
		s.writeAdminUserCreateError(w, r, err)
		return
	}
	s.auditRequest(r, "user.activation_issued", principal.Username, map[string]any{"user_id": result.ID, "username": result.Username, "delivery": result.Delivery})
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": result})
}

func directAdminUserPagination(r *http.Request) (page, limit int, valid bool) {
	page, limit = 1, 250
	query := r.URL.Query()
	if query.Has("offset") {
		return 0, 0, false
	}
	if raw := query.Get("page"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			return 0, 0, false
		}
		page = parsed
	}
	if raw := query.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 250 {
			return 0, 0, false
		}
		limit = parsed
	}
	return page, limit, true
}

func (s *Server) handleAdminUsersPage(w http.ResponseWriter, r *http.Request) {
	if !bool(s.cfg.Server.Users.Enabled) {
		s.writeFailure(w, r, http.StatusNotFound, "Regular-user accounts are not enabled.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusUnauthorized, "Administrator authentication is required.")
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		result, err := s.createDirectAdminUser(r.Context(), principal, adminUserCreateRequest{Username: strings.TrimSpace(r.FormValue("username")), Email: strings.TrimSpace(r.FormValue("email")), Role: strings.TrimSpace(r.FormValue("role"))})
		if err != nil {
			s.writeAdminUserCreateError(w, r, err)
			return
		}
		s.auditRequest(r, "user.activation_issued", principal.Username, map[string]any{"user_id": result.ID, "username": result.Username, "delivery": result.Delivery})
		if result.ActivationURL != nil {
			if !s.storeDeliveryView(w, r, "admin", principal.ID, r.URL.Path, *result.ActivationURL+"|"+time.Unix(result.ActivationExpiresAt, 0).UTC().Format(time.RFC3339)) {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "The activation link could not be delivered. Disable the pending account and create another activation link.")
				return
			}
			http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, r.URL.Path+"?created=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	page := s.adminUsersPageData(r, queryMessage(r, "created", "The account was created."))
	if value, ok := s.consumeDeliveryView(w, r, "admin", principal.ID, r.URL.Path); ok {
		if split := strings.LastIndexByte(value, '|'); split > 0 {
			if expiresAt, err := time.Parse(time.RFC3339, value[split+1:]); err == nil {
				page.OneTimeURL = value[:split]
				page.OneTimeExpires = s.formatPageTime(r, expiresAt, false)
				page.Message = "The account was created in pending activation status."
				page.Headers = nil
				page.Rows = nil
			}
		}
		w.Header().Set("Cache-Control", "no-store")
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) adminUsersPageData(r *http.Request, message string) adminPageData {
	users, err := s.listDirectAdminUsers(r.Context())
	if err != nil {
		return adminPageData{Title: "Users", Lead: "Manage regular-user accounts.", Message: "User data is temporarily unavailable.", StatusCode: http.StatusServiceUnavailable}
	}
	rows := make([][]string, 0, len(users))
	for _, user := range users {
		rows = append(rows, []string{user.Username, user.Email, user.Status, user.Role})
	}
	return adminPageData{
		Title: "Users", Lead: "Create regular-user accounts and send a one-time password activation link.",
		SectionTitle: "Create user", Message: message, Headers: []string{"Username", "Email", "Status", "Role"}, Rows: rows, ListEmpty: "No regular users have been created.",
		Form: &adminForm{Action: r.URL.Path, Submit: "Create user", Fields: []adminFormField{
			{Name: "username", Label: "Username", Required: true}, {Name: "email", Label: "Account email", Type: "email", Required: true},
			{Name: "role", Label: "Role", Value: "user", Options: []formOption{{Value: "user", Label: "User", Selected: true}, {Value: "moderator", Label: "Moderator"}, {Value: "admin", Label: "Admin"}}},
		}},
	}
}

func (s *Server) listDirectAdminUsers(ctx context.Context) ([]adminUserListItem, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return nil, errors.New("user storage is unavailable")
	}
	users := make([]adminUserListItem, 0)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT users.id,users.username,COALESCE(users.email,''),users.account_status,users.enabled,users.verified,server_roles.name FROM users JOIN server_roles ON server_roles.id=users.role_id ORDER BY users.created_at DESC,users.id DESC`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var user adminUserListItem
			var status string
			var enabled, verified int
			if err := rows.Scan(&user.ID, &user.Username, &user.Email, &status, &enabled, &verified, &user.Role); err != nil {
				return err
			}
			user.Email = maskEmail(user.Email)
			switch {
			case status == "deleted":
				user.Status = "deleted"
			case enabled == 0:
				user.Status = "disabled"
			case status == "pending_activation":
				user.Status = "pending_verification"
			case verified == 0 && s.emailVerificationRequired() && s.emailTransportAvailable():
				user.Status = "pending_verification"
			default:
				user.Status = "active"
			}
			users = append(users, user)
		}
		return rows.Err()
	})
	return users, err
}

func (s *Server) createDirectAdminUser(ctx context.Context, principal Principal, input adminUserCreateRequest) (adminUserCreateResponse, error) {
	if s.db == nil || !s.db.HasUsersStore() || principal.Kind != "admin" || principal.ID < 1 || !bool(s.cfg.Server.Users.Enabled) {
		return adminUserCreateResponse{}, errors.New("user account creation is unavailable")
	}
	input.Username = strings.TrimSpace(input.Username)
	input.Email = strings.TrimSpace(input.Email)
	if !validRegularUsername(input.Username) || !validEmail(input.Email) {
		return adminUserCreateResponse{}, errors.New("invalid user account details")
	}
	if input.Role == "" {
		input.Role = "user"
	}
	if input.Role != "admin" && input.Role != "moderator" && input.Role != "user" {
		return adminUserCreateResponse{}, errors.New("invalid regular-user role")
	}
	origin := s.generatedLinkBaseURL()
	if origin == "" {
		return adminUserCreateResponse{}, errPublicOriginRequired
	}
	roleID, err := s.configuredUserRoleID(ctx, input.Role)
	if err != nil {
		return adminUserCreateResponse{}, fmt.Errorf("load requested role: %w", err)
	}
	token, err := newOneTimeToken()
	if err != nil {
		return adminUserCreateResponse{}, fmt.Errorf("generate activation token: %w", err)
	}
	digest := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(digest[:])
	now := time.Now().UTC()
	var userID int64
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if err := reserveUserOrgName(ctx, tx, s.profileQuery, input.Username, "user"); err != nil {
			if isConflict(err) {
				return errAdminUserConflict
			}
			return err
		}
		var emailCount int
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT (SELECT COUNT(*) FROM users WHERE lower(email)=lower(?)) + (SELECT COUNT(*) FROM admins WHERE lower(email)=lower(?)) + (SELECT COUNT(*) FROM email_verifications WHERE lower(email)=lower(?) AND verified_at IS NULL AND expires_at>?)`), input.Email, input.Email, input.Email, now.Unix()).Scan(&emailCount); err != nil {
			return err
		}
		if emailCount > 0 {
			return errAdminUserConflict
		}
		insert := s.profileQuery(`INSERT INTO users(username,email,password,password_changed_at,role_id,enabled,verified,account_status,created_at,updated_at) VALUES(?,?,?,NULL,?,1,0,'pending_activation',?,?)`)
		if s.db.Driver() == "pgx" {
			if err := tx.QueryRowContext(ctx, insert+` RETURNING id`, input.Username, input.Email, nil, roleID, now.Unix(), now.Unix()).Scan(&userID); err != nil {
				if isConflict(err) {
					return errAdminUserConflict
				}
				return err
			}
		} else {
			result, err := tx.ExecContext(ctx, insert, input.Username, input.Email, nil, roleID, now.Unix(), now.Unix())
			if err != nil {
				if isConflict(err) {
					return errAdminUserConflict
				}
				return err
			}
			userID, err = result.LastInsertId()
			if err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, s.profileQuery(`INSERT INTO user_activations(token_hash,user_id,created_at,expires_at) VALUES(?,?,?,?)`), tokenHash, userID, now.Unix(), now.Add(userActivationTTL).Unix())
		return err
	})
	if err != nil {
		return adminUserCreateResponse{}, err
	}
	activationURL := origin + "/server/auth/activate/" + url.PathEscape(token)
	result := adminUserCreateResponse{ID: userID, Username: input.Username, Email: maskEmail(input.Email), Status: "pending_activation", ActivationURL: &activationURL, Delivery: "unavailable", ActivationExpiresAt: now.Add(userActivationTTL).Unix()}
	if s.emailTransportAvailable() {
		values := map[string]string{"recipient_username": input.Username, "activation_url": activationURL, "expires": "24 hours"}
		if err := s.sendTemplatedEmail(ctx, s.cfg.Server.Notifications.Email, "user_activation", input.Email, values, s.cfg.Server.FQDN); err == nil {
			result.ActivationURL = nil
			result.Delivery = "sent"
		}
	}
	return result, nil
}

func (s *Server) writeAdminUserCreateError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errPublicOriginRequired) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "PUBLIC_ORIGIN_REQUIRED", "message": "Configure server.public_origin or DOMAIN before creating a user account."})
		} else {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Configure server.public_origin or DOMAIN before creating a user account.")
		}
		return
	}
	if errors.Is(err, errAdminUserConflict) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "CONFLICT", "message": "The username or email address is already in use."})
		} else {
			s.writeFailure(w, r, http.StatusConflict, "The username or email address is already in use.")
		}
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The username, email address, or role is invalid.", "")
		return
	}
	s.writeFailure(w, r, http.StatusBadRequest, "The username, email address, or role is invalid.")
}

func (s *Server) validUserActivation(ctx context.Context, token string) (int64, error) {
	if len(token) < 32 || len(token) > 128 || s.db == nil || !s.db.HasUsersStore() {
		return 0, sql.ErrNoRows
	}
	digest := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(digest[:])
	var userID int64
	var storedHash string
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT user_activations.token_hash,user_activations.user_id FROM user_activations JOIN users ON users.id=user_activations.user_id WHERE user_activations.token_hash=? AND user_activations.used_at IS NULL AND user_activations.expires_at>? AND users.account_status='pending_activation'`), tokenHash, time.Now().UTC().Unix()).Scan(&storedHash, &userID)
	if err != nil || subtle.ConstantTimeCompare([]byte(storedHash), []byte(tokenHash)) != 1 {
		return 0, sql.ErrNoRows
	}
	return userID, nil
}

func (s *Server) activateDirectUser(ctx context.Context, token, password string) (int64, string, string, error) {
	if config.ValidatePassword(password, s.cfg.Server.Security.Password) != nil {
		return 0, "", "", errors.New("password does not meet the account policy")
	}
	digest := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(digest[:])
	passwordHash, err := auth.HashPassword(password)
	if err != nil {
		return 0, "", "", err
	}
	now := time.Now().UTC().Unix()
	var userID int64
	var username, email string
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		query := s.profileQuery(`SELECT user_activations.token_hash,user_activations.user_id,users.username,COALESCE(users.email,'') FROM user_activations JOIN users ON users.id=user_activations.user_id WHERE user_activations.token_hash=? AND user_activations.used_at IS NULL AND user_activations.expires_at>? AND users.account_status='pending_activation'`)
		if s.db.Driver() == "mysql" || s.db.Driver() == "pgx" {
			query += " FOR UPDATE"
		}
		var storedHash string
		if err := tx.QueryRowContext(ctx, query, tokenHash, now).Scan(&storedHash, &userID, &username, &email); err != nil || subtle.ConstantTimeCompare([]byte(storedHash), []byte(tokenHash)) != 1 {
			return errors.New("activation token unavailable")
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE users SET password=?,password_changed_at=?,account_status='active',enabled=1,verified=1,updated_at=? WHERE id=? AND account_status='pending_activation'`), passwordHash, now, now, userID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE user_activations SET used_at=? WHERE token_hash=? AND used_at IS NULL AND expires_at>?`), now, tokenHash, now)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return errors.New("activation token unavailable")
		}
		return nil
	})
	return userID, username, email, err
}

func (s *Server) handleUserActivation(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padAuthResponse(started)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	token := chi.URLParam(r, "token")
	if !bool(s.cfg.Server.Users.Enabled) {
		s.writeFailure(w, r, http.StatusNotFound, "This activation link is unavailable.")
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.renderUserActivation(w, r, token, "The form expired. Reload the page and try again.", http.StatusForbidden)
			return
		}
		userID, username, email, err := s.activateDirectUser(r.Context(), token, r.FormValue("password"))
		if err != nil {
			s.renderUserActivation(w, r, "", "The activation link is invalid, expired, or no longer available.", http.StatusNotFound)
			return
		}
		s.sendUserWelcome(r.Context(), r, username, email)
		s.auditRequest(r, "user.activated", username, map[string]any{"user_id": userID})
		s.renderUserActivation(w, r, "", "Your account is active. You can now sign in.", http.StatusOK)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	userID, err := s.validUserActivation(r.Context(), token)
	if err != nil {
		s.renderUserActivation(w, r, "", "This activation link is invalid or expired.", http.StatusNotFound)
		return
	}
	var username string
	if err := usersRow(r.Context(), s.db, s.profileQuery(`SELECT username FROM users WHERE id=?`), userID).Scan(&username); err != nil {
		s.renderUserActivation(w, r, "", "This activation link is invalid or expired.", http.StatusNotFound)
		return
	}
	s.renderUserActivation(w, r, token, "", http.StatusOK)
}

func (s *Server) handleUserActivationAPI(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padAuthResponse(started)
	if !bool(s.cfg.Server.Users.Enabled) {
		writeProfileAPIError(w, http.StatusNotFound, "This activation link is unavailable.")
		return
	}
	token := chi.URLParam(r, "token")
	if r.Method == http.MethodGet {
		if _, err := s.validUserActivation(r.Context(), token); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "INVALID_ACTIVATION", "message": "This activation link is invalid or expired."})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"valid": true}})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	var input struct {
		Password string `json:"password"`
	}
	if !decodeProfileJSON(w, r, &input) {
		writeProfileAPIError(w, http.StatusBadRequest, "Enter a valid password.")
		return
	}
	userID, username, email, err := s.activateDirectUser(r.Context(), token, input.Password)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "INVALID_ACTIVATION", "message": "This activation link is invalid or expired."})
		return
	}
	s.sendUserWelcome(r.Context(), r, username, email)
	s.auditRequest(r, "user.activated", username, map[string]any{"user_id": userID})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"activated": true}})
}

func (s *Server) renderUserActivation(w http.ResponseWriter, r *http.Request, token, message string, status int) {
	if clientType(r) != "html" {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		data := pageData{
			Title:       "Activate account",
			Description: "Set a password to activate your account.",
			Lead:        "Choose a password for your account.",
		}
		if message != "" {
			data.Paragraphs = append(data.Paragraphs, message)
		}
		s.renderPageStatus(w, r, "user-activation", data, status)
		return
	}
	tmpl, err := templates()
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The activation page could not be rendered.")
		return
	}
	brandTitle := strings.TrimSpace(s.cfg.Server.Branding.Title)
	if brandTitle == "" {
		brandTitle = "postelyra"
	}
	lang := i18n.LangFromRequest(r)
	data := pageData{Lang: lang, Direction: i18n.Direction(lang), Title: "Activate account", Description: "Set a password to activate your account.", Lead: "Choose a password for your account.", Message: message, StatusCode: status, Action: r.URL.Path, Token: token, CSRF: s.csrfToken(w, r), Theme: themeFromRequest(r, s.cfg.Web.UI.Theme), Accent: s.cfg.Web.UI.Accent, RuntimeCSSURL: s.runtimeCSSURL(), BuildStamp: assetStamp(), BrandTitle: brandTitle}
	s.applySharedShellToPageData(w, r, &data)
	var out strings.Builder
	if err := tmpl.ExecuteTemplate(&out, "user-activation", data); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The activation page could not be rendered.")
		return
	}
	body := []byte(out.String())
	setHTMLResponseHeaders(w, r, body, status)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	writeResponse(w, body)
}
