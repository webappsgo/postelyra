package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/logger"
)

type adminModerationUser struct {
	ID        int64     `json:"id"`
	Username  string    `json:"username"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	PurgeAt   time.Time `json:"purge_after,omitempty"`
}

type adminModerationUserRow struct {
	ID         string
	Username   string
	Role       string
	Status     string
	DetailPath string
}

type adminModerationActivityRow struct {
	Event  string
	Result string
	When   string
}

type adminModerationAPIUsageRow struct {
	Day      string
	Requests int64
}

type adminModerationActivity struct {
	Event     string    `json:"event"`
	Result    string    `json:"result"`
	CreatedAt time.Time `json:"created_at"`
}

type adminModerationAPIUsage struct {
	Day          string `json:"day"`
	RequestCount int64  `json:"request_count"`
}

func registerAdminModerationRoutes(registry *api.Registry, s *Server) {
	base := "/server/" + s.cfg.Server.AdminPath + "/moderation/users"
	s.router.Method(http.MethodGet, base, s.requireAdmin(http.HandlerFunc(s.handleAdminModerationUsersPage)))
	s.router.Method(http.MethodGet, base+"/{id}", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationUserPage)))
	s.router.Method(http.MethodPost, base+"/{id}/disable", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationUserPage)))
	s.router.Method(http.MethodPost, base+"/{id}/enable", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationUserPage)))
	s.router.Method(http.MethodPost, base+"/{id}/delete", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationUserPage)))
	s.router.Method(http.MethodPost, base+"/{id}/role", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationUserRolePage)))
	s.router.Method(http.MethodPost, base+"/{id}/sessions/revoke", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationUserPage)))
	s.router.Method(http.MethodPost, base+"/{id}/password-reset", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationUserPage)))
	s.router.Method(http.MethodPost, base+"/{id}/2fa/disable", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationUserPage)))
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/moderation/users", OperationID: "listModeratedUsers", Summary: "List regular-user accounts for moderation", Auth: "operator", Listed: false, Response: map[string]any{"items": []adminModerationUser{}}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationUsersAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}", OperationID: "getModeratedUser", Summary: "Get a regular-user moderation record", Auth: "operator", Listed: false, Response: map[string]any{"user": adminModerationUser{}, "activity": []adminModerationActivity{}, "api_requests": []adminModerationAPIUsage{}}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationUserAPI)},
		{Method: http.MethodDelete, Path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}", OperationID: "scheduleModeratedUserDeletion", Summary: "Disable a user and schedule account purge", Auth: "operator", Listed: false, Request: map[string]any{"confirm": true, "username": "exact username", "reason": "10 to 500 characters"}, Response: map[string]any{"id": "user ID", "status": "deleted", "purge_after": "RFC3339 UTC"}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationUserAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}/disable", OperationID: "disableModeratedUser", Summary: "Disable a regular-user account and revoke sessions", Auth: "operator", Listed: false, Response: map[string]any{"id": "user ID", "status": "disabled"}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationActionAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}/enable", OperationID: "enableModeratedUser", Summary: "Enable a regular-user account", Auth: "operator", Listed: false, Response: map[string]any{"id": "user ID", "status": "active or pending_verification"}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationActionAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}/sessions/revoke", OperationID: "revokeModeratedUserSessions", Summary: "Revoke all sessions for a regular-user account", Auth: "operator", Listed: false, Response: map[string]any{"revoked": 0}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationActionAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}/password-reset", OperationID: "sendModeratedUserPasswordReset", Summary: "Send a one-time password reset link to a verified user email", Auth: "operator", Listed: false, Request: map[string]any{"reason": "10 to 500 characters"}, Response: map[string]any{"sent": true}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationPasswordResetAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}/2fa/disable", OperationID: "disableModeratedUserTwoFactor", Summary: "Remove a user's TOTP and recovery keys after manual identity verification", Auth: "operator", Listed: false, Request: map[string]any{"confirm": true, "username": "exact username", "reason": "10 to 500 characters; include identity verification channel and reference"}, Response: map[string]any{"totp_enabled": false, "passkey_count": 0, "mfa_enabled": false}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationActionAPI)},
		{Method: http.MethodPut, Path: "/api/{api_version}/server/{admin_path}/moderation/users/{id}/role", OperationID: "changeModeratedUserRole", Summary: "Assign an existing regular-user role", Auth: "operator", Listed: false, Request: map[string]any{"role": "existing role name"}, Response: map[string]any{"id": "user ID", "role": "role name"}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationUserRoleAPI)},
	} {
		addAPIRoute(registry, route)
	}
	orgBase := "/server/" + s.cfg.Server.AdminPath + "/moderation/orgs"
	s.router.Method(http.MethodGet, orgBase, s.requireAdmin(http.HandlerFunc(s.handleAdminModerationOrganizationsPage)))
	s.router.Method(http.MethodGet, orgBase+"/new", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationOrganizationCreatePage)))
	s.router.Method(http.MethodPost, orgBase, s.requireAdmin(http.HandlerFunc(s.handleAdminModerationOrganizationCreatePage)))
	s.router.Method(http.MethodGet, orgBase+"/invites", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationOrganizationInvitesPage)))
	s.router.Method(http.MethodPost, orgBase+"/invites", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationOrganizationInvitesPage)))
	s.router.Method(http.MethodPost, orgBase+"/invites/{invite_id}/revoke", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationOrganizationInviteRevokePage)))
	s.router.Method(http.MethodGet, orgBase+"/{slug}", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationOrganizationPage)))
	s.router.Method(http.MethodPost, orgBase+"/{slug}/disable", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationOrganizationActionPage)))
	s.router.Method(http.MethodPost, orgBase+"/{slug}/enable", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationOrganizationActionPage)))
	s.router.Method(http.MethodPost, orgBase+"/{slug}/delete", s.requireAdmin(http.HandlerFunc(s.handleAdminModerationOrganizationActionPage)))
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/moderation/orgs", OperationID: "listModeratedOrganizations", Summary: "List organizations for moderation", Auth: "operator", Listed: false, Response: organizationModerationListResponse{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationOrganizationsAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/moderation/orgs", OperationID: "createModeratedOrganization", Summary: "Create an organization and assign its initial owner", Auth: "operator", Listed: false, Request: map[string]any{"slug": "organization slug", "name": "organization name", "owner": "active regular-user username"}, SuccessStatus: http.StatusCreated, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationOrganizationCreateAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/moderation/orgs/invites", OperationID: "listOrganizationCreationInvites", Summary: "List organization creation codes without their secrets", Auth: "operator", Listed: false, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationOrganizationInvitesAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/moderation/orgs/invites", OperationID: "issueOrganizationCreationInvite", Summary: "Issue a one-time organization creation code", Auth: "operator", Listed: false, Request: map[string]any{"label": "optional label", "expires_in_days": "1 to 30; defaults to 7"}, SuccessStatus: http.StatusCreated, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationOrganizationInvitesAPI)},
		{Method: http.MethodDelete, Path: "/api/{api_version}/server/{admin_path}/moderation/orgs/invites/{invite_id}", OperationID: "revokeOrganizationCreationInvite", Summary: "Revoke an unused organization creation code", Auth: "operator", Listed: false, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationOrganizationInviteAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/moderation/orgs/{slug}", OperationID: "getModeratedOrganization", Summary: "Get an organization moderation record", Auth: "operator", Listed: false, Response: organizationModerationDetail{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationOrganizationAPI)},
		{Method: http.MethodDelete, Path: "/api/{api_version}/server/{admin_path}/moderation/orgs/{slug}", OperationID: "scheduleModeratedOrganizationDeletion", Summary: "Disable an organization and schedule permanent purge", Auth: "operator", Listed: false, Request: map[string]any{"confirm": true, "reason": "10 to 500 characters"}, Response: map[string]any{"slug": "organization slug", "status": "deleted", "purge_after": "RFC3339 UTC"}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationOrganizationAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/moderation/orgs/{slug}/disable", OperationID: "disableModeratedOrganization", Summary: "Disable organization access", Auth: "operator", Listed: false, Response: map[string]any{"slug": "organization slug", "status": "disabled"}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationOrganizationActionAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/moderation/orgs/{slug}/enable", OperationID: "enableModeratedOrganization", Summary: "Enable organization access", Auth: "operator", Listed: false, Response: map[string]any{"slug": "organization slug", "status": "active"}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminModerationOrganizationActionAPI)},
	} {
		addAPIRoute(registry, route)
	}
}

func (s *Server) handleAdminModerationUsersPage(w http.ResponseWriter, r *http.Request) {
	if !bool(s.cfg.Server.Users.Enabled) {
		s.writeFailure(w, r, http.StatusNotFound, "Regular-user accounts are not enabled.")
		return
	}
	items, err := s.listModerationUsers(r.Context())
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "User moderation data is unavailable.")
		return
	}
	rows := make([]adminModerationUserRow, 0, len(items))
	for _, item := range items {
		rows = append(rows, adminModerationUserRow{ID: strconv.FormatInt(item.ID, 10), Username: item.Username, Role: item.Role, Status: item.Status, DetailPath: r.URL.Path + "/" + strconv.FormatInt(item.ID, 10)})
	}
	s.renderAdminPage(w, r, adminPageData{Title: "User moderation", Lead: "Review regular-user account status and security activity.", SectionTitle: "Regular users", ListEmpty: "No regular-user accounts exist.", ModerationUsers: rows})
}

func (s *Server) handleAdminModerationUserPage(w http.ResponseWriter, r *http.Request) {
	if !bool(s.cfg.Server.Users.Enabled) {
		s.writeFailure(w, r, http.StatusNotFound, "Regular-user accounts are not enabled.")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		s.writeFailure(w, r, http.StatusNotFound, "The user is unavailable.")
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
			return
		}
		principal, ok := s.auth.Authenticate(r)
		if !ok || principal.Kind != "admin" {
			s.writeFailure(w, r, http.StatusUnauthorized, "Administrator authentication is required.")
			return
		}
		action := path.Base(r.URL.Path)
		if strings.HasSuffix(r.URL.Path, "/2fa/disable") {
			action = "2fa_disable"
		}
		if action == "revoke" {
			action = "revoke_sessions"
		}
		switch action {
		case "disable":
			_, err = s.setModeratedUserEnabled(r.Context(), id, false)
		case "enable":
			_, err = s.setModeratedUserEnabled(r.Context(), id, true)
		case "revoke_sessions":
			var count int64
			count, err = s.revokeModeratedUserSessions(r.Context(), id)
			_ = count
		case "delete":
			err = s.scheduleModeratedUserDeletion(r.Context(), id, formBool(r, "confirm"), r.FormValue("username"), r.FormValue("reason"))
		case "password-reset":
			err = s.validateModerationReason(r.FormValue("reason"))
			if err == nil {
				err = s.sendModeratedUserPasswordReset(r.Context(), r, id)
			}
		case "2fa_disable":
			if !formBool(r, "confirm") || s.moderatedUserUsername(r.Context(), id) != r.FormValue("username") || s.validateModerationReason(r.FormValue("reason")) != nil {
				err = errors.New("identity confirmation or moderation reason is invalid")
				break
			}
			if _, authErr := s.reauthenticateModerationAdmin(r, principal); authErr != nil {
				err = authErr
				break
			}
			var passkeys int
			passkeys, err = s.disableModeratedUserMFA(r.Context(), id)
			if err == nil {
				message := fmt.Sprintf("An administrator removed TOTP and recovery keys after identity verification. %d passkeys remain active.", passkeys)
				if notifyErr := s.createUserNotification(r.Context(), id, "2fa_disabled", "security", "Two-factor authentication disabled by an administrator", message, "/users/security/2fa", r); notifyErr != nil {
					logger.Warn("moderated user two-factor notification could not be delivered")
				}
			}
		default:
			err = errors.New("unsupported moderation operation")
		}
		if err != nil {
			status := http.StatusBadRequest
			message := "The moderation action could not be completed."
			if errors.Is(err, errModeratedUserEmailNotVerified) {
				status, message = http.StatusConflict, "The user does not have a verified email address."
			} else if errors.Is(err, errModeratedUserMailUnavailable) {
				status, message = http.StatusServiceUnavailable, "Password reset email delivery is unavailable."
			} else if errors.Is(err, sql.ErrNoRows) {
				status, message = http.StatusNotFound, "The user is unavailable."
			} else if action == "password-reset" {
				status, message = http.StatusUnprocessableEntity, "The reason must contain 10 to 500 characters."
			} else if action == "2fa_disable" {
				status, message = http.StatusUnprocessableEntity, "Confirm the exact username and provide a 10 to 500 character identity-verification reason."
				if errors.Is(err, auth.ErrUserMFANotEnabled) {
					status, message = http.StatusConflict, "Two-factor authentication is not enabled for this user."
				} else if errors.Is(err, errModerationReauthenticationFailed) {
					status, message = http.StatusUnauthorized, "Fresh administrator authentication is required."
				}
			}
			s.writeFailure(w, r, status, message)
			return
		}
		event := map[string]string{"disable": "user.disabled", "enable": "user.enabled", "delete": "user.deleted", "revoke_sessions": "user.sessions_revoked", "password-reset": "user.password_reset_sent", "2fa_disable": "user.mfa_disabled"}[action]
		s.auditRequest(r, event, principal.Username, map[string]any{"user_id": id, "reason": strings.TrimSpace(r.FormValue("reason"))})
		detailPath := "/server/" + s.cfg.Server.AdminPath + "/moderation/users/" + strconv.FormatInt(id, 10)
		http.Redirect(w, r, detailPath, http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	principal, authenticated := s.auth.Authenticate(r)
	if !authenticated || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusUnauthorized, "Administrator authentication is required.")
		return
	}
	user, activity, usage, err := s.getModerationUser(r.Context(), id)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "The user is unavailable.")
		return
	}
	activityRows := make([]adminModerationActivityRow, 0, len(activity))
	for _, event := range activity {
		activityRows = append(activityRows, adminModerationActivityRow{Event: event.Event, Result: event.Result, When: s.formatPageTime(r, event.CreatedAt, false)})
	}
	usageRows := make([]adminModerationAPIUsageRow, 0, len(usage))
	for _, day := range usage {
		usageRows = append(usageRows, adminModerationAPIUsageRow{Day: day.Day, Requests: day.RequestCount})
	}
	userID := strconv.FormatInt(user.ID, 10)
	root := r.URL.Path
	roleOptions := make([]formOption, 0)
	if roles, roleErr := s.listUserRoles(r.Context()); roleErr == nil {
		for _, role := range roles {
			roleOptions = append(roleOptions, formOption{Value: strconv.FormatInt(role.ID, 10), Label: role.Name, Selected: role.Name == user.Role})
		}
	}
	roleLang := i18n.LangFromRequest(r)
	passkeyChallengePath := "/server/" + s.cfg.Server.AdminPath + "/" + url.PathEscape(principal.Username) + "/profile/security/reauthenticate/passkey/challenge"
	data := adminPageData{Title: "Moderate user: " + user.Username, Lead: "Account details and recent security activity.", SectionTitle: "User details", Fields: []pageField{{Label: "Username", Value: user.Username}, {Label: "Email", Value: user.Email}, {Label: i18n.Translate(roleLang, "server_admin.roles.role_label"), Value: user.Role}, {Label: "Status", Value: user.Status}, {Label: "Created", Value: s.formatPageTime(r, user.CreatedAt, false)}}, ModerationUser: &user, ModerationActivity: activityRows, ModerationAPIUsage: usageRows, Form: &adminForm{Action: root + "/" + map[bool]string{true: "enable", false: "disable"}[user.Status == "disabled"], Submit: map[bool]string{true: "Enable user", false: "Disable user"}[user.Status == "disabled"]}, SecondaryForm: &adminForm{Action: root + "/delete", Submit: "Schedule deletion", Fields: []adminFormField{{Name: "username", Label: "Exact username confirmation", Required: true}, {Name: "confirm", Label: "Confirm deletion", Type: "checkbox", Value: "true", Required: true}, {Name: "reason", Label: "Reason (10 to 500 characters)", Type: "textarea", Required: true, Min: "10", Max: "500"}}}, TertiaryForm: &adminForm{Action: root + "/role", Submit: i18n.Translate(roleLang, "server_admin.roles.assign"), Fields: []adminFormField{{Name: "role", Label: i18n.Translate(roleLang, "server_admin.roles.role_label"), Options: roleOptions, Required: true}}}, QuaternaryForm: &adminForm{Action: root + "/sessions/revoke", Submit: "Revoke all user sessions"}, AdditionalForms: []adminForm{{Action: root + "/password-reset", Submit: "Send password reset link", Fields: []adminFormField{{Name: "reason", Label: "Reason (10 to 500 characters)", Type: "textarea", Required: true, Min: "10", Max: "500"}}}, {Heading: "Disable user two-factor authentication", Action: root + "/2fa/disable", Submit: "Disable TOTP and recovery keys", PasskeyChallengeURL: passkeyChallengePath, Fields: append([]adminFormField{{Name: "username", Label: "Type the exact username", Required: true}, {Name: "confirm", Label: "Confirm identity verification", Type: "checkbox", Value: "true", Required: true}, {Name: "reason", Label: "Verification channel and ticket/reference (10 to 500 characters)", Type: "textarea", Required: true, Min: "10", Max: "500", Help: "Record how identity was verified and the support ticket or reference number. Do not include evidence."}}, profileTokenReauthenticationFields()...)}}, Path: r.URL.Path, Message: "User ID " + userID}
	s.renderAdminPage(w, r, data)
}

var (
	errModeratedUserEmailNotVerified    = errors.New("moderated user's email is not verified")
	errModeratedUserMailUnavailable     = errors.New("moderated user's email delivery is unavailable")
	errModerationReauthenticationFailed = errors.New("fresh moderation authentication failed")
)

func (s *Server) moderatedUserUsername(ctx context.Context, id int64) string {
	var username string
	if s.db == nil || usersRow(ctx, s.db, s.profileQuery(`SELECT username FROM users WHERE id=?`), id).Scan(&username) != nil {
		return ""
	}
	return username
}

func (s *Server) reauthenticateModerationAdmin(r *http.Request, principal Principal) (Principal, error) {
	if principal.Kind != "admin" || s.auth == nil {
		return Principal{}, errModerationReauthenticationFailed
	}
	input := adminProfileTokenInput{
		CurrentPassword:   r.FormValue("current_password"),
		TOTPCode:          r.FormValue("totp_code"),
		ChallengeID:       r.FormValue("challenge_id"),
		SecondFactorType:  r.FormValue("second_factor_type"),
		SecondFactorProof: []byte(r.FormValue("second_factor_proof")),
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.verifyAdminProfileTokenReauthentication(ctx, r, principal, input); err != nil {
		return Principal{}, errModerationReauthenticationFailed
	}
	return principal, nil
}

func (s *Server) disableModeratedUserMFA(ctx context.Context, id int64) (int, error) {
	manager, ok := s.auth.(interface {
		DisableUserMFAByAdmin(context.Context, int64) (int, error)
	})
	if !ok {
		return 0, errors.New("user MFA administration is unavailable")
	}
	return manager.DisableUserMFAByAdmin(ctx, id)
}

func (s *Server) validateModerationReason(reason string) error {
	reason = strings.TrimSpace(reason)
	length := utf8.RuneCountInString(reason)
	if length < 10 || length > 500 {
		return errors.New("moderation reason must contain 10 to 500 characters")
	}
	return nil
}

func (s *Server) sendModeratedUserPasswordReset(ctx context.Context, r *http.Request, id int64) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return errors.New("user storage is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var username, email string
	var verified int
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT username,COALESCE(email,''),verified FROM users WHERE id=?`), id).Scan(&username, &email, &verified)
	if err != nil {
		return err
	}
	address, err := mail.ParseAddress(email)
	if verified != 1 || err != nil || address.Address != email {
		return errModeratedUserEmailNotVerified
	}
	if !s.emailTransportAvailable() {
		return errModeratedUserMailUnavailable
	}
	token, err := newOneTimeToken()
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	created := time.Now().UTC()
	expires := created.Add(s.passwordResetTTL())
	if _, err := usersExec(ctx, s.db, s.profileQuery(`INSERT INTO password_resets (token_hash,user_type,user_id,created_at,expires_at) VALUES (?,?,?,?,?)`), hash, "user", id, created.Unix(), expires.Unix()); err != nil {
		return err
	}
	resetURL := s.buildURL(r, "/server/auth/password/reset?token="+url.QueryEscape(token))
	values := map[string]string{"recipient_username": username, "reset_link": resetURL, "expires": humanResetTTL(s.passwordResetTTL())}
	if err := s.sendTemplatedEmail(ctx, s.cfg.Server.Notifications.Email, "password_reset_admin", email, values, s.cfg.Server.FQDN); err != nil {
		_, cleanupErr := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM password_resets WHERE token_hash=? AND used_at IS NULL`), hash)
		if cleanupErr != nil {
			return errors.Join(err, cleanupErr)
		}
		return err
	}
	if notifyErr := s.createUserNotification(ctx, id, "password_reset_required", "warning", "Password reset required", "A Server Admin asked you to reset your password. Use the reset link sent to your verified email address.", ""); notifyErr != nil {
		logger.Warn("moderated user password reset notice could not be stored")
	}
	return nil
}

func (s *Server) handleAdminModerationPasswordResetAPI(w http.ResponseWriter, r *http.Request) {
	if !bool(s.cfg.Server.Users.Enabled) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Regular-user accounts are not enabled.", "")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The user is unavailable.", "")
		return
	}
	var request struct {
		Reason string `json:"reason"`
	}
	if !decodeProfileJSON(w, r, &request) {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide a reason between 10 and 500 characters.", "")
		return
	}
	if err := s.validateModerationReason(request.Reason); err != nil {
		writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_REASON", "Provide a reason between 10 and 500 characters.", "")
		return
	}
	if err := s.sendModeratedUserPasswordReset(r.Context(), r, id); err != nil {
		if errors.Is(err, errModeratedUserEmailNotVerified) {
			writeBearerError(w, http.StatusConflict, "EMAIL_NOT_VERIFIED", "The user does not have a verified email address.", "")
			return
		}
		if errors.Is(err, errModeratedUserMailUnavailable) {
			writeBearerError(w, http.StatusServiceUnavailable, "EMAIL_UNAVAILABLE", "Password reset email delivery is unavailable.", "")
			return
		}
		if errors.Is(err, sql.ErrNoRows) {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The user is unavailable.", "")
			return
		}
		writeBearerError(w, http.StatusServiceUnavailable, "EMAIL_DELIVERY_FAILED", "Password reset email could not be delivered.", "")
		return
	}
	if principal, ok := s.apiPrincipalForRequest(r); ok {
		s.auditRequest(r, "user.password_reset_sent", principal.Username, map[string]any{"user_id": id, "reason": strings.TrimSpace(request.Reason)})
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"sent": true}})
}

func (s *Server) handleAdminModerationUsersAPI(w http.ResponseWriter, r *http.Request) {
	if !bool(s.cfg.Server.Users.Enabled) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Regular-user accounts are not enabled.", "")
		return
	}
	items, err := s.listModerationUsers(r.Context())
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "User moderation data is unavailable.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"items": items}})
}

func (s *Server) handleAdminModerationUserAPI(w http.ResponseWriter, r *http.Request) {
	if !bool(s.cfg.Server.Users.Enabled) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Regular-user accounts are not enabled.", "")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The user is unavailable.", "")
		return
	}
	if r.Method == http.MethodGet {
		user, activity, usage, err := s.getModerationUser(r.Context(), id)
		if err != nil {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The user is unavailable.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"user": user, "activity": activity, "api_requests": usage}})
		return
	}
	var request struct {
		Confirm  bool   `json:"confirm"`
		Username string `json:"username"`
		Reason   string `json:"reason"`
	}
	if !decodeProfileJSON(w, r, &request) || !request.Confirm {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Confirm the deletion and provide the exact username and reason.", "")
		return
	}
	if err := s.scheduleModeratedUserDeletion(r.Context(), id, request.Confirm, request.Username, request.Reason); err != nil {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "The deletion request is invalid.", "")
		return
	}
	if principal, ok := s.apiPrincipalForRequest(r); ok {
		s.auditRequest(r, "user.deleted", principal.Username, map[string]any{"user_id": id, "reason": strings.TrimSpace(request.Reason)})
	}
	user, _, _, err := s.getModerationUser(r.Context(), id)
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "UNAVAILABLE", "The deletion request could not be loaded.", "")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"id": id, "status": "deleted", "purge_after": user.PurgeAt.Format(time.RFC3339)}})
}

func (s *Server) handleAdminModerationActionAPI(w http.ResponseWriter, r *http.Request) {
	if !bool(s.cfg.Server.Users.Enabled) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Regular-user accounts are not enabled.", "")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The user is unavailable.", "")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/2fa/disable") {
		s.handleAdminModerationUserMFADisableAPI(w, r, id)
		return
	}
	var result any
	switch {
	case strings.HasSuffix(r.URL.Path, "/disable"):
		_, err = s.setModeratedUserEnabled(r.Context(), id, false)
		result = map[string]any{"id": id, "status": "disabled"}
	case strings.HasSuffix(r.URL.Path, "/enable"):
		var status string
		status, err = s.setModeratedUserEnabled(r.Context(), id, true)
		result = map[string]any{"id": id, "status": status}
	case strings.HasSuffix(r.URL.Path, "/sessions/revoke"):
		var count int64
		count, err = s.revokeModeratedUserSessions(r.Context(), id)
		result = map[string]any{"revoked": count}
	default:
		err = errors.New("unsupported action")
	}
	if err != nil {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The user is unavailable.", "")
		return
	}
	if principal, ok := s.apiPrincipalForRequest(r); ok {
		event := "user.sessions_revoked"
		if strings.HasSuffix(r.URL.Path, "/disable") {
			event = "user.disabled"
		}
		if strings.HasSuffix(r.URL.Path, "/enable") {
			event = "user.enabled"
		}
		s.auditRequest(r, event, principal.Username, map[string]any{"user_id": id})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
}

func (s *Server) handleAdminModerationUserMFADisableAPI(w http.ResponseWriter, r *http.Request, id int64) {
	var input struct {
		Confirm  bool   `json:"confirm"`
		Username string `json:"username"`
		Reason   string `json:"reason"`
	}
	if !decodeLargeJSON(w, r, &input) {
		return
	}
	if !input.Confirm || input.Username != s.moderatedUserUsername(r.Context(), id) || s.validateModerationReason(input.Reason) != nil {
		writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_CONFIRMATION", "Confirm the exact username and provide a 10 to 500 character identity-verification reason.", "")
		return
	}
	passkeys, err := s.disableModeratedUserMFA(r.Context(), id)
	if errors.Is(err, auth.ErrUserMFANotEnabled) {
		writeBearerError(w, http.StatusConflict, "MFA_NOT_ENABLED", "Two-factor authentication is not enabled for this user.", "")
		return
	}
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The user's two-factor settings could not be changed.", "")
		return
	}
	message := fmt.Sprintf("An administrator removed TOTP and recovery keys after identity verification. %d passkeys remain active.", passkeys)
	if notifyErr := s.createUserNotification(r.Context(), id, "2fa_disabled", "security", "Two-factor authentication disabled by an administrator", message, "/users/security/2fa", r); notifyErr != nil {
		logger.Warn("moderated user two-factor notification could not be delivered")
	}
	if principal, ok := s.apiPrincipalForRequest(r); ok {
		s.auditRequest(r, "user.mfa_disabled", principal.Username, map[string]any{"user_id": id, "reason": strings.TrimSpace(input.Reason), "disabled_by": "admin"})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"totp_enabled": false, "passkey_count": passkeys, "mfa_enabled": passkeys > 0}})
}

func (s *Server) updateModeratedUserRole(ctx context.Context, userID int64, roleName string) (string, error) {
	roleName, err := normalizeRoleName(roleName)
	if err != nil {
		return "", err
	}
	var oldName string
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var oldID, newID int64
		if err := tx.QueryRowContext(ctx, s.db.Bind(`SELECT server_roles.id,server_roles.name FROM users JOIN server_roles ON server_roles.id=users.role_id WHERE users.id=?`), userID).Scan(&oldID, &oldName); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, s.db.Bind(`SELECT id FROM server_roles WHERE name=?`), roleName).Scan(&newID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, s.db.Bind(`UPDATE users SET role_id=? WHERE id=?`), newID, userID)
		return err
	})
	return oldName, err
}

func (s *Server) handleAdminModerationUserRolePage(w http.ResponseWriter, r *http.Request) {
	if !bool(s.cfg.Server.Users.Enabled) {
		s.writeFailure(w, r, http.StatusNotFound, "Regular-user accounts are not enabled.")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		s.writeFailure(w, r, http.StatusNotFound, "The user is unavailable.")
		return
	}
	lang := i18n.LangFromRequest(r)
	if parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "server_admin.roles.csrf"))
		return
	}
	oldName, err := s.updateModeratedUserRole(r.Context(), id, r.FormValue("role"))
	if err != nil {
		s.writeFailure(w, r, http.StatusUnprocessableEntity, i18n.Translate(lang, "server_admin.roles.assignment_invalid"))
		return
	}
	principal, _ := s.auth.Authenticate(r)
	s.auditRequest(r, "user.role_changed", principal.Username, map[string]any{"user_id": id, "old_role": oldName, "new_role": strings.ToLower(strings.TrimSpace(r.FormValue("role")))})
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/moderation/users/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

func (s *Server) handleAdminModerationUserRoleAPI(w http.ResponseWriter, r *http.Request) {
	if !bool(s.cfg.Server.Users.Enabled) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Regular-user accounts are not enabled.", "")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_USER_ID", "The user ID is invalid.", "")
		return
	}
	var input struct {
		Role string `json:"role"`
	}
	if !decodeLargeJSON(w, r, &input) {
		return
	}
	oldName, err := s.updateModeratedUserRole(r.Context(), id, input.Role)
	if err != nil {
		writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_ROLE", "Choose an existing role.", "")
		return
	}
	newName := strings.ToLower(strings.TrimSpace(input.Role))
	if principal, ok := s.apiPrincipalForRequest(r); ok {
		s.auditRequest(r, "user.role_changed", principal.Username, map[string]any{"user_id": id, "old_role": oldName, "new_role": newName})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": id, "role": newName}})
}

func (s *Server) listModerationUsers(ctx context.Context) ([]adminModerationUser, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return nil, errors.New("user storage is unavailable")
	}
	items := make([]adminModerationUser, 0)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT users.id,users.username,users.email,server_roles.name,users.enabled,users.verified,users.moderation_disabled,users.created_at,users.moderation_purge_at FROM users JOIN server_roles ON server_roles.id=users.role_id ORDER BY users.created_at DESC,users.id DESC`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var item adminModerationUser
			var email sql.NullString
			var enabled, verified, disabled int
			var created int64
			var purge sql.NullInt64
			if err := rows.Scan(&item.ID, &item.Username, &email, &item.Role, &enabled, &verified, &disabled, &created, &purge); err != nil {
				return err
			}
			item.Email = maskEmail(email.String)
			item.CreatedAt = time.Unix(created, 0).UTC()
			item.Status = moderatedUserStatus(enabled, verified, disabled, purge.Valid)
			if purge.Valid {
				item.PurgeAt = time.Unix(purge.Int64, 0).UTC()
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (s *Server) getModerationUser(ctx context.Context, id int64) (adminModerationUser, []adminModerationActivity, []adminModerationAPIUsage, error) {
	var user adminModerationUser
	var email sql.NullString
	var enabled, verified, disabled int
	var created int64
	var purge sql.NullInt64
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT users.id,users.username,users.email,server_roles.name,users.enabled,users.verified,users.moderation_disabled,users.created_at,users.moderation_purge_at FROM users JOIN server_roles ON server_roles.id=users.role_id WHERE users.id=?`), id).Scan(&user.ID, &user.Username, &email, &user.Role, &enabled, &verified, &disabled, &created, &purge)
	if err != nil {
		return user, nil, nil, err
	}
	user.Email = maskEmail(email.String)
	user.CreatedAt = time.Unix(created, 0).UTC()
	user.Status = moderatedUserStatus(enabled, verified, disabled, purge.Valid)
	if purge.Valid {
		user.PurgeAt = time.Unix(purge.Int64, 0).UTC()
	}
	activity := make([]adminModerationActivity, 0)
	err = usersRows(ctx, s.db, s.profileQuery(`SELECT event_type,result,created_at FROM user_activity WHERE user_id=? AND event_type IN ('login_success','login_failed') ORDER BY created_at DESC,id DESC LIMIT 20`), []any{id}, func(rows *sql.Rows) error {
		for rows.Next() {
			var event adminModerationActivity
			var createdAt int64
			if err := rows.Scan(&event.Event, &event.Result, &createdAt); err != nil {
				return err
			}
			event.CreatedAt = time.Unix(createdAt, 0).UTC()
			activity = append(activity, event)
		}
		return rows.Err()
	})
	if err != nil {
		return user, nil, nil, err
	}
	usage := make([]adminModerationAPIUsage, 0)
	err = usersRows(ctx, s.db, s.profileQuery(`SELECT day,request_count FROM user_api_daily WHERE user_id=? AND day>=? ORDER BY day DESC LIMIT 30`), []any{id, time.Now().UTC().AddDate(0, 0, -29).Format("2006-01-02")}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item adminModerationAPIUsage
			if err := rows.Scan(&item.Day, &item.RequestCount); err != nil {
				return err
			}
			usage = append(usage, item)
		}
		return rows.Err()
	})
	if err != nil {
		return user, nil, nil, err
	}
	return user, activity, usage, nil
}

func moderatedUserStatus(enabled, verified, disabled int, deleted bool) string {
	if deleted {
		return "deleted"
	}
	if disabled == 1 || enabled == 0 && verified == 1 {
		return "disabled"
	}
	if verified == 0 {
		return "pending_verification"
	}
	return "active"
}

func (s *Server) setModeratedUserEnabled(ctx context.Context, id int64, enabled bool) (string, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return "", errors.New("user storage is unavailable")
	}
	var status string
	suspendedNow := false
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var verified, deleted, currentEnabled int
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT verified,enabled,CASE WHEN moderation_purge_at IS NOT NULL THEN 1 ELSE 0 END FROM users WHERE id=?`), id).Scan(&verified, &currentEnabled, &deleted); err != nil {
			return err
		}
		if deleted != 0 {
			return errors.New("user deletion is pending")
		}
		if enabled {
			databaseEnabled := verified
			if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE users SET moderation_disabled=0,enabled=?,updated_at=? WHERE id=?`), databaseEnabled, time.Now().UTC().Unix(), id); err != nil {
				return err
			}
			if databaseEnabled == 1 {
				status = "active"
			} else {
				status = "pending_verification"
			}
		} else {
			suspendedNow = currentEnabled == 1 && verified == 1
			if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE users SET moderation_disabled=1,enabled=0,updated_at=? WHERE id=?`), time.Now().UTC().Unix(), id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM user_sessions WHERE user_id=?`), id); err != nil {
				return err
			}
			status = "disabled"
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if suspendedNow {
		if notifyErr := s.createUserNotification(ctx, id, "account_suspended", "warning", "Account suspended", "A Server Admin suspended your account. Contact the server administrator if you need help.", ""); notifyErr != nil {
			logger.Warn("moderated user suspension notification could not be stored")
		}
	}
	return status, nil
}

func (s *Server) revokeModeratedUserSessions(ctx context.Context, id int64) (int64, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return 0, errors.New("user storage is unavailable")
	}
	var count int64
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT COUNT(*) FROM users WHERE id=?`), id).Scan(&exists); err != nil || exists != 1 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
		result, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM user_sessions WHERE user_id=?`), id)
		if err != nil {
			return err
		}
		count, err = result.RowsAffected()
		return err
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Server) scheduleModeratedUserDeletion(ctx context.Context, id int64, confirm bool, username, reason string) error {
	if s.db == nil || !s.db.HasUsersStore() || !confirm || len(strings.TrimSpace(reason)) < 10 || len(strings.TrimSpace(reason)) > 500 {
		return errors.New("invalid user deletion confirmation")
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var stored string
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT username FROM users WHERE id=?`), id).Scan(&stored); err != nil {
			return err
		}
		if stored != username {
			return errors.New("username confirmation does not match")
		}
		purgeAt := time.Now().UTC().Add(30 * 24 * time.Hour).Unix()
		if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE users SET moderation_disabled=1,enabled=0,moderation_purge_at=?,updated_at=? WHERE id=?`), purgeAt, time.Now().UTC().Unix(), id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM user_sessions WHERE user_id=?`), id); err != nil {
			return err
		}
		return nil
	})
}

func (s *Server) recordUserActivity(ctx context.Context, identifier, result string) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return errors.New("user activity storage is unavailable")
	}
	identifier = strings.TrimSpace(identifier)
	if identifier == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var userID int64
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT id FROM users WHERE lower(username)=lower(?) OR lower(email)=lower(?) LIMIT 1`), identifier, identifier).Scan(&userID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	event := "login_failed"
	if result == "success" {
		event = "login_success"
	}
	now := time.Now().UTC()
	if _, err := usersExec(ctx, s.db, s.profileQuery(`INSERT INTO user_activity (user_id,event_type,result,created_at) VALUES (?,?,?,?)`), userID, event, result, now.Unix()); err != nil {
		return err
	}
	_, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM user_activity WHERE event_type IN ('login_success','login_failed') AND created_at<?`), now.Add(-90*24*time.Hour).Unix())
	return err
}

func (s *Server) recordUserAPIRequest(ctx context.Context, userID int64, now time.Time) error {
	if s.db == nil || !s.db.HasUsersStore() || userID < 1 {
		return errors.New("user API activity storage is unavailable")
	}
	query := `INSERT INTO user_api_daily (user_id,day,request_count) VALUES (?,?,1) ON CONFLICT(user_id,day) DO UPDATE SET request_count=request_count+1`
	if s.db.Driver() == "mysql" {
		query = `INSERT INTO user_api_daily (user_id,day,request_count) VALUES (?,?,1) ON DUPLICATE KEY UPDATE request_count=request_count+1`
	}
	if _, err := usersExec(ctx, s.db, s.profileQuery(query), userID, now.UTC().Format("2006-01-02")); err != nil {
		return err
	}
	_, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM user_api_daily WHERE day<?`), now.UTC().AddDate(-1, -1, 0).Format("2006-01-02"))
	return err
}
