package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

type serverAdminInviteRequest struct {
	ExpiresAt *time.Time `json:"expires_at"`
	MaxUses   *int       `json:"max_uses"`
}

type serverAdminInviteResult struct {
	InviteID  int64     `json:"id"`
	InviteURL string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
	MaxUses   int       `json:"max_uses"`
}

func registerServerAdminRoutes(registry *api.Registry, s *Server) {
	root := "/server/" + s.cfg.Server.AdminPath + "/admins"
	s.router.Method(http.MethodPost, root+"/invite", s.requireAdmin(http.HandlerFunc(s.handleServerAdminInvitePage)))
	s.router.Method(http.MethodPost, root+"/invites/{id}/revoke", s.requireAdmin(http.HandlerFunc(s.handleServerAdminInvitePage)))
	s.router.Method(http.MethodGet, root, s.requireAdmin(http.HandlerFunc(s.handleServerAdminsPage)))
	s.router.Method(http.MethodPost, root+"/manage", s.requireAdmin(http.HandlerFunc(s.handleServerAdminManagePage)))
	s.router.Get("/server/auth/invite/server/{token}", s.handleServerAdminInviteAcceptPage)
	s.router.Post("/server/auth/invite/server/{token}", s.handleServerAdminInviteAcceptPage)
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/admins/count", OperationID: "getServerAdminCount", Summary: "Get the aggregate Server Admin count", Auth: "operator", Listed: false, Response: 0, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleServerAdminCountAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/admins/invite", OperationID: "createServerAdminInvite", Summary: "Create a Server Admin invitation link", Auth: "operator", Listed: false, Request: serverAdminInviteRequest{}, Response: serverAdminInviteResult{}, SuccessStatus: http.StatusCreated, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleServerAdminInviteAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/admins/invites", OperationID: "listOwnServerAdminInvites", Summary: "List the caller's own Server Admin invitations", Auth: "operator", Listed: false, Response: []serverAdminInviteRecord{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleOwnServerAdminInvitesAPI)},
		{Method: http.MethodDelete, Path: "/api/{api_version}/server/{admin_path}/admins/invites/{id}", OperationID: "revokeOwnServerAdminInvite", Summary: "Revoke the caller's own Server Admin invitation", Auth: "operator", Listed: false, Response: map[string]string{"status": "revoked"}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleOwnServerAdminInvitesAPI)},
		{Method: http.MethodDelete, Path: "/api/{api_version}/server/{admin_path}/admins/{username}", OperationID: "deleteServerAdmin", Summary: "Delete a known non-primary Server Admin", Auth: "operator", Listed: false, Response: map[string]any{"deleted": true}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleServerAdminAccountAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/admins/{username}/disable", OperationID: "disableServerAdmin", Summary: "Disable a known Server Admin and revoke credentials", Auth: "operator", Listed: false, Request: map[string]any{"reason": "10 to 500 characters"}, Response: map[string]any{"username": "string", "status": "disabled", "changed": true, "active_sessions_revoked": 0}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleServerAdminAccountAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/admins/{username}/enable", OperationID: "enableServerAdmin", Summary: "Enable a known disabled Server Admin", Auth: "operator", Listed: false, Request: map[string]any{"reason": "10 to 500 characters"}, Response: map[string]any{"username": "string", "status": "active", "changed": true, "active_sessions_revoked": 0}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleServerAdminAccountAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/auth/invite/server/{token}", OperationID: "validateServerAdminInvite", Summary: "Validate a Server Admin invitation", Auth: "none", Listed: true, Response: map[string]any{"valid": true, "expires_at": "RFC3339 UTC"}, Handler: s.handleServerAdminInviteAPI},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/auth/invite/server/{token}", OperationID: "acceptServerAdminInvite", Summary: "Accept a Server Admin invitation", Auth: "none", Listed: true, Request: map[string]any{"username": "string", "email": "email address", "password": "password"}, Response: map[string]any{"admin": map[string]any{"username": "string", "email": "masked"}, "status": "active"}, SuccessStatus: http.StatusCreated, Handler: s.handleServerAdminInviteAPI},
	} {
		addAPIRoute(registry, route)
	}
}

type serverAdminInviteRecord struct {
	ID        int64     `json:"id"`
	Status    string    `json:"status"`
	UseCount  int       `json:"use_count"`
	MaxUses   int       `json:"max_uses"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Server) handleOwnServerAdminInvitesAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "Authentication is required.")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Invitation storage is unavailable.")
		return
	}
	if r.Method == http.MethodGet {
		now := time.Now().UTC()
		items := make([]serverAdminInviteRecord, 0)
		err := usersRows(r.Context(), s.db, s.profileQuery(`SELECT id, max_uses, use_count, expires_at, created_at, revoked_at FROM invites WHERE role='admin' AND created_by=? ORDER BY created_at DESC, id DESC`), []any{principal.ID}, func(rows *sql.Rows) error {
			for rows.Next() {
				var item serverAdminInviteRecord
				var expiresAt, createdAt int64
				var revokedAt sql.NullInt64
				if err := rows.Scan(&item.ID, &item.MaxUses, &item.UseCount, &expiresAt, &createdAt, &revokedAt); err != nil {
					return err
				}
				item.ExpiresAt = time.Unix(expiresAt, 0).UTC()
				item.CreatedAt = time.Unix(createdAt, 0).UTC()
				item.Status = "active"
				if revokedAt.Valid {
					item.Status = "revoked"
				} else if !item.ExpiresAt.After(now) {
					item.Status = "expired"
				} else if item.MaxUses > 0 && item.UseCount >= item.MaxUses {
					item.Status = "consumed"
				}
				items = append(items, item)
			}
			return rows.Err()
		})
		if err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Invitations are unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": items})
		return
	}
	if r.Method != http.MethodDelete {
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "This request method is not supported.")
		return
	}
	id := chi.URLParam(r, "id")
	result, err := usersExec(r.Context(), s.db, s.profileQuery(`UPDATE invites SET revoked_at=? WHERE id=? AND role='admin' AND created_by=? AND revoked_at IS NULL`), time.Now().UTC().Unix(), id, principal.ID)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The invitation could not be revoked.")
		return
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		writeProfileAPIError(w, http.StatusNotFound, "The invitation was not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]string{"status": "revoked"}})
}

func (s *Server) handleServerAdminsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "This request method is not supported for the page.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusUnauthorized, "Administrator authentication is required.")
		return
	}
	count, err := s.serverAdminCount(r.Context())
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Administrator information is unavailable.")
		return
	}
	root := "/server/" + s.cfg.Server.AdminPath
	page := s.serverAdminInvitePageData(r, "")
	page.Title = "Server Administrators"
	page.Lead = "Review your own administrator account, manage invitations you created, and invite another administrator."
	page.SectionTitle = "Your account"
	page.Path = root + "/admins"
	page.Fields = []pageField{{Label: "Username", Value: principal.Username}, {Label: "Total administrators", Value: strconv.FormatInt(count, 10)}}
	page.Form.Action = root + "/admins/invite"
	page.AdditionalForms = append(page.AdditionalForms, adminForm{
		Heading: "Manage a known Server Admin",
		Action:  root + "/admins/manage",
		Submit:  "Apply account action",
		Fields: []adminFormField{
			{Name: "username", Label: "Server Admin username", Required: true},
			{Name: "action", Label: "Action", Required: true, Options: []formOption{{Value: "disable", Label: "Disable"}, {Value: "enable", Label: "Enable"}, {Value: "delete", Label: "Delete"}}},
			{Name: "reason", Label: "Reason (required for disable and enable)", Min: "10", Max: "500", Help: "Enter 10 to 500 characters for disable or enable."},
			{Name: "confirm", Label: "Type the exact username to confirm deletion"},
		},
	})
	for index := range page.Cards {
		if page.Cards[index].PostAction != "" {
			page.Cards[index].PostAction = root + "/admins/invites/" + page.Cards[index].PostValue + "/revoke"
		}
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleServerAdminCountAPI(w http.ResponseWriter, r *http.Request) {
	count, err := s.serverAdminCount(r.Context())
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Administrator information is unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, count)
}

func (s *Server) handleServerAdminManagePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "This request method is not supported for the page.")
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
	username := strings.TrimSpace(r.FormValue("username"))
	action := strings.TrimSpace(r.FormValue("action"))
	if username == "" || action != "disable" && action != "enable" && action != "delete" {
		s.writeFailure(w, r, http.StatusBadRequest, "Enter a username and choose a valid account action.")
		return
	}
	status, code, err := s.changeServerAdmin(r.Context(), r, principal, username, action, r.FormValue("reason"), r.FormValue("confirm"))
	if err != nil {
		if code == http.StatusNotFound || code == http.StatusConflict {
			s.writeFailure(w, r, http.StatusNotFound, "No such administrator or action is not allowed.")
			return
		}
		s.writeFailure(w, r, code, err.Error())
		return
	}
	if action == "delete" && s.shouldClearSiteDataOnAccountDelete() {
		setClearSiteDataHeader(w)
	}
	s.auditRequest(r, "admin.account_action", principal.Username, map[string]any{"username": username, "action": action, "status": status, "source": "manage_form"})
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/admins?saved=1", http.StatusSeeOther)
}

func (s *Server) handleServerAdminAccountAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "Authentication is required.")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() || !s.db.HasServerStore() {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Administrator storage is unavailable.")
		return
	}
	username := chi.URLParam(r, "username")
	action := ""
	if strings.HasSuffix(r.URL.Path, "/disable") {
		action = "disable"
	} else if strings.HasSuffix(r.URL.Path, "/enable") {
		action = "enable"
	} else if r.Method == http.MethodDelete {
		action = "delete"
	}
	reason := ""
	if action != "delete" {
		var input struct {
			Reason string `json:"reason"`
		}
		if !decodeProfileJSON(w, r, &input) {
			writeProfileAPIError(w, http.StatusBadRequest, "The account action request is invalid.")
			return
		}
		reason = input.Reason
	}
	beforeEnabled := 0
	var accountID int64
	if err := usersRow(r.Context(), s.db, s.profileQuery(`SELECT id,enabled FROM admins WHERE username=?`), username).Scan(&accountID, &beforeEnabled); err != nil {
		writeProfileAPIError(w, http.StatusNotFound, "Administrator not found.")
		return
	}
	var activeSessions int64
	if action == "disable" {
		_ = serverRow(r.Context(), s.db, s.profileQuery(`SELECT COUNT(*) FROM admin_sessions WHERE admin_id=?`), accountID).Scan(&activeSessions)
	}
	status, code, err := s.changeServerAdmin(r.Context(), r, principal, username, action, reason, username)
	if err != nil {
		writeProfileAPIError(w, code, err.Error())
		return
	}
	changed := action == "delete" || action == "disable" && beforeEnabled == 1 || action == "enable" && beforeEnabled == 0
	if action == "delete" {
		if s.shouldClearSiteDataOnAccountDelete() {
			setClearSiteDataHeader(w)
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"deleted": true}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"username": username, "status": status, "changed": changed, "active_sessions_revoked": activeSessions}})
}

func (s *Server) changeServerAdmin(ctx context.Context, request *http.Request, principal Principal, username, action, reason, confirmation string) (string, int, error) {
	if s.db == nil || !s.db.HasUsersStore() || !s.db.HasServerStore() {
		return "", http.StatusServiceUnavailable, errors.New("administrator storage is unavailable")
	}
	username = strings.TrimSpace(username)
	if username == "" || principal.Username == username {
		return "", http.StatusConflict, errors.New("you cannot change your own administrator account")
	}
	if action == "delete" {
		if confirmation != username {
			return "", http.StatusUnprocessableEntity, errors.New("type the exact username to confirm deletion")
		}
		var id int64
		var primary int
		if err := usersRow(ctx, s.db, s.profileQuery(`SELECT id,is_primary FROM admins WHERE username=?`), username).Scan(&id, &primary); err != nil {
			return "", http.StatusNotFound, errors.New("administrator not found")
		}
		if primary == 1 {
			return "", http.StatusConflict, errors.New("the primary administrator cannot be deleted")
		}
		result, err := serverExec(ctx, s.db, s.profileQuery(`DELETE FROM admin_sessions WHERE admin_id=?`), id)
		if err != nil {
			return "", http.StatusServiceUnavailable, errors.New("administrator sessions could not be revoked")
		}
		sessions, _ := result.RowsAffected()
		err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
			for _, query := range []string{
				`DELETE FROM tokens WHERE owner_type='admin' AND owner_id=?`,
				`DELETE FROM admin_preferences WHERE admin_id=?`,
				`DELETE FROM admin_notifications WHERE admin_id=?`,
				`DELETE FROM admin_security_keys WHERE admin_id=?`,
				`DELETE FROM security_private_key_exports WHERE admin_id=?`,
				`DELETE FROM email_verifications WHERE user_type='admin' AND user_id=?`,
				`DELETE FROM password_resets WHERE user_type='admin' AND user_id=?`,
				`DELETE FROM totp_secrets WHERE user_type='admin' AND user_id=?`,
				`DELETE FROM passkeys WHERE user_type='admin' AND user_id=?`,
				`DELETE FROM webauthn_challenges WHERE user_type='admin' AND user_id=?`,
				`DELETE FROM recovery_acknowledgements WHERE user_type='admin' AND user_id=?`,
				`DELETE FROM recovery_keys WHERE user_type='admin' AND user_id=?`,
				`DELETE FROM trusted_devices WHERE user_type='admin' AND user_id=?`,
				`DELETE FROM admins WHERE id=? AND is_primary=0`,
			} {
				if _, err := tx.ExecContext(ctx, s.profileQuery(query), id); err != nil {
					return errors.New("administrator account data could not be removed")
				}
			}
			return nil
		})
		if err != nil {
			return "", http.StatusServiceUnavailable, errors.New("administrator could not be deleted")
		}
		s.auditRequest(request, "admin.account_deleted", principal.Username, map[string]any{"username": username, "active_sessions_revoked": sessions})
		return "deleted", http.StatusOK, nil
	}
	if action != "disable" && action != "enable" {
		return "", http.StatusBadRequest, errors.New("unknown administrator action")
	}
	if length := utf8.RuneCountInString(strings.TrimSpace(reason)); length < 10 || length > 500 {
		return "", http.StatusUnprocessableEntity, errors.New("reason must be between 10 and 500 characters")
	}
	var id int64
	var primary, enabled int
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT id,is_primary,enabled FROM admins WHERE username=?`), username).Scan(&id, &primary, &enabled); err != nil {
		return "", http.StatusNotFound, errors.New("administrator not found")
	}
	if action == "disable" && primary == 1 {
		return "", http.StatusConflict, errors.New("the primary administrator cannot be disabled")
	}
	if action == "disable" && enabled == 1 {
		var active int
		if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM admins WHERE enabled=1`)).Scan(&active); err != nil {
			return "", http.StatusServiceUnavailable, errors.New("administrator status could not be checked")
		}
		if active <= 1 {
			return "", http.StatusConflict, errors.New("the final active administrator cannot be disabled")
		}
	}
	changed := (action == "disable" && enabled == 1) || (action == "enable" && enabled == 0)
	if changed {
		next := 1
		status := "active"
		if action == "disable" {
			next, status = 0, "disabled"
		}
		err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE admins SET enabled=?,api_token_hash=CASE WHEN ?=0 THEN NULL ELSE api_token_hash END,updated_at=? WHERE id=?`), next, next, time.Now().UTC().Unix(), id); err != nil {
				return errors.New("administrator status could not be updated")
			}
			if action == "disable" {
				if _, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM tokens WHERE owner_type='admin' AND owner_id=?`), id); err != nil {
					return errors.New("administrator credentials could not be revoked")
				}
			}
			return nil
		})
		if err != nil {
			return "", http.StatusServiceUnavailable, errors.New("administrator status could not be updated")
		}
		switch action {
		case "disable":
			result, err := serverExec(ctx, s.db, s.profileQuery(`DELETE FROM admin_sessions WHERE admin_id=?`), id)
			if err != nil {
				return "", http.StatusServiceUnavailable, errors.New("administrator sessions could not be revoked")
			}
			sessions, _ := result.RowsAffected()
			s.auditRequest(request, "admin.account_disabled", principal.Username, map[string]any{"username": username, "old_status": "active", "new_status": "disabled", "active_sessions_revoked": sessions, "reason": strings.TrimSpace(reason)})
		case "enable":
			s.auditRequest(request, "admin.account_enabled", principal.Username, map[string]any{"username": username, "old_status": "disabled", "new_status": "active", "reason": strings.TrimSpace(reason)})
		}
		return status, http.StatusOK, nil
	}
	if action == "disable" {
		if _, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM tokens WHERE owner_type='admin' AND owner_id=?`), id); err != nil {
			return "", http.StatusServiceUnavailable, errors.New("administrator credentials could not be revoked")
		}
		if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE admins SET api_token_hash=NULL WHERE id=? AND enabled=0`), id); err != nil {
			return "", http.StatusServiceUnavailable, errors.New("administrator credentials could not be revoked")
		}
		if _, err := serverExec(ctx, s.db, s.profileQuery(`DELETE FROM admin_sessions WHERE admin_id=?`), id); err != nil {
			return "", http.StatusServiceUnavailable, errors.New("administrator sessions could not be revoked")
		}
		s.auditRequest(request, "admin.account_disabled", principal.Username, map[string]any{"username": username, "old_status": "disabled", "new_status": "disabled", "changed": false, "reason": strings.TrimSpace(reason)})
	}
	status := "active"
	if enabled == 0 {
		status = "disabled"
	}
	return status, http.StatusOK, nil
}

func (s *Server) serverAdminCount(ctx context.Context) (int64, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return 0, errors.New("administrator database is unavailable")
	}
	var count int64
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM admins`)).Scan(&count)
	return count, err
}

func (s *Server) handleServerAdminInvitePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		data := s.serverAdminInvitePageData(r, "")
		if principal, ok := s.auth.Authenticate(r); ok && principal.Kind == "admin" {
			if value, ok := s.consumeDeliveryView(w, r, "admin", principal.ID, r.URL.Path); ok {
				if split := strings.LastIndexByte(value, '|'); split > 0 {
					if expiresAt, err := time.Parse(time.RFC3339, value[split+1:]); err == nil {
						data.OneTimeURL = value[:split]
						data.OneTimeExpires = s.formatPageTime(r, expiresAt, false)
						data.Message = "Invite created. Share this link with the new administrator."
					}
				}
				w.Header().Set("Cache-Control", "no-store")
			}
		}
		s.renderAdminPage(w, r, data)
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
	if strings.HasSuffix(r.URL.Path, "/revoke") {
		result, err := usersExec(r.Context(), s.db, s.profileQuery(`UPDATE invites SET revoked_at=? WHERE id=? AND role='admin' AND created_by=? AND revoked_at IS NULL`), time.Now().UTC().Unix(), chi.URLParam(r, "id"), principal.ID)
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "The invitation could not be revoked.")
			return
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			s.writeFailure(w, r, http.StatusNotFound, "The invitation was not found.")
			return
		}
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/admins?revoked=1", http.StatusSeeOther)
		return
	}
	request, err := serverAdminInviteForm(r)
	if err == nil {
		var result serverAdminInviteResult
		result, _, err = s.createServerAdminInvite(r.Context(), principal, request)
		if err == nil {
			s.auditRequest(r, "admin.invite_issued", principal.Username, map[string]any{"invite_id": result.InviteID, "expires_at": result.ExpiresAt, "max_uses": result.MaxUses})
			data := s.serverAdminInvitePageData(r, "Invite created. Share this link with the new administrator.")
			data.OneTimeURL = result.InviteURL
			data.OneTimeExpires = s.formatPageTime(r, result.ExpiresAt, false)
			w.Header().Set("Cache-Control", "no-store")
			s.renderAdminPage(w, r, data)
			return
		}
	}
	data := s.serverAdminInvitePageData(r, "The invitation could not be created. Check the expiration and use limit.")
	s.renderAdminPage(w, r, data)
}

func (s *Server) serverAdminInvitePageData(r *http.Request, message string) adminPageData {
	data := adminPageData{Title: "Invite Server Admin", Lead: "Create a shareable invitation link; the recipient chooses their username, email, and password.", SectionTitle: "Invitation options", Message: message, Form: &adminForm{Action: r.URL.Path, Submit: "Generate invite", Fields: []adminFormField{
		{Name: "expires_at", Label: "Expiration (RFC 3339; leave blank for 7 days)", Help: "Use a UTC timestamp such as 2026-12-22T00:00:00Z."},
		{Name: "max_uses", Label: "Maximum uses", Options: []formOption{{Value: "1", Label: "1 use", Selected: true}, {Value: "5", Label: "5 uses"}, {Value: "10", Label: "10 uses"}, {Value: "0", Label: "Unlimited"}}},
	}}}
	if s.db == nil || !s.db.HasUsersStore() {
		return data
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		return data
	}
	type inviteRecord struct {
		id, expiresAt, createdAt int64
		maxUses, useCount        int
		revokedAt                sql.NullInt64
	}
	invites := make([]inviteRecord, 0)
	err := usersRows(r.Context(), s.db, s.profileQuery(`SELECT id,max_uses,use_count,expires_at,created_at,revoked_at FROM invites WHERE role='admin' AND created_by=? ORDER BY created_at DESC,id DESC`), []any{principal.ID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var invite inviteRecord
			if err := rows.Scan(&invite.id, &invite.maxUses, &invite.useCount, &invite.expiresAt, &invite.createdAt, &invite.revokedAt); err != nil {
				return err
			}
			invites = append(invites, invite)
		}
		return rows.Err()
	})
	if err != nil {
		logger.Warn("administrator invitations could not be loaded")
		return data
	}
	now := time.Now().UTC()
	for _, invite := range invites {
		status := "active"
		expiry := time.Unix(invite.expiresAt, 0).UTC()
		if invite.revokedAt.Valid {
			status = "revoked"
		} else if !expiry.After(now) {
			status = "expired"
		} else if invite.maxUses > 0 && invite.useCount >= invite.maxUses {
			status = "consumed"
		}
		card := pageCard{ID: "invite-" + strconv.FormatInt(invite.id, 10), Title: "Invitation " + strconv.FormatInt(invite.id, 10), Fields: []pageField{{Label: "Status", Value: status}, {Label: "Uses", Value: strconv.Itoa(invite.useCount)}, {Label: "Maximum uses", Value: strconv.Itoa(invite.maxUses)}, {Label: "Expires", Value: s.formatPageTime(r, expiry, false)}, {Label: "Created", Value: s.formatPageTime(r, time.Unix(invite.createdAt, 0), false)}}}
		if status == "active" {
			card.PostAction = "/server/" + s.cfg.Server.AdminPath + "/admins/invites/" + strconv.FormatInt(invite.id, 10) + "/revoke"
			card.PostLabel = "Revoke invitation"
			card.PostValue = strconv.FormatInt(invite.id, 10)
		}
		data.Cards = append(data.Cards, card)
	}
	return data
}

func serverAdminInviteForm(r *http.Request) (serverAdminInviteRequest, error) {
	var expiresAt *time.Time
	if raw := strings.TrimSpace(r.FormValue("expires_at")); raw != "" {
		expires, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return serverAdminInviteRequest{}, errors.New("invalid invitation expiration")
		}
		expiresAt = &expires
	}
	maxUses, err := strconv.Atoi(r.FormValue("max_uses"))
	if err != nil || maxUses < 0 || maxUses > 100 {
		return serverAdminInviteRequest{}, errors.New("invalid invitation use limit")
	}
	return serverAdminInviteRequest{ExpiresAt: expiresAt, MaxUses: &maxUses}, nil
}

func (s *Server) createServerAdminInvite(ctx context.Context, principal Principal, request serverAdminInviteRequest) (serverAdminInviteResult, string, error) {
	if s.db == nil || !s.db.HasUsersStore() || principal.Kind != "admin" || principal.ID < 1 {
		return serverAdminInviteResult{}, "", errors.New("invitation storage is unavailable")
	}
	now := time.Now().UTC()
	expires := now.Add(7 * 24 * time.Hour)
	if request.ExpiresAt != nil {
		expires = request.ExpiresAt.UTC()
	}
	maxUses := 1
	if request.MaxUses != nil {
		maxUses = *request.MaxUses
	}
	if !expires.After(now) || expires.After(now.Add(7*24*time.Hour)) || maxUses < 0 || maxUses > 100 {
		return serverAdminInviteResult{}, "", errors.New("invalid invitation settings")
	}
	token, err := newOneTimeToken()
	if err != nil {
		return serverAdminInviteResult{}, "", err
	}
	digest := sha256.Sum256([]byte(token))
	codeHash := hex.EncodeToString(digest[:])
	query := s.profileQuery(`INSERT INTO invites(code,username,role,max_uses,use_count,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)`)
	var id int64
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if s.db.Driver() == "pgx" {
			return tx.QueryRowContext(ctx, query+` RETURNING id`, codeHash, "", "admin", maxUses, 0, expires.Unix(), principal.ID, now.Unix()).Scan(&id)
		}
		result, err := tx.ExecContext(ctx, query, codeHash, "", "admin", maxUses, 0, expires.Unix(), principal.ID, now.Unix())
		if err == nil {
			id, err = result.LastInsertId()
		}
		return err
	})
	if err != nil {
		return serverAdminInviteResult{}, "", err
	}
	result := serverAdminInviteResult{InviteID: id, InviteURL: serverAdminInvitePath(token), ExpiresAt: expires, MaxUses: maxUses}
	return result, token, nil
}

func serverAdminInvitePath(token string) string {
	return "/server/auth/invite/server/" + url.PathEscape(token)
}

func (s *Server) handleServerAdminInviteAPI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/"+s.apiVersion()+"/server/auth/invite/server/"+chi.URLParam(r, "token") {
		s.handleServerAdminInviteAcceptanceAPI(w, r)
		return
	}
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "Authentication is required.")
		return
	}
	var request serverAdminInviteRequest
	if !decodeProfileJSON(w, r, &request) {
		writeProfileAPIError(w, http.StatusBadRequest, "The invitation request is invalid.")
		return
	}
	result, _, err := s.createServerAdminInvite(r.Context(), principal, request)
	if err != nil {
		writeProfileAPIError(w, http.StatusBadRequest, "The invitation could not be created.")
		return
	}
	s.auditRequest(r, "admin.invite_issued", principal.Username, map[string]any{"invite_id": result.InviteID, "expires_at": result.ExpiresAt, "max_uses": result.MaxUses})
	writeJSON(w, http.StatusCreated, map[string]any{"success": true, "data": result})
}

func (s *Server) validServerAdminInvite(ctx context.Context, token string) (int64, time.Time, error) {
	if s.db == nil || !s.db.HasUsersStore() || len(token) < 32 || len(token) > 128 {
		return 0, time.Time{}, sql.ErrNoRows
	}
	digest := sha256.Sum256([]byte(token))
	codeHash := hex.EncodeToString(digest[:])
	var id int64
	var expires int64
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT id,expires_at FROM invites WHERE code=? AND role='admin' AND revoked_at IS NULL AND expires_at>? AND (max_uses=0 OR use_count<max_uses)`), codeHash, time.Now().UTC().Unix()).Scan(&id, &expires)
	if err != nil {
		return 0, time.Time{}, sql.ErrNoRows
	}
	return id, time.Unix(expires, 0).UTC(), nil
}

func (s *Server) handleServerAdminInviteAcceptPage(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	if r.Method == http.MethodGet {
		_, _, err := s.validServerAdminInvite(r.Context(), token)
		if err != nil {
			s.writeFailure(w, r, http.StatusNotFound, "This invitation is unavailable.")
			return
		}
		s.renderServerAdminInviteForm(w, r, token, "")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.renderServerAdminInviteForm(w, r, token, "The form expired. Reload the page and try again.")
		return
	}
	username, email, password := r.FormValue("username"), r.FormValue("email"), r.FormValue("password")
	if _, err := s.acceptServerAdminInvite(r.Context(), r, token, username, email, password); err != nil {
		s.renderServerAdminInviteForm(w, r, token, "The invitation could not be completed. Check the account details and try again.")
		return
	}
	s.renderServerAdminInviteForm(w, r, "", "Your Server Admin account is ready. You can now sign in.")
}

func (s *Server) renderServerAdminInviteForm(w http.ResponseWriter, r *http.Request, token, message string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	lang := i18n.LangFromRequest(r)
	data := pageData{Lang: lang, Direction: i18n.Direction(lang), Title: "Accept Server Admin invitation", Description: "Create a Server Admin account.", Lead: "Choose your username, email address, and password.", Message: message, StatusCode: http.StatusOK, Action: r.URL.Path, Token: token, CSRF: s.csrfToken(w, r), Theme: themeFromRequest(r, s.cfg.Web.UI.Theme), Accent: s.cfg.Web.UI.Accent, RuntimeCSSURL: s.runtimeCSSURL(), BuildStamp: assetStamp(), BrandTitle: s.cfg.Server.Branding.Title}
	s.applySharedShellToPageData(w, r, &data)
	if data.BrandTitle == "" {
		data.BrandTitle = "postelyra"
	}
	tmpl, err := templates()
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The invitation page could not be rendered.")
		return
	}
	var out strings.Builder
	if err := tmpl.ExecuteTemplate(&out, "server-admin-invite", data); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The invitation page could not be rendered.")
		return
	}
	body := []byte(out.String())
	setHTMLResponseHeaders(w, r, body, http.StatusOK)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	writeResponse(w, body)
}

func (s *Server) handleServerAdminInviteAcceptanceAPI(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	if r.Method == http.MethodGet {
		_, expires, err := s.validServerAdminInvite(r.Context(), token)
		if err != nil {
			writeProfileAPIError(w, http.StatusNotFound, "This invitation is unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"valid": true, "expires_at": expires.Format(time.RFC3339)}})
		return
	}
	var input struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !decodeProfileJSON(w, r, &input) {
		writeProfileAPIError(w, http.StatusBadRequest, "The account details are invalid.")
		return
	}
	admin, err := s.acceptServerAdminInvite(r.Context(), r, token, input.Username, input.Email, input.Password)
	if err != nil {
		writeProfileAPIError(w, http.StatusBadRequest, "The invitation is unavailable or the account details are invalid.")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"admin": map[string]string{"username": admin.Username, "email": maskEmail(admin.Email)}, "status": "active"}})
}

type acceptedServerAdmin struct {
	Username string
	Email    string
}

func validServerAdminUsername(value string) bool {
	if len(value) < 2 || len(value) > 39 || value != strings.ToLower(value) || strings.Contains(value, "--") || strings.HasSuffix(value, "-") || config.IsReservedAdminUsername(value) || config.IsReservedIdentityName(value) {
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

func (s *Server) acceptServerAdminInvite(ctx context.Context, request *http.Request, token, username, email, password string) (acceptedServerAdmin, error) {
	username = strings.TrimSpace(username)
	if !validServerAdminUsername(username) {
		return acceptedServerAdmin{}, errors.New("invalid administrator username")
	}
	parsed, err := mail.ParseAddress(strings.TrimSpace(email))
	if err != nil || parsed.Address != strings.TrimSpace(email) || strings.ContainsAny(parsed.Address, "\r\n\x00") {
		return acceptedServerAdmin{}, errors.New("invalid administrator email")
	}
	email = strings.ToLower(parsed.Address)
	if err := config.ValidatePassword(password, s.cfg.Server.Security.Password); err != nil {
		return acceptedServerAdmin{}, err
	}
	passwordHash, err := auth.HashPassword(password)
	if err != nil {
		return acceptedServerAdmin{}, err
	}
	inviteID, _, err := s.validServerAdminInvite(ctx, token)
	if err != nil {
		return acceptedServerAdmin{}, err
	}
	digest := sha256.Sum256([]byte(token))
	codeHash := hex.EncodeToString(digest[:])
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC().Unix()
		consume := s.profileQuery(`UPDATE invites SET use_count=use_count+1 WHERE id=? AND code=? AND role='admin' AND revoked_at IS NULL AND expires_at>? AND (max_uses=0 OR use_count<max_uses)`)
		result, err := tx.ExecContext(ctx, consume, inviteID, codeHash, now)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return sql.ErrNoRows
		}
		var exists int
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT (SELECT COUNT(*) FROM admins WHERE lower(username)=lower(?)) + (SELECT COUNT(*) FROM admins WHERE lower(email)=lower(?)) + (SELECT COUNT(*) FROM users WHERE lower(email)=lower(?))`), username, email, email).Scan(&exists); err != nil {
			return err
		}
		if exists != 0 {
			return errors.New("username or email already exists")
		}
		insert := s.profileQuery(`INSERT INTO admins(username,password,password_changed_at,temporary_password,email,email_verified,role,is_primary,enabled,created_at,updated_at,source) VALUES(?,?,?,1,?,1,'admin',0,1,?,?, 'local')`)
		_, err = tx.ExecContext(ctx, insert, username, passwordHash, now, email, now, now)
		return err
	})
	if err != nil {
		return acceptedServerAdmin{}, err
	}
	s.auditRequest(request, "admin.invite_consumed", username, map[string]any{"invite_id": inviteID, "status": "active", "target_type": "admin"})
	return acceptedServerAdmin{Username: username, Email: email}, nil
}
