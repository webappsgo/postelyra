package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

type adminEmailSettings struct {
	AccountEmail              string `json:"account_email"`
	AccountEmailVerified      bool   `json:"account_email_verified"`
	NotificationEmail         string `json:"notification_email,omitempty"`
	NotificationEmailVerified bool   `json:"notification_email_verified"`
}

type adminEmailMFAManager interface {
	TOTPStatus(context.Context, int64) (bool, int, error)
	VerifyTOTP(string, int64, string) error
	UseRecoveryCode(string, int64, string) error
}

func (s *Server) handleAdminEmailSettingsPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.Language(r)
	principal, ok := s.adminSelfPrincipal(w, r)
	if !ok {
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "email_settings.unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "email_settings.csrf"))
			return
		}
		input := userEmailSettingsInput{
			Operation: r.FormValue("operation"), Email: r.FormValue("email"), NotificationEmail: r.FormValue("notification_email"),
			CurrentPassword: r.FormValue("current_password"), TOTPCode: r.FormValue("totp_code"), RecoveryCode: r.FormValue("recovery_code"), CeremonyID: r.FormValue("ceremony_id"),
		}
		if input.Operation == "notification" {
			useAccountEmail, parseErr := config.ParseBool(r.FormValue("use_account_email"), false)
			if parseErr != nil {
				s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "email_settings.invalid_notification"))
				return
			}
			if useAccountEmail {
				input.NotificationEmail = ""
			}
		}
		if raw := r.FormValue("credential"); raw != "" {
			input.Credential = json.RawMessage(raw)
		}
		if err := s.applyAdminEmailSettings(ctx, r, principal, input); err != nil {
			message = adminEmailSettingsMessage(lang, err)
		} else {
			s.auditRequest(r, "admin.email_settings_updated", principal.Username, map[string]interface{}{"admin_id": principal.ID, "operation": input.Operation})
			http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
			return
		}
	}
	settings, err := s.loadAdminEmailSettings(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "email_settings.unavailable"))
		return
	}
	if r.URL.Query().Get("saved") == "1" {
		message = i18n.Translate(lang, "email_settings.admin_saved")
	}
	accountStatus := i18n.Translate(lang, "email_settings.not_verified")
	if settings.AccountEmailVerified {
		accountStatus = i18n.Translate(lang, "email_settings.verified")
	}
	notificationStatus := i18n.Translate(lang, "email_settings.uses_account")
	if settings.NotificationEmail != "" {
		notificationStatus = settings.NotificationEmail + " · " + i18n.Translate(lang, "email_settings.not_verified")
		if settings.NotificationEmailVerified {
			notificationStatus = settings.NotificationEmail + " · " + i18n.Translate(lang, "email_settings.verified")
		}
	}
	page := adminPageData{
		Title: i18n.Translate(lang, "email_settings.title"), Lead: i18n.Translate(lang, "email_settings.admin_lead"),
		SectionTitle: i18n.Translate(lang, "email_settings.account_heading"), AdminRoot: "/server/" + s.cfg.Server.AdminPath, Message: message,
		Fields: []pageField{{Label: i18n.Translate(lang, "email_settings.account_heading"), Value: emailDisplay(settings.AccountEmail, accountStatus)}, {Label: i18n.Translate(lang, "email_settings.notification_heading"), Value: notificationStatus}},
		Form: &adminForm{Action: r.URL.Path, Submit: i18n.Translate(lang, "email_settings.change_account"), Fields: []adminFormField{
			{Name: "email", Label: i18n.Translate(lang, "email_settings.new_account_email"), Type: "email", Required: true},
			{Name: "current_password", Label: i18n.Translate(lang, "email_settings.current_password"), Type: "password", Required: true},
			{Name: "totp_code", Label: i18n.Translate(lang, "email_settings.authenticator")},
			{Name: "recovery_code", Label: i18n.Translate(lang, "email_settings.recovery_key")},
		}},
		SecondaryForm: &adminForm{Action: r.URL.Path, Submit: i18n.Translate(lang, "email_settings.save_notification"), Fields: []adminFormField{{Name: "notification_email", Label: i18n.Translate(lang, "email_settings.notification_label"), Type: "email", Value: settings.NotificationEmail}}},
	}
	s.renderAdminPage(w, r, page)
}

func adminEmailSettingsMessage(lang string, err error) string {
	return emailSettingsError(lang, err)
}

func (s *Server) handleAdminEmailSettingsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "admin" || principal.ID < 1 || chi.URLParam(r, "admin_username") != principal.Username {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Not found.", "")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Email settings are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		settings, err := s.loadAdminEmailSettings(ctx, principal.ID)
		if err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Email settings are unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": settings})
		return
	}
	if r.Method != http.MethodPatch {
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	var input userEmailSettingsInput
	if !decodeProfileJSON(w, r, &input) {
		writeProfileAPIError(w, http.StatusBadRequest, "Email settings request is invalid.")
		return
	}
	if err := s.applyAdminEmailSettings(ctx, r, principal, input); err != nil {
		writeProfileAPIError(w, http.StatusBadRequest, adminEmailSettingsMessage(i18n.Language(r), err))
		return
	}
	settings, err := s.loadAdminEmailSettings(ctx, principal.ID)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Email settings were updated but could not be loaded.")
		return
	}
	s.auditRequest(r, "admin.email_settings_updated", principal.Username, map[string]interface{}{"admin_id": principal.ID, "operation": input.Operation})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": settings})
}

func (s *Server) loadAdminEmailSettings(ctx context.Context, adminID int64) (adminEmailSettings, error) {
	var result adminEmailSettings
	var accountVerified, notificationVerified int
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT COALESCE(email,''),email_verified,COALESCE(notification_email,''),notification_email_verified FROM admins WHERE id=? AND enabled=1`), adminID).Scan(&result.AccountEmail, &accountVerified, &result.NotificationEmail, &notificationVerified)
	if err != nil {
		return adminEmailSettings{}, err
	}
	result.AccountEmailVerified = accountVerified != 0
	result.NotificationEmailVerified = notificationVerified != 0
	return result, nil
}

func (s *Server) applyAdminEmailSettings(ctx context.Context, r *http.Request, principal Principal, input userEmailSettingsInput) error {
	switch input.Operation {
	case "notification":
		return s.updateAdminNotificationEmail(ctx, r, principal, strings.TrimSpace(input.NotificationEmail))
	case "account":
		return s.updateAdminAccountEmail(ctx, r, principal, input)
	default:
		return errors.New("choose a valid email setting to update")
	}
}

func (s *Server) updateAdminNotificationEmail(ctx context.Context, r *http.Request, principal Principal, email string) error {
	if email != "" && !validEmail(email) {
		return errors.New("enter a valid notification email address")
	}
	verified := email == "" || !s.userEmailVerificationActive()
	if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE admins SET notification_email=?,notification_email_verified=?,updated_at=? WHERE id=? AND enabled=1`), nullableEmail(email), boolInt(verified), time.Now().UTC().Unix(), principal.ID); err != nil {
		return errors.New("notification email could not be updated")
	}
	if email != "" && !verified {
		if err := s.sendAddressVerification(ctx, r, "admin", principal.ID, principal.Username, email, "notification"); err != nil {
			if !errors.Is(err, errVerificationDeliveryUnavailable) {
				return errors.New("verification email could not be prepared")
			}
			_, _ = usersExec(ctx, s.db, s.profileQuery(`UPDATE admins SET notification_email_verified=1,updated_at=? WHERE id=? AND notification_email=?`), time.Now().UTC().Unix(), principal.ID, email)
		}
	}
	return nil
}

func (s *Server) updateAdminAccountEmail(ctx context.Context, r *http.Request, principal Principal, input userEmailSettingsInput) error {
	email := strings.TrimSpace(input.Email)
	if !validEmail(email) {
		return errors.New("enter a valid account email address")
	}
	if email == "" {
		return errors.New("an account email address is required")
	}
	var encodedPassword, currentEmail string
	var emailVerified int
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT password,COALESCE(email,''),email_verified FROM admins WHERE id=? AND enabled=1`), principal.ID).Scan(&encodedPassword, &currentEmail, &emailVerified); err != nil {
		return errors.New("account authentication failed")
	}
	valid, err := auth.VerifyPassword(encodedPassword, input.CurrentPassword)
	if err != nil || !valid {
		return errors.New("current password is incorrect")
	}
	var collisions int
	now := time.Now().UTC().Unix()
	collisionQuery := `SELECT (SELECT COUNT(*) FROM admins WHERE lower(email)=lower(?) AND id<>?) + (SELECT COUNT(*) FROM users WHERE lower(email)=lower(?)) + (SELECT COUNT(*) FROM email_verifications WHERE lower(email)=lower(?) AND user_type='admin' AND user_id<>? AND purpose='account' AND verified_at IS NULL AND expires_at>?) + (SELECT COUNT(*) FROM email_verifications WHERE lower(email)=lower(?) AND user_type='user' AND purpose='account' AND verified_at IS NULL AND expires_at>?)`
	if err := usersRow(ctx, s.db, s.profileQuery(collisionQuery), email, principal.ID, email, email, principal.ID, now, email, now).Scan(&collisions); err != nil {
		return errors.New("account email availability could not be checked")
	}
	if collisions > 0 {
		return errors.New("that account email address is already in use")
	}
	if err := s.verifyAdminEmailMFA(ctx, r, principal.ID, input); err != nil {
		return err
	}
	if email == currentEmail && emailVerified != 0 {
		return nil
	}
	if !s.userEmailVerificationActive() {
		_, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE admins SET email=?,email_verified=1,updated_at=? WHERE id=? AND enabled=1`), email, time.Now().UTC().Unix(), principal.ID)
		if err != nil {
			return errors.New("account email could not be updated")
		}
		return nil
	}
	if err := s.sendAddressVerification(ctx, r, "admin", principal.ID, principal.Username, email, "account"); err != nil {
		if !errors.Is(err, errVerificationDeliveryUnavailable) {
			return errors.New("verification email could not be prepared")
		}
		if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE admins SET email=?,email_verified=1,updated_at=? WHERE id=? AND enabled=1`), email, time.Now().UTC().Unix(), principal.ID); err != nil {
			return errors.New("account email could not be updated")
		}
	}
	return nil
}

func (s *Server) verifyAdminEmailMFA(ctx context.Context, r *http.Request, adminID int64, input userEmailSettingsInput) error {
	manager, ok := s.auth.(adminEmailMFAManager)
	if !ok {
		return errors.New("account MFA status is unavailable")
	}
	totpEnabled, _, err := manager.TOTPStatus(ctx, adminID)
	if err != nil {
		return errors.New("account MFA status is unavailable")
	}
	passkeyManager, ok := s.auth.(passkeyManager)
	if !ok {
		return errors.New("account MFA status is unavailable")
	}
	passkeys, err := passkeyManager.Passkeys(ctx, "admin", adminID)
	if err != nil {
		return errors.New("account MFA status is unavailable")
	}
	if !totpEnabled && len(passkeys) == 0 {
		return nil
	}
	if input.CeremonyID != "" && len(input.Credential) > 0 {
		manager, ok := s.auth.(passkeyReauthenticationManager)
		if !ok {
			return errors.New("passkey reauthentication is unavailable")
		}
		request, err := requestWithCredential(r, input.Credential)
		if err != nil {
			return errors.New("passkey reauthentication failed")
		}
		return manager.CompletePasskeyReauthentication(ctx, "admin", adminID, input.CeremonyID, request)
	}
	if totpEnabled {
		if input.TOTPCode != "" && manager.VerifyTOTP("admin", adminID, strings.TrimSpace(input.TOTPCode)) == nil {
			return nil
		}
		if input.RecoveryCode != "" && manager.UseRecoveryCode("admin", adminID, strings.TrimSpace(input.RecoveryCode)) == nil {
			return nil
		}
	}
	return errors.New("confirm this account email change with an enrolled MFA method")
}

func emailDisplay(email, status string) string {
	if email == "" {
		return "Not set · " + status
	}
	return email + " · " + status
}
