package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
)

type userEmailSettings struct {
	AccountEmail              string `json:"account_email"`
	AccountEmailVerified      bool   `json:"account_email_verified"`
	NotificationEmail         string `json:"notification_email,omitempty"`
	NotificationEmailVerified bool   `json:"notification_email_verified"`
}

type userEmailSettingsInput struct {
	Operation         string          `json:"operation"`
	Email             string          `json:"email,omitempty"`
	NotificationEmail string          `json:"notification_email,omitempty"`
	CurrentPassword   string          `json:"current_password,omitempty"`
	TOTPCode          string          `json:"totp_code,omitempty"`
	RecoveryCode      string          `json:"recovery_code,omitempty"`
	CeremonyID        string          `json:"ceremony_id,omitempty"`
	Credential        json.RawMessage `json:"credential,omitempty"`
}

type userEmailMFA interface {
	UserTOTPStatus(context.Context, int64) (bool, int, error)
	VerifyTOTP(string, int64, string) error
	UseRecoveryCode(string, int64, string) error
}

type userEmailPasskeyReauth interface {
	CompletePasskeyReauthentication(context.Context, string, int64, string, *http.Request) error
}

func (s *Server) handleUserEmailSettingsPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.Language(r)
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "email_settings.unavailable_user"))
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
		operation := ""
		switch strings.TrimSuffix(r.URL.Path, "/") {
		case "/users/settings/email/account":
			operation = "account"
		case "/users/settings/email/notification":
			operation = "notification"
		case "/users/settings/email/notification/remove":
			operation = "notification_remove"
		case "/users/settings/email/use-account":
			operation = "notification_remove"
			if value := r.FormValue("use_account_email"); value != "" && value != "on" {
				s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "email_settings.invalid_notification"))
				return
			}
		default:
			s.writeFailure(w, r, http.StatusNotFound, i18n.Translate(lang, "email_settings.unavailable"))
			return
		}
		input := userEmailSettingsInput{
			Operation: operation, Email: r.FormValue("email"), NotificationEmail: r.FormValue("email"),
			CurrentPassword: r.FormValue("current_password"), TOTPCode: r.FormValue("totp_code"), RecoveryCode: r.FormValue("recovery_code"), CeremonyID: r.FormValue("ceremony_id"),
		}
		if raw := r.FormValue("credential"); raw != "" {
			input.Credential = json.RawMessage(raw)
		}
		if err := s.applyUserEmailSettings(ctx, r, principal, input); err != nil {
			message = userEmailSettingsMessage(lang, err)
		} else {
			s.auditRequest(r, "user.email_settings_updated", principal.Username, map[string]interface{}{"user_id": principal.ID, "operation": input.Operation})
			http.Redirect(w, r, "/users/settings/email?saved="+url.QueryEscape(strings.TrimPrefix(input.Operation, "notification_")), http.StatusSeeOther)
			return
		}
	}
	settings, err := s.loadUserEmailSettings(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "email_settings.unavailable"))
		return
	}
	switch r.URL.Query().Get("saved") {
	case "account":
		if s.userEmailVerificationActive() {
			message = i18n.Translate(lang, "email_settings.account_verify")
		} else {
			message = i18n.Translate(lang, "email_settings.account_saved")
		}
	case "notification", "remove":
		if settings.NotificationEmail != "" && !settings.NotificationEmailVerified {
			message = i18n.Translate(lang, "email_settings.notification_verify")
		} else {
			message = i18n.Translate(lang, "email_settings.notification_saved")
		}
	}
	fields := []adminFormField{
		{Name: "email", Label: i18n.Translate(lang, "email_settings.new_account_email"), Type: "email", Value: settings.AccountEmail, Required: true},
		{Name: "current_password", Label: i18n.Translate(lang, "email_settings.current_password"), Type: "password", Required: true},
		{Name: "totp_code", Label: i18n.Translate(lang, "email_settings.authenticator"), Type: "text"},
		{Name: "recovery_code", Label: i18n.Translate(lang, "email_settings.recovery_key"), Type: "text"},
		{Name: "ceremony_id", Label: i18n.Translate(lang, "email_settings.passkey"), Type: "text"},
		{Name: "credential", Label: i18n.Translate(lang, "email_settings.passkey"), Type: "textarea"},
	}
	secondaryFields := []adminFormField{
		{Name: "email", Label: i18n.Translate(lang, "email_settings.notification_label"), Type: "email", Value: settings.NotificationEmail},
		{Name: "current_password", Label: i18n.Translate(lang, "email_settings.current_password"), Type: "password", Required: true},
	}
	accountStatus := i18n.Translate(lang, "email_settings.not_verified")
	if settings.AccountEmailVerified {
		accountStatus = i18n.Translate(lang, "email_settings.verified")
	}
	notificationStatus := i18n.Translate(lang, "email_settings.uses_account")
	if settings.NotificationEmail != "" {
		notificationStatus = i18n.Translate(lang, "email_settings.not_verified")
		if settings.NotificationEmailVerified {
			notificationStatus = i18n.Translate(lang, "email_settings.verified")
		}
		notificationStatus = settings.NotificationEmail + " · " + notificationStatus
	}
	useAccountEmailChecked := "false"
	if settings.NotificationEmail == "" {
		useAccountEmailChecked = "true"
	}
	page := pageData{
		ContentTemplate: "user-email-settings-content",
		Title:           i18n.Translate(lang, "email_settings.title"), Lead: i18n.Translate(lang, "email_settings.user_lead"), Parent: "/users/settings", ParentLabel: i18n.Translate(lang, "email_settings.settings_nav"),
		Items:        []string{useAccountEmailChecked},
		SectionTitle: i18n.Translate(lang, "email_settings.account_heading"), Fields: []pageField{
			{Label: i18n.Translate(lang, "email_settings.account_heading"), Value: settings.AccountEmail + " · " + accountStatus},
			{Label: i18n.Translate(lang, "email_settings.notification_heading"), Value: notificationStatus},
		}, Message: message,
		Form:           &adminForm{Action: r.URL.Path + "/account", Submit: i18n.Translate(lang, "email_settings.change_account"), Fields: fields},
		SecondaryForm:  &adminForm{Action: r.URL.Path + "/notification", Submit: i18n.Translate(lang, "email_settings.save_notification"), Fields: secondaryFields},
		TertiaryForm:   &adminForm{Action: r.URL.Path + "/notification/remove", Submit: i18n.Translate(lang, "email_settings.remove_notification")},
		QuaternaryForm: &adminForm{Action: r.URL.Path + "/use-account", Submit: i18n.Translate(lang, "email_settings.use_account_email"), Fields: []adminFormField{{Name: "use_account_email", Label: i18n.Translate(lang, "email_settings.use_account_email"), Type: "checkbox", Value: "on"}}},
	}
	s.renderPage(w, r, "user-email-settings", page)
}

func (s *Server) handleUserEmailSettingsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "user" || principal.ID < 1 {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A regular-user token is required.", `Bearer error="insufficient_scope"`)
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Email settings are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		settings, err := s.loadUserEmailSettings(ctx, principal.ID)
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
	if err := s.applyUserEmailSettings(ctx, r, principal, input); err != nil {
		writeProfileAPIError(w, http.StatusBadRequest, userEmailSettingsMessage(i18n.Language(r), err))
		return
	}
	settings, err := s.loadUserEmailSettings(ctx, principal.ID)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Email settings were updated but could not be loaded.")
		return
	}
	s.auditRequest(r, "user.email_settings_updated", principal.Username, map[string]interface{}{"user_id": principal.ID, "operation": input.Operation})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": settings})
}

func (s *Server) loadUserEmailSettings(ctx context.Context, userID int64) (userEmailSettings, error) {
	var result userEmailSettings
	var accountVerified, notificationVerified int
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT email,verified,COALESCE(notification_email,''),notification_email_verified FROM users WHERE id=?`), userID).Scan(&result.AccountEmail, &accountVerified, &result.NotificationEmail, &notificationVerified)
	if err != nil {
		return userEmailSettings{}, err
	}
	result.AccountEmailVerified = accountVerified != 0
	result.NotificationEmailVerified = notificationVerified != 0
	return result, nil
}

func (s *Server) applyUserEmailSettings(ctx context.Context, r *http.Request, principal Principal, input userEmailSettingsInput) error {
	switch input.Operation {
	case "notification":
		return s.updateUserNotificationEmail(ctx, r, principal, strings.TrimSpace(input.NotificationEmail), input.CurrentPassword)
	case "notification_remove":
		return s.clearUserNotificationEmail(ctx, principal.ID)
	case "account":
		return s.updateUserAccountEmail(ctx, r, principal, input)
	default:
		return errors.New("choose a valid email setting to update")
	}
}

func (s *Server) clearUserNotificationEmail(ctx context.Context, userID int64) error {
	if err := s.invalidateUserAddressVerification(ctx, userID, "notification"); err != nil {
		return errors.New("notification email verification could not be reset")
	}
	if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE users SET notification_email=NULL,notification_email_verified=1,updated_at=? WHERE id=?`), time.Now().UTC().Unix(), userID); err != nil {
		return errors.New("notification email could not be updated")
	}
	return nil
}

func (s *Server) updateUserNotificationEmail(ctx context.Context, r *http.Request, principal Principal, email, currentPassword string) error {
	if email != "" && !validEmail(email) {
		return errors.New("enter a valid notification email address")
	}
	var storedPassword string
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT password FROM users WHERE id=? AND enabled=1`), principal.ID).Scan(&storedPassword); err != nil {
		return errors.New("account authentication failed")
	}
	passwordOK, err := auth.VerifyPassword(storedPassword, currentPassword)
	if err != nil || !passwordOK {
		return errors.New("current password is incorrect")
	}
	if err := s.invalidateUserAddressVerification(ctx, principal.ID, "notification"); err != nil {
		return errors.New("notification email verification could not be reset")
	}
	verified := email == "" || !s.userEmailVerificationActive()
	if email != "" && !verified {
		if err := s.sendUserAddressVerification(ctx, r, principal.ID, principal.Username, email, "notification"); err != nil {
			if !errors.Is(err, errVerificationDeliveryUnavailable) {
				return errors.New("verification email could not be prepared")
			}
			verified = true
		}
	}
	if verified {
		if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE users SET notification_email=?,notification_email_verified=1,updated_at=? WHERE id=?`), nullableEmail(email), time.Now().UTC().Unix(), principal.ID); err != nil {
			return errors.New("notification email could not be updated")
		}
	}
	return nil
}

func (s *Server) updateUserAccountEmail(ctx context.Context, r *http.Request, principal Principal, input userEmailSettingsInput) error {
	email := strings.TrimSpace(input.Email)
	if !validEmail(email) {
		return errors.New("enter a valid account email address")
	}
	var storedPassword, currentEmail string
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT password,email FROM users WHERE id=? AND enabled=1`), principal.ID).Scan(&storedPassword, &currentEmail); err != nil {
		return errors.New("account authentication failed")
	}
	passwordOK, err := auth.VerifyPassword(storedPassword, input.CurrentPassword)
	if err != nil || !passwordOK {
		return errors.New("current password is incorrect")
	}
	if !strings.EqualFold(email, currentEmail) {
		var collisions int
		now := time.Now().UTC().Unix()
		query := `SELECT (SELECT COUNT(*) FROM users WHERE lower(email)=lower(?) AND id<>?) + (SELECT COUNT(*) FROM admins WHERE lower(email)=lower(?)) + (SELECT COUNT(*) FROM email_verifications WHERE lower(email)=lower(?) AND user_type='user' AND user_id<>? AND purpose='account' AND verified_at IS NULL AND expires_at>?) + (SELECT COUNT(*) FROM email_verifications WHERE lower(email)=lower(?) AND user_type='admin' AND purpose='account' AND verified_at IS NULL AND expires_at>?)`
		if err := usersRow(ctx, s.db, s.profileQuery(query), email, principal.ID, email, email, principal.ID, now, email, now).Scan(&collisions); err != nil {
			return errors.New("account email availability could not be checked")
		}
		if collisions > 0 {
			return errors.New("that account email address is already in use")
		}
	}
	if err := s.verifyUserEmailMFA(ctx, r, principal.ID, input); err != nil {
		return err
	}
	if strings.EqualFold(email, currentEmail) {
		return nil
	}
	if err := s.invalidateUserAddressVerification(ctx, principal.ID, "account"); err != nil {
		return errors.New("account email verification could not be reset")
	}
	if !s.userEmailVerificationActive() {
		if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE users SET email=?,verified=1,updated_at=? WHERE id=?`), email, time.Now().UTC().Unix(), principal.ID); err != nil {
			return errors.New("account email could not be updated")
		}
		return nil
	}
	if err := s.sendUserAddressVerification(ctx, r, principal.ID, principal.Username, email, "account"); err != nil {
		if !errors.Is(err, errVerificationDeliveryUnavailable) {
			return errors.New("verification email could not be prepared")
		}
		if _, updateErr := usersExec(ctx, s.db, s.profileQuery(`UPDATE users SET email=?,verified=1,updated_at=? WHERE id=?`), email, time.Now().UTC().Unix(), principal.ID); updateErr != nil {
			return errors.New("account email could not be updated")
		}
	}
	return nil
}

func (s *Server) invalidateUserAddressVerification(ctx context.Context, userID int64, emailType string) error {
	_, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM email_verifications WHERE user_type='user' AND user_id=? AND purpose=? AND verified_at IS NULL`), userID, emailType)
	return err
}

func (s *Server) verifyUserEmailMFA(ctx context.Context, r *http.Request, userID int64, input userEmailSettingsInput) error {
	manager, ok := s.auth.(userEmailMFA)
	if !ok {
		return errors.New("account MFA status is unavailable")
	}
	totpEnabled, _, err := manager.UserTOTPStatus(ctx, userID)
	if err != nil {
		return errors.New("account MFA status is unavailable")
	}
	passkeys, err := s.userPasskeys(ctx, userID)
	if err != nil {
		return errors.New("account MFA status is unavailable")
	}
	if !totpEnabled && len(passkeys) == 0 {
		return nil
	}
	if input.CeremonyID != "" && len(input.Credential) > 0 {
		manager, ok := s.auth.(userEmailPasskeyReauth)
		if !ok {
			return errors.New("passkey reauthentication is unavailable")
		}
		request, err := requestWithCredential(r, input.Credential)
		if err != nil {
			return errors.New("passkey reauthentication failed")
		}
		return manager.CompletePasskeyReauthentication(ctx, "user", userID, input.CeremonyID, request)
	}
	if totpEnabled {
		if input.TOTPCode != "" && manager.VerifyTOTP("user", userID, strings.TrimSpace(input.TOTPCode)) == nil {
			return nil
		}
		if input.RecoveryCode != "" && manager.UseRecoveryCode("user", userID, strings.TrimSpace(input.RecoveryCode)) == nil {
			return nil
		}
	}
	return errors.New("confirm this account email change with an enrolled MFA method")
}

func (s *Server) userPasskeys(ctx context.Context, userID int64) ([]auth.PasskeyInfo, error) {
	passkeys := make([]auth.PasskeyInfo, 0)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,name,created_at,last_used FROM passkeys WHERE user_type='user' AND user_id=? AND state='active'`), []any{userID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var credential auth.PasskeyInfo
			var lastUsed sql.NullInt64
			if err := rows.Scan(&credential.ID, &credential.Name, &credential.CreatedAt, &lastUsed); err != nil {
				return err
			}
			if lastUsed.Valid {
				credential.LastUsed = &lastUsed.Int64
			}
			passkeys = append(passkeys, credential)
		}
		return rows.Err()
	})
	return passkeys, err
}

func (s *Server) userEmailVerificationActive() bool {
	return s.emailVerificationRequired() && s.emailTransportAvailable()
}

func (s *Server) sendUserAddressVerification(ctx context.Context, r *http.Request, userID int64, username, email, emailType string) error {
	return s.sendUserVerificationType(ctx, r, userID, username, email, emailType)
}

func nullableEmail(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func userEmailSettingsMessage(lang string, err error) string {
	return emailSettingsError(lang, err)
}

func emailSettingsError(lang string, err error) string {
	if err == nil {
		return i18n.Translate(lang, "email_settings.unavailable")
	}
	keys := map[string]string{
		"choose a valid email setting to update":                        "invalid_operation",
		"enter a valid notification email address":                      "invalid_notification_email",
		"notification email could not be loaded":                        "notification_update",
		"notification email verification could not be reset":            "notification_update",
		"notification email could not be updated":                       "notification_update",
		"verification email could not be prepared":                      "verification_prepare",
		"enter a valid account email address":                           "invalid_account_email",
		"an account email address is required":                          "account_required",
		"account authentication failed":                                 "auth_failed",
		"current password is incorrect":                                 "password_incorrect",
		"account email availability could not be checked":               "email_check",
		"that account email address is already in use":                  "email_taken",
		"account email verification could not be reset":                 "account_update",
		"account email could not be updated":                            "account_update",
		"account MFA status is unavailable":                             "mfa_unavailable",
		"passkey reauthentication is unavailable":                       "passkey_unavailable",
		"passkey reauthentication failed":                               "passkey_failed",
		"confirm this account email change with an enrolled MFA method": "mfa_required",
	}
	if key, ok := keys[err.Error()]; ok {
		return i18n.Translate(lang, "email_settings."+key)
	}
	return i18n.Translate(lang, "email_settings.unavailable")
}
