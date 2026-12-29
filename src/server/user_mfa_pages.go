package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/logger"
)

type userMFAManager interface {
	UserTOTPStatus(context.Context, int64) (bool, int, error)
	BeginUserTOTPSetup(context.Context, int64, string) (string, string, error)
	PendingTOTPSetup(context.Context, string, int64) (string, string, error)
	EnableUserTOTPWithAcknowledgment(context.Context, int64, string) (auth.RecoveryKeyIssuance, error)
	AcknowledgeRecoveryKeys(context.Context, string, int64, string, bool) error
	RegenerateUserRecoveryCodes(context.Context, int64, string) ([]string, error)
	DisableUserTOTP(context.Context, int64, string, string) error
}

func (s *Server) handleUserTOTPPage(w http.ResponseWriter, r *http.Request) {
	tr := func(key string) string { return i18n.Translate(i18n.LangFromRequest(r), "user_security."+key) }
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, tr("mfa_unavailable"))
		return
	}
	manager, ok := s.auth.(userMFAManager)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, tr("mfa_unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, tr("csrf"))
			return
		}
		operation := r.FormValue("operation")
		if operation == "" {
			switch r.URL.Path {
			case "/users/security/2fa/start":
				operation = "begin"
			case "/users/security/2fa/verify":
				operation = "enable"
			}
		}
		switch operation {
		case "begin":
			secret, uri, err := manager.BeginUserTOTPSetup(ctx, principal.ID, r.FormValue("current_password"))
			if err != nil && !errors.Is(err, auth.ErrAccountReauthenticationFailed) {
				s.writeFailure(w, r, http.StatusServiceUnavailable, tr("mfa_unavailable"))
				return
			}
			if err != nil {
				s.renderUserTOTPPage(w, r, principal, manager, "totp_setup_failed", nil, "", "")
				return
			}
			s.renderUserTOTPPage(w, r, principal, manager, "totp_setup_started", nil, secret, uri)
			return
		case "enable":
			issuance, err := manager.EnableUserTOTPWithAcknowledgment(ctx, principal.ID, r.FormValue("totp_code"))
			if errors.Is(err, auth.ErrInvalidTOTPCode) || errors.Is(err, auth.ErrTOTPSetupNotPending) {
				secret, uri, pendingErr := manager.PendingTOTPSetup(ctx, "user", principal.ID)
				if pendingErr != nil && !errors.Is(pendingErr, auth.ErrTOTPSetupNotPending) {
					s.writeFailure(w, r, http.StatusServiceUnavailable, tr("mfa_unavailable"))
					return
				}
				s.renderUserTOTPPage(w, r, principal, manager, "totp_code_invalid", nil, secret, uri)
				return
			}
			if err != nil || len(issuance.Codes) == 0 {
				s.writeFailure(w, r, http.StatusServiceUnavailable, tr("mfa_unavailable"))
				return
			}
			s.renderUserTOTPPage(w, r, principal, manager, "recovery_keys_ack_required", issuance.Codes, "", "", issuance.AcknowledgmentID)
			return
		case "disable":
			code, recoveryKey := strings.TrimSpace(r.FormValue("totp_code")), strings.TrimSpace(r.FormValue("recovery_key"))
			if r.FormValue("current_password") == "" || (code == "") == (recoveryKey == "") {
				s.writeFailure(w, r, http.StatusUnprocessableEntity, tr("mfa_disable_failed"))
				return
			}
			verifier, ok := s.auth.(interface {
				VerifyUserPassword(context.Context, int64, string) error
			})
			if !ok || verifier.VerifyUserPassword(ctx, principal.ID, r.FormValue("current_password")) != nil {
				s.writeFailure(w, r, http.StatusUnprocessableEntity, tr("mfa_disable_failed"))
				return
			}
			if err := manager.DisableUserTOTP(ctx, principal.ID, code, recoveryKey); err != nil {
				s.renderUserTOTPPage(w, r, principal, manager, "mfa_disable_failed", nil, "", "")
				return
			}
			if err := s.createUserNotification(ctx, principal.ID, "2fa_disabled", "security", "Two-factor authentication disabled", "Two-factor sign-in was disabled for your account.", "/users/security/2fa"); err != nil {
				logger.Warn("user two-factor disablement notification could not be stored")
			}
			s.auditRequest(r, "user.mfa_disabled", principal.Username, map[string]interface{}{"user_id": principal.ID})
			http.Redirect(w, r, "/users/security?mfa=disabled", http.StatusSeeOther)
			return
		default:
			s.writeFailure(w, r, http.StatusBadRequest, tr("invalid_mfa_operation"))
			return
		}
	}
	s.renderUserTOTPPage(w, r, principal, manager, "", nil, "", "")
}

func (s *Server) renderUserTOTPPage(w http.ResponseWriter, r *http.Request, principal Principal, manager userMFAManager, message string, recoveryCodes []string, secret, uri string, acknowledgmentIDs ...string) {
	lang := i18n.LangFromRequest(r)
	tr := func(key string) string { return i18n.Translate(lang, "user_security."+key) }
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	enabled, remaining, err := manager.UserTOTPStatus(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, tr("mfa_unavailable"))
		return
	}
	fields := []pageField{{Label: tr("status"), Value: tr("not_enabled")}}
	form := &adminForm{Action: "/users/security/2fa/start", Submit: tr("setup_authenticator"), SubmitName: "operation", SubmitValue: "begin", Fields: []adminFormField{{Name: "current_password", Label: tr("confirm_password"), Type: "password", Required: true}}}
	if enabled {
		fields[0].Value = tr("enabled")
		fields = append(fields, pageField{Label: tr("keys_remaining"), Value: formatInt(int64(remaining))})
		form = &adminForm{Action: "/users/security/2fa", Submit: tr("disable_mfa"), SubmitName: "operation", SubmitValue: "disable", Fields: []adminFormField{{Name: "current_password", Label: tr("confirm_password"), Type: "password", Required: true}, {Name: "totp_code", Label: tr("authenticator_code_optional"), Type: "text"}, {Name: "recovery_key", Label: tr("recovery_key_optional"), Type: "text"}}}
	} else if remaining > 0 {
		fields = append(fields, pageField{Label: tr("setup"), Value: tr("pending_acknowledgment")})
	}
	pageQRCode := ""
	if secret != "" {
		qrCode, err := qrCodeDataURI(uri)
		if err != nil {
			s.writeFailure(w, r, http.StatusInternalServerError, tr("mfa_unavailable"))
			return
		}
		pageQRCode = qrCode
		fields = append(fields, pageField{Label: tr("authenticator_secret"), Value: secret}, pageField{Label: tr("provisioning_uri"), Value: uri})
		form = &adminForm{Action: "/users/security/2fa/verify", Submit: tr("verify_authenticator"), SubmitName: "operation", SubmitValue: "enable", Fields: []adminFormField{{Name: "totp_code", Label: tr("current_totp_code"), Type: "text", Required: true}}}
	}
	for index, code := range recoveryCodes {
		fields = append(fields, pageField{Label: i18n.TranslateFormat(lang, "user_security.recovery_key_number", map[string]string{"number": formatInt(int64(index + 1))}), Value: code})
	}
	if len(recoveryCodes) > 0 {
		ackID := ""
		if len(acknowledgmentIDs) > 0 {
			ackID = acknowledgmentIDs[0]
		}
		form = &adminForm{Action: "/users/security/recovery-keys/ack", Submit: tr("ack_recovery_keys"), Fields: []adminFormField{{Name: "acknowledgement_id", Type: "hidden", Value: ackID}, {Name: "acknowledged", Label: tr("saved_recovery_keys"), Type: "checkbox", Value: "true", Required: true}}}
	}
	page := pageData{
		Title: tr("mfa"), Lead: tr("mfa_lead"), Parent: "/users/security", ParentLabel: tr("account_security"),
		SectionTitle: tr("authenticator_app"), Fields: fields, Form: form, Message: tr(message),
		SetupQR: pageQRCode,
	}
	s.renderPage(w, r, "preferences", page)
}

func (s *Server) handleUserRecoveryAcknowledgment(w http.ResponseWriter, r *http.Request) {
	tr := func(key string) string { return i18n.Translate(i18n.LangFromRequest(r), "user_security."+key) }
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, tr("recovery_ack_unavailable"))
		return
	}
	manager, ok := s.auth.(userMFAManager)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, tr("recovery_ack_unavailable"))
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, tr("csrf"))
		return
	}
	if !formBool(r, "acknowledged") {
		s.writeFailure(w, r, http.StatusBadRequest, tr("confirm_saved_keys"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := manager.AcknowledgeRecoveryKeys(ctx, "user", principal.ID, r.FormValue("acknowledgement_id"), formBool(r, "acknowledged")); err != nil {
		s.writeFailure(w, r, http.StatusConflict, tr("recovery_ack_failed"))
		return
	}
	if err := s.createUserNotification(ctx, principal.ID, "2fa_enabled", "security", "Two-factor authentication enabled", "Two-factor sign-in was enabled for your account.", "/users/security/2fa"); err != nil {
		logger.Warn("user two-factor enablement notification could not be stored")
	}
	s.auditRequest(r, "user.mfa_enabled", principal.Username, map[string]interface{}{"user_id": principal.ID})
	http.Redirect(w, r, "/users/security?mfa=enabled", http.StatusSeeOther)
}

func (s *Server) handleUserRecoveryPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	tr := func(key string) string { return i18n.Translate(lang, "user_security."+key) }
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, tr("recovery_unavailable"))
		return
	}
	manager, ok := s.auth.(userMFAManager)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, tr("recovery_unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var message string
	var recoveryCodes []string
	var err error
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, tr("csrf"))
			return
		}
		recoveryCodes, err = manager.RegenerateUserRecoveryCodes(ctx, principal.ID, r.FormValue("totp_code"))
		if err != nil && !errors.Is(err, auth.ErrInvalidTOTPCode) && !errors.Is(err, auth.ErrTOTPNotEnabled) {
			s.writeFailure(w, r, http.StatusServiceUnavailable, tr("recovery_status_unavailable"))
			return
		}
		if err != nil {
			message = tr("recovery_replace_failed")
		} else {
			message = tr("recovery_replace_success")
			s.auditRequest(r, "user.mfa_recovery_regenerated", principal.Username, map[string]interface{}{"user_id": principal.ID})
		}
	}
	enabled, remaining, err := manager.UserTOTPStatus(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, tr("recovery_status_unavailable"))
		return
	}
	fields := []pageField{{Label: tr("mfa"), Value: tr("not_enabled")}, {Label: tr("keys_remaining"), Value: "0"}}
	if enabled {
		fields[0].Value = tr("enabled")
		fields[1].Value = formatInt(int64(remaining))
	}
	if enabled && remaining > 0 && remaining <= 2 {
		fields = append(fields, pageField{Label: tr("warning"), Value: tr("few_keys_warning")})
	}
	for index, code := range recoveryCodes {
		fields = append(fields, pageField{Label: i18n.TranslateFormat(lang, "user_security.recovery_key_number", map[string]string{"number": formatInt(int64(index + 1))}), Value: code})
	}
	page := pageData{Title: tr("recovery"), Lead: tr("recovery_lead"), Parent: "/users/security", ParentLabel: tr("account_security"), SectionTitle: tr("recovery_status"), Fields: fields, Message: message}
	if enabled && len(recoveryCodes) == 0 {
		page.Form = &adminForm{Action: r.URL.Path, Submit: tr("replace_recovery_keys"), SubmitName: "operation", SubmitValue: "regenerate", Fields: []adminFormField{{Name: "totp_code", Label: tr("current_totp_code"), Type: "text", Required: true}}}
	}
	s.renderPage(w, r, "preferences", page)
}

type userMFAAPIInput struct {
	Password         string `json:"current_password"`
	Code             string `json:"code"`
	TOTPCode         string `json:"totp_code"`
	RecoveryKey      string `json:"recovery_key"`
	AcknowledgmentID string `json:"acknowledgement_id"`
	Acknowledged     *bool  `json:"acknowledged"`
}

func (s *Server) handleUserMFAAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "user" || principal.ID < 1 {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A regular-user token is required.", `Bearer error="insufficient_scope"`)
		return
	}
	manager, ok := s.auth.(userMFAManager)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Two-factor settings are not available.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/2fa"):
		enabled, remaining, err := manager.UserTOTPStatus(ctx, principal.ID)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Two-factor status is not available.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"totp_enabled": enabled, "recovery_keys_remaining": remaining, "setup_pending": !enabled && remaining > 0}})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/2fa/start"):
		var input userMFAAPIInput
		if !decodeProfileJSON(w, r, &input) || strings.TrimSpace(input.Password) == "" {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "A password is required to begin setup.", "")
			return
		}
		secret, uri, err := manager.BeginUserTOTPSetup(ctx, principal.ID, input.Password)
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "SETUP_FAILED", "Two-factor setup could not be started.", "")
			return
		}
		qrCode, err := qrCodeBase64(uri)
		if err != nil {
			writeBearerError(w, http.StatusInternalServerError, "QR_CODE_FAILED", "TOTP QR code could not be generated.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"status": "pending_setup", "secret": secret, "otpauth_url": uri, "qr_code": qrCode}})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/2fa/verify"):
		var input userMFAAPIInput
		if !decodeProfileJSON(w, r, &input) || strings.TrimSpace(input.Code) == "" {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "An authenticator code is required.", "")
			return
		}
		issuance, err := manager.EnableUserTOTPWithAcknowledgment(ctx, principal.ID, input.Code)
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_TOTP", "The code is invalid or setup expired.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"setup_pending": true, "recovery_keys": issuance.Codes, "acknowledgement_id": issuance.AcknowledgmentID, "status": "pending_ack"}})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/recovery-keys/ack"):
		var input userMFAAPIInput
		if !decodeProfileJSON(w, r, &input) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "An empty JSON object is required.", "")
			return
		}
		if input.Acknowledged == nil || !*input.Acknowledged || strings.TrimSpace(input.AcknowledgmentID) == "" {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "An acknowledgment ID and true acknowledgment are required.", "")
			return
		}
		if err := manager.AcknowledgeRecoveryKeys(ctx, "user", principal.ID, input.AcknowledgmentID, *input.Acknowledged); err != nil {
			writeBearerError(w, http.StatusConflict, "ACKNOWLEDGMENT_FAILED", "Recovery-key acknowledgment failed or setup expired.", "")
			return
		}
		if err := s.createUserNotification(ctx, principal.ID, "2fa_enabled", "security", "Two-factor authentication enabled", "Two-factor sign-in was enabled for your account.", "/users/security/2fa"); err != nil {
			logger.Warn("user two-factor enablement notification could not be stored")
		}
		s.auditRequest(r, "user.mfa_enabled", principal.Username, map[string]interface{}{"user_id": principal.ID, "source": "api"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"totp_enabled": true}})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/2fa/disable"):
		var input userMFAAPIInput
		if !decodeProfileJSON(w, r, &input) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Provide exactly one authenticator code or recovery code.", "")
			return
		}
		code := input.Code
		if code == "" {
			code = input.TOTPCode
		}
		if strings.TrimSpace(input.Password) == "" || code == "" && input.RecoveryKey == "" || code != "" && input.RecoveryKey != "" {
			writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Provide a current password and exactly one authenticator code or recovery key.", "")
			return
		}
		verifier, ok := s.auth.(interface {
			VerifyUserPassword(context.Context, int64, string) error
		})
		if !ok || verifier.VerifyUserPassword(ctx, principal.ID, input.Password) != nil {
			writeBearerError(w, http.StatusUnauthorized, "REAUTHENTICATION_FAILED", "Two-factor authentication could not be disabled.", "")
			return
		}
		if err := manager.DisableUserTOTP(ctx, principal.ID, code, input.RecoveryKey); err != nil {
			writeBearerError(w, http.StatusBadRequest, "MFA_FAILED", "Two-factor authentication could not be disabled.", "")
			return
		}
		if err := s.createUserNotification(ctx, principal.ID, "2fa_disabled", "security", "Two-factor authentication disabled", "Two-factor sign-in was disabled for your account.", "/users/security/2fa"); err != nil {
			logger.Warn("user two-factor disablement notification could not be stored")
		}
		s.auditRequest(r, "user.mfa_disabled", principal.Username, map[string]interface{}{"user_id": principal.ID, "source": "api"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"totp_enabled": false}})
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/recovery"):
		enabled, remaining, err := manager.UserTOTPStatus(ctx, principal.ID)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Recovery-key status is not available.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"totp_enabled": enabled, "remaining": remaining, "warning": enabled && remaining > 0 && remaining <= 2}})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/recovery/regenerate"):
		var input userMFAAPIInput
		if !decodeProfileJSON(w, r, &input) || input.Code == "" {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "A current totp_code is required.", "")
			return
		}
		codes, err := manager.RegenerateUserRecoveryCodes(ctx, principal.ID, input.Code)
		if err != nil {
			status := http.StatusBadRequest
			code := "REGENERATION_FAILED"
			if !errors.Is(err, auth.ErrInvalidTOTPCode) && !errors.Is(err, auth.ErrTOTPNotEnabled) {
				status = http.StatusServiceUnavailable
				code = "UNAVAILABLE"
			}
			writeBearerError(w, status, code, "Recovery keys could not be regenerated.", "")
			return
		}
		s.auditRequest(r, "user.mfa_recovery_regenerated", principal.Username, map[string]interface{}{"user_id": principal.ID, "source": "api"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": codes}})
	default:
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
	}
}
