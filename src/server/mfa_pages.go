package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

type adminMFAManager interface {
	TOTPStatus(context.Context, int64) (bool, int, error)
	BeginTOTPSetup(context.Context, int64, string) (string, string, error)
	PendingTOTPSetup(context.Context, string, int64) (string, string, error)
	EnableTOTPWithAcknowledgment(context.Context, int64, string) (auth.RecoveryKeyIssuance, error)
	AcknowledgeRecoveryKeys(context.Context, string, int64, string, bool) error
	RegenerateRecoveryCodes(context.Context, int64, string) ([]string, error)
	DisableTOTP(context.Context, int64, string, string) error
}

type adminRecoveryKeyRegenerator interface {
	RegenerateAdminRecoveryCodes(context.Context, int64) ([]string, error)
}

func (s *Server) verifyAdminRecoveryKeyReauthentication(ctx context.Context, r *http.Request, principal Principal, input adminProfileTokenInput) error {
	return s.verifyAdminSensitiveOperationReauthentication(ctx, r, principal, input, true)
}

func (s *Server) handleAdminSecurity(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	tr := func(key string) string { return i18n.Translate(lang, "user_security."+key) }
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, tr("mfa_unavailable"))
		return
	}
	if username := chi.URLParam(r, "admin_username"); username != "" && username != principal.Username {
		s.writeFailure(w, r, http.StatusNotFound, tr("mfa_unavailable"))
		return
	}
	manager, ok := s.auth.(adminMFAManager)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, tr("mfa_unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	message := ""
	var secret, otpURL string
	var recoveryCodes []string
	var acknowledgmentID string
	var setupQR string
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 12*1024)
		if err := r.ParseForm(); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, tr("csrf"))
			return
		}
		operation := r.FormValue("operation")
		if operation == "" {
			switch {
			case strings.HasSuffix(r.URL.Path, "/totp/setup"):
				operation = "begin"
			case strings.HasSuffix(r.URL.Path, "/totp/verify"):
				operation = "enable"
			case strings.HasSuffix(r.URL.Path, "/totp/disable"):
				operation = "disable"
			case strings.HasSuffix(r.URL.Path, "/totp/recovery-keys"):
				operation = "regenerate"
			case strings.HasSuffix(r.URL.Path, "/recovery-keys/ack"):
				operation = "ack"
			}
		}
		switch operation {
		case "begin":
			var beginErr error
			secret, otpURL, beginErr = manager.BeginTOTPSetup(ctx, principal.ID, r.FormValue("password"))
			if beginErr != nil && !errors.Is(beginErr, auth.ErrAccountReauthenticationFailed) {
				s.writeFailure(w, r, http.StatusServiceUnavailable, tr("mfa_unavailable"))
				return
			}
			if beginErr != nil || secret == "" {
				message = tr("totp_setup_failed")
			} else {
				var err error
				setupQR, err = qrCodeDataURI(otpURL)
				if err != nil {
					s.writeFailure(w, r, http.StatusInternalServerError, tr("mfa_unavailable"))
					return
				}
				message = tr("totp_setup_started")
			}
		case "enable":
			issuance, err := manager.EnableTOTPWithAcknowledgment(ctx, principal.ID, r.FormValue("totp_code"))
			recoveryCodes, acknowledgmentID = issuance.Codes, issuance.AcknowledgmentID
			if errors.Is(err, auth.ErrInvalidTOTPCode) || errors.Is(err, auth.ErrTOTPSetupNotPending) {
				var pendingErr error
				secret, otpURL, pendingErr = manager.PendingTOTPSetup(ctx, "admin", principal.ID)
				if pendingErr != nil && !errors.Is(pendingErr, auth.ErrTOTPSetupNotPending) {
					s.writeFailure(w, r, http.StatusServiceUnavailable, tr("mfa_unavailable"))
					return
				}
				message = tr("totp_code_invalid")
			} else if err != nil || len(recoveryCodes) == 0 {
				s.writeFailure(w, r, http.StatusServiceUnavailable, tr("mfa_unavailable"))
				return
			} else {
				message = tr("recovery_keys_ack_required")
			}
		case "ack":
			acknowledged, err := config.ParseBool(r.FormValue("acknowledged"), false)
			if err != nil || !acknowledged {
				message = tr("confirm_saved_keys")
			} else if err := manager.AcknowledgeRecoveryKeys(ctx, "admin", principal.ID, r.FormValue("acknowledgement_id"), formBool(r, "acknowledged")); err != nil {
				message = tr("recovery_ack_failed")
			} else {
				if err := s.notifyAdminEmailTo(ctx, principal.ID, "2fa_enabled", map[string]string{"recipient_username": principal.Username, "method": "TOTP", "ip": profileClientIP(r)}); err != nil {
					logger.Warn("failed to send admin two-factor enablement notification")
				}
				message = tr("mfa_enabled")
			}
		case "regenerate":
			reauth := adminProfileTokenInput{
				CurrentPassword: r.FormValue("current_password"), TOTPCode: r.FormValue("totp_code"),
				ChallengeID: r.FormValue("challenge_id"), SecondFactorType: r.FormValue("second_factor_type"),
			}
			if reauth.SecondFactorType == "passkey" {
				reauth.SecondFactorProof = []byte(r.FormValue("second_factor_proof"))
			}
			if s.verifyAdminRecoveryKeyReauthentication(ctx, r, principal, reauth) != nil {
				message = tr("recovery_replace_failed")
				break
			}
			regenerator, ok := s.auth.(adminRecoveryKeyRegenerator)
			if !ok {
				s.writeFailure(w, r, http.StatusServiceUnavailable, tr("mfa_unavailable"))
				return
			}
			var err error
			recoveryCodes, err = regenerator.RegenerateAdminRecoveryCodes(ctx, principal.ID)
			if err != nil || len(recoveryCodes) == 0 {
				message = tr("recovery_replace_failed")
			} else {
				message = tr("recovery_replace_success")
			}
		case "disable":
			if s.verifyAdminPasswordForPrincipal(ctx, principal, r.FormValue("current_password")) != nil {
				message = tr("mfa_disable_failed")
				break
			}
			if err := manager.DisableTOTP(ctx, principal.ID, r.FormValue("totp_code"), r.FormValue("recovery_key")); err != nil {
				message = tr("mfa_disable_failed")
			} else {
				method := "TOTP"
				if r.FormValue("recovery_code") != "" {
					method = "recovery key"
				}
				if err := s.notifyAdminEmailTo(ctx, principal.ID, "2fa_disabled", map[string]string{"recipient_username": principal.Username, "method": method, "ip": profileClientIP(r)}); err != nil {
					logger.Warn("failed to send admin two-factor disablement notification")
				}
				message = tr("mfa_disabled")
			}
		default:
			s.writeFailure(w, r, http.StatusBadRequest, tr("invalid_mfa_operation"))
			return
		}
	}
	enabled, recoveryCount, err := manager.TOTPStatus(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, tr("mfa_unavailable"))
		return
	}
	if !enabled && recoveryCount > 0 && message == "" {
		message = tr("recovery_ack_failed")
	}
	if secret != "" && setupQR == "" {
		var err error
		setupQR, err = qrCodeDataURI(otpURL)
		if err != nil {
			s.writeFailure(w, r, http.StatusInternalServerError, tr("mfa_unavailable"))
			return
		}
	}
	securityPath := "/server/" + s.cfg.Server.AdminPath + "/" + url.PathEscape(principal.Username) + "/profile/security"
	passkeyRows := make([][]string, 0)
	passkeyForms := make([]adminForm, 0)
	if passkeyAuth, supported := s.auth.(passkeyManager); supported {
		passkeys, err := passkeyAuth.Passkeys(ctx, "admin", principal.ID)
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, tr("passkey_unavailable"))
			return
		}
		for _, credential := range passkeys {
			lastUsed := "Never"
			if credential.LastUsed != nil {
				lastUsed = s.formatPageTime(r, time.Unix(*credential.LastUsed, 0), false)
			}
			passkeyRows = append(passkeyRows, []string{credential.ID, credential.Name, s.formatPageTime(r, time.Unix(credential.CreatedAt, 0), false), lastUsed})
			passkeyPath := securityPath + "/passkey/" + url.PathEscape(credential.ID)
			passkeyForms = append(passkeyForms,
				adminForm{Heading: "Rename passkey " + credential.Name, Action: passkeyPath + "/rename", Submit: "Rename passkey", Fields: []adminFormField{{Name: "name", Label: "Passkey name", Value: credential.Name, Required: true, Min: "1", Max: "64"}}},
				adminForm{Heading: "Delete passkey " + credential.Name, Action: passkeyPath + "/delete", Submit: "Delete passkey", Fields: []adminFormField{{Name: "current_password", Label: tr("confirm_password"), Type: "password", Required: true}}},
			)
		}
	}
	recoveryFields := []adminFormField{{Name: "current_password", Label: tr("confirm_password"), Type: "password", Required: true}}
	recoveryForm := adminForm{
		Heading: tr("replace_recovery_keys"), Action: securityPath + "/totp/recovery-keys",
		Submit: tr("replace_recovery_keys"), Fields: recoveryFields,
	}
	if enabled {
		recoveryForm.Fields = append(recoveryForm.Fields, adminFormField{Name: "totp_code", Label: tr("current_totp_code"), Required: true})
	} else if len(passkeyRows) > 0 {
		recoveryForm.PasskeyChallengeURL = securityPath + "/reauthenticate/passkey/challenge"
		recoveryForm.Fields = append(recoveryForm.Fields,
			adminFormField{Name: "second_factor_type", Type: "hidden"},
			adminFormField{Name: "second_factor_proof", Type: "hidden"},
			adminFormField{Name: "challenge_id", Type: "hidden"},
		)
	}
	passkeyForms = append([]adminForm{recoveryForm}, passkeyForms...)
	theme := themeFromRequest(r, s.cfg.Web.UI.Theme)
	unreadCount := 0
	if s.db != nil && s.db.HasUsersStore() {
		_ = usersRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM admin_notifications WHERE admin_id=? AND is_read=FALSE`), principal.ID).Scan(&unreadCount)
	}
	data := adminPageData{
		Lang: lang, Direction: i18n.Direction(lang), Title: tr("title"), Lead: tr("mfa_lead"), SectionTitle: tr("authenticator_app"),
		Message: message, Principal: principal, AdminRoot: "/server/" + s.cfg.Server.AdminPath,
		CSRF: s.csrfToken(w, r), Theme: theme, NextTheme: nextTheme(theme), Path: securityPath,
		UnreadNotificationCount: unreadCount, UnreadNotificationLabel: unreadNotificationLabel(lang, unreadCount),
		MFAPage: true, MFAEnabled: enabled, RecoveryCount: recoveryCount, Rows: passkeyRows,
		AdditionalForms: passkeyForms,
		SetupSecret:     secret, OTPAuthURL: otpURL, RecoveryCodes: recoveryCodes,
		SetupQR:                  setupQR,
		RecoveryAckPath:          securityPath + "/recovery-keys/ack",
		RecoveryAcknowledgmentID: acknowledgmentID,
		TOTPSetupPath:            securityPath + "/totp/setup",
		TOTPEnablePath:           securityPath + "/totp/verify",
	}
	templateName, ok := adminPageTemplateForPath(data.AdminRoot, securityPath)
	if !ok {
		s.writeFailure(w, r, http.StatusInternalServerError, tr("mfa_unavailable"))
		return
	}
	tmpl, err := adminPageTemplate(templateName)
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, tr("mfa_unavailable"))
		return
	}
	var output bytes.Buffer
	if err := tmpl.ExecuteTemplate(&output, "base", data); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, tr("mfa_unavailable"))
		return
	}
	output.WriteByte('\n')
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	writeResponse(w, output.Bytes())
}

func (s *Server) handleAdminSecurityAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" || chi.URLParam(r, "admin_username") != principal.Username {
		writeJSON(w, http.StatusNotFound, map[string]any{"success": false, "error": map[string]string{"message": "Not found."}})
		return
	}
	manager, ok := s.auth.(adminMFAManager)
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": map[string]string{"message": "Security settings are unavailable."}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		enabled, recoveryCount, err := manager.TOTPStatus(ctx, principal.ID)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": map[string]string{"message": "Security settings are unavailable."}})
			return
		}
		query := `SELECT id, name, created_at, last_used FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND state = 'active' ORDER BY created_at`
		if s.db.Driver() == "pgx" {
			query = strings.Replace(query, "?", "$1", 1)
		}
		passkeys := make([]map[string]any, 0)
		err = usersRows(ctx, s.db, query, []any{principal.ID}, func(rows *sql.Rows) error {
			for rows.Next() {
				var id, name string
				var created int64
				var lastUsed *int64
				if err := rows.Scan(&id, &name, &created, &lastUsed); err != nil {
					return err
				}
				passkeys = append(passkeys, map[string]any{"id": id, "name": name, "created_at": created, "last_used": lastUsed})
			}
			return rows.Err()
		})
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": map[string]string{"message": "Security settings are unavailable."}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"totp_enabled": enabled, "setup_pending": !enabled && recoveryCount > 0, "recovery_keys_remaining": recoveryCount, "passkeys": passkeys}})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 12*1024)
	var input struct {
		Password          string          `json:"password"`
		CurrentPassword   string          `json:"current_password"`
		Code              string          `json:"code"`
		TOTPCode          string          `json:"totp_code"`
		RecoveryKey       string          `json:"recovery_key"`
		ChallengeID       string          `json:"challenge_id"`
		Credential        json.RawMessage `json:"credential"`
		SecondFactorType  string          `json:"second_factor_type"`
		SecondFactorProof json.RawMessage `json:"second_factor_proof"`
		Acknowledged      *bool           `json:"acknowledged"`
		AcknowledgmentID  string          `json:"acknowledgement_id"`
	}
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": map[string]string{"message": "Invalid security request."}})
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": map[string]string{"message": "Invalid security request."}})
		return
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/totp/setup") && r.Method == http.MethodPost:
		secret, uri, err := manager.BeginTOTPSetup(ctx, principal.ID, input.Password)
		if err != nil {
			status := http.StatusServiceUnavailable
			if errors.Is(err, auth.ErrAccountReauthenticationFailed) {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]any{"success": false, "error": map[string]string{"message": "TOTP setup could not be started."}})
			return
		}
		qrCode, err := qrCodeBase64(uri)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": map[string]string{"message": "TOTP QR code could not be generated."}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]string{"secret": secret, "qr_payload": uri, "provisioning_uri": uri, "qr_code": qrCode}})
	case strings.HasSuffix(r.URL.Path, "/totp/verify") && r.Method == http.MethodPost:
		issuance, err := manager.EnableTOTPWithAcknowledgment(ctx, principal.ID, input.Code)
		if err != nil {
			status := http.StatusServiceUnavailable
			if errors.Is(err, auth.ErrInvalidTOTPCode) || errors.Is(err, auth.ErrTOTPSetupNotPending) {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]any{"success": false, "error": map[string]string{"message": "TOTP code is invalid or setup is not pending."}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"totp_enabled": false, "setup_pending": true, "recovery_keys": issuance.Codes, "acknowledgement_id": issuance.AcknowledgmentID, "status": "pending_ack"}})
	case strings.HasSuffix(r.URL.Path, "/totp/disable") && r.Method == http.MethodPost:
		if (input.Code == "") == (input.RecoveryKey == "") {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"success": false, "error": map[string]string{"message": "Provide exactly one second factor."}})
			return
		}
		if s.verifyAdminPasswordForPrincipal(ctx, principal, input.CurrentPassword) != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "error": map[string]string{"message": "Reauthentication is required."}})
			return
		}
		if err := manager.DisableTOTP(ctx, principal.ID, input.Code, input.RecoveryKey); err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "error": map[string]string{"message": "Reauthentication is required."}})
			return
		}
		if err := s.notifyAdminEmailTo(ctx, principal.ID, "2fa_disabled", map[string]string{"recipient_username": principal.Username, "method": "TOTP", "ip": profileClientIP(r)}); err != nil {
			logger.Warn("failed to send admin two-factor disablement notification")
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]bool{"totp_enabled": false}})
	case strings.HasSuffix(r.URL.Path, "/totp/recovery-keys") && r.Method == http.MethodPost:
		reauth := adminProfileTokenInput{
			CurrentPassword: input.CurrentPassword, TOTPCode: input.TOTPCode,
			ChallengeID: input.ChallengeID, Credential: input.Credential,
			SecondFactorType: input.SecondFactorType, SecondFactorProof: input.SecondFactorProof,
		}
		if s.verifyAdminRecoveryKeyReauthentication(ctx, r, principal, reauth) != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "error": map[string]string{"message": "Reauthentication is required."}})
			return
		}
		regenerator, ok := s.auth.(adminRecoveryKeyRegenerator)
		if !ok {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": map[string]string{"message": "Recovery-key regeneration is unavailable."}})
			return
		}
		codes, err := regenerator.RegenerateAdminRecoveryCodes(ctx, principal.ID)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "error": map[string]string{"message": "Reauthentication is required."}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"recovery_keys": codes}})
	case strings.HasSuffix(r.URL.Path, "/recovery-keys/ack") && r.Method == http.MethodPost:
		if input.Acknowledged == nil || !*input.Acknowledged || strings.TrimSpace(input.AcknowledgmentID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": map[string]string{"message": "Confirm that you saved the recovery keys."}})
			return
		}
		if err := manager.AcknowledgeRecoveryKeys(ctx, "admin", principal.ID, input.AcknowledgmentID, *input.Acknowledged); err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"success": false, "error": map[string]string{"message": "Recovery-key acknowledgment failed or setup expired."}})
			return
		}
		if err := s.notifyAdminEmailTo(ctx, principal.ID, "2fa_enabled", map[string]string{"recipient_username": principal.Username, "method": "TOTP", "ip": profileClientIP(r)}); err != nil {
			logger.Warn("failed to send admin two-factor enablement notification")
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]bool{"totp_enabled": true}})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": map[string]string{"message": "Method not allowed."}})
	}
}
