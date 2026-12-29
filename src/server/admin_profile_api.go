package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

const adminTokenAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

type adminProfile struct {
	Username string `json:"username"`
	Email    string `json:"email"`
}

type adminPreferences struct {
	Theme        string `json:"theme"`
	FontSize     string `json:"font_size"`
	ReduceMotion bool   `json:"reduce_motion"`
	DateFormat   string `json:"date_format"`
	TimeFormat   string `json:"time_format"`
}

type adminProfileTokenInput struct {
	CurrentPassword   string          `json:"current_password"`
	TOTPCode          string          `json:"totp_code"`
	ChallengeID       string          `json:"challenge_id"`
	Credential        json.RawMessage `json:"credential"`
	SecondFactorType  string          `json:"second_factor_type,omitempty"`
	SecondFactorProof json.RawMessage `json:"second_factor_proof,omitempty"`
}

func (s *Server) verifyAdminProfileTokenReauthentication(ctx context.Context, r *http.Request, principal Principal, input adminProfileTokenInput) error {
	return s.verifyAdminSensitiveOperationReauthentication(ctx, r, principal, input, false)
}

func (s *Server) verifyAdminSensitiveOperationReauthentication(ctx context.Context, r *http.Request, principal Principal, input adminProfileTokenInput, requireTOTPWhenEnabled bool) error {
	if s.verifyAdminPasswordForPrincipal(ctx, principal, input.CurrentPassword) != nil {
		return errors.New("fresh account verification failed")
	}
	mfa, ok := s.auth.(interface {
		TOTPStatus(context.Context, int64) (bool, int, error)
		VerifyTOTP(string, int64, string) error
	})
	if !ok {
		return errors.New("account MFA status is unavailable")
	}
	totpEnabled, _, err := mfa.TOTPStatus(ctx, principal.ID)
	if err != nil {
		return errors.New("account MFA status is unavailable")
	}
	if requireTOTPWhenEnabled && totpEnabled && strings.TrimSpace(input.TOTPCode) == "" {
		return errors.New("a TOTP code is required")
	}
	var passkeyCount int
	err = usersRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM passkeys WHERE user_type='admin' AND user_id=? AND state='active'`), principal.ID).Scan(&passkeyCount)
	if err != nil {
		return errors.New("account MFA status is unavailable")
	}
	credential := input.Credential
	if len(credential) == 0 && input.SecondFactorType == "passkey" {
		credential = input.SecondFactorProof
	}
	hasPasskeyProof := input.ChallengeID != "" || len(credential) != 0
	if (input.ChallengeID == "") != (len(credential) == 0) || (strings.TrimSpace(input.TOTPCode) != "" && hasPasskeyProof) || (input.SecondFactorType != "" && input.SecondFactorType != "passkey") {
		return errors.New("fresh account verification failed")
	}
	if strings.TrimSpace(input.TOTPCode) != "" {
		if !totpEnabled || mfa.VerifyTOTP("admin", principal.ID, strings.TrimSpace(input.TOTPCode)) != nil {
			return errors.New("fresh account verification failed")
		}
		return nil
	}
	if hasPasskeyProof {
		if passkeyCount == 0 {
			return errors.New("fresh account verification failed")
		}
		manager, ok := s.auth.(passkeyReauthenticationManager)
		if !ok {
			return errors.New("passkey reauthentication is unavailable")
		}
		request, err := requestWithCredential(r, credential)
		if err != nil || manager.CompletePasskeyReauthentication(ctx, "admin", principal.ID, input.ChallengeID, request) != nil {
			return errors.New("fresh account verification failed")
		}
		return nil
	}
	if totpEnabled || passkeyCount > 0 {
		return errors.New("a second factor is required")
	}
	return nil
}

func (s *Server) handleAdminProfileAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.adminProfilePrincipal(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	switch r.Method {
	case http.MethodGet:
		if s.db == nil || !s.db.HasUsersStore() {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin profile storage is unavailable.")
			return
		}
		var profile adminProfile
		err := usersRow(ctx, s.db, s.profileQuery(`SELECT username,COALESCE(email,'') FROM admins WHERE id=?`), principal.ID).Scan(&profile.Username, &profile.Email)
		if err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin profile is unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": profile})
	case http.MethodPatch:
		var input struct {
			Username string `json:"username"`
		}
		if !decodeProfileJSON(w, r, &input) || !validUsername(input.Username) {
			writeProfileAPIError(w, http.StatusBadRequest, "Enter a valid username.")
			return
		}
		if config.IsReservedIdentityName(input.Username) {
			writeProfileAPIError(w, http.StatusConflict, "That username is already in use.")
			return
		}
		if s.db == nil || !s.db.HasUsersStore() {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin profile storage is unavailable.")
			return
		}
		result, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE admins SET username=?,updated_at=? WHERE id=?`), input.Username, time.Now().UTC().Unix(), principal.ID)
		if err != nil {
			if isConflict(err) {
				writeProfileAPIError(w, http.StatusConflict, "That username is already in use.")
				return
			}
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin profile could not be updated.")
			return
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin profile could not be updated.")
			return
		}
		var email string
		if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COALESCE(email,'') FROM admins WHERE id=?`), principal.ID).Scan(&email); err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin profile could not be loaded.")
			return
		}
		s.auditRequest(r, "admin.profile_updated", principal.Username, map[string]interface{}{"username": input.Username})
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": adminProfile{Username: input.Username, Email: email}})
	default:
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
	}
}

func (s *Server) handleAdminPasswordAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.adminProfilePrincipal(w, r)
	if !ok {
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin account storage is unavailable.")
		return
	}
	var input struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decodeProfileJSON(w, r, &input) || input.CurrentPassword == "" || config.ValidatePassword(input.NewPassword, s.cfg.Server.Security.Password) != nil {
		writeProfileAPIError(w, http.StatusBadRequest, "Enter the current password and a new password that meets the server password policy.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	failureStatus, failureMessage, err := s.changeAdminPassword(ctx, principal, input.CurrentPassword, input.NewPassword)
	if err != nil {
		writeProfileAPIError(w, failureStatus, failureMessage)
		return
	}
	revoker, ok := s.auth.(interface {
		RevokeOtherSessions(context.Context, *http.Request, Principal) error
	})
	if ok && revoker.RevokeOtherSessions(ctx, r, principal) != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The password changed, but other sessions could not be revoked. Reauthenticate and contact an administrator if the problem continues.")
		return
	}
	s.auditRequest(r, "admin.password_changed", principal.Username, map[string]interface{}{"ip": profileClientIP(r)})
	if err := s.notifyAdminEmailTo(ctx, principal.ID, "password_changed", map[string]string{"recipient_username": principal.Username, "method": "direct", "ip": profileClientIP(r)}); err != nil {
		logger.Warn("failed to send admin password-change notification")
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) changeAdminPassword(ctx context.Context, principal Principal, currentPassword, newPassword string) (int, string, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return http.StatusServiceUnavailable, "Admin account storage is unavailable.", errors.New("admin account storage is unavailable")
	}
	if currentPassword == "" || config.ValidatePassword(newPassword, s.cfg.Server.Security.Password) != nil {
		return http.StatusBadRequest, "Enter the current password and a new password that meets the server password policy.", errors.New("invalid password change input")
	}
	failureStatus, failureMessage := http.StatusServiceUnavailable, "Admin account storage is unavailable."
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		query := s.profileQuery(`SELECT password FROM admins WHERE id=?`)
		if s.db.Driver() == "mysql" || s.db.Driver() == "pgx" {
			query += " FOR UPDATE"
		}
		var encoded string
		if err := tx.QueryRowContext(ctx, query, principal.ID).Scan(&encoded); err != nil {
			return fmt.Errorf("load admin password: %w", err)
		}
		valid, err := auth.VerifyPassword(encoded, currentPassword)
		if err != nil || !valid {
			failureStatus, failureMessage = http.StatusUnauthorized, "The current password is incorrect."
			return errors.New("current password invalid")
		}
		same, err := auth.VerifyPassword(encoded, newPassword)
		if err != nil {
			failureMessage = "The current password could not be verified."
			return fmt.Errorf("verify current admin password: %w", err)
		}
		if same {
			failureStatus, failureMessage = http.StatusBadRequest, "Password was used recently."
			return errors.New("password recently used")
		}
		used, err := auth.PasswordWasUsedTx(ctx, tx, s.db, "admin", principal.ID, newPassword, s.cfg.Server.Security.Password.HistoryCount)
		if err != nil {
			failureMessage = "Password history is unavailable."
			return fmt.Errorf("check admin password history: %w", err)
		}
		if used {
			failureStatus, failureMessage = http.StatusBadRequest, "Password was used recently."
			return errors.New("password recently used")
		}
		hash, err := auth.HashPassword(newPassword)
		if err != nil {
			failureStatus, failureMessage = http.StatusInternalServerError, "The password could not be changed."
			return fmt.Errorf("hash new admin password: %w", err)
		}
		now := time.Now().UTC()
		if err := auth.RecordPasswordHistory(ctx, tx, s.db, "admin", principal.ID, encoded, s.cfg.Server.Security.Password.HistoryCount, now); err != nil {
			failureMessage = "Password history could not be updated."
			return fmt.Errorf("record admin password history: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE admins SET password=?,password_changed_at=?,temporary_password=0,updated_at=? WHERE id=?`), hash, now.Unix(), now.Unix(), principal.ID); err != nil {
			failureMessage = "The password could not be changed."
			return fmt.Errorf("update admin password: %w", err)
		}
		return nil
	})
	if err != nil {
		return failureStatus, failureMessage, err
	}
	return http.StatusOK, "", nil
}

func (s *Server) handleAdminTokenAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.adminProfilePrincipal(w, r)
	if !ok {
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin token storage is unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		var prefix, last4 string
		err := usersRow(ctx, s.db, s.profileQuery(`SELECT token_prefix,token_last4 FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile'`), principal.ID).Scan(&prefix, &last4)
		if errors.Is(err, sql.ErrNoRows) {
			writeProfileAPIError(w, http.StatusNotFound, "The profile token has not been created.")
			return
		}
		if err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin token status is unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]string{"token": maskedToken(prefix, last4)}})
		return
	}
	if r.Method != http.MethodPost {
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	var input adminProfileTokenInput
	if !decodeProfileJSON(w, r, &input) {
		writeProfileAPIError(w, http.StatusBadRequest, "The profile-token request is invalid.")
		return
	}
	if s.verifyAdminProfileTokenReauthentication(ctx, r, principal, input) != nil {
		s.recordAdminProfileTokenFailure(r, principal)
		writeProfileAPIError(w, http.StatusUnauthorized, "Fresh account verification is required.")
		return
	}
	token, created, err := s.issueAdminProfileToken(ctx, principal)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The profile token could not be created or regenerated.")
		return
	}
	s.auditRequest(r, "admin.token_regenerated", principal.Username, map[string]interface{}{"name": "profile", "ip": profileClientIP(r)})
	if err := s.notifyAdminEmailTo(ctx, principal.ID, "token_regenerated", map[string]string{"recipient_username": principal.Username, "ip": profileClientIP(r)}); err != nil {
		logger.Warn("failed to send admin token-regeneration notification")
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"success": true, "data": map[string]string{"token": token}})
}

func (s *Server) recordAdminProfileTokenFailure(r *http.Request, principal Principal) {
	if recorder, ok := s.auth.(interface {
		RecordAccountFailure(*http.Request, string, int64) error
	}); ok {
		if err := recorder.RecordAccountFailure(r, "admin", principal.ID); err != nil {
			logger.Warn("failed to record an admin profile-token verification failure")
		}
	}
}

func (s *Server) issueAdminProfileToken(ctx context.Context, principal Principal) (string, bool, error) {
	token, err := newAdminToken()
	if err != nil {
		return "", false, err
	}
	digest := sha256.Sum256([]byte(token))
	now := time.Now().UTC().Unix()
	created := false
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var id int64
		err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT id FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile'`), principal.ID).Scan(&id)
		if err == nil {
			_, err = tx.ExecContext(ctx, s.profileQuery(`UPDATE tokens SET token_hash=?,token_prefix=?,token_last4=?,last_used_at=NULL,created_at=? WHERE id=?`), hex.EncodeToString(digest[:]), token[:8], token[len(token)-4:], now, id)
			return err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		created = true
		_, err = tx.ExecContext(ctx, s.profileQuery(`INSERT INTO tokens (owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,created_at) VALUES (?,?,'profile',?,?,?,'global',?)`), "admin", principal.ID, hex.EncodeToString(digest[:]), token[:8], token[len(token)-4:], now)
		return err
	})
	if err != nil {
		return "", false, err
	}
	return token, created, nil
}

func (s *Server) handleAdminPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.adminProfilePrincipal(w, r)
	if !ok {
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin preferences storage is unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	insertPreferences := `INSERT INTO admin_preferences (admin_id) VALUES (?) ON CONFLICT(admin_id) DO NOTHING`
	if s.db.Driver() == "mysql" {
		insertPreferences = `INSERT INTO admin_preferences (admin_id) VALUES (?) ON DUPLICATE KEY UPDATE admin_id=VALUES(admin_id)`
	}
	if _, err := usersExec(ctx, s.db, s.profileQuery(insertPreferences), principal.ID); err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin preferences are unavailable.")
		return
	}
	if r.Method == http.MethodGet {
		var value adminPreferences
		var reduce int
		err := usersRow(ctx, s.db, s.profileQuery(`SELECT theme,font_size,reduce_motion,date_format,time_format FROM admin_preferences WHERE admin_id=?`), principal.ID).Scan(&value.Theme, &value.FontSize, &reduce, &value.DateFormat, &value.TimeFormat)
		if err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin preferences are unavailable.")
			return
		}
		value.ReduceMotion = reduce != 0
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": value})
		return
	}
	if r.Method != http.MethodPatch {
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	var patch struct {
		Theme        *string `json:"theme"`
		FontSize     *string `json:"font_size"`
		ReduceMotion *bool   `json:"reduce_motion"`
		DateFormat   *string `json:"date_format"`
		TimeFormat   *string `json:"time_format"`
	}
	if !decodeProfileJSON(w, r, &patch) {
		writeProfileAPIError(w, http.StatusBadRequest, "One or more preference values are invalid.")
		return
	}
	var input adminPreferences
	var reduce int
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT theme,font_size,reduce_motion,date_format,time_format FROM admin_preferences WHERE admin_id=?`), principal.ID).Scan(&input.Theme, &input.FontSize, &reduce, &input.DateFormat, &input.TimeFormat)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin preferences are unavailable.")
		return
	}
	input.ReduceMotion = reduce != 0
	if patch.Theme != nil {
		input.Theme = *patch.Theme
	}
	if patch.FontSize != nil {
		input.FontSize = *patch.FontSize
	}
	if patch.ReduceMotion != nil {
		input.ReduceMotion = *patch.ReduceMotion
	}
	if patch.DateFormat != nil {
		input.DateFormat = *patch.DateFormat
	}
	if patch.TimeFormat != nil {
		input.TimeFormat = *patch.TimeFormat
	}
	if !validAdminPreferences(input) {
		writeProfileAPIError(w, http.StatusBadRequest, "One or more preference values are invalid.")
		return
	}
	_, err = usersExec(ctx, s.db, s.profileQuery(`UPDATE admin_preferences SET theme=?,font_size=?,reduce_motion=?,date_format=?,time_format=?,updated_at=? WHERE admin_id=?`), input.Theme, input.FontSize, boolInt(input.ReduceMotion), input.DateFormat, input.TimeFormat, time.Now().UTC().Unix(), principal.ID)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin preferences could not be updated.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": input})
}

func (s *Server) handleAdminNotificationsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.adminProfilePrincipal(w, r)
	if !ok {
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin notification preferences are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	insert := `INSERT INTO admin_preferences (admin_id) VALUES (?) ON CONFLICT(admin_id) DO NOTHING`
	if s.db.Driver() == "mysql" {
		insert = `INSERT INTO admin_preferences (admin_id) VALUES (?) ON DUPLICATE KEY UPDATE admin_id=VALUES(admin_id)`
	}
	if _, err := usersExec(ctx, s.db, s.profileQuery(insert), principal.ID); err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin notification preferences are unavailable.")
		return
	}
	if r.Method == http.MethodGet {
		preferences, err := s.loadNotificationPreferences(ctx, principal.ID)
		if err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin notification preferences are unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, adminNotificationPreferenceAPIResponse{OK: true, Data: buildAdminNotificationPreferenceDocument(preferences)})
		return
	}
	if r.Method != http.MethodPatch {
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	var patch adminNotificationPreferenceAPIRequest
	if !decodeProfileJSON(w, r, &patch) || patch.Notifications == nil || patch.Notifications.WebUI == nil && patch.Notifications.Email == nil || len(patch.Notifications.WebUI)+len(patch.Notifications.Email) == 0 {
		writeAdminNotificationPreferenceValidationError(w, "notifications")
		return
	}
	preferences, err := s.loadNotificationPreferences(ctx, principal.ID)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin notification preferences are unavailable.")
		return
	}
	for event, enabled := range patch.Notifications.WebUI {
		if !containsString(notificationPreferenceEvents(), event) {
			writeAdminNotificationPreferenceValidationError(w, "notifications.webui."+event)
			return
		}
		if adminNotificationEventLocked(event) && !enabled {
			writeAdminNotificationPreferenceValidationError(w, "notifications.webui."+event)
			return
		}
		preferences.WebUI[event] = enabled
	}
	for event, enabled := range patch.Notifications.Email {
		if !emailPreferenceEvent(event) {
			writeAdminNotificationPreferenceValidationError(w, "notifications.email."+event)
			return
		}
		if adminNotificationEventLocked(event) && !enabled {
			writeAdminNotificationPreferenceValidationError(w, "notifications.email."+event)
			return
		}
		preferences.Email[event] = enabled
	}
	if err := s.saveNotificationPreferences(ctx, principal.ID, preferences); err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin notification preferences could not be updated.")
		return
	}
	preferences, err = s.loadNotificationPreferences(ctx, principal.ID)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Admin notification preferences could not be loaded.")
		return
	}
	writeJSON(w, http.StatusOK, adminNotificationPreferenceAPIResponse{OK: true, Data: buildAdminNotificationPreferenceDocument(preferences)})
}

func buildAdminNotificationPreferenceDocument(preferences notificationPreferences) adminNotificationPreferenceDocument {
	return adminNotificationPreferenceDocument{Notifications: preferences, Required: adminNotificationRequiredEvents()}
}

func writeAdminNotificationPreferenceValidationError(w http.ResponseWriter, key string) {
	writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": map[string]string{"code": "VALIDATION_FAILED", "message": "One or more notification preferences are invalid.", "key": key}})
}

func emailPreferenceEvent(event string) bool {
	for _, row := range adminNotificationRows {
		if row.Event == event {
			return row.Email
		}
	}
	return false
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func (s *Server) adminProfilePrincipal(w http.ResponseWriter, r *http.Request) (Principal, bool) {
	if s.auth == nil {
		writeProfileAPIError(w, http.StatusUnauthorized, "Authentication is required.")
		return Principal{}, false
	}
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok {
		principal, ok = s.auth.AuthenticateAPI(r)
	}
	if !ok || principal.Kind != "admin" || principal.ID < 1 || chi.URLParam(r, "admin_username") != principal.Username {
		writeProfileAPIError(w, http.StatusNotFound, "Not found.")
		return Principal{}, false
	}
	return principal, true
}

func (s *Server) profileQuery(statement string) string {
	if s.db.Driver() != "pgx" {
		return statement
	}
	for index := 1; strings.Contains(statement, "?"); index++ {
		statement = strings.Replace(statement, "?", fmt.Sprintf("$%d", index), 1)
	}
	return statement
}

func decodeProfileJSON(w http.ResponseWriter, r *http.Request, destination any, maxBytes ...int64) bool {
	limit := int64(16 * 1024)
	if len(maxBytes) > 0 && maxBytes[0] > 0 {
		limit = maxBytes[0]
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(destination) != nil {
		return false
	}
	var trailing any
	return decoder.Decode(&trailing) == io.EOF
}

func validAdminPreferences(value adminPreferences) bool {
	return (value.Theme == "dark" || value.Theme == "light" || value.Theme == "auto") &&
		(value.FontSize == "small" || value.FontSize == "medium" || value.FontSize == "large") &&
		(value.DateFormat == "auto" || value.DateFormat == "YYYY-MM-DD" || value.DateFormat == "MM/DD/YYYY" || value.DateFormat == "DD/MM/YYYY") &&
		(value.TimeFormat == "auto" || value.TimeFormat == "12h" || value.TimeFormat == "24h")
}

func newAdminToken() (string, error) {
	value := make([]byte, 32)
	limit := big.NewInt(int64(len(adminTokenAlphabet)))
	for index := range value {
		selection, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		value[index] = adminTokenAlphabet[selection.Int64()]
	}
	return "adm_" + string(value), nil
}

func profileClientIP(r *http.Request) string {
	if r.Context().Value(i2pRequestContextKey{}) == true {
		return "i2p"
	}
	if ip := parseRemoteIP(r.RemoteAddr); ip != nil {
		return ip.String()
	}
	return "unknown"
}

func writeProfileAPIError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"success": false, "error": map[string]string{"message": message}})
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
