package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

type resetRateLimiter interface {
	AllowRateRequest(*http.Request, string, int, time.Duration) (bool, int64, error)
}

type passwordResetTarget struct {
	ID       int64
	Username string
	Email    string
	Kind     string
}

func (s *Server) handlePasswordForgot(w http.ResponseWriter, r *http.Request) {
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.renderPasswordRecovery(w, r, "forgot", "The form expired. Reload the page and try again.", "", http.StatusForbidden)
			return
		}
		if !s.allowPasswordReset(w, r) {
			return
		}
		if !s.emailTransportAvailable() {
			s.renderPasswordRecovery(w, r, "forgot", "Password reset email is currently unavailable.", "", http.StatusServiceUnavailable)
			return
		}
		if err := s.issuePasswordReset(r.Context(), r, r.FormValue("identifier")); err != nil {
			logger.Warn("password reset request could not be completed")
			s.renderPasswordRecovery(w, r, "forgot", "Password reset could not be completed. Try again later.", "", http.StatusServiceUnavailable)
			return
		}
		message = "If an account matches that information, a password reset link will be sent to its email address."
	}
	s.renderPasswordRecovery(w, r, "forgot", message, "", http.StatusOK)
}

func (s *Server) handlePasswordReset(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padAuthResponse(started)
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	token := r.URL.Query().Get("token")
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.renderPasswordRecovery(w, r, "reset", "The form expired. Reload the page and try again.", token, http.StatusForbidden)
			return
		}
		if r.FormValue("token") != "" {
			token = r.FormValue("token")
		}
		password := r.FormValue("password")
		if config.ValidatePassword(password, s.cfg.Server.Security.Password) != nil {
			s.renderPasswordRecovery(w, r, "reset", "Enter a password that meets the server password policy.", token, http.StatusBadRequest)
			return
		}
		if err := s.consumePasswordReset(r.Context(), token, password); err != nil {
			s.auditRequest(r, "auth.password_reset_failed", "anonymous", map[string]interface{}{"ip": profileClientIP(r)})
			s.renderPasswordRecovery(w, r, "reset", "This reset link is invalid or expired. Request a new link.", "", http.StatusNotFound)
			return
		}
		s.auditRequest(r, "auth.password_reset_token_consumed", "account", map[string]interface{}{"ip": profileClientIP(r)})
		http.Redirect(w, r, "/server/auth/login?reset=1", http.StatusSeeOther)
		return
	}
	if token == "" {
		s.renderPasswordRecovery(w, r, "reset", "This reset link is invalid or expired. Request a new link.", "", http.StatusNotFound)
		return
	}
	if !s.passwordResetTokenValid(r.Context(), token) {
		s.renderPasswordRecovery(w, r, "reset", "This reset link is invalid or expired. Request a new link.", "", http.StatusNotFound)
		return
	}
	s.renderPasswordRecovery(w, r, "reset", "", token, http.StatusOK)
}

func (s *Server) handlePasswordForgotAPI(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Identifier string `json:"identifier"`
	}
	if !decodeProfileJSON(w, r, &input) {
		writeProfileAPIError(w, http.StatusBadRequest, "Invalid password reset request.")
		return
	}
	if !s.allowPasswordReset(w, r) {
		return
	}
	if s.emailTransportAvailable() {
		if err := s.issuePasswordReset(r.Context(), r, input.Identifier); err != nil {
			logger.Warn("password reset API request could not be completed")
		}
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"success": true, "message": "If an account matches that information, a password reset link will be sent to its email address."})
}

func (s *Server) handlePasswordResetAPI(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padAuthResponse(started)
	if !s.allowPasswordReset(w, r) {
		return
	}
	var input struct {
		Token    string `json:"token"`
		Password string `json:"new_password"`
	}
	if !decodeProfileJSON(w, r, &input) || config.ValidatePassword(input.Password, s.cfg.Server.Security.Password) != nil {
		writeProfileAPIError(w, http.StatusBadRequest, "Enter a reset token and a password that meets the server password policy.")
		return
	}
	if err := s.consumePasswordReset(r.Context(), input.Token, input.Password); err != nil {
		s.auditRequest(r, "auth.password_reset_failed", "anonymous", map[string]interface{}{"ip": profileClientIP(r)})
		writeProfileAPIError(w, http.StatusNotFound, "This reset link is invalid or expired. Request a new link.")
		return
	}
	s.auditRequest(r, "auth.password_reset_token_consumed", "account", map[string]interface{}{"ip": profileClientIP(r)})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "Password reset completed. Sign in with your new password."})
}

func (s *Server) passwordResetTokenValid(ctx context.Context, token string) bool {
	if s.db == nil || !s.db.HasUsersStore() || len(token) < 32 || len(token) > 128 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	digest := sha256.Sum256([]byte(token))
	var storedHash string
	var expires int64
	var used sql.NullInt64
	tokenHash := hex.EncodeToString(digest[:])
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT token_hash,expires_at,used_at FROM password_resets WHERE token_hash=?`), tokenHash).Scan(&storedHash, &expires, &used)
	return err == nil && subtle.ConstantTimeCompare([]byte(storedHash), []byte(tokenHash)) == 1 && !used.Valid && expires > time.Now().UTC().Unix()
}

func padAuthResponse(started time.Time) {
	if remaining := 100*time.Millisecond - time.Since(started); remaining > 0 {
		time.Sleep(remaining)
	}
}

func (s *Server) allowPasswordReset(w http.ResponseWriter, r *http.Request) bool {
	return s.allowAccountRecovery(w, r, "password reset")
}

func (s *Server) allowAccountRecovery(w http.ResponseWriter, r *http.Request, operation string) bool {
	limiter, ok := s.auth.(resetRateLimiter)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Account recovery is unavailable.")
		return false
	}
	limit := s.cfg.Server.RateLimit.Auth.PasswordReset
	allowed, retryAfter, err := limiter.AllowRateRequest(r, "auth:recovery:"+profileClientIP(r), limit.Requests, time.Duration(limit.Window)*time.Second)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Account recovery is unavailable.")
		return false
	}
	if !allowed {
		w.Header().Set("Retry-After", fmt.Sprint(retryAfter))
		s.writeFailure(w, r, http.StatusTooManyRequests, "Too many "+operation+" requests. Try again later.")
		return false
	}
	return true
}

func (s *Server) issuePasswordReset(ctx context.Context, r *http.Request, identifier string) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return fmt.Errorf("password reset storage is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	identifier = strings.TrimSpace(identifier)
	if identifier == "" || len(identifier) > 320 {
		return nil
	}
	query := `SELECT id,username,email,kind FROM (SELECT id,username,COALESCE(email,'') AS email,'admin' AS kind FROM admins WHERE enabled=1 AND (lower(username)=lower(?) OR lower(email)=lower(?)) UNION ALL SELECT id,username,COALESCE(email,'') AS email,'user' AS kind FROM users WHERE enabled=1 AND (lower(username)=lower(?) OR lower(email)=lower(?))) LIMIT 1`
	var target passwordResetTarget
	err := usersRow(ctx, s.db, s.profileQuery(query), identifier, identifier, identifier, identifier).Scan(&target.ID, &target.Username, &target.Email, &target.Kind)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	address, err := mail.ParseAddress(target.Email)
	if err != nil || address.Address != target.Email {
		return nil
	}
	plainToken, err := newOneTimeToken()
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(plainToken))
	created := time.Now().UTC()
	expires := created.Add(s.passwordResetTTL())
	if _, err := usersExec(ctx, s.db, s.profileQuery(`INSERT INTO password_resets (token_hash,user_type,user_id,created_at,expires_at) VALUES (?,?,?,?,?)`), hex.EncodeToString(digest[:]), target.Kind, target.ID, created.Unix(), expires.Unix()); err != nil {
		return err
	}
	s.auditRequest(r, "auth.password_reset_token_issued", target.Kind, map[string]interface{}{"account_id": target.ID})
	resetURL := s.buildURL(r, "/server/auth/password/reset?token="+url.QueryEscape(plainToken))
	values := map[string]string{
		"recipient_username": target.Username,
		"reset_link":         resetURL,
		"expires":            humanResetTTL(s.passwordResetTTL()),
		"ip":                 profileClientIP(r),
	}
	if err := s.sendTemplatedEmail(ctx, s.cfg.Server.Notifications.Email, "password_reset", target.Email, values, s.cfg.Server.FQDN); err != nil {
		logger.Warn("password reset email delivery failed")
		_, cleanupErr := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM password_resets WHERE token_hash=? AND used_at IS NULL`), hex.EncodeToString(digest[:]))
		if cleanupErr != nil {
			logger.Warn("failed to remove undelivered password reset token")
		}
	}
	return nil
}

func (s *Server) consumePasswordReset(ctx context.Context, token, password string) error {
	if s.db == nil || !s.db.HasUsersStore() || len(token) < 32 || len(token) > 128 || config.ValidatePassword(password, s.cfg.Server.Security.Password) != nil {
		return fmt.Errorf("password reset token is invalid")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	digest := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(digest[:])
	query := s.profileQuery(`SELECT token_hash,user_type,user_id,expires_at,used_at FROM password_resets WHERE token_hash=?`)
	if s.db.Driver() == "mysql" || s.db.Driver() == "pgx" {
		query += " FOR UPDATE"
	}
	var storedHash, kind string
	var accountID, expiresAt int64
	var usedAt sql.NullInt64
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, query, tokenHash).Scan(&storedHash, &kind, &accountID, &expiresAt, &usedAt); err != nil || subtle.ConstantTimeCompare([]byte(storedHash), []byte(tokenHash)) != 1 {
			return fmt.Errorf("password reset token is invalid")
		}
		now := time.Now().UTC().Unix()
		if usedAt.Valid || expiresAt <= now || kind != "admin" && kind != "user" {
			return fmt.Errorf("password reset token is invalid")
		}
		accountTable := "admins"
		if kind == "user" {
			accountTable = "users"
		}
		accountQuery := s.profileQuery(`SELECT password FROM ` + accountTable + ` WHERE id=?`)
		if s.db.Driver() == "mysql" || s.db.Driver() == "pgx" {
			accountQuery += " FOR UPDATE"
		}
		var previousHash string
		if err := tx.QueryRowContext(ctx, accountQuery, accountID).Scan(&previousHash); err != nil {
			return fmt.Errorf("load account password: %w", err)
		}
		if same, err := auth.VerifyPassword(previousHash, password); err == nil && same {
			return fmt.Errorf("password was used recently")
		}
		usedRecently, err := auth.PasswordWasUsedTx(ctx, tx, s.db, kind, accountID, password, s.cfg.Server.Security.Password.HistoryCount)
		if err != nil {
			return err
		}
		if usedRecently {
			return fmt.Errorf("password was used recently")
		}
		hash, err := auth.HashPassword(password)
		if err != nil {
			return err
		}
		// Revoke sessions before changing the password so a successful reset cannot leave an active session behind.
		sessionTable, ownerColumn := "admin_sessions", "admin_id"
		if kind == "user" {
			sessionTable, ownerColumn = "user_sessions", "user_id"
		}
		if _, err := serverExec(ctx, s.db, s.profileQuery(`DELETE FROM `+sessionTable+` WHERE `+ownerColumn+`=?`), accountID); err != nil {
			return fmt.Errorf("invalidate account sessions: %w", err)
		}
		if err := auth.RecordPasswordHistory(ctx, tx, s.db, kind, accountID, previousHash, s.cfg.Server.Security.Password.HistoryCount, time.Unix(now, 0).UTC()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE `+accountTable+` SET password=?,password_changed_at=?,temporary_password=1,failed_attempts=0,locked_until=NULL,updated_at=? WHERE id=?`), hash, now, now, accountID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM account_login_failures WHERE account_kind=? AND account_id=?`), kind, accountID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE password_resets SET used_at=? WHERE token_hash=? AND used_at IS NULL AND expires_at>?`), now, tokenHash, now)
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return fmt.Errorf("password reset token is invalid")
		}
		_, err = tx.ExecContext(ctx, s.profileQuery(`UPDATE password_resets SET used_at=? WHERE user_type=? AND user_id=? AND used_at IS NULL`), now, kind, accountID)
		return err
	})
}

func newOneTimeToken() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func (s *Server) renderPasswordRecovery(w http.ResponseWriter, r *http.Request, mode, message, token string, status int) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	tmpl, err := templates()
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The page could not be rendered.")
		return
	}
	brand := s.cfg.Server.Branding.Title
	if brand == "" {
		brand = s.cfg.Server.AppName
	}
	if brand == "" {
		brand = "postelyra"
	}
	lang := i18n.LangFromRequest(r)
	data := map[string]any{"Lang": lang, "Direction": i18n.Direction(lang), "Theme": themeFromRequest(r, s.cfg.Web.UI.Theme), "Accent": s.cfg.Web.UI.Accent, "AccentCSSURL": s.accentCSSURL(), "RuntimeCSSURL": s.runtimeCSSURL(), "BuildStamp": assetStamp(), "BrandTitle": brand, "Favicon": s.brandingImageURL(s.cfg.Server.Branding.Favicon), "CSRF": s.csrfToken(w, r), "Mode": mode, "Message": message, "Token": token, "Action": r.URL.Path, "EmailEnabled": s.emailTransportAvailable()}
	s.applySharedShellToMap(w, r, data)
	var output strings.Builder
	if err := tmpl.ExecuteTemplate(&output, "password-recovery", data); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The page could not be rendered.")
		return
	}
	output.WriteByte('\n')
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(output.String()))
}

func (s *Server) passwordResetTTL() time.Duration {
	if value, err := time.ParseDuration(s.cfg.Server.Auth.PasswordResetTTL); err == nil && value > 0 {
		return value
	}
	return time.Hour
}

func humanResetTTL(value time.Duration) string {
	if value%time.Hour == 0 {
		hours := int(value / time.Hour)
		unit := "hours"
		if hours == 1 {
			unit = "hour"
		}
		return fmt.Sprintf("%d %s", hours, unit)
	}
	if value%time.Minute == 0 {
		minutes := int(value / time.Minute)
		unit := "minutes"
		if minutes == 1 {
			unit = "minute"
		}
		return fmt.Sprintf("%d %s", minutes, unit)
	}
	return value.String()
}
