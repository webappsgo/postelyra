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
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

type registrationInput struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

var errVerificationDeliveryUnavailable = errors.New("verification email delivery unavailable")
var errPublicOriginRequired = errors.New("PUBLIC_ORIGIN_REQUIRED")

func (s *Server) registrationEnabled() bool {
	mode := strings.TrimSpace(s.cfg.Server.Users.Registration.Mode)
	return bool(s.cfg.Server.Users.Enabled) && (mode == "" || strings.EqualFold(mode, "open"))
}

func (s *Server) emailVerificationRequired() bool {
	setting := s.cfg.Server.Users.Registration.RequireEmailVerification
	return setting == nil || bool(*setting)
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padAuthResponse(started)
	if !s.registrationEnabled() {
		s.writeFailure(w, r, http.StatusNotFound, "Registration is not available.")
		return
	}
	message := ""
	status := http.StatusOK
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			message, status = "The form expired. Reload the page and try again.", http.StatusForbidden
		} else if !s.allowRegistration(w, r) {
			return
		} else {
			input := registrationInput{Username: strings.TrimSpace(r.FormValue("username")), Email: strings.TrimSpace(r.FormValue("email")), Password: r.FormValue("password")}
			if err := s.registerUser(r.Context(), r, input); err != nil {
				message, status = registrationErrorMessage(err), http.StatusBadRequest
				if errors.Is(err, errPublicOriginRequired) {
					message, status = "Configure server.public_origin or DOMAIN before requiring email verification.", http.StatusServiceUnavailable
				}
			} else {
				message = "Registration accepted. Check your email if verification is required, then sign in."
			}
		}
	}
	s.renderRegistration(w, r, message, status)
}

func (s *Server) handleRegisterAPI(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padAuthResponse(started)
	if !s.registrationEnabled() {
		writeProfileAPIError(w, http.StatusNotFound, "Registration is not available.")
		return
	}
	var input registrationInput
	if !decodeProfileJSON(w, r, &input) {
		writeProfileAPIError(w, http.StatusBadRequest, "Enter a valid username, email address, and password.")
		return
	}
	if !s.allowRegistration(w, r) {
		return
	}
	if err := s.registerUser(r.Context(), r, input); err != nil {
		if errors.Is(err, errPublicOriginRequired) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": map[string]string{"code": "PUBLIC_ORIGIN_REQUIRED", "message": "Configure server.public_origin or DOMAIN before requiring email verification."}})
			return
		}
		status := http.StatusBadRequest
		message := registrationErrorMessage(err)
		writeProfileAPIError(w, status, message)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"success": true, "message": "Registration accepted. Check your email if verification is required, then sign in."})
}

func (s *Server) allowRegistration(w http.ResponseWriter, r *http.Request) bool {
	limiter, ok := s.auth.(resetRateLimiter)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Registration protection is unavailable.")
		return false
	}
	limit := s.cfg.Server.RateLimit.Auth.Registration
	allowed, retryAfter, err := limiter.AllowRateRequest(r, "auth:registration:"+profileClientIP(r), limit.Requests, time.Duration(limit.Window)*time.Second)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Registration protection is unavailable.")
		return false
	}
	if !allowed {
		w.Header().Set("Retry-After", fmt.Sprint(retryAfter))
		s.writeFailure(w, r, http.StatusTooManyRequests, "Too many registration requests. Try again later.")
		return false
	}
	return true
}

func (s *Server) registerUser(ctx context.Context, r *http.Request, input registrationInput) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return fmt.Errorf("registration storage is unavailable")
	}
	input.Username = strings.TrimSpace(input.Username)
	input.Email = strings.TrimSpace(input.Email)
	if !validUsername(input.Username) || !validEmail(input.Email) || config.ValidatePassword(input.Password, s.cfg.Server.Security.Password) != nil {
		return fmt.Errorf("invalid registration details")
	}
	if config.IsReservedIdentityName(input.Username) {
		return fmt.Errorf("username or email is already registered")
	}
	if !allowedRegistrationDomain(input.Email, s.cfg.Server.Users.Registration.AllowedDomains, s.cfg.Server.Users.Registration.BlockedDomains) {
		return fmt.Errorf("email domain is not allowed")
	}
	if s.emailVerificationRequired() && s.emailTransportAvailable() && s.generatedLinkBaseURL() == "" {
		return errPublicOriginRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	passwordHash, err := auth.HashPassword(input.Password)
	if err != nil {
		return fmt.Errorf("hash registration password: %w", err)
	}
	verified := !s.emailVerificationRequired() || !s.emailTransportAvailable()
	enabled := verified
	roleID, err := s.configuredUserRoleID(ctx, s.cfg.Server.Users.Roles.Default)
	if err != nil {
		return fmt.Errorf("load default user role: %w", err)
	}
	var userID int64
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if err := reserveUserOrgName(ctx, tx, s.profileQuery, input.Username, "user"); err != nil {
			if isConflict(err) {
				return errors.New("username or email is already registered")
			}
			return fmt.Errorf("reserve registration name: %w", err)
		}
		now := time.Now().UTC().Unix()
		insert := s.profileQuery(`INSERT INTO users (username,email,password,password_changed_at,role_id,enabled,verified,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)`)
		if s.db.Driver() == "pgx" {
			if err := tx.QueryRowContext(ctx, insert+` RETURNING id`, input.Username, input.Email, passwordHash, now, roleID, boolInt(enabled), boolInt(verified), now, now).Scan(&userID); err != nil {
				if isConflict(err) {
					return errors.New("username or email is already registered")
				}
				return fmt.Errorf("create user account: %w", err)
			}
		} else {
			result, err := tx.ExecContext(ctx, insert, input.Username, input.Email, passwordHash, now, roleID, boolInt(enabled), boolInt(verified), now, now)
			if err != nil {
				if isConflict(err) {
					return errors.New("username or email is already registered")
				}
				return fmt.Errorf("create user account: %w", err)
			}
			userID, err = result.LastInsertId()
			if err != nil {
				return fmt.Errorf("load new user account: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("begin/commit user registration: %w", err)
	}
	if !verified {
		if err := s.sendUserVerification(ctx, r, userID, input.Username, input.Email); err != nil {
			if !errors.Is(err, errVerificationDeliveryUnavailable) {
				_, _ = usersExec(ctx, s.db, s.profileQuery(`DELETE FROM users WHERE id=? AND enabled=0 AND verified=0`), userID)
				_, _ = usersExec(ctx, s.db, s.profileQuery(`DELETE FROM user_org_names WHERE name=? AND identity_type='user'`), strings.ToLower(input.Username))
				return fmt.Errorf("prepare verification email: %w", err)
			}
			logger.Warn("email verification delivery unavailable; activating the new account")
			if _, updateErr := usersExec(ctx, s.db, s.profileQuery(`UPDATE users SET enabled=1,verified=1,updated_at=? WHERE id=?`), time.Now().UTC().Unix(), userID); updateErr != nil {
				return fmt.Errorf("activate account after unavailable verification email: %w", updateErr)
			}
			verified = true
		}
	}
	if verified && s.emailTransportAvailable() {
		s.sendUserWelcome(ctx, r, input.Username, input.Email)
	}
	s.auditRequest(r, "user.registered", input.Username, map[string]interface{}{"user_id": userID, "verified": verified})
	return nil
}

func (s *Server) sendUserVerification(ctx context.Context, r *http.Request, userID int64, username, email string) error {
	return s.sendAddressVerification(ctx, r, "user", userID, username, email, "account")
}

func (s *Server) sendUserVerificationType(ctx context.Context, r *http.Request, userID int64, username, email, emailType string) error {
	return s.sendAddressVerification(ctx, r, "user", userID, username, email, emailType)
}

func (s *Server) sendAddressVerification(ctx context.Context, r *http.Request, userType string, userID int64, username, email, emailType string) error {
	if s.cfg == nil || !s.emailTransportAvailable() {
		return errVerificationDeliveryUnavailable
	}
	if userType != "user" && userType != "admin" {
		return errors.New("invalid email verification account type")
	}
	if emailType != "account" && emailType != "notification" {
		return errors.New("invalid email verification type")
	}
	baseURL := s.generatedLinkBaseURL()
	if baseURL == "" {
		return errPublicOriginRequired
	}
	token, err := newOneTimeToken()
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(digest[:])
	now := time.Now().UTC()
	expires := now.Add(s.emailVerificationTTL())
	if _, err := usersExec(ctx, s.db, s.profileQuery(`INSERT INTO email_verifications (token_hash,user_type,user_id,email,purpose,created_at,expires_at) VALUES (?,?,?,?,?,?,?)`), tokenHash, userType, userID, email, emailType, now.Unix(), expires.Unix()); err != nil {
		return err
	}
	if _, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM email_verifications WHERE user_type=? AND user_id=? AND purpose=? AND verified_at IS NULL AND token_hash<>?`), userType, userID, emailType, tokenHash); err != nil {
		_, _ = usersExec(ctx, s.db, s.profileQuery(`DELETE FROM email_verifications WHERE token_hash=? AND verified_at IS NULL`), tokenHash)
		return err
	}
	link := baseURL + "/server/auth/verify/" + url.PathEscape(token)
	values := map[string]string{"recipient_username": username, "verify_link": link, "expires": humanResetTTL(s.emailVerificationTTL()), "ip": profileClientIP(r)}
	if err := s.sendTemplatedEmail(ctx, s.cfg.Server.Notifications.Email, "email_verify", email, values, s.cfg.Server.FQDN); err != nil {
		_, _ = usersExec(ctx, s.db, s.profileQuery(`DELETE FROM email_verifications WHERE token_hash=? AND verified_at IS NULL`), tokenHash)
		return fmt.Errorf("%w: %v", errVerificationDeliveryUnavailable, err)
	}
	return nil
}

func (s *Server) handleEmailVerification(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padAuthResponse(started)
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		valid, err := s.userEmailVerificationPending(r.Context(), chi.URLParam(r, "token"))
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(i18n.LangFromRequest(r), "auth.registration.verification_unavailable"))
			return
		}
		if !valid {
			s.writeFailure(w, r, http.StatusNotFound, "The requested page could not be found.")
			return
		}
		s.renderUserEmailVerification(w, r, http.StatusOK, "")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, i18n.Translate(i18n.LangFromRequest(r), "errors.method_not_allowed"))
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(i18n.LangFromRequest(r), "auth.registration.verification_csrf"))
		return
	}
	if err := s.verifyUserEmail(r.Context(), r, chi.URLParam(r, "token")); err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "The requested page could not be found.")
		return
	}
	s.renderUserEmailVerification(w, r, http.StatusOK, i18n.Translate(i18n.LangFromRequest(r), "auth.registration.verification_success"))
}

func (s *Server) handleEmailVerificationAPI(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padAuthResponse(started)
	invalidToken := func() {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": map[string]string{"code": "INVALID_VERIFICATION_TOKEN", "message": "The verification token is invalid."}})
	}
	var input struct {
		Token string `json:"token"`
	}
	if !decodeProfileJSON(w, r, &input) {
		invalidToken()
		return
	}
	if err := s.verifyUserEmail(r.Context(), r, input.Token); err != nil {
		invalidToken()
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
}

func (s *Server) renderUserEmailVerification(w http.ResponseWriter, r *http.Request, status int, message string) {
	lang := i18n.LangFromRequest(r)
	s.renderPageStatus(w, r, "account-layout", pageData{
		ContentTemplate: "user-email-verification-content",
		Title:           i18n.Translate(lang, "auth.registration.verification_title"),
		Description:     i18n.Translate(lang, "auth.registration.verification_lead"),
		SectionTitle:    i18n.Translate(lang, "auth.registration.verification_title"),
		Message:         message,
		Action:          r.URL.Path,
	}, status)
}

func (s *Server) userEmailVerificationPending(ctx context.Context, token string) (bool, error) {
	if s.db == nil || !s.db.HasUsersStore() || len(token) < 32 || len(token) > 128 {
		return false, nil
	}
	digest := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(digest[:])
	var storedHash, userType, emailType, email string
	var userID, expires int64
	var verified sql.NullInt64
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT token_hash,user_type,user_id,email,purpose,expires_at,verified_at FROM email_verifications WHERE token_hash=?`), tokenHash).Scan(&storedHash, &userType, &userID, &email, &emailType, &expires, &verified)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(tokenHash)) != 1 || verified.Valid || expires <= time.Now().UTC().Unix() || (userType != "user" && userType != "admin") || (emailType != "account" && emailType != "notification") {
		return false, nil
	}
	identityTable := "users"
	if userType == "admin" {
		identityTable = "admins"
	}
	query := `SELECT COUNT(*) FROM ` + identityTable + ` WHERE id=?`
	if emailType == "notification" {
		query = `SELECT COUNT(*) FROM ` + identityTable + ` WHERE id=? AND notification_email=? AND notification_email_verified=0`
	}
	var count int
	if err := usersRow(ctx, s.db, s.profileQuery(query), userID, email).Scan(&count); err != nil {
		return false, err
	}
	return count == 1, nil
}

func (s *Server) verifyUserEmail(ctx context.Context, r *http.Request, token string) error {
	if s.db == nil || !s.db.HasUsersStore() || len(token) < 32 || len(token) > 128 {
		return fmt.Errorf("invalid verification token")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	digest := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(digest[:])
	var userID int64
	var username, email, userType, emailType string
	var registrationVerification bool
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		query := s.profileQuery(`SELECT token_hash,user_type,user_id,email,purpose,expires_at,verified_at FROM email_verifications WHERE token_hash=?`)
		if s.db.Driver() == "mysql" || s.db.Driver() == "pgx" {
			query += " FOR UPDATE"
		}
		var expires, storedUserID int64
		var storedHash, currentEmail, currentNotificationEmail string
		var verified sql.NullInt64
		var notificationVerified int
		if err := tx.QueryRowContext(ctx, query, tokenHash).Scan(&storedHash, &userType, &storedUserID, &email, &emailType, &expires, &verified); err != nil || subtle.ConstantTimeCompare([]byte(storedHash), []byte(tokenHash)) != 1 || (userType != "user" && userType != "admin") || (emailType != "account" && emailType != "notification") || verified.Valid || expires <= time.Now().UTC().Unix() {
			return fmt.Errorf("invalid verification token")
		}
		userID = storedUserID
		identityTable := "users"
		if userType == "admin" {
			identityTable = "admins"
		}
		identityQuery := s.profileQuery(`SELECT username,COALESCE(email,''),COALESCE(notification_email,''),notification_email_verified FROM ` + identityTable + ` WHERE id=?`)
		if s.db.Driver() == "mysql" || s.db.Driver() == "pgx" {
			identityQuery += " FOR UPDATE"
		}
		if err := tx.QueryRowContext(ctx, identityQuery, userID).Scan(&username, &currentEmail, &currentNotificationEmail, &notificationVerified); err != nil {
			return fmt.Errorf("verification account no longer exists")
		}
		registrationVerification = userType == "user" && emailType == "account" && email == currentEmail
		if emailType == "account" && userType == "user" {
			if err := s.ensureVerifiedEmailAvailable(ctx, tx, email, userType, userID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE users SET email=?,verified=1,enabled=1,updated_at=? WHERE id=?`), email, time.Now().UTC().Unix(), userID); err != nil {
				return err
			}
		} else if emailType == "account" {
			if err := s.ensureVerifiedEmailAvailable(ctx, tx, email, userType, userID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE admins SET email=?,email_verified=1,updated_at=? WHERE id=?`), email, time.Now().UTC().Unix(), userID); err != nil {
				return err
			}
		} else if userType == "user" {
			if notificationVerified != 0 {
				return fmt.Errorf("verification token no longer matches a pending notification address")
			}
			if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE users SET notification_email=?,notification_email_verified=1,updated_at=? WHERE id=? AND notification_email_verified=0`), email, time.Now().UTC().Unix(), userID); err != nil {
				return err
			}
		} else {
			if currentNotificationEmail != email || notificationVerified != 0 {
				return fmt.Errorf("verification token no longer matches a pending notification address")
			}
			if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE admins SET notification_email_verified=1,updated_at=? WHERE id=? AND notification_email=? AND notification_email_verified=0`), time.Now().UTC().Unix(), userID, email); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE email_verifications SET verified_at=? WHERE token_hash=? AND verified_at IS NULL AND expires_at>?`), time.Now().UTC().Unix(), tokenHash, time.Now().UTC().Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE email_verifications SET verified_at=? WHERE user_type=? AND user_id=? AND purpose=? AND verified_at IS NULL`), time.Now().UTC().Unix(), userType, userID, emailType); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if registrationVerification {
		s.sendUserWelcome(ctx, r, username, email)
	}
	s.auditRequest(r, userType+".email_verified", username, map[string]interface{}{"user_id": userID, "email_type": emailType})
	return nil
}

func (s *Server) ensureVerifiedEmailAvailable(ctx context.Context, tx *sql.Tx, email, userType string, userID int64) error {
	usersExcludeID, adminsExcludeID := int64(-1), int64(-1)
	if userType == "user" {
		usersExcludeID = userID
	} else {
		adminsExcludeID = userID
	}
	query := `SELECT (SELECT COUNT(*) FROM users WHERE lower(email)=lower(?) AND id<>?) + (SELECT COUNT(*) FROM admins WHERE lower(email)=lower(?) AND id<>?) + (SELECT COUNT(*) FROM email_verifications WHERE lower(email)=lower(?) AND user_type='user' AND user_id<>? AND purpose='account' AND verified_at IS NULL AND expires_at>?) + (SELECT COUNT(*) FROM email_verifications WHERE lower(email)=lower(?) AND user_type='admin' AND user_id<>? AND purpose='account' AND verified_at IS NULL AND expires_at>?)`
	var collisions int
	now := time.Now().UTC().Unix()
	if err := tx.QueryRowContext(ctx, s.profileQuery(query), email, usersExcludeID, email, adminsExcludeID, email, usersExcludeID, now, email, adminsExcludeID, now).Scan(&collisions); err != nil {
		return fmt.Errorf("check verified email availability: %w", err)
	}
	if collisions != 0 {
		return fmt.Errorf("email address is already in use")
	}
	return nil
}

func (s *Server) sendUserWelcome(ctx context.Context, r *http.Request, username, email string) {
	settings := s.cfg.Server.Notifications.Email
	if !s.emailTransportAvailable() || !emailEventEnabled(settings, "events_welcome", true) {
		return
	}
	values := map[string]string{"recipient_username": username}
	if r != nil {
		values["login_url"] = s.buildURL(r, "/server/auth/login")
		values["profile_url"] = s.buildURL(r, "/users/settings")
		if err := s.sendTemplatedEmailForRequest(ctx, r, settings, "user_welcome", email, values); err != nil {
			logger.Warn("new-user welcome email could not be delivered")
		}
		return
	}
	if err := s.sendTemplatedEmail(ctx, settings, "user_welcome", email, values, s.cfg.Server.FQDN); err != nil {
		logger.Warn("new-user welcome email could not be delivered")
	}
}

func (s *Server) renderRegistration(w http.ResponseWriter, r *http.Request, message string, status int) {
	tmpl, err := templates()
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The registration page could not be rendered.")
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
	data := map[string]any{"Lang": lang, "Direction": i18n.Direction(lang), "Theme": themeFromRequest(r, s.cfg.Web.UI.Theme), "Accent": s.cfg.Web.UI.Accent, "AccentCSSURL": s.accentCSSURL(), "RuntimeCSSURL": s.runtimeCSSURL(), "BuildStamp": assetStamp(), "BrandTitle": brand, "CSRF": s.csrfToken(w, r), "Message": message, "Action": r.URL.Path, "RegistrationEnabled": s.registrationEnabled()}
	s.applySharedShellToMap(w, r, data)
	var output strings.Builder
	if err := tmpl.ExecuteTemplate(&output, "registration", data); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The registration page could not be rendered.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(output.String()))
}

func registrationErrorMessage(err error) string {
	if strings.Contains(err.Error(), "already registered") {
		return "That username or email address is already registered."
	}
	if strings.Contains(err.Error(), "email domain") {
		return "That email domain is not allowed to register."
	}
	return "Enter a valid username, email address, and password of at least 8 characters."
}

func allowedRegistrationDomain(address string, allowed, blocked []string) bool {
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Address != address {
		return false
	}
	parts := strings.Split(parsed.Address, "@")
	if len(parts) != 2 {
		return false
	}
	domain := strings.ToLower(parts[1])
	for _, item := range blocked {
		if strings.EqualFold(strings.TrimSpace(item), domain) {
			return false
		}
	}
	if len(allowed) == 0 {
		return true
	}
	for _, item := range allowed {
		if strings.EqualFold(strings.TrimSpace(item), domain) {
			return true
		}
	}
	return false
}

func (s *Server) emailVerificationTTL() time.Duration {
	if value, err := time.ParseDuration(s.cfg.Server.Auth.EmailVerifyTTL); err == nil && value > 0 {
		return value
	}
	return 48 * time.Hour
}
