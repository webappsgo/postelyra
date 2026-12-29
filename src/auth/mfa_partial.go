package auth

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
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/database"
)

const (
	partialSessionCookie = "partial_session"
)

var ErrPartialSessionInvalid = errors.New("the second-factor challenge is invalid or expired")

// MFARequiredError carries the opaque API continuation value while still
// matching ErrMFARequired for existing callers.
type MFARequiredError struct {
	partialToken string
}

func (e *MFARequiredError) Error() string { return ErrMFARequired.Error() }

func (e *MFARequiredError) Unwrap() error { return ErrMFARequired }

// PartialToken returns the one-time continuation value for API login responses.
func (e *MFARequiredError) PartialToken() string { return e.partialToken }

// PartialSessionResult identifies the account that completed a second-factor
// challenge and reports the remaining recovery-key count.
type PartialSessionResult struct {
	Principal     Principal
	RemainingKeys int
}

func (s *Service) createPartialSession(w http.ResponseWriter, r *http.Request, identity account) (string, error) {
	if s.db == nil || !validMFAIdentity(identity.typeName, identity.id) {
		return "", errors.New("partial authentication is unavailable")
	}
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate partial session: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(value)
	digest := sha256.Sum256([]byte(token))
	now := time.Now().UTC()
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	ttl := s.partialSessionTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if identity.source == "" {
		identity.source = "local"
	}
	if identity.authMethod == "" {
		identity.authMethod = "password"
	}
	if err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.statement(`DELETE FROM partial_sessions WHERE expires_at<=?`), now.Unix()); err != nil {
			return fmt.Errorf("remove expired partial sessions: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.statement(`INSERT INTO partial_sessions(token_hash,user_type,user_id,created_at,expires_at,source,auth_method,saml_name_id,saml_session_index) VALUES(?,?,?,?,?,?,?,?,?)`), hex.EncodeToString(digest[:]), identity.typeName, identity.id, now.Unix(), now.Add(ttl).Unix(), identity.source, identity.authMethod, identity.samlNameID, identity.samlSessionIndex); err != nil {
			return fmt.Errorf("save partial session: %w", err)
		}
		return nil
	}); err != nil {
		return "", err
	}
	s.recordMFAAuditFor(ctx, identity.typeName, identity.id, "auth.partial_session_token_issued")
	if !isAPIAuthRequest(r) {
		http.SetCookie(w, &http.Cookie{Name: partialSessionCookie, Value: token, Path: "/server/auth", Expires: now.Add(ttl), MaxAge: int(ttl.Seconds()), HttpOnly: true, Secure: s.secureCookies || r.TLS != nil, SameSite: http.SameSiteStrictMode})
	}
	return token, nil
}

// CompletePartialSession verifies and consumes a partial session. Browser
// requests read the token from the HttpOnly cookie and receive a full session;
// API callers supply the token and receive the authenticated principal only.
func (s *Service) CompletePartialSession(w http.ResponseWriter, r *http.Request, partialToken, totpCode, recoveryCode string) (PartialSessionResult, error) {
	if s.db == nil {
		return PartialSessionResult{}, errors.New("partial authentication is unavailable")
	}
	apiRequest := isAPIAuthRequest(r)
	if partialToken == "" && !apiRequest {
		if cookie, err := r.Cookie(partialSessionCookie); err == nil {
			partialToken = cookie.Value
		}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(partialToken)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != partialToken {
		if !apiRequest {
			s.clearPartialSessionCookie(w, r)
		}
		return PartialSessionResult{}, ErrPartialSessionInvalid
	}
	digest := sha256.Sum256([]byte(partialToken))
	hash := hex.EncodeToString(digest[:])
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	var storedHash, userType, source, authMethod, samlNameID, samlSessionIndex string
	var userID, expiresAt int64
	err = s.db.ReadUsers(ctx, func(q database.ReadQuerier) error {
		return q.QueryRowContext(ctx, s.statement(`SELECT token_hash,user_type,user_id,expires_at,source,auth_method,saml_name_id,saml_session_index FROM partial_sessions WHERE token_hash=?`), hash).Scan(&storedHash, &userType, &userID, &expiresAt, &source, &authMethod, &samlNameID, &samlSessionIndex)
	})
	if err != nil || subtle.ConstantTimeCompare([]byte(storedHash), []byte(hash)) != 1 || !validMFAIdentity(userType, userID) || expiresAt <= time.Now().UTC().Unix() {
		_ = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, s.statement(`DELETE FROM partial_sessions WHERE token_hash=? AND expires_at<=?`), hash, time.Now().UTC().Unix())
			return err
		})
		if !apiRequest {
			s.clearPartialSessionCookie(w, r)
		}
		return PartialSessionResult{}, ErrPartialSessionInvalid
	}
	if userType == "admin" {
		pending, pendingErr := s.primaryAdminRecoveryPending(ctx, userID)
		if pendingErr != nil || pending {
			return PartialSessionResult{}, ErrPartialSessionInvalid
		}
	}
	if (totpCode == "") == (recoveryCode == "") {
		return PartialSessionResult{}, s.failedAuthentication(r)
	}
	if totpCode != "" {
		if err := s.VerifyTOTP(userType, userID, totpCode); err != nil {
			return PartialSessionResult{}, s.failedAuthentication(r)
		}
	} else if err := s.UseRecoveryCode(userType, userID, recoveryCode); err != nil {
		return PartialSessionResult{}, s.failedAuthentication(r)
	}
	identity, err := s.partialAccount(ctx, userType, userID)
	if err != nil {
		return PartialSessionResult{}, ErrPartialSessionInvalid
	}
	identity.source = source
	identity.authMethod = authMethod
	identity.samlNameID = samlNameID
	identity.samlSessionIndex = samlSessionIndex
	var deleted int64
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, s.statement(`DELETE FROM partial_sessions WHERE token_hash=? AND expires_at>?`), hash, time.Now().UTC().Unix())
		if err != nil {
			return fmt.Errorf("consume partial session: %w", err)
		}
		deleted, err = result.RowsAffected()
		return err
	})
	if err != nil {
		return PartialSessionResult{}, err
	}
	if deleted != 1 {
		return PartialSessionResult{}, ErrPartialSessionInvalid
	}
	s.recordMFAAuditFor(ctx, userType, userID, "auth.partial_session_token_consumed")
	if !apiRequest {
		if err := s.createSession(w, r, identity); err != nil {
			return PartialSessionResult{}, err
		}
		s.clearPartialSessionCookie(w, r)
	}
	_, remaining, err := s.totpStatus(ctx, userType, userID)
	if err != nil {
		return PartialSessionResult{}, err
	}
	return PartialSessionResult{Principal: Principal{ID: userID, Username: identity.username, Kind: userType, Role: identity.role, RoleID: identity.roleID, MustChangePassword: identity.mustChangePassword}, RemainingKeys: remaining}, nil
}

func (s *Service) partialAccount(ctx context.Context, userType string, userID int64) (account, error) {
	table := map[string]string{"admin": "admins", "user": "users"}[userType]
	if table == "" || userID < 1 {
		return account{}, ErrPartialSessionInvalid
	}
	var identity account
	identity.id = userID
	identity.typeName = userType
	err := s.db.ReadUsers(ctx, func(q database.ReadQuerier) error {
		query := `SELECT username,role,enabled,password_changed_at,temporary_password FROM ` + table + ` WHERE id=?`
		if userType == "user" {
			query = `SELECT users.username,server_roles.name,users.enabled,users.password_changed_at,users.temporary_password,users.role_id FROM users JOIN server_roles ON server_roles.id=users.role_id WHERE users.id=?`
		}
		if userType == "user" {
			return q.QueryRowContext(ctx, s.statement(query), userID).Scan(&identity.username, &identity.role, &identity.enabled, &identity.passwordChangedAt, &identity.temporaryPassword, &identity.roleID)
		}
		return q.QueryRowContext(ctx, s.statement(query), userID).Scan(&identity.username, &identity.role, &identity.enabled, &identity.passwordChangedAt, &identity.temporaryPassword)
	})
	if err != nil || !identity.enabled {
		return account{}, ErrPartialSessionInvalid
	}
	identity.mustChangePassword = s.passwordChangeRequired(identity)
	return identity, nil
}

func (s *Service) clearPartialSessionCookie(w http.ResponseWriter, r *http.Request) {
	if isAPIAuthRequest(r) {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: partialSessionCookie, Value: "", Path: "/server/auth", MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: s.secureCookies || r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

func isAPIAuthRequest(r *http.Request) bool {
	return r != nil && strings.HasPrefix(r.URL.Path, "/api/")
}
