package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

const sessionHashWriteInterval = 60 * time.Second

var errInvalidCredentials = errors.New("invalid credentials")

// IsInvalidCredentials reports whether an authentication error is the generic
// invalid-credentials result rather than an operational failure.
func IsInvalidCredentials(err error) bool {
	return errors.Is(err, errInvalidCredentials)
}

// ErrMFARequired indicates that the password is valid but a second factor is needed.
var ErrMFARequired = errors.New("additional authentication is required")

type account struct {
	id                 int64
	username           string
	password           sql.NullString
	enabled            bool
	lockedUntil        sql.NullInt64
	passwordChangedAt  sql.NullInt64
	temporaryPassword  bool
	accountStatus      string
	mustChangePassword bool
	role               string
	roleID             int64
	typeName           string
	authMethod         string
	source             string
	samlNameID         string
	samlSessionIndex   string
}

func (s *Service) passwordChangeRequired(identity account) bool {
	if identity.temporaryPassword || identity.mustChangePassword {
		return true
	}
	maxAgeDays := s.cfg.Server.Security.Password.MaxAgeDays
	if maxAgeDays <= 0 {
		return false
	}
	if !identity.passwordChangedAt.Valid {
		return true
	}
	expiry := time.Unix(identity.passwordChangedAt.Int64, 0).UTC().Add(time.Duration(maxAgeDays) * 24 * time.Hour)
	return !time.Now().UTC().Before(expiry)
}

// Service verifies panel identities, creates scoped sessions, and signs CSRF tokens.
type Service struct {
	db                *database.DB
	cfg               *config.Config
	cookieKey         []byte
	csrfKey           []byte
	recoveryKey       []byte
	dummyHash         string
	operatorTokenMu   sync.RWMutex
	operatorTokenHash [32]byte
	operatorTokenSet  bool
	adminCookie       string
	userCookie        string
	adminMaxAge       time.Duration
	userMaxAge        time.Duration
	adminIdle         time.Duration
	userIdle          time.Duration
	partialSessionTTL time.Duration
	secureCookies     bool
	rateMu            sync.Mutex
	rateMemory        map[string][]int64
	rateWarned        bool
	setupRecoveryMu   sync.Mutex
}

// New initializes the persisted keys and creates the authentication service.
func New(db *database.DB, cfg *config.Config) (*Service, error) {
	if err := migrateLegacyMFAEncryption(db, cfg.Server.Security.EncryptionKey); err != nil {
		return nil, fmt.Errorf("migrate MFA encryption to the server key: %w", err)
	}
	cookieKey, err := db.EnsureAppSecret("cookie_signing_key")
	if err != nil {
		return nil, err
	}
	csrfKey, err := db.EnsureAppSecret("csrf_token_secret")
	if err != nil {
		return nil, err
	}
	recoveryKey, err := db.EnsureAppSecret("totp_recovery_key")
	if err != nil {
		return nil, err
	}
	dummyHash, err := HashPassword("postelyra timing equalization value")
	if err != nil {
		return nil, err
	}
	s := &Service{
		db:          db,
		cfg:         cfg,
		cookieKey:   cookieKey,
		csrfKey:     csrfKey,
		recoveryKey: recoveryKey,
		adminCookie: cfg.Server.Session.Admin.CookieName,
		userCookie:  cfg.Server.Session.User.CookieName,
	}
	if cfg.Server.Token != "" && !cfg.OperatorTokenInvalid {
		s.operatorTokenHash = sha256.Sum256([]byte(cfg.Server.Token))
		s.operatorTokenSet = true
	}
	if s.adminCookie == "" {
		s.adminCookie = "admin_session"
	}
	if s.userCookie == "" {
		s.userCookie = "user_session"
	}
	s.adminMaxAge = durationOr(cfg.Server.Session.Admin.MaxAge, 30*24*time.Hour)
	s.userMaxAge = durationOr(cfg.Server.Session.User.MaxAge, 7*24*time.Hour)
	s.adminIdle = durationOr(cfg.Server.Session.Admin.IdleTimeout, 24*time.Hour)
	s.userIdle = durationOr(cfg.Server.Session.User.IdleTimeout, 24*time.Hour)
	s.partialSessionTTL = durationOr(cfg.Server.Auth.PartialSessionTTL, 5*time.Minute)
	s.secureCookies = strings.EqualFold(cfg.Server.Session.Secure, "true")
	if strings.EqualFold(cfg.Server.Session.Secure, "auto") || cfg.Server.Session.Secure == "" {
		s.secureCookies = false
	}
	s.dummyHash = dummyHash
	return s, nil
}

// Authenticate validates a session cookie and returns its identity.
func (s *Service) Authenticate(r *http.Request) (Principal, bool) {
	for _, identity := range []struct {
		cookie string
		kind   string
		idle   time.Duration
	}{{s.adminCookie, "admin", s.adminIdle}, {s.userCookie, "user", s.userIdle}} {
		cookie, err := r.Cookie(identity.cookie)
		if err != nil {
			continue
		}
		rawID, ok := s.verifyCookie(cookie.Value)
		if !ok {
			continue
		}
		principal, lastActive, ok := s.lookupSession(r, identity.kind, rawID)
		if !ok || time.Since(lastActive) > identity.idle {
			continue
		}
		if time.Since(lastActive) >= sessionHashWriteInterval && !api.IsImplicitHead(r) {
			s.touchSession(r, identity.kind, rawID)
		}
		return principal, true
	}
	return Principal{}, false
}

func (s *Service) CurrentExternalSession(r *http.Request) (ExternalSessionInfo, bool) {
	principal, ok := s.Authenticate(r)
	if !ok || (principal.Kind != "admin" && principal.Kind != "user") {
		return ExternalSessionInfo{}, false
	}
	cookieName, table, ownerColumn := s.adminCookie, "admin_sessions", "admin_id"
	if principal.Kind == "user" {
		cookieName, table, ownerColumn = s.userCookie, "user_sessions", "user_id"
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return ExternalSessionInfo{}, false
	}
	rawID, valid := s.verifyCookie(cookie.Value)
	if !valid {
		return ExternalSessionInfo{}, false
	}
	var info ExternalSessionInfo
	info.Principal = principal
	info.SessionID = hashSessionID(rawID)
	query := fmt.Sprintf("SELECT source,saml_name_id,saml_session_index FROM %s WHERE id=? AND %s=?", table, ownerColumn)
	if err := s.readSessionRow(r.Context(), table, s.statement(query), []any{info.SessionID, principal.ID}, &info.Source, &info.SAMLNameID, &info.SAMLSessionIndex); err != nil {
		return ExternalSessionInfo{}, false
	}
	return info, true
}

// CurrentExternalAPISession reads the SAML metadata attached to the bearer token.
func (s *Service) CurrentExternalAPISession(r *http.Request) (ExternalSessionInfo, bool) {
	principal, ok := s.AuthenticateAPICheck(r)
	if !ok || (principal.Kind != "admin" && principal.Kind != "user") {
		return ExternalSessionInfo{}, false
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 {
		return ExternalSessionInfo{}, false
	}
	digest := sha256.Sum256([]byte(parts[1]))
	encoded := hex.EncodeToString(digest[:])
	var info ExternalSessionInfo
	info.Principal = principal
	info.TokenHash = encoded
	if err := s.readUserRow(r.Context(), s.statement(`SELECT source,saml_name_id,saml_session_index FROM tokens WHERE token_hash=? AND owner_type=? AND owner_id=?`), []any{encoded, principal.Kind, principal.ID}, &info.Source, &info.SAMLNameID, &info.SAMLSessionIndex); err != nil {
		return ExternalSessionInfo{}, false
	}
	return info, true
}

// AuthenticateAPI accepts only an Authorization Bearer token backed by the
// token table. Browser cookies are never credentials for native API routes.
func (s *Service) AuthenticateAPI(r *http.Request) (Principal, bool) {
	return s.authenticateAPI(r, true)
}

// AuthenticateAPICheck validates a bearer token without updating last-used metadata.
func (s *Service) AuthenticateAPICheck(r *http.Request) (Principal, bool) {
	return s.authenticateAPI(r, false)
}

func (s *Service) authenticateAPI(r *http.Request, updateLastUsed bool) (Principal, bool) {
	if api.IsImplicitHead(r) {
		updateLastUsed = false
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return Principal{}, false
	}
	token := parts[1]
	if len(token) != 36 || token[3] != '_' || (token[:4] != "adm_" && token[:4] != "usr_" && token[:4] != "org_") {
		return Principal{}, false
	}
	for _, char := range token[4:] {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", char) {
			return Principal{}, false
		}
	}
	digest := sha256.Sum256([]byte(token))
	encodedDigest := hex.EncodeToString(digest[:])
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	var tokenID, ownerID int64
	var ownerType, storedDigest, scope string
	var expiresAt sql.NullInt64
	var mustChangePassword bool
	found := false
	err := s.readUserRows(ctx, s.statement(`SELECT id,owner_type,owner_id,token_hash,scope,expires_at,must_change_password FROM tokens WHERE token_prefix=?`), []any{token[:8]}, func(rows *sql.Rows) error {
		for rows.Next() {
			var candidateID, candidateOwnerID int64
			var candidateOwnerType, candidateDigest, candidateScope string
			var candidateExpiry sql.NullInt64
			var candidateMustChange bool
			if err := rows.Scan(&candidateID, &candidateOwnerType, &candidateOwnerID, &candidateDigest, &candidateScope, &candidateExpiry, &candidateMustChange); err != nil {
				return err
			}
			if subtle.ConstantTimeCompare([]byte(encodedDigest), []byte(candidateDigest)) == 1 {
				tokenID, ownerType, ownerID, mustChangePassword = candidateID, candidateOwnerType, candidateOwnerID, candidateMustChange
				storedDigest, scope, expiresAt = candidateDigest, candidateScope, candidateExpiry
				found = true
			}
		}
		return rows.Err()
	})
	if err != nil || !found || subtle.ConstantTimeCompare([]byte(encodedDigest), []byte(storedDigest)) != 1 {
		return Principal{}, false
	}
	if expiresAt.Valid && expiresAt.Int64 <= time.Now().UTC().Unix() {
		return Principal{}, false
	}
	if ownerType == "org" && !expiresAt.Valid {
		return Principal{}, false
	}
	var principal Principal
	switch ownerType {
	case "admin":
		var enabled bool
		if s.readUserRow(ctx, s.statement(`SELECT username,role,enabled FROM admins WHERE id=?`), []any{ownerID}, &principal.Username, &principal.Role, &enabled) != nil || !enabled {
			return Principal{}, false
		}
		if pending, err := s.primaryAdminRecoveryPending(ctx, ownerID); err != nil || pending {
			return Principal{}, false
		}
		principal.ID, principal.Kind = ownerID, "admin"
	case "user":
		var enabled bool
		if s.readUserRow(ctx, s.statement(`SELECT users.username,server_roles.name,users.role_id,users.enabled FROM users JOIN server_roles ON server_roles.id=users.role_id WHERE users.id=?`), []any{ownerID}, &principal.Username, &principal.Role, &principal.RoleID, &enabled) != nil || !enabled {
			return Principal{}, false
		}
		principal.ID, principal.Kind = ownerID, "user"
	case "org":
		if s.readUserRow(ctx, s.statement(`SELECT slug FROM orgs WHERE id=?`), []any{ownerID}, &principal.Username) != nil {
			return Principal{}, false
		}
		principal.ID, principal.OrgID, principal.Kind = ownerID, ownerID, "org"
	default:
		return Principal{}, false
	}
	principal.Scope = scope
	principal.MustChangePassword = mustChangePassword
	if updateLastUsed {
		if _, err := s.writeUser(ctx, s.statement(`UPDATE tokens SET last_used_at=? WHERE id=?`), time.Now().UTC().Unix(), tokenID); err != nil {
			return Principal{}, false
		}
	}
	return principal, true
}

// Login verifies a submitted username and password and starts an admin or user session.
func (s *Service) Login(w http.ResponseWriter, r *http.Request) error {
	if err := r.ParseForm(); err != nil {
		return s.failedAuthentication(r)
	}
	if r.Form.Has("server_token") {
		if strings.TrimSpace(r.Form.Get("username")) != "" || r.Form.Get("password") != "" {
			return s.failedAuthentication(r)
		}
		return s.loginWithOperatorToken(w, r, r.Form.Get("server_token"))
	}
	username := strings.ToLower(strings.TrimSpace(r.Form.Get("username")))
	password := r.Form.Get("password")
	allowed, limitErr := s.allowLoginAttempt(r, username)
	if limitErr != nil {
		return limitErr
	}
	if !allowed {
		_, _ = VerifyPassword(s.dummyHash, password)
		return ErrRateLimited
	}
	locked, lockErr := s.loginFailuresLocked(r)
	if lockErr != nil {
		return lockErr
	}
	if locked {
		_, _ = VerifyPassword(s.dummyHash, password)
		return ErrRateLimited
	}
	if username == "" || password == "" || strings.TrimSpace(password) != password {
		_, _ = VerifyPassword(s.dummyHash, "invalid")
		return s.failedAuthentication(r)
	}
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	query := "SELECT id, username, password, enabled, locked_until, password_changed_at, temporary_password, role, 0, 'admin', 'active' FROM admins WHERE lower(username) = ? OR lower(email) = ? UNION ALL SELECT users.id, users.username, users.password, users.enabled, users.locked_until, users.password_changed_at, users.temporary_password, server_roles.name, users.role_id, 'user', users.account_status FROM users JOIN server_roles ON server_roles.id=users.role_id WHERE lower(users.username) = ? OR lower(users.email) = ? LIMIT 1"
	if s.db.Driver() == "pgx" {
		query = "SELECT id, username, password, enabled, locked_until, password_changed_at, temporary_password, role, 0, 'admin', 'active' FROM admins WHERE lower(username) = $1 OR lower(email) = $2 UNION ALL SELECT users.id, users.username, users.password, users.enabled, users.locked_until, users.password_changed_at, users.temporary_password, server_roles.name, users.role_id, 'user', users.account_status FROM users JOIN server_roles ON server_roles.id=users.role_id WHERE lower(users.username) = $3 OR lower(users.email) = $4 LIMIT 1"
	}
	var found account
	err := s.readUserRow(ctx, s.statement(query), []any{username, username, username, username},
		&found.id, &found.username, &found.password, &found.enabled, &found.lockedUntil, &found.passwordChangedAt, &found.temporaryPassword, &found.role, &found.roleID, &found.typeName, &found.accountStatus,
	)
	validPassword, passwordErr := VerifyPassword(s.dummyHash, password)
	if err == nil && found.password.Valid {
		validPassword, passwordErr = VerifyPassword(found.password.String, password)
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("authenticate account: %w", err)
	}
	if err == nil && found.typeName == "admin" {
		pending, pendingErr := s.primaryAdminRecoveryPending(ctx, found.id)
		if pendingErr != nil || pending {
			return s.failedAuthentication(r)
		}
	}
	accountLocked := found.lockedUntil.Valid && found.lockedUntil.Int64 > time.Now().UTC().Unix()
	if err == nil && !validPassword && found.enabled && !accountLocked {
		if lockErr := s.recordAccountFailure(r, found); lockErr != nil {
			return lockErr
		}
	}
	if passwordErr != nil || err != nil || !validPassword || !found.enabled || found.accountStatus != "active" || (accountLocked && !s.allowlistedLoginIP(r)) {
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return s.failedAuthentication(r)
	}
	if !s.allowlistedLoginIP(r) {
		if err := s.clearAccountFailures(r, found); err != nil {
			return err
		}
	}
	found.mustChangePassword = s.passwordChangeRequired(found)
	mfaEnabled, err := s.hasEnabledTOTP(r, found.typeName, found.id)
	if err != nil {
		return fmt.Errorf("check account MFA configuration: %w", err)
	}
	if mfaEnabled {
		partialToken, err := s.createPartialSession(w, r, found)
		if err != nil {
			return err
		}
		return &MFARequiredError{partialToken: partialToken}
	}
	if err := s.createSession(w, r, found); err != nil {
		return err
	}
	return nil
}

func (s *Service) loginWithOperatorToken(w http.ResponseWriter, r *http.Request, token string) error {
	locked, err := s.loginFailuresLocked(r)
	if err != nil {
		return err
	}
	if locked {
		return ErrRateLimited
	}
	allowed, err := s.allowLoginAttempt(r, "operator-token")
	if err != nil {
		return err
	}
	if !allowed {
		return ErrRateLimited
	}
	valid := s.VerifyOperatorToken(token)
	if !valid || s.db == nil {
		return s.failedAuthentication(r)
	}
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	var identity account
	err = s.readUserRow(ctx, s.statement(`SELECT id,username,role,enabled,password_changed_at,temporary_password FROM admins WHERE is_primary=1 ORDER BY id LIMIT 1`), []any{}, &identity.id, &identity.username, &identity.role, &identity.enabled, &identity.passwordChangedAt, &identity.temporaryPassword)
	if err != nil || !identity.enabled || identity.id < 1 {
		return s.failedAuthentication(r)
	}
	if pending, pendingErr := s.primaryAdminRecoveryPending(ctx, identity.id); pendingErr != nil || pending {
		return s.failedAuthentication(r)
	}
	identity.typeName = "admin"
	identity.source = "local"
	identity.authMethod = "server_token"
	identity.mustChangePassword = s.passwordChangeRequired(identity)
	if !s.allowlistedLoginIP(r) {
		if err := s.clearAccountFailures(r, identity); err != nil {
			return err
		}
	}
	mfaEnabled, err := s.hasEnabledTOTP(r, "admin", identity.id)
	if err != nil {
		return fmt.Errorf("check account MFA configuration: %w", err)
	}
	if mfaEnabled {
		partialToken, err := s.createPartialSession(w, r, identity)
		if err != nil {
			return err
		}
		return &MFARequiredError{partialToken: partialToken}
	}
	return s.createSession(w, r, identity)
}

// VerifyOperatorToken compares a submitted value with the cached operator-token hash.
func (s *Service) VerifyOperatorToken(token string) bool {
	provided := sha256.Sum256([]byte(token))
	s.operatorTokenMu.RLock()
	valid := s.operatorTokenSet && token != "" && subtle.ConstantTimeCompare(provided[:], s.operatorTokenHash[:]) == 1
	s.operatorTokenMu.RUnlock()
	return valid
}

// SetOperatorToken replaces the in-memory operator credential after rotation.
func (s *Service) SetOperatorToken(token string) {
	s.operatorTokenMu.Lock()
	defer s.operatorTokenMu.Unlock()
	s.operatorTokenHash = sha256.Sum256([]byte(token))
	s.operatorTokenSet = config.ValidOperatorToken(token)
}

// CurrentAdminSessionAuthMethod returns the method recorded for the active admin session.
func (s *Service) CurrentAdminSessionAuthMethod(r *http.Request) (string, bool) {
	principal, authenticated := s.Authenticate(r)
	if !authenticated || principal.Kind != "admin" {
		return "", false
	}
	cookie, err := r.Cookie(s.adminCookie)
	if err != nil {
		return "", false
	}
	rawID, ok := s.verifyCookie(cookie.Value)
	if !ok {
		return "", false
	}
	var method string
	err = s.readServerRow(r.Context(), s.statement(`SELECT auth_method FROM admin_sessions WHERE id=? AND admin_id=? AND expires_at>?`), []any{hashSessionID(rawID), principal.ID, time.Now().UTC().Unix()}, &method)
	if err != nil || method != "password" && method != "server_token" {
		return "", false
	}
	return method, true
}

// AdminHasEnabledSecondFactor reports whether the admin has an active TOTP or passkey.
func (s *Service) AdminHasEnabledSecondFactor(r *http.Request, adminID int64) (bool, error) {
	return s.hasEnabledTOTP(r, "admin", adminID)
}

// LoginAPI validates credentials without issuing a browser cookie and returns
// either a scoped bearer token or a single-use MFA continuation token.
func (s *Service) LoginAPI(r *http.Request, identifier, password string) (string, string, error) {
	username := strings.ToLower(strings.TrimSpace(identifier))
	allowed, err := s.allowLoginAttempt(r, username)
	if err != nil {
		return "", "", err
	}
	if !allowed {
		_, _ = VerifyPassword(s.dummyHash, password)
		return "", "", ErrRateLimited
	}
	locked, err := s.loginFailuresLocked(r)
	if err != nil {
		return "", "", err
	}
	if locked {
		_, _ = VerifyPassword(s.dummyHash, password)
		return "", "", ErrRateLimited
	}
	if username == "" || password == "" || strings.TrimSpace(password) != password {
		_, _ = VerifyPassword(s.dummyHash, "invalid")
		return "", "", s.failedAuthentication(r)
	}
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	query := "SELECT id,username,password,enabled,locked_until,password_changed_at,temporary_password,role,0,'admin','active' FROM admins WHERE lower(username)=? OR lower(email)=? UNION ALL SELECT users.id,users.username,users.password,users.enabled,users.locked_until,users.password_changed_at,users.temporary_password,server_roles.name,users.role_id,'user',users.account_status FROM users JOIN server_roles ON server_roles.id=users.role_id WHERE lower(users.username)=? OR lower(users.email)=? LIMIT 1"
	if s.db.Driver() == "pgx" {
		query = "SELECT id,username,password,enabled,locked_until,password_changed_at,temporary_password,role,0,'admin','active' FROM admins WHERE lower(username)=$1 OR lower(email)=$2 UNION ALL SELECT users.id,users.username,users.password,users.enabled,users.locked_until,users.password_changed_at,users.temporary_password,server_roles.name,users.role_id,'user',users.account_status FROM users JOIN server_roles ON server_roles.id=users.role_id WHERE lower(users.username)=$3 OR lower(users.email)=$4 LIMIT 1"
	}
	var identity account
	err = s.readUserRow(ctx, s.statement(query), []any{username, username, username, username}, &identity.id, &identity.username, &identity.password, &identity.enabled, &identity.lockedUntil, &identity.passwordChangedAt, &identity.temporaryPassword, &identity.role, &identity.roleID, &identity.typeName, &identity.accountStatus)
	valid, passwordErr := VerifyPassword(s.dummyHash, password)
	if err == nil && identity.password.Valid {
		valid, passwordErr = VerifyPassword(identity.password.String, password)
	}
	accountLocked := identity.lockedUntil.Valid && identity.lockedUntil.Int64 > time.Now().UTC().Unix()
	if err == nil && !valid && identity.enabled && !accountLocked {
		if lockErr := s.recordAccountFailure(r, identity); lockErr != nil {
			return "", "", lockErr
		}
	}
	if passwordErr != nil || err != nil || !valid || !identity.enabled || identity.accountStatus != "active" || (accountLocked && !s.allowlistedLoginIP(r)) {
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", "", fmt.Errorf("authenticate API account: %w", err)
		}
		return "", "", s.failedAuthentication(r)
	}
	if !s.allowlistedLoginIP(r) {
		if err := s.clearAccountFailures(r, identity); err != nil {
			return "", "", err
		}
	}
	identity.mustChangePassword = s.passwordChangeRequired(identity)
	mfaEnabled, err := s.hasEnabledTOTP(r, identity.typeName, identity.id)
	if err != nil {
		return "", "", fmt.Errorf("check account MFA configuration: %w", err)
	}
	if mfaEnabled {
		partial, err := s.createPartialSession(nil, r, identity)
		return "", partial, err
	}
	token, err := s.createLoginAPIToken(ctx, identity)
	return token, "", err
}

// CreatePartialLoginToken issues the full API bearer token after a challenge.
func (s *Service) CreatePartialLoginToken(ctx context.Context, principal Principal) (string, error) {
	return s.createLoginAPIToken(ctx, account{id: principal.ID, username: principal.Username, role: principal.Role, typeName: principal.Kind, enabled: true, mustChangePassword: principal.MustChangePassword})
}

func (s *Service) createLoginAPIToken(ctx context.Context, identity account) (string, error) {
	token, err := randomAPIToken()
	if err != nil {
		return "", err
	}
	if identity.typeName == "user" {
		token = "usr_" + strings.TrimPrefix(token, "adm_")
	}
	digest := sha256.Sum256([]byte(token))
	if identity.source == "" {
		identity.source = "local"
	}
	_, err = s.writeUser(ctx, s.statement(`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,must_change_password,created_at,expires_at,source,saml_name_id,saml_session_index) VALUES(?,?,?,?,?,'global',?,?,?,?,?,?)`), identity.typeName, identity.id, "login", hex.EncodeToString(digest[:]), token[:8], identity.mustChangePassword, time.Now().UTC().Unix(), time.Now().UTC().Add(24*time.Hour).Unix(), identity.source, identity.samlNameID, identity.samlSessionIndex)
	if err != nil {
		return "", fmt.Errorf("create API login token: %w", err)
	}
	return token, nil
}

func (s *Service) failedAuthentication(r *http.Request) error {
	locked, err := s.recordFailedLogin(r)
	if err != nil {
		return err
	}
	if locked {
		return ErrRateLimited
	}
	return errInvalidCredentials
}

// Logout revokes the active admin or user session and expires its cookie.
func (s *Service) Logout(w http.ResponseWriter, r *http.Request) error {
	for _, identity := range []struct {
		cookie string
		table  string
	}{{s.adminCookie, "admin_sessions"}, {s.userCookie, "user_sessions"}} {
		cookie, err := r.Cookie(identity.cookie)
		if err == nil {
			if rawID, valid := s.verifyCookie(cookie.Value); valid {
				ctx, cancel := contextWithTimeout(r, 5*time.Second)
				_ = s.execSession(ctx, identity.table, s.statement("DELETE FROM "+identity.table+" WHERE id = ?"), hashSessionID(rawID))
				cancel()
			}
		}
		http.SetCookie(w, &http.Cookie{Name: identity.cookie, Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: s.secureCookies || r.TLS != nil, SameSite: http.SameSiteStrictMode})
	}
	return nil
}

func (s *Service) CompleteRequiredPasswordChange(w http.ResponseWriter, r *http.Request, principal Principal) error {
	if principal.ID <= 0 || (principal.Kind != "admin" && principal.Kind != "user") || !principal.MustChangePassword {
		return errors.New("password change is not required")
	}
	if isAPIAuthRequest(r) {
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			return errors.New("restricted API token is unavailable")
		}
		digest := sha256.Sum256([]byte(parts[1]))
		result, err := s.writeUser(r.Context(), s.statement(`UPDATE tokens SET must_change_password=FALSE WHERE token_hash=? AND owner_type=? AND owner_id=? AND must_change_password=TRUE`), hex.EncodeToString(digest[:]), principal.Kind, principal.ID)
		if err != nil {
			return fmt.Errorf("clear API password restriction: %w", err)
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return errors.New("restricted API token is unavailable")
		}
		return nil
	}
	cookieName, table := s.adminCookie, "admin_sessions"
	if principal.Kind == "user" {
		cookieName, table = s.userCookie, "user_sessions"
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return errors.New("restricted session is unavailable")
	}
	oldID, ok := s.verifyCookie(cookie.Value)
	if !ok {
		return errors.New("restricted session is unavailable")
	}
	identity := account{id: principal.ID, username: principal.Username, role: principal.Role, typeName: principal.Kind, enabled: true}
	if err := s.createSession(w, r, identity); err != nil {
		return err
	}
	if err := s.execSession(r.Context(), table, s.statement(`DELETE FROM `+table+` WHERE id=? AND must_change_password=TRUE`), hashSessionID(oldID)); err != nil {
		return fmt.Errorf("replace restricted session: %w", err)
	}
	return nil
}

// RevokeOtherSessions invalidates every persisted session except the browser
// session making the change. Bearer-authenticated changes revoke all cookies.
func (s *Service) RevokeOtherSessions(ctx context.Context, r *http.Request, principal Principal) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	table, ownerColumn := "admin_sessions", "admin_id"
	if principal.Kind == "user" {
		table, ownerColumn = "user_sessions", "user_id"
	} else if principal.Kind != "admin" {
		return errors.New("unsupported account kind")
	}
	query := "DELETE FROM " + table + " WHERE " + ownerColumn + "=?"
	args := []any{principal.ID}
	if !isAPIAuthRequest(r) {
		cookieName := s.adminCookie
		if principal.Kind == "user" {
			cookieName = s.userCookie
		}
		cookie, err := r.Cookie(cookieName)
		if err != nil {
			return errors.New("active session is unavailable")
		}
		rawID, valid := s.verifyCookie(cookie.Value)
		if !valid {
			return errors.New("active session is unavailable")
		}
		query += " AND id<>?"
		args = append(args, hashSessionID(rawID))
	}
	query = s.statement(query)
	if _, err := s.writeSession(ctx, table, query, args...); err != nil {
		return fmt.Errorf("revoke other sessions: %w", err)
	}
	return nil
}

// CSRFToken returns a signed token bound to the active session or anonymous client.
func (s *Service) CSRFToken(r *http.Request) string {
	identity := s.csrfIdentity(r)
	day := time.Now().UTC().Unix() / int64((24 * time.Hour).Seconds())
	message := fmt.Sprintf("%d:%s", day, identity)
	mac := hmac.New(sha256.New, s.csrfKey)
	_, _ = mac.Write([]byte(message))
	return fmt.Sprintf("%d.%s", day, hex.EncodeToString(mac.Sum(nil)))
}

// ValidateCSRF verifies a signed token in constant time.
func (s *Service) ValidateCSRF(r *http.Request, token string) bool {
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 {
		return false
	}
	day, err := strconv.ParseInt(parts[0], 10, 64)
	currentDay := time.Now().UTC().Unix() / int64((24 * time.Hour).Seconds())
	if err != nil || day < currentDay-1 || day > currentDay {
		return false
	}
	message := fmt.Sprintf("%d:%s", day, s.csrfIdentity(r))
	mac := hmac.New(sha256.New, s.csrfKey)
	_, _ = mac.Write([]byte(message))
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(parts[1])) == 1
}

// createSession persists a session and sets its signed cookie.
func (s *Service) createSession(w http.ResponseWriter, r *http.Request, identity account) error {
	rawID, err := randomToken(32)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	maxAge := s.adminMaxAge
	table, cookieName := "admin_sessions", s.adminCookie
	if identity.typeName == "user" {
		maxAge, table, cookieName = s.userMaxAge, "user_sessions", s.userCookie
	}
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	if identity.source == "" {
		identity.source = "local"
	}
	columns := "id, %s, ip_address, user_agent, created_at, expires_at, last_active, must_change_password, source, saml_name_id, saml_session_index"
	values := "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?"
	if table == "admin_sessions" {
		columns += ", auth_method"
		values += ", ?"
	}
	query := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", table, fmt.Sprintf(columns, map[string]string{"admin_sessions": "admin_id", "user_sessions": "user_id"}[table]), values)
	if s.db.Driver() == "pgx" {
		placeholders := "$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11"
		if table == "admin_sessions" {
			placeholders += ", $12"
		}
		query = fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", table, fmt.Sprintf(columns, map[string]string{"admin_sessions": "admin_id", "user_sessions": "user_id"}[table]), placeholders)
	}
	metadata := ExternalSessionMetadata{SAMLNameID: identity.samlNameID, SAMLSessionIndex: identity.samlSessionIndex}
	if metadata == (ExternalSessionMetadata{}) {
		metadata = ExternalSessionMetadataFromContext(r.Context())
	}
	args := []any{hashSessionID(rawID), identity.id, clientIP(r), r.UserAgent(), now.Unix(), now.Add(maxAge).Unix(), now.Unix(), identity.mustChangePassword, identity.source, metadata.SAMLNameID, metadata.SAMLSessionIndex}
	if table == "admin_sessions" {
		method := identity.authMethod
		if method == "" {
			method = "password"
		}
		args = append(args, method)
	}
	if err := s.execSession(ctx, table, query, args...); err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	value := s.signCookie(rawID)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: value, Path: "/", Expires: now.Add(maxAge), MaxAge: int(maxAge.Seconds()), HttpOnly: true, Secure: s.secureCookies || r.TLS != nil, SameSite: http.SameSiteStrictMode})
	return nil
}

// CompleteExternalLogin issues a browser session or API token for an account
// whose identity has already been validated by its configured provider.
func (s *Service) CompleteExternalLogin(w http.ResponseWriter, r *http.Request, kind string, accountID int64, source string) (ExternalLoginResult, error) {
	if s.db == nil || !s.db.HasUsersStore() || !validExternalSource(source) || accountID < 1 || (kind != "admin" && kind != "user") {
		return ExternalLoginResult{}, errInvalidCredentials
	}
	table := "admins"
	if kind == "user" {
		table = "users"
	}
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	identity := account{id: accountID, typeName: kind, source: source}
	metadata := ExternalSessionMetadataFromContext(r.Context())
	identity.samlNameID = metadata.SAMLNameID
	identity.samlSessionIndex = metadata.SAMLSessionIndex
	accountQuery := "SELECT username,role,enabled,locked_until FROM " + table + " WHERE id=?"
	if kind == "user" {
		accountQuery = `SELECT users.username,server_roles.name,users.enabled,users.locked_until,users.role_id FROM users JOIN server_roles ON server_roles.id=users.role_id WHERE users.id=?`
	}
	var err error
	if kind == "user" {
		err = s.readUserRow(ctx, s.statement(accountQuery), []any{accountID}, &identity.username, &identity.role, &identity.enabled, &identity.lockedUntil, &identity.roleID)
	} else {
		err = s.readUserRow(ctx, s.statement(accountQuery), []any{accountID}, &identity.username, &identity.role, &identity.enabled, &identity.lockedUntil)
	}
	if err != nil || !identity.enabled || (identity.lockedUntil.Valid && identity.lockedUntil.Int64 > time.Now().UTC().Unix() && !s.allowlistedLoginIP(r)) {
		return ExternalLoginResult{}, errInvalidCredentials
	}
	principal := Principal{ID: identity.id, Username: identity.username, Kind: identity.typeName, Role: identity.role, RoleID: identity.roleID}
	if kind == "user" {
		var orgID sql.NullInt64
		if err := s.readUserRow(ctx, s.statement("SELECT org_id FROM org_members WHERE user_id=? ORDER BY org_id LIMIT 1"), []any{accountID}, &orgID); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return ExternalLoginResult{}, fmt.Errorf("load external user organization: %w", err)
		}
		if orgID.Valid {
			principal.OrgID = orgID.Int64
		}
	}
	mfaEnabled, err := s.hasEnabledTOTP(r, kind, accountID)
	if err != nil {
		return ExternalLoginResult{}, fmt.Errorf("check external account MFA configuration: %w", err)
	}
	if mfaEnabled {
		partialToken, err := s.createPartialSession(w, r, identity)
		if err != nil {
			return ExternalLoginResult{}, err
		}
		return ExternalLoginResult{Principal: principal, PartialToken: partialToken, Requires2FA: true}, nil
	}
	if isAPIAuthRequest(r) {
		token, err := s.createLoginAPIToken(ctx, identity)
		if err != nil {
			return ExternalLoginResult{}, err
		}
		return ExternalLoginResult{Principal: principal, Token: token}, nil
	}
	if err := s.createSession(w, r, identity); err != nil {
		return ExternalLoginResult{}, err
	}
	return ExternalLoginResult{Principal: principal}, nil
}

func validExternalSource(source string) bool {
	kind, name, ok := strings.Cut(source, ":")
	if !ok || name == "" || strings.ContainsAny(name, ":/\\") || len(name) > 63 || name == "new" {
		return false
	}
	if kind != "oidc" && kind != "ldap" && kind != "saml" {
		return false
	}
	if (name[0] < 'a' || name[0] > 'z') && (name[0] < '0' || name[0] > '9') {
		return false
	}
	for _, char := range name {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' && char != '-' {
			return false
		}
	}
	return true
}

// lookupSession returns the account attached to a live persisted session.
func (s *Service) lookupSession(r *http.Request, kind, rawID string) (Principal, time.Time, bool) {
	table, idColumn, ownerTable := "admin_sessions", "admin_id", "admins"
	if kind == "user" {
		table, idColumn, ownerTable = "user_sessions", "user_id", "users"
	}
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	var ownerID, expires, lastActive int64
	sessionQuery := fmt.Sprintf("SELECT %s, expires_at, last_active, must_change_password FROM %s WHERE id = ?", idColumn, table)
	var mustChangePassword bool
	if err := s.readSessionRow(ctx, table, s.statement(sessionQuery), []any{hashSessionID(rawID)}, &ownerID, &expires, &lastActive, &mustChangePassword); err != nil || expires <= time.Now().Unix() {
		return Principal{}, time.Time{}, false
	}
	var principal Principal
	var enabled bool
	accountQuery := fmt.Sprintf("SELECT id, username, role, enabled FROM %s WHERE id = ?", ownerTable)
	if kind == "user" {
		accountQuery = `SELECT users.id,users.username,server_roles.name,users.enabled,users.role_id FROM users JOIN server_roles ON server_roles.id=users.role_id WHERE users.id=?`
		if err := s.readUserRow(ctx, s.statement(accountQuery), []any{ownerID}, &principal.ID, &principal.Username, &principal.Role, &enabled, &principal.RoleID); err != nil || !enabled {
			return Principal{}, time.Time{}, false
		}
	} else if err := s.readUserRow(ctx, s.statement(accountQuery), []any{ownerID}, &principal.ID, &principal.Username, &principal.Role, &enabled); err != nil || !enabled {
		return Principal{}, time.Time{}, false
	}
	if kind == "admin" {
		if pending, err := s.primaryAdminRecoveryPending(ctx, principal.ID); err != nil || pending {
			return Principal{}, time.Time{}, false
		}
	}
	principal.Kind = kind
	principal.MustChangePassword = mustChangePassword
	if kind == "user" {
		var orgID sql.NullInt64
		orgQuery := "SELECT org_id FROM org_members WHERE user_id = ? ORDER BY org_id LIMIT 1"
		if s.db.Driver() == "pgx" {
			orgQuery = "SELECT org_id FROM org_members WHERE user_id = $1 ORDER BY org_id LIMIT 1"
		}
		orgErr := s.readUserRow(ctx, orgQuery, []any{principal.ID}, &orgID)
		if orgErr != nil && !errors.Is(orgErr, sql.ErrNoRows) {
			return Principal{}, time.Time{}, false
		}
		if orgID.Valid {
			principal.OrgID = orgID.Int64
		}
	}
	return principal, time.Unix(lastActive, 0), true
}

// touchSession updates last_active only after the stored timestamp is at least a minute old.
func (s *Service) touchSession(r *http.Request, kind, rawID string) {
	table := "admin_sessions"
	if kind == "user" {
		table = "user_sessions"
	}
	ctx, cancel := contextWithTimeout(r, 3*time.Second)
	defer cancel()
	query := fmt.Sprintf("UPDATE %s SET last_active = ? WHERE id = ? AND last_active < ?", table)
	if s.db.Driver() == "pgx" {
		query = fmt.Sprintf("UPDATE %s SET last_active = $1 WHERE id = $2 AND last_active < $3", table)
	}
	now := time.Now().Unix()
	if _, err := s.writeSession(ctx, table, query, now, hashSessionID(rawID), now-int64(sessionHashWriteInterval.Seconds())); err != nil {
		common.ReportCleanupError("update session activity", err)
	}
}

// hasEnabledTOTP prevents a password-only login from bypassing configured MFA.
func (s *Service) hasEnabledTOTP(r *http.Request, kind string, id int64) (bool, error) {
	ctx, cancel := contextWithTimeout(r, 3*time.Second)
	defer cancel()
	var state string
	err := s.readUserRow(ctx, s.statement("SELECT state FROM totp_secrets WHERE user_type = ? AND user_id = ?"), []any{kind, id}, &state)
	if err == nil && state == "active" {
		return true, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("read TOTP state: %w", err)
	}
	var count int
	err = s.readUserRow(ctx, s.statement("SELECT COUNT(*) FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'active'"), []any{kind, id}, &count)
	if err != nil {
		return false, fmt.Errorf("read active passkeys: %w", err)
	}
	return count > 0, nil
}

// VerifyUserPassword checks the current password for an enabled user account.
func (s *Service) VerifyUserPassword(ctx context.Context, userID int64, password string) error {
	return s.verifyAccountPassword(ctx, "user", userID, password)
}

// VerifyAdminPassword checks the current password for an enabled admin account.
func (s *Service) VerifyAdminPassword(ctx context.Context, adminID int64, password string) error {
	return s.verifyAccountPassword(ctx, "admin", adminID, password)
}

func (s *Service) verifyAccountPassword(ctx context.Context, userType string, userID int64, password string) error {
	if !validMFAIdentity(userType, userID) || password == "" {
		return errors.New("current password is invalid")
	}
	table := map[string]string{"admin": "admins", "user": "users"}[userType]
	var encoded string
	if err := s.readUserRow(ctx, s.statement("SELECT password FROM "+table+" WHERE id=? AND enabled=1"), []any{userID}, &encoded); err != nil {
		return errors.New("current password is invalid")
	}
	valid, err := VerifyPassword(encoded, password)
	if err != nil || !valid {
		return errors.New("current password is invalid")
	}
	return nil
}

// signCookie signs a random session identifier using the persisted HMAC key.
func (s *Service) signCookie(rawID string) string {
	mac := hmac.New(sha256.New, s.cookieKey)
	_, _ = mac.Write([]byte(rawID))
	return rawID + "." + hex.EncodeToString(mac.Sum(nil))
}

// verifyCookie validates the cookie MAC and returns its random session identifier.
func (s *Service) verifyCookie(value string) (string, bool) {
	parts := strings.SplitN(value, ".", 2)
	if len(parts) != 2 || len(parts[0]) != 64 || len(parts[1]) != 64 {
		return "", false
	}
	provided, err := hex.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	mac := hmac.New(sha256.New, s.cookieKey)
	_, _ = mac.Write([]byte(parts[0]))
	return parts[0], subtle.ConstantTimeCompare(provided, mac.Sum(nil)) == 1
}

// csrfIdentity binds tokens to the active session or to an anonymous browser context.
func (s *Service) csrfIdentity(r *http.Request) string {
	for _, name := range []string{s.adminCookie, s.userCookie} {
		if cookie, err := r.Cookie(name); err == nil {
			if rawID, ok := s.verifyCookie(cookie.Value); ok {
				return name + ":" + rawID
			}
		}
	}
	return clientIP(r) + ":" + r.UserAgent()
}

// statement returns a query with the correct placeholder style for the configured driver.
func (s *Service) statement(query string) string {
	if s.db.Driver() == "pgx" {
		for index := 1; strings.Contains(query, "?"); index++ {
			query = strings.Replace(query, "?", fmt.Sprintf("$%d", index), 1)
		}
	}
	return query
}

func (s *Service) execSession(ctx context.Context, table, query string, args ...any) error {
	write := func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	}
	switch table {
	case "admin_sessions":
		return s.db.WriteServer(ctx, write)
	case "user_sessions":
		return s.db.WriteUsers(ctx, write)
	default:
		return fmt.Errorf("unsupported session table %q", table)
	}
}

// randomToken creates a cryptographically random hex identifier.
func randomToken(bytes int) (string, error) {
	value := make([]byte, bytes)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

// hashSessionID ensures database rows do not contain the browser's bearer credential.
func hashSessionID(rawID string) string {
	hash := sha256.Sum256([]byte(rawID))
	return hex.EncodeToString(hash[:])
}

// clientIP extracts the immediate peer address without trusting forwarded headers.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

// durationOr parses a configured duration or returns its default.
func durationOr(value string, fallback time.Duration) time.Duration {
	if value == "" {
		return fallback
	}
	parsed, err := parseDuration(value)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func parseDuration(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if strings.HasSuffix(value, "d") || strings.HasSuffix(value, "w") {
		unit := time.Hour * 24
		if strings.HasSuffix(value, "w") {
			unit *= 7
		}
		count, err := strconv.ParseInt(value[:len(value)-1], 10, 32)
		if err != nil || count <= 0 || count > int64(time.Duration(1<<63-1)/unit) {
			return 0, errors.New("invalid duration")
		}
		return time.Duration(count) * unit, nil
	}
	return time.ParseDuration(value)
}

// contextWithTimeout carries the request cancellation into a bounded database operation.
func contextWithTimeout(r *http.Request, duration time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), duration)
}

// MarshalPrincipal creates an allow-listed JSON representation without credentials.
func MarshalPrincipal(value Principal) ([]byte, error) {
	return json.Marshal(struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
		Role     string `json:"role"`
		RoleID   int64  `json:"role_id,omitempty"`
		OrgID    int64  `json:"org_id,omitempty"`
	}{value.ID, value.Username, value.Role, value.RoleID, value.OrgID})
}
