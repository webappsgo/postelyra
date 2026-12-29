package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/postelyra/src/common"
)

const passkeyPendingTTL = 15 * time.Minute
const passkeyChallengeTTL = 5 * time.Minute

// PasskeyCeremony carries the one-time identifier and browser options for a WebAuthn step.
type PasskeyCeremony struct {
	ID      string                        `json:"ceremony_id"`
	Options *protocol.CredentialCreation  `json:"options,omitempty"`
	Request *protocol.CredentialAssertion `json:"request,omitempty"`
}

// PasskeyInfo is the public metadata presented for one active account credential.
type PasskeyInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CreatedAt int64  `json:"created_at"`
	LastUsed  *int64 `json:"last_used,omitempty"`
}

// PasskeyIdentity is the account authenticated by a completed WebAuthn assertion.
type PasskeyIdentity struct {
	UserType string `json:"user_type"`
	UserID   int64  `json:"user_id"`
}

// PasskeyLoginResult contains the authenticated principal and API token when applicable.
type PasskeyLoginResult struct {
	Principal     Principal `json:"principal"`
	Token         string    `json:"token,omitempty"`
	RemainingKeys int       `json:"remaining_keys"`
}

type passkeyUser struct {
	id          []byte
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte                         { return u.id }
func (u passkeyUser) WebAuthnName() string                       { return u.name }
func (u passkeyUser) WebAuthnDisplayName() string                { return u.displayName }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

type passkeyCeremonyState struct {
	Kind      string               `json:"kind"`
	UserType  string               `json:"user_type"`
	UserID    int64                `json:"user_id"`
	Binding   string               `json:"binding,omitempty"`
	RPID      string               `json:"rp_id"`
	Origins   []string             `json:"origins"`
	Session   webauthn.SessionData `json:"session"`
	ExpiresAt int64                `json:"expires_at"`
}

func newPasskeyWebAuthn(rpID string, origins []string) (*webauthn.WebAuthn, error) {
	rpID = strings.TrimSpace(rpID)
	if rpID == "" || len(origins) == 0 {
		return nil, errors.New("WebAuthn relying party ID and allowed origins are required")
	}
	cleanOrigins := make([]string, 0, len(origins))
	for _, origin := range origins {
		origin = strings.TrimSpace(origin)
		parsed, err := http.NewRequest(http.MethodGet, origin, nil)
		host := ""
		if err == nil {
			host = strings.ToLower(parsed.URL.Hostname())
		}
		related := host == strings.ToLower(rpID) || strings.HasSuffix(host, "."+strings.ToLower(rpID))
		localHTTP := parsed != nil && parsed.URL.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1")
		if err != nil || parsed.URL.Host == "" || parsed.URL.User != nil || parsed.URL.Path != "" || parsed.URL.RawQuery != "" || parsed.URL.Fragment != "" || (!related && !localHTTP) || (parsed.URL.Scheme != "https" && !localHTTP) {
			return nil, errors.New("invalid WebAuthn origin")
		}
		cleanOrigins = append(cleanOrigins, origin)
	}
	return webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: rpID, RPOrigins: cleanOrigins, Filtering: &webauthn.FilteringConfig{ProhibitBackupEligibility: true}})
}

func (s *Service) loadPasskeyUser(ctx context.Context, userType string, userID int64, rpID string, createHandle bool) (passkeyUser, error) {
	if !validMFAIdentity(userType, userID) || strings.TrimSpace(rpID) == "" || s.db == nil || !s.db.HasUsersStore() {
		return passkeyUser{}, errors.New("invalid passkey account")
	}
	table := map[string]string{"admin": "admins", "user": "users"}[userType]
	var username string
	var enabled int
	if err := s.readUserRow(ctx, s.statement("SELECT username, enabled FROM "+table+" WHERE id = ?"), []any{userID}, &username, &enabled); err != nil || enabled == 0 {
		return passkeyUser{}, errors.New("passkey account is unavailable")
	}
	userHandle, err := s.webAuthnUserHandle(ctx, userType, userID, rpID, createHandle)
	if err != nil {
		return passkeyUser{}, err
	}
	user := passkeyUser{id: userHandle, name: username, displayName: username}
	err = s.readUserRows(ctx, s.statement("SELECT credential_json FROM passkeys WHERE user_type = ? AND user_id = ? AND rp_id = ? AND state = 'active'"), []any{userType, userID, rpID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var encoded string
			var credential webauthn.Credential
			if err := rows.Scan(&encoded); err != nil {
				return err
			}
			cleartext, err := s.decryptPasskeyCredential(encoded)
			if err != nil || json.Unmarshal(cleartext, &credential) != nil {
				return errors.New("stored passkey credential is invalid")
			}
			user.credentials = append(user.credentials, credential)
		}
		return rows.Err()
	})
	if err != nil {
		return passkeyUser{}, err
	}
	return user, nil
}

func (s *Service) webAuthnUserHandle(ctx context.Context, userType string, userID int64, rpID string, create bool) ([]byte, error) {
	read := func() ([]byte, error) {
		var encoded string
		err := s.readUserRow(ctx, s.statement("SELECT user_handle FROM webauthn_users WHERE user_type = ? AND user_id = ? AND rp_id = ?"), []any{userType, userID, rpID}, &encoded)
		if err != nil {
			return nil, err
		}
		handle, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil || len(handle) != 32 || base64.RawURLEncoding.EncodeToString(handle) != encoded {
			return nil, errors.New("stored WebAuthn user handle is invalid")
		}
		return handle, nil
	}
	handle, err := read()
	if err == nil {
		return handle, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("load WebAuthn user handle: %w", err)
	}
	var passkeyCount int
	if err := s.readUserRow(ctx, s.statement("SELECT COUNT(*) FROM passkeys WHERE user_type = ? AND user_id = ? AND rp_id = ?"), []any{userType, userID, rpID}, &passkeyCount); err != nil {
		return nil, fmt.Errorf("check credentials before creating WebAuthn user handle: %w", err)
	}
	if passkeyCount != 0 {
		return nil, errors.New("WebAuthn user handle is missing for this relying-party ID")
	}
	if !create {
		return nil, nil
	}
	handle = make([]byte, 32)
	if _, err := rand.Read(handle); err != nil {
		return nil, fmt.Errorf("generate WebAuthn user handle: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(handle)
	if _, err := s.writeUser(ctx, s.statement("INSERT INTO webauthn_users(user_type,user_id,rp_id,user_handle) VALUES(?,?,?,?)"), userType, userID, rpID, encoded); err != nil {
		if existing, readErr := read(); readErr == nil {
			return existing, nil
		}
		return nil, fmt.Errorf("save WebAuthn user handle: %w", err)
	}
	return handle, nil
}

// BeginPasskeyRegistration reauthenticates the account password and persists a cross-node registration ceremony.
func (s *Service) BeginPasskeyRegistration(ctx context.Context, userType string, userID int64, password, rpID string, origins []string, binding ...string) (PasskeyCeremony, error) {
	requestBinding, err := requiredPasskeyBinding(binding)
	if err != nil {
		return PasskeyCeremony{}, err
	}
	if err := s.discardExpiredPasskeySetup(ctx, userType, userID); err != nil {
		return PasskeyCeremony{}, err
	}
	table := map[string]string{"admin": "admins", "user": "users"}[userType]
	var passwordHash string
	if err := s.readUserRow(ctx, s.statement("SELECT password FROM "+table+" WHERE id = ? AND enabled = 1"), []any{userID}, &passwordHash); err != nil {
		return PasskeyCeremony{}, errors.New("account reauthentication failed")
	}
	valid, err := VerifyPassword(passwordHash, password)
	if err != nil || !valid {
		return PasskeyCeremony{}, errors.New("account reauthentication failed")
	}
	wa, err := newPasskeyWebAuthn(rpID, origins)
	if err != nil {
		return PasskeyCeremony{}, err
	}
	user, err := s.loadPasskeyUser(ctx, userType, userID, rpID, true)
	if err != nil {
		return PasskeyCeremony{}, err
	}
	creation, session, err := wa.BeginRegistration(user)
	if err != nil {
		return PasskeyCeremony{}, err
	}
	return s.savePasskeyCeremony(ctx, "register", userType, userID, rpID, origins, requestBinding, *session, creation, nil)
}

// BeginPasskeyLogin begins a passkey primary-login or second-factor ceremony for a resolved account.
func (s *Service) BeginPasskeyLogin(ctx context.Context, userType string, userID int64, rpID string, origins []string, binding ...string) (PasskeyCeremony, error) {
	requestBinding, err := optionalPasskeyBinding(binding)
	if err != nil {
		return PasskeyCeremony{}, err
	}
	return s.beginPasskeyAssertion(ctx, "login", userType, userID, rpID, origins, requestBinding)
}

// BeginPasskeyReauthentication creates an action-bound assertion ceremony for an authenticated account.
func (s *Service) BeginPasskeyReauthentication(ctx context.Context, userType string, userID int64, rpID string, origins []string, binding ...string) (PasskeyCeremony, error) {
	requestBinding, err := requiredPasskeyBinding(binding)
	if err != nil {
		return PasskeyCeremony{}, err
	}
	return s.beginPasskeyAssertion(ctx, "reauth", userType, userID, rpID, origins, requestBinding)
}

func (s *Service) beginPasskeyAssertion(ctx context.Context, kind, userType string, userID int64, rpID string, origins []string, binding string) (PasskeyCeremony, error) {
	user, err := s.loadPasskeyUser(ctx, userType, userID, rpID, false)
	if err != nil {
		return PasskeyCeremony{}, err
	}
	if len(user.credentials) == 0 {
		return PasskeyCeremony{}, errors.New("no active passkeys are registered")
	}
	wa, err := newPasskeyWebAuthn(rpID, origins)
	if err != nil {
		return PasskeyCeremony{}, err
	}
	request, session, err := wa.BeginLogin(user)
	if err != nil {
		return PasskeyCeremony{}, err
	}
	return s.savePasskeyCeremony(ctx, kind, userType, userID, rpID, origins, binding, *session, nil, request)
}

// CompletePasskeyReauthentication verifies one assertion for a specific authenticated account and consumes its ceremony.
func (s *Service) CompletePasskeyReauthentication(ctx context.Context, userType string, userID int64, ceremonyID string, request *http.Request, binding ...string) error {
	requestBinding, err := s.resolvePasskeyRequestBinding(request, userType, binding)
	if err != nil {
		return errors.New("passkey reauthentication failed")
	}
	state, err := s.loadPasskeyCeremony(ctx, ceremonyID, "reauth")
	if err != nil || state.UserType != userType || state.UserID != userID {
		return errors.New("passkey reauthentication failed")
	}
	if subtle.ConstantTimeCompare([]byte(state.Binding), []byte(requestBinding)) != 1 {
		return errors.New("passkey reauthentication failed")
	}
	user, err := s.loadPasskeyUser(ctx, state.UserType, state.UserID, state.RPID, false)
	if err != nil {
		return errors.New("passkey reauthentication failed")
	}
	wa, err := newPasskeyWebAuthn(state.RPID, state.Origins)
	if err != nil {
		return errors.New("passkey reauthentication failed")
	}
	credential, err := wa.FinishLogin(user, state.Session, request)
	if err != nil {
		return errors.New("passkey reauthentication failed")
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	var id string
	var previous int64
	if err := s.readUserRow(ctx, s.statement("SELECT id,sign_count FROM passkeys WHERE credential_id = ? AND user_type = ? AND user_id = ? AND rp_id = ? AND state = 'active'"), []any{credentialID, userType, userID, state.RPID}, &id, &previous); err != nil {
		return errors.New("passkey reauthentication failed")
	}
	if previous > 0 && int64(credential.Authenticator.SignCount) <= previous {
		return errors.New("passkey reauthentication failed")
	}
	if err := s.consumePasskeyCeremony(ctx, ceremonyID); err != nil {
		return errors.New("passkey reauthentication failed")
	}
	credentialData, err := json.Marshal(credential)
	if err != nil {
		return err
	}
	transports, err := json.Marshal(credential.Transport)
	if err != nil {
		return err
	}
	publicKey := base64.RawStdEncoding.EncodeToString(credential.PublicKey)
	aaguid := base64.RawURLEncoding.EncodeToString(credential.Authenticator.AAGUID)
	result, err := s.writeUser(ctx, s.statement("UPDATE passkeys SET credential_json = ?, public_key = ?, sign_count = ?, transports = ?, aaguid = ?, last_used = ? WHERE id = ? AND user_type = ? AND user_id = ? AND rp_id = ? AND state = 'active' AND sign_count = ?"), string(credentialData), publicKey, credential.Authenticator.SignCount, string(transports), aaguid, time.Now().UTC().Unix(), id, userType, userID, state.RPID, previous)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("passkey reauthentication failed")
	}
	s.recordMFAAuditFor(ctx, userType, userID, userType+".passkey_reauthenticated")
	return nil
}

// BeginPasskeyPartialLogin binds a passkey second-factor ceremony to an existing password partial session.
func (s *Service) BeginPasskeyPartialLogin(ctx context.Context, partialToken, rpID string, origins []string) (PasskeyCeremony, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(partialToken)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != partialToken {
		return PasskeyCeremony{}, ErrPartialSessionInvalid
	}
	digest := sha256.Sum256([]byte(partialToken))
	var userType string
	var userID, expires int64
	if err := s.readUserRow(ctx, s.statement("SELECT user_type,user_id,expires_at FROM partial_sessions WHERE token_hash = ?"), []any{hex.EncodeToString(digest[:])}, &userType, &userID, &expires); err != nil || !validMFAIdentity(userType, userID) || expires <= time.Now().UTC().Unix() {
		return PasskeyCeremony{}, ErrPartialSessionInvalid
	}
	return s.BeginPasskeyLogin(ctx, userType, userID, rpID, origins, hex.EncodeToString(digest[:]))
}

// BeginPasskeyPartialLoginCookie binds a browser passkey challenge to its HttpOnly partial-session cookie.
func (s *Service) BeginPasskeyPartialLoginCookie(ctx context.Context, r *http.Request, rpID string, origins []string) (PasskeyCeremony, error) {
	if r == nil {
		return PasskeyCeremony{}, ErrPartialSessionInvalid
	}
	cookie, err := r.Cookie(partialSessionCookie)
	if err != nil {
		return PasskeyCeremony{}, ErrPartialSessionInvalid
	}
	return s.BeginPasskeyPartialLogin(ctx, cookie.Value, rpID, origins)
}

func (s *Service) savePasskeyCeremony(ctx context.Context, kind, userType string, userID int64, rpID string, origins []string, binding string, session webauthn.SessionData, creation *protocol.CredentialCreation, request *protocol.CredentialAssertion) (PasskeyCeremony, error) {
	if !validMFAIdentity(userType, userID) || (kind != "register" && kind != "login" && kind != "reauth") || len(origins) == 0 || strings.TrimSpace(origins[0]) == "" || session.Challenge == "" {
		return PasskeyCeremony{}, errors.New("passkey challenge is invalid")
	}
	if (kind == "register" || kind == "reauth") && !validPasskeyBinding(binding) {
		return PasskeyCeremony{}, errors.New("passkey challenge requires a session binding")
	}
	if binding != "" && !validPasskeyBinding(binding) {
		return PasskeyCeremony{}, errors.New("passkey challenge binding is invalid")
	}
	rawID := make([]byte, 32)
	if _, err := rand.Read(rawID); err != nil {
		return PasskeyCeremony{}, err
	}
	id := base64.RawURLEncoding.EncodeToString(rawID)
	encoded, err := json.Marshal(session)
	if err != nil {
		return PasskeyCeremony{}, err
	}
	now := time.Now().UTC()
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM webauthn_challenges WHERE expires_at <= ? OR used_at IS NOT NULL"), now.Unix()); err != nil {
			return fmt.Errorf("remove expired WebAuthn challenges: %w", err)
		}
		if kind == "register" {
			if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM webauthn_challenges WHERE purpose = 'register' AND user_type = ? AND user_id = ? AND used_at IS NULL"), userType, userID); err != nil {
				return fmt.Errorf("invalidate prior passkey registration challenge: %w", err)
			}
		}
		_, err := tx.ExecContext(ctx, s.statement("INSERT INTO webauthn_challenges(id,purpose,user_type,user_id,binding,challenge,rp_id,origin,expires_at,session_data) VALUES(?,?,?,?,?,?,?,?,?,?)"), id, kind, userType, userID, nullablePasskeyBinding(binding), session.Challenge, rpID, origins[0], now.Add(passkeyChallengeTTL).Unix(), string(encoded))
		if err != nil {
			return fmt.Errorf("persist WebAuthn challenge: %w", err)
		}
		return nil
	})
	if err != nil {
		return PasskeyCeremony{}, fmt.Errorf("persist WebAuthn challenge: %w", err)
	}
	return PasskeyCeremony{ID: id, Options: creation, Request: request}, nil
}

func (s *Service) FinishPasskeyRegistrationWithAcknowledgment(ctx context.Context, ceremonyID, name string, request *http.Request) (RecoveryKeyIssuance, error) {
	state, err := s.loadPasskeyCeremony(ctx, ceremonyID, "register")
	if err != nil {
		return RecoveryKeyIssuance{}, err
	}
	binding, err := s.passkeyRequestBinding(request, state.UserType)
	if err != nil || subtle.ConstantTimeCompare([]byte(binding), []byte(state.Binding)) != 1 {
		return RecoveryKeyIssuance{}, errors.New("passkey ceremony is invalid or expired")
	}
	user, err := s.loadPasskeyUser(ctx, state.UserType, state.UserID, state.RPID, false)
	if err != nil {
		return RecoveryKeyIssuance{}, err
	}
	wa, err := newPasskeyWebAuthn(state.RPID, state.Origins)
	if err != nil {
		return RecoveryKeyIssuance{}, err
	}
	credential, err := wa.FinishRegistration(user, state.Session, request)
	if err != nil {
		return RecoveryKeyIssuance{}, errors.New("passkey registration could not be verified")
	}
	if strings.TrimSpace(name) == "" {
		return RecoveryKeyIssuance{}, errors.New("passkey name is required")
	}
	cleartext, err := json.Marshal(credential)
	if err != nil {
		return RecoveryKeyIssuance{}, err
	}
	encoded, err := s.encryptPasskeyCredential(cleartext)
	if err != nil {
		return RecoveryKeyIssuance{}, err
	}
	transports, err := json.Marshal(credential.Transport)
	if err != nil {
		return RecoveryKeyIssuance{}, err
	}
	now := time.Now().UTC().Unix()
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	id, err := newPasskeyRowID()
	if err != nil {
		return RecoveryKeyIssuance{}, err
	}
	publicKey := base64.RawStdEncoding.EncodeToString(credential.PublicKey)
	var codes []string
	var acknowledgmentID string
	err = s.db.WriteUsersWithOptions(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		accountTable := map[string]string{"admin": "admins", "user": "users"}[state.UserType]
		lockAccount := "SELECT id FROM " + accountTable + " WHERE id = ? AND enabled = 1"
		if s.db.Driver() == "pgx" || s.db.Driver() == "mysql" {
			lockAccount += " FOR UPDATE"
		}
		var lockedID int64
		if err := tx.QueryRowContext(ctx, s.statement(lockAccount), state.UserID).Scan(&lockedID); err != nil {
			return errors.New("passkey account is unavailable")
		}
		expiredBefore := now - int64(passkeyPendingTTL.Seconds())
		if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack' AND created_at <= ?"), state.UserType, state.UserID, expiredBefore); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack' AND pending_expires_at <= ?"), state.UserType, state.UserID, now); err != nil {
			return err
		}
		var pendingKeys, pendingPasskeys, pendingTOTP int
		if err := tx.QueryRowContext(ctx, s.statement("SELECT COUNT(*) FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack'"), state.UserType, state.UserID).Scan(&pendingKeys); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, s.statement("SELECT COUNT(*) FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack'"), state.UserType, state.UserID).Scan(&pendingPasskeys); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, s.statement("SELECT COUNT(*) FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state <> 'active' AND pending_expires_at > ?"), state.UserType, state.UserID, now).Scan(&pendingTOTP); err != nil {
			return err
		}
		if pendingKeys+pendingPasskeys+pendingTOTP > 0 {
			return errors.New("another MFA setup is awaiting completion")
		}
		var duplicate int
		if err := tx.QueryRowContext(ctx, s.statement("SELECT COUNT(*) FROM passkeys WHERE credential_id = ?"), credentialID).Scan(&duplicate); err != nil {
			return err
		}
		if duplicate != 0 {
			return errors.New("passkey credential is already registered")
		}
		var hashes []string
		codes, hashes, err = s.newRecoveryCodes()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.statement("INSERT INTO passkeys(id,credential_id,user_type,user_id,name,public_key,sign_count,transports,aaguid,rp_id,credential_json,state,pending_expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,'pending_ack',?,?)"), id, credentialID, state.UserType, state.UserID, strings.TrimSpace(name), publicKey, credential.Authenticator.SignCount, string(transports), base64.RawURLEncoding.EncodeToString(credential.Authenticator.AAGUID), state.RPID, string(encoded), now+int64(passkeyPendingTTL.Seconds()), now); err != nil {
			return fmt.Errorf("save passkey: %w", err)
		}
		setID, err := recoveryHashesDigest(hashes)
		if err != nil {
			return err
		}
		for _, hash := range hashes {
			if _, err := tx.ExecContext(ctx, s.statement("INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state,created_at) VALUES(?,?,?,?,'pending_ack',?)"), state.UserType, state.UserID, setID, hash, now); err != nil {
				return fmt.Errorf("save pending recovery key: %w", err)
			}
		}
		result, err := tx.ExecContext(ctx, s.statement("UPDATE webauthn_challenges SET used_at = ? WHERE id = ? AND purpose = 'register' AND used_at IS NULL AND expires_at > ?"), now, ceremonyID, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return errors.New("passkey ceremony has already been consumed")
		}
		acknowledgmentID, err = s.issueRecoveryAcknowledgment(ctx, tx, state.UserType, state.UserID, "passkey", id, hashes, now)
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return RecoveryKeyIssuance{}, err
	}
	return RecoveryKeyIssuance{Codes: codes, AcknowledgmentID: acknowledgmentID, PendingAcknowledgment: true}, nil
}

// FinishPasskeyLogin verifies an assertion, consumes the challenge, and updates the stored signature counter.
func (s *Service) FinishPasskeyLogin(ctx context.Context, ceremonyID string, request *http.Request) (PasskeyIdentity, error) {
	return s.finishPasskeyLogin(ctx, ceremonyID, request, "")
}

func (s *Service) finishPasskeyLogin(ctx context.Context, ceremonyID string, request *http.Request, binding string) (PasskeyIdentity, error) {
	state, err := s.loadPasskeyCeremony(ctx, ceremonyID, "login")
	if err != nil {
		return PasskeyIdentity{}, err
	}
	if state.Binding != "" {
		requestBinding := binding
		if requestBinding == "" {
			requestBinding, err = s.passkeyRequestBinding(request, state.UserType)
		}
		if err != nil || !validPasskeyBinding(requestBinding) || subtle.ConstantTimeCompare([]byte(requestBinding), []byte(state.Binding)) != 1 {
			return PasskeyIdentity{}, errors.New("passkey ceremony is invalid or expired")
		}
	}
	user, err := s.loadPasskeyUser(ctx, state.UserType, state.UserID, state.RPID, false)
	if err != nil {
		return PasskeyIdentity{}, err
	}
	wa, err := newPasskeyWebAuthn(state.RPID, state.Origins)
	if err != nil {
		return PasskeyIdentity{}, err
	}
	credential, err := wa.FinishLogin(user, state.Session, request)
	if err != nil {
		return PasskeyIdentity{}, s.failedAuthentication(request)
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	var id string
	var previous int64
	if err := s.readUserRow(ctx, s.statement("SELECT id,sign_count FROM passkeys WHERE credential_id = ? AND user_type = ? AND user_id = ? AND rp_id = ? AND state = 'active'"), []any{credentialID, state.UserType, state.UserID, state.RPID}, &id, &previous); err != nil {
		return PasskeyIdentity{}, errors.New("passkey authentication failed")
	}
	if previous > 0 && int64(credential.Authenticator.SignCount) <= previous {
		return PasskeyIdentity{}, errors.New("passkey signature counter did not advance")
	}
	if err := s.consumePasskeyCeremony(ctx, ceremonyID); err != nil {
		return PasskeyIdentity{}, err
	}
	credentialData, err := json.Marshal(credential)
	if err != nil {
		return PasskeyIdentity{}, err
	}
	transports, err := json.Marshal(credential.Transport)
	if err != nil {
		return PasskeyIdentity{}, err
	}
	publicKey := base64.RawStdEncoding.EncodeToString(credential.PublicKey)
	aaguid := base64.RawURLEncoding.EncodeToString(credential.Authenticator.AAGUID)
	result, err := s.writeUser(ctx, s.statement("UPDATE passkeys SET credential_json = ?, public_key = ?, sign_count = ?, transports = ?, aaguid = ?, last_used = ? WHERE id = ? AND user_type = ? AND user_id = ? AND rp_id = ? AND state = 'active' AND sign_count = ?"), string(credentialData), publicKey, credential.Authenticator.SignCount, string(transports), aaguid, time.Now().UTC().Unix(), id, state.UserType, state.UserID, state.RPID, previous)
	if err != nil {
		return PasskeyIdentity{}, err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return PasskeyIdentity{}, errors.New("passkey authentication failed")
	}
	s.recordMFAAuditFor(ctx, state.UserType, state.UserID, state.UserType+".passkey_used")
	return PasskeyIdentity{UserType: state.UserType, UserID: state.UserID}, nil
}

// CompletePasskeyLogin finishes a primary passkey login and creates a browser session or 24-hour API token.
func (s *Service) CompletePasskeyLogin(w http.ResponseWriter, r *http.Request, ceremonyID string) (PasskeyLoginResult, error) {
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	identity, err := s.finishPasskeyLogin(ctx, ceremonyID, r, "")
	if err != nil {
		return PasskeyLoginResult{}, err
	}
	account, err := s.partialAccount(ctx, identity.UserType, identity.UserID)
	if err != nil {
		return PasskeyLoginResult{}, ErrPartialSessionInvalid
	}
	_, remainingKeys, err := s.totpStatus(ctx, identity.UserType, identity.UserID)
	if err != nil {
		return PasskeyLoginResult{}, err
	}
	principal := Principal{ID: account.id, Username: account.username, Kind: account.typeName, Role: account.role, RoleID: account.roleID, MustChangePassword: account.mustChangePassword}
	result := PasskeyLoginResult{Principal: principal, RemainingKeys: remainingKeys}
	if isAPIAuthRequest(r) {
		result.Token, err = s.createLoginAPIToken(ctx, account)
	} else {
		err = s.createSession(w, r, account)
	}
	if err != nil {
		return PasskeyLoginResult{}, err
	}
	return result, nil
}

// CompletePasskeyPartialSession consumes an existing password partial session after a passkey assertion for that same account.
func (s *Service) CompletePasskeyPartialSession(w http.ResponseWriter, r *http.Request, ceremonyID, partialToken string) (PasskeyLoginResult, error) {
	apiRequest := isAPIAuthRequest(r)
	if partialToken == "" && !apiRequest {
		if cookie, err := r.Cookie(partialSessionCookie); err == nil {
			partialToken = cookie.Value
		}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(partialToken)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != partialToken {
		return PasskeyLoginResult{}, ErrPartialSessionInvalid
	}
	digest := sha256.Sum256([]byte(partialToken))
	hash := hex.EncodeToString(digest[:])
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	var userType, authMethod string
	var userID, expires int64
	if err := s.readUserRow(ctx, s.statement("SELECT user_type,user_id,expires_at,auth_method FROM partial_sessions WHERE token_hash = ?"), []any{hash}, &userType, &userID, &expires, &authMethod); err != nil || !validMFAIdentity(userType, userID) || expires <= time.Now().UTC().Unix() {
		return PasskeyLoginResult{}, ErrPartialSessionInvalid
	}
	identity, err := s.FinishPasskeyLogin(ctx, ceremonyID, r)
	if err != nil {
		return PasskeyLoginResult{}, err
	}
	if identity.UserType != userType || identity.UserID != userID {
		return PasskeyLoginResult{}, ErrPartialSessionInvalid
	}
	account, err := s.partialAccount(ctx, userType, userID)
	if err != nil {
		return PasskeyLoginResult{}, ErrPartialSessionInvalid
	}
	account.authMethod = authMethod
	_, remainingKeys, err := s.totpStatus(ctx, userType, userID)
	if err != nil {
		return PasskeyLoginResult{}, err
	}
	deleted, err := s.writeUser(ctx, s.statement("DELETE FROM partial_sessions WHERE token_hash = ? AND expires_at > ?"), hash, time.Now().UTC().Unix())
	if err != nil {
		return PasskeyLoginResult{}, err
	}
	if count, err := deleted.RowsAffected(); err != nil || count != 1 {
		return PasskeyLoginResult{}, ErrPartialSessionInvalid
	}
	principal := Principal{ID: account.id, Username: account.username, Kind: account.typeName, Role: account.role, RoleID: account.roleID, MustChangePassword: account.mustChangePassword}
	result := PasskeyLoginResult{Principal: principal, RemainingKeys: remainingKeys}
	if apiRequest {
		result.Token, err = s.createLoginAPIToken(ctx, account)
	} else {
		err = s.createSession(w, r, account)
		s.clearPartialSessionCookie(w, r)
	}
	if err != nil {
		return PasskeyLoginResult{}, err
	}
	return result, nil
}

func (s *Service) loadPasskeyCeremony(ctx context.Context, id, kind string) (passkeyCeremonyState, error) {
	if len(id) != 43 {
		return passkeyCeremonyState{}, errors.New("passkey ceremony is invalid or expired")
	}
	var userType string
	var userID, expires int64
	var binding sql.NullString
	var challenge, rpID, origin, encoded string
	now := time.Now().UTC().Unix()
	err := s.readUserRow(ctx, s.statement("SELECT user_type,user_id,binding,challenge,rp_id,origin,session_data,expires_at FROM webauthn_challenges WHERE id = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?"), []any{id, kind, now}, &userType, &userID, &binding, &challenge, &rpID, &origin, &encoded, &expires)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			if _, cleanupErr := s.writeUser(ctx, s.statement("DELETE FROM webauthn_challenges WHERE id = ? AND expires_at <= ?"), id, now); cleanupErr != nil {
				common.ReportCleanupError("remove expired WebAuthn challenge", cleanupErr)
			}
		}
		return passkeyCeremonyState{}, errors.New("passkey ceremony is invalid or expired")
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(encoded), &session); err != nil || !validMFAIdentity(userType, userID) || session.Challenge != challenge || strings.TrimSpace(rpID) == "" || strings.TrimSpace(origin) == "" {
		return passkeyCeremonyState{}, errors.New("passkey ceremony is invalid or expired")
	}
	state := passkeyCeremonyState{Kind: kind, UserType: userType, UserID: userID, RPID: rpID, Origins: []string{origin}, Session: session, ExpiresAt: expires}
	if binding.Valid {
		state.Binding = binding.String
	}
	if state.Binding != "" && !validPasskeyBinding(state.Binding) || (kind == "register" || kind == "reauth") && !validPasskeyBinding(state.Binding) {
		return passkeyCeremonyState{}, errors.New("passkey ceremony is invalid or expired")
	}
	return state, nil
}

func (s *Service) consumePasskeyCeremony(ctx context.Context, id string) error {
	now := time.Now().UTC().Unix()
	result, err := s.writeUser(ctx, s.statement("UPDATE webauthn_challenges SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?"), now, id, now)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errors.New("passkey ceremony has already been consumed")
	}
	return nil
}

func requiredPasskeyBinding(values []string) (string, error) {
	if len(values) != 1 || !validPasskeyBinding(values[0]) {
		return "", errors.New("passkey ceremony requires a SHA-256 session binding")
	}
	return values[0], nil
}

func optionalPasskeyBinding(values []string) (string, error) {
	if len(values) > 1 || len(values) == 1 && values[0] != "" && !validPasskeyBinding(values[0]) {
		return "", errors.New("passkey ceremony binding is invalid")
	}
	if len(values) == 0 {
		return "", nil
	}
	return values[0], nil
}

func (s *Service) resolvePasskeyRequestBinding(request *http.Request, userType string, values []string) (string, error) {
	if len(values) != 0 {
		return requiredPasskeyBinding(values)
	}
	return s.passkeyRequestBinding(request, userType)
}

func nullablePasskeyBinding(binding string) any {
	if binding == "" {
		return nil
	}
	return binding
}

func (s *Service) passkeyRequestBinding(request *http.Request, userType string) (string, error) {
	if request == nil || (userType != "admin" && userType != "user") {
		return "", errors.New("passkey session binding is unavailable")
	}
	if parts := strings.Fields(request.Header.Get("Authorization")); len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && parts[1] != "" {
		digest := sha256.Sum256([]byte(parts[1]))
		return hex.EncodeToString(digest[:]), nil
	}
	cookieName := s.userCookie
	if userType == "admin" {
		cookieName = s.adminCookie
	}
	if strings.TrimSpace(cookieName) == "" {
		return "", errors.New("passkey session binding is unavailable")
	}
	if cookie, err := request.Cookie(cookieName); err == nil && cookie.Value != "" {
		digest := sha256.Sum256([]byte(cookie.Value))
		return hex.EncodeToString(digest[:]), nil
	}
	return "", errors.New("passkey session binding is unavailable")
}

func validPasskeyBinding(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	digest, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(digest) == value
}

// Passkeys lists active credentials owned by one account.
func (s *Service) Passkeys(ctx context.Context, userType string, userID int64) ([]PasskeyInfo, error) {
	if !validMFAIdentity(userType, userID) {
		return nil, errors.New("invalid passkey account")
	}
	result := make([]PasskeyInfo, 0)
	err := s.readUserRows(ctx, s.statement("SELECT id,name,created_at,last_used FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'active' ORDER BY created_at,id"), []any{userType, userID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item PasskeyInfo
			var last sql.NullInt64
			if err := rows.Scan(&item.ID, &item.Name, &item.CreatedAt, &last); err != nil {
				return err
			}
			if last.Valid {
				item.LastUsed = &last.Int64
			}
			result = append(result, item)
		}
		return rows.Err()
	})
	return result, err
}

// RenamePasskey changes a credential name only within the owning account.
func (s *Service) RenamePasskey(ctx context.Context, userType string, userID int64, id, name string) error {
	name = strings.TrimSpace(name)
	if !validMFAIdentity(userType, userID) || name == "" || len(name) > 100 {
		return errors.New("invalid passkey name")
	}
	result, err := s.writeUser(ctx, s.statement("UPDATE passkeys SET name = ? WHERE id = ? AND user_type = ? AND user_id = ? AND state = 'active'"), name, id, userType, userID)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.New("passkey not found")
	}
	return nil
}

// RevokePasskey removes one credential owned by the account.
func (s *Service) RevokePasskey(ctx context.Context, userType string, userID int64, id string) error {
	if !validMFAIdentity(userType, userID) {
		return errors.New("invalid passkey account")
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, s.statement("DELETE FROM passkeys WHERE id = ? AND user_type = ? AND user_id = ?"), id, userType, userID)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return errors.New("passkey not found")
		}
		var totp, passkeys int
		if err := tx.QueryRowContext(ctx, s.statement("SELECT COUNT(*) FROM totp_secrets WHERE user_type=? AND user_id=? AND state='active'"), userType, userID).Scan(&totp); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, s.statement("SELECT COUNT(*) FROM passkeys WHERE user_type=? AND user_id=? AND state='active'"), userType, userID).Scan(&passkeys); err != nil {
			return err
		}
		if totp+passkeys == 0 {
			if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM recovery_keys WHERE user_type=? AND user_id=?"), userType, userID); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) discardExpiredPasskeySetup(ctx context.Context, userType string, userID int64) error {
	now := time.Now().UTC().Unix()
	expiresBefore := now - int64(passkeyPendingTTL.Seconds())
	return s.db.WriteUsersWithOptions(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack' AND created_at <= ?"), userType, userID, expiresBefore); err != nil {
			return fmt.Errorf("discard expired passkey recovery keys: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack' AND pending_expires_at <= ?"), userType, userID, now); err != nil {
			return fmt.Errorf("discard expired passkey credentials: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM webauthn_challenges WHERE user_type = ? AND user_id = ? AND expires_at <= ?"), userType, userID, now); err != nil {
			return fmt.Errorf("discard expired WebAuthn challenges: %w", err)
		}
		return nil
	})
}

func newPasskeyRowID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", value[:4], value[4:6], value[6:8], value[8:10], value[10:]), nil
}

func (s *Service) encryptPasskeyCredential(credential []byte) (string, error) {
	if !json.Valid(credential) {
		return "", errors.New("passkey credential is not serialized JSON")
	}
	return string(credential), nil
}

func (s *Service) decryptPasskeyCredential(encoded string) ([]byte, error) {
	if !json.Valid([]byte(encoded)) {
		return nil, errors.New("passkey credential is not serialized JSON")
	}
	return []byte(encoded), nil
}
