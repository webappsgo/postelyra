package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

const (
	totpPeriod        = 30 * time.Second
	userMFAPendingTTL = 15 * time.Minute
)

var (
	// ErrTOTPSetupNotPending indicates that no usable TOTP enrollment is awaiting verification.
	ErrTOTPSetupNotPending = errors.New("TOTP setup is not pending")
	// ErrInvalidTOTPCode indicates that a submitted code did not verify the pending enrollment.
	ErrInvalidTOTPCode = errors.New("invalid TOTP code")
	// ErrTOTPNotEnabled indicates that an active TOTP factor is unavailable.
	ErrTOTPNotEnabled = errors.New("TOTP is not enabled")
	// ErrAccountReauthenticationFailed indicates that the account password was not accepted.
	ErrAccountReauthenticationFailed = errors.New("account reauthentication failed")
	// ErrUserMFANotEnabled indicates that a moderated user has no TOTP factor or recovery keys.
	ErrUserMFANotEnabled = errors.New("user two-factor authentication is not enabled")
)

// TOTPStatus reports whether an administrator has completed TOTP enrollment.
func (s *Service) TOTPStatus(ctx context.Context, adminID int64) (bool, int, error) {
	return s.totpStatus(ctx, "admin", adminID)
}

// UserTOTPStatus reports whether a regular user has completed TOTP enrollment.
func (s *Service) UserTOTPStatus(ctx context.Context, userID int64) (bool, int, error) {
	return s.totpStatus(ctx, "user", userID)
}

func (s *Service) totpStatus(ctx context.Context, userType string, userID int64) (bool, int, error) {
	if !validMFAIdentity(userType, userID) {
		return false, 0, errors.New("invalid MFA account")
	}
	var recoveryCount int
	if err := s.readUserRow(ctx, s.statement("SELECT COUNT(*) FROM recovery_keys WHERE user_type = ? AND user_id = ? AND used_at IS NULL"), []any{userType, userID}, &recoveryCount); err != nil {
		return false, 0, fmt.Errorf("read recovery-key count: %w", err)
	}
	var state string
	var expires sql.NullInt64
	err := s.readUserRow(ctx, s.statement("SELECT state, pending_expires_at FROM totp_secrets WHERE user_type = ? AND user_id = ?"), []any{userType, userID}, &state, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return false, recoveryCount, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("read TOTP status: %w", err)
	}
	if state != "active" && expires.Valid && expires.Int64 <= time.Now().UTC().Unix() {
		err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state <> 'active' AND pending_expires_at <= ?"), userType, userID, time.Now().UTC().Unix()); err != nil {
				return fmt.Errorf("discard expired TOTP setup: %w", err)
			}
			if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND state='pending_ack' AND created_at<=?"), userType, userID, time.Now().UTC().Unix()-int64(userMFAPendingTTL.Seconds())); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND expires_at<=?"), userType, userID, time.Now().UTC().Unix()); err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			return false, 0, err
		}
		return false, 0, nil
	}
	return state == "active", recoveryCount, nil
}

// BeginTOTPSetup creates a pending encrypted TOTP secret after password reauthentication.
func (s *Service) BeginTOTPSetup(ctx context.Context, adminID int64, password string) (string, string, error) {
	return s.beginTOTPSetup(ctx, "admin", adminID, password, true)
}

// BeginUserTOTPSetup creates a pending encrypted TOTP secret after user password reauthentication.
func (s *Service) BeginUserTOTPSetup(ctx context.Context, userID int64, password string) (string, string, error) {
	return s.beginTOTPSetup(ctx, "user", userID, password, true)
}

func (s *Service) PendingTOTPSetup(ctx context.Context, userType string, userID int64) (string, string, error) {
	if !validMFAIdentity(userType, userID) {
		return "", "", errors.New("invalid MFA account")
	}
	table := map[string]string{"admin": "admins", "user": "users"}[userType]
	var encrypted, username string
	var createdAt int64
	if err := s.readUserRow(ctx, s.statement("SELECT t.secret,a.username,t.pending_expires_at FROM totp_secrets t JOIN "+table+" a ON a.id=t.user_id WHERE t.user_type=? AND t.user_id=? AND t.state='pending_setup'"), []any{userType, userID}, &encrypted, &username, &createdAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", ErrTOTPSetupNotPending
		}
		return "", "", fmt.Errorf("read pending TOTP setup: %w", err)
	}
	if time.Now().UTC().Unix() >= createdAt {
		return "", "", fmt.Errorf("%w: pending setup expired; start again", ErrTOTPSetupNotPending)
	}
	previous := s.loadPreviousTOTPKey(ctx)
	secret, err := s.decryptTOTPSecret(ctx, userType, userID, encrypted, previous, nil)
	if err != nil {
		return "", "", err
	}
	return secret, makeTOTPProvisioningURI(username, secret), nil
}

func (s *Service) BeginSetupTOTPSetup(ctx context.Context, setupToken string) (string, string, error) {
	if err := s.VerifySetupToken(setupToken); err != nil {
		return "", "", err
	}
	setupWorkflowMu.Lock()
	state, err := s.setupStateForToken(setupToken)
	setupWorkflowMu.Unlock()
	if err != nil || !state.AccountComplete || !state.EnableTOTP || state.AdminID < 1 {
		return "", "", errors.New("setup-scoped TOTP enrollment is unavailable")
	}
	return s.beginTOTPSetup(ctx, "admin", state.AdminID, "", false)
}

func (s *Service) EnableSetupTOTP(ctx context.Context, setupToken, code string) (RecoveryKeyIssuance, error) {
	if err := s.VerifySetupToken(setupToken); err != nil {
		return RecoveryKeyIssuance{}, err
	}
	setupWorkflowMu.Lock()
	state, err := s.setupStateForToken(setupToken)
	setupWorkflowMu.Unlock()
	if err != nil || !state.AccountComplete || !state.EnableTOTP || state.AdminID < 1 {
		return RecoveryKeyIssuance{}, errors.New("setup-scoped TOTP enrollment is unavailable")
	}
	return s.EnableTOTPWithAcknowledgment(ctx, state.AdminID, code)
}

func (s *Service) AcknowledgeSetupTOTP(ctx context.Context, setupToken, acknowledgmentID string, acknowledged bool) error {
	if err := s.VerifySetupToken(setupToken); err != nil {
		return err
	}
	setupWorkflowMu.Lock()
	state, err := s.setupStateForToken(setupToken)
	setupWorkflowMu.Unlock()
	if err != nil || !state.AccountComplete || !state.EnableTOTP || state.AdminID < 1 {
		return errors.New("setup-scoped TOTP enrollment is unavailable")
	}
	return s.AcknowledgeRecoveryKeys(ctx, "admin", state.AdminID, acknowledgmentID, acknowledged)
}

func (s *Service) beginTOTPSetup(ctx context.Context, userType string, userID int64, password string, reauthenticate bool) (string, string, error) {
	if !validMFAIdentity(userType, userID) {
		return "", "", errors.New("invalid MFA account")
	}
	var encodedHash, username string
	accountTable := map[string]string{"admin": "admins", "user": "users"}[userType]
	if err := s.readUserRow(ctx, s.statement("SELECT password, username FROM "+accountTable+" WHERE id = ? AND enabled = 1"), []any{userID}, &encodedHash, &username); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", ErrAccountReauthenticationFailed
		}
		return "", "", fmt.Errorf("read MFA account: %w", err)
	}
	if reauthenticate {
		valid, err := VerifyPassword(encodedHash, password)
		if err != nil || !valid {
			return "", "", ErrAccountReauthenticationFailed
		}
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("generate TOTP secret: %w", err)
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	encrypted, err := s.encryptTOTPSecret(secret)
	if err != nil {
		return "", "", err
	}
	var provisioningURI string
	err = s.db.WriteUsersWithOptions(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		lockAccount := "SELECT id FROM " + accountTable + " WHERE id = ? AND enabled = 1"
		if s.db.Driver() == "pgx" || s.db.Driver() == "mysql" {
			lockAccount += " FOR UPDATE"
		}
		var lockedID int64
		if err := tx.QueryRowContext(ctx, s.statement(lockAccount), userID).Scan(&lockedID); err != nil {
			return errors.New("account is unavailable")
		}
		now := time.Now().UTC().Unix()
		expiredBefore := now - int64(userMFAPendingTTL.Seconds())
		for _, statement := range []string{
			"DELETE FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack' AND created_at <= ?",
		} {
			if _, err := tx.ExecContext(ctx, s.statement(statement), userType, userID, expiredBefore); err != nil {
				return fmt.Errorf("discard expired MFA setup: %w", err)
			}
		}
		for _, statement := range []string{
			"DELETE FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack' AND pending_expires_at <= ?",
			"DELETE FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state <> 'active' AND pending_expires_at <= ?",
		} {
			if _, err := tx.ExecContext(ctx, s.statement(statement), userType, userID, now); err != nil {
				return fmt.Errorf("discard expired MFA setup: %w", err)
			}
		}
		var pending, pendingCodes, pendingPasskeys, pendingTOTP, activeTOTP int
		for index, statement := range []string{
			"SELECT COUNT(*) FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack'",
			"SELECT COUNT(*) FROM passkeys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack'",
			"SELECT COUNT(*) FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state <> 'active'",
		} {
			var count int
			if err := tx.QueryRowContext(ctx, s.statement(statement), userType, userID).Scan(&count); err != nil {
				return fmt.Errorf("check pending MFA setup: %w", err)
			}
			pending += count
			switch index {
			case 0:
				pendingCodes = count
			case 1:
				pendingPasskeys = count
			case 2:
				pendingTOTP = count
			}
		}
		if pendingTOTP > 0 && pendingCodes == 0 && pendingPasskeys == 0 {
			if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state <> 'active'"), userType, userID); err != nil {
				return fmt.Errorf("replace pending TOTP setup: %w", err)
			}
			if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM recovery_acknowledgements WHERE user_type = ? AND user_id = ?"), userType, userID); err != nil {
				return fmt.Errorf("invalidate pending TOTP acknowledgment: %w", err)
			}
			pending = 0
		}
		if pending != 0 {
			return errors.New("another MFA setup is awaiting completion")
		}
		if err := tx.QueryRowContext(ctx, s.statement("SELECT COUNT(*) FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state = 'active'"), userType, userID).Scan(&activeTOTP); err != nil {
			return fmt.Errorf("check active TOTP: %w", err)
		}
		if activeTOTP != 0 {
			return errors.New("TOTP is already enabled")
		}
		query := "INSERT INTO totp_secrets (user_type,user_id,secret,state,pending_expires_at,created_at,last_used) VALUES (?,?,?,'pending_setup',?,?,NULL) ON CONFLICT(user_type,user_id) DO UPDATE SET secret=excluded.secret,state='pending_setup',pending_expires_at=excluded.pending_expires_at,created_at=excluded.created_at,last_used=NULL"
		if s.db.Driver() == "pgx" {
			query = "INSERT INTO totp_secrets (user_type,user_id,secret,state,pending_expires_at,created_at,last_used) VALUES ($1,$2,$3,'pending_setup',$4,$5,NULL) ON CONFLICT(user_type,user_id) DO UPDATE SET secret=excluded.secret,state='pending_setup',pending_expires_at=excluded.pending_expires_at,created_at=excluded.created_at,last_used=NULL"
		} else if s.db.Driver() == "mysql" {
			query = "INSERT INTO totp_secrets (user_type,user_id,secret,state,pending_expires_at,created_at,last_used) VALUES (?,?,?,'pending_setup',?,?,NULL) ON DUPLICATE KEY UPDATE secret=VALUES(secret),state='pending_setup',pending_expires_at=VALUES(pending_expires_at),created_at=VALUES(created_at),last_used=NULL"
		}
		if _, err := tx.ExecContext(ctx, s.statement(query), userType, userID, encrypted, now+int64(userMFAPendingTTL.Seconds()), now); err != nil {
			return fmt.Errorf("save pending TOTP secret: %w", err)
		}
		provisioningURI = makeTOTPProvisioningURI(username, secret)
		return nil
	})
	if err != nil {
		return "", "", fmt.Errorf("TOTP setup transaction: %w", err)
	}
	return secret, provisioningURI, nil
}

func makeTOTPProvisioningURI(username, secret string) string {
	label := url.PathEscape("postelyra:" + username)
	values := url.Values{"secret": {secret}, "issuer": {"postelyra"}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + label + "?" + values.Encode()
}

// EnableTOTPWithAcknowledgment enables an administrator's pending TOTP enrollment and returns its recovery-key acknowledgment.
func (s *Service) EnableTOTPWithAcknowledgment(ctx context.Context, adminID int64, code string) (RecoveryKeyIssuance, error) {
	return s.enableTOTPWithAcknowledgment(ctx, "admin", adminID, code)
}

// EnableUserTOTPWithAcknowledgment enables a user's pending TOTP enrollment and returns its recovery-key acknowledgment.
func (s *Service) EnableUserTOTPWithAcknowledgment(ctx context.Context, userID int64, code string) (RecoveryKeyIssuance, error) {
	return s.enableTOTPWithAcknowledgment(ctx, "user", userID, code)
}

func (s *Service) enableTOTPWithAcknowledgment(ctx context.Context, userType string, userID int64, code string) (RecoveryKeyIssuance, error) {
	if !validMFAIdentity(userType, userID) {
		return RecoveryKeyIssuance{}, errors.New("invalid MFA account")
	}
	previous := s.loadPreviousTOTPKey(ctx)
	var issuance RecoveryKeyIssuance
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var encrypted string
		var state string
		var credentialID int64
		var createdAt int64
		if err := tx.QueryRowContext(ctx, s.statement("SELECT secret, state, id, pending_expires_at FROM totp_secrets WHERE user_type = ? AND user_id = ?"), userType, userID).Scan(&encrypted, &state, &credentialID, &createdAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrTOTPSetupNotPending
			}
			return fmt.Errorf("read pending TOTP setup: %w", err)
		}
		if state != "pending_setup" {
			return ErrTOTPSetupNotPending
		}
		if time.Now().UTC().Unix() >= createdAt {
			if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state <> 'active' AND created_at = ?"), userType, userID, createdAt); err != nil {
				return fmt.Errorf("discard expired TOTP setup: %w", err)
			}
			return fmt.Errorf("%w: pending setup expired; start again", ErrTOTPSetupNotPending)
		}
		secret, err := s.decryptTOTPSecret(ctx, userType, userID, encrypted, previous, tx)
		if err != nil {
			return err
		}
		counter, valid := matchTOTP(secret, code, time.Now())
		if !valid {
			return ErrInvalidTOTPCode
		}
		codes, hashes, err := s.newRecoveryCodes()
		if err != nil {
			return err
		}
		now := time.Now().UTC().Unix()
		expiresAt := now + int64(userMFAPendingTTL.Seconds())
		result, err := tx.ExecContext(ctx, s.statement("UPDATE totp_secrets SET state='pending_ack',pending_expires_at=?,last_used=? WHERE user_type=? AND user_id=? AND state='pending_setup' AND pending_expires_at=?"), expiresAt, counter, userType, userID, createdAt)
		if err != nil {
			return fmt.Errorf("save pending TOTP recovery keys: %w", err)
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return errors.New("TOTP setup changed concurrently; start again")
		}
		setID, err := recoveryHashesDigest(hashes)
		if err != nil {
			return err
		}
		for _, hash := range hashes {
			if _, err := tx.ExecContext(ctx, s.statement("INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state,created_at) VALUES(?,?,?,?,'pending_ack',?)"), userType, userID, setID, hash, now); err != nil {
				return fmt.Errorf("save pending recovery key: %w", err)
			}
		}
		acknowledgmentID, err := s.issueRecoveryAcknowledgment(ctx, tx, userType, userID, "totp", strconv.FormatInt(credentialID, 10), hashes, now)
		if err != nil {
			return err
		}
		issuance = RecoveryKeyIssuance{Codes: codes, AcknowledgmentID: acknowledgmentID, PendingAcknowledgment: true}
		return nil
	})
	if err != nil {
		return RecoveryKeyIssuance{}, err
	}
	s.recordMFAAuditFor(ctx, userType, userID, userType+".mfa_setup_pending")
	return issuance, nil
}

func (s *Service) RegenerateRecoveryCodes(ctx context.Context, adminID int64, code string) ([]string, error) {
	return s.regenerateRecoveryCodes(ctx, "admin", adminID, code)
}

// RegenerateAdminRecoveryCodes replaces recovery keys after the caller has
// completed the current-password and account-specific second-factor checks.
func (s *Service) RegenerateAdminRecoveryCodes(ctx context.Context, adminID int64) ([]string, error) {
	return s.replaceRecoveryCodes(ctx, "admin", adminID, false)
}

// RegenerateUserRecoveryCodes replaces user recovery codes after fresh TOTP verification.
func (s *Service) RegenerateUserRecoveryCodes(ctx context.Context, userID int64, code string) ([]string, error) {
	return s.regenerateRecoveryCodes(ctx, "user", userID, code)
}

func (s *Service) regenerateRecoveryCodes(ctx context.Context, userType string, userID int64, code string) ([]string, error) {
	if !validMFAIdentity(userType, userID) {
		return nil, errors.New("invalid MFA account")
	}
	if err := s.VerifyTOTP(userType, userID, code); err != nil {
		return nil, err
	}
	return s.replaceRecoveryCodes(ctx, userType, userID, true)
}

func (s *Service) replaceRecoveryCodes(ctx context.Context, userType string, userID int64, requireTOTP bool) ([]string, error) {
	if !validMFAIdentity(userType, userID) {
		return nil, errors.New("invalid MFA account")
	}
	codes, hashes, err := s.newRecoveryCodes()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		setID, err := recoveryHashesDigest(hashes)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM recovery_keys WHERE user_type=? AND user_id=?"), userType, userID); err != nil {
			return err
		}
		now := time.Now().UTC().Unix()
		for _, hash := range hashes {
			if _, err := tx.ExecContext(ctx, s.statement("INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state,created_at) VALUES(?,?,?,?,'active',?)"), userType, userID, setID, hash, now); err != nil {
				return err
			}
		}
		if requireTOTP {
			var active int
			if err := tx.QueryRowContext(ctx, s.statement("SELECT COUNT(*) FROM totp_secrets WHERE user_type=? AND user_id=? AND state='active'"), userType, userID).Scan(&active); err != nil {
				return err
			}
			if active != 1 {
				return errors.New("TOTP is not enabled")
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.recordMFAAuditFor(ctx, userType, userID, userType+".mfa_recovery_regenerated")
	return codes, nil
}

// VerifyTOTP validates an enabled factor and atomically records its counter to prevent replay.
func (s *Service) VerifyTOTP(userType string, userID int64, code string) error {
	if !validMFAIdentity(userType, userID) {
		return errors.New("invalid MFA account")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	previous := s.loadPreviousTOTPKey(ctx)
	if err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		query := "SELECT secret,last_used FROM totp_secrets WHERE user_type=? AND user_id=? AND state='active'"
		if s.db.Driver() == "pgx" || s.db.Driver() == "mysql" {
			query += " FOR UPDATE"
		}
		var encrypted string
		var lastUsed sql.NullInt64
		if err := tx.QueryRowContext(ctx, s.statement(query), userType, userID).Scan(&encrypted, &lastUsed); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrTOTPNotEnabled
			}
			return fmt.Errorf("read TOTP factor: %w", err)
		}
		secret, err := s.decryptTOTPSecret(ctx, userType, userID, encrypted, previous, tx)
		if err != nil {
			return err
		}
		counter, valid := matchTOTP(secret, code, time.Now())
		if !valid || (lastUsed.Valid && counter <= lastUsed.Int64) {
			return ErrInvalidTOTPCode
		}
		result, err := tx.ExecContext(ctx, s.statement("UPDATE totp_secrets SET last_used=? WHERE user_type=? AND user_id=? AND state='active' AND (last_used IS NULL OR last_used < ?)"), counter, userType, userID, counter)
		if err != nil {
			return fmt.Errorf("record TOTP use: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check TOTP update: %w", err)
		}
		if affected != 1 {
			return ErrInvalidTOTPCode
		}
		return nil
	}); err != nil {
		return err
	}
	s.recordMFAAuditFor(ctx, userType, userID, userType+".mfa_totp_verified")
	return nil
}

// UseRecoveryCode atomically consumes one active TOTP or passkey recovery key.
func (s *Service) UseRecoveryCode(userType string, userID int64, code string) error {
	if !validMFAIdentity(userType, userID) || strings.TrimSpace(code) == "" {
		return errors.New("invalid recovery code")
	}
	wanted := s.hashRecoveryCode(code)
	legacyWanted := s.legacyHashRecoveryCode(code)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		query := "SELECT key_hash FROM recovery_keys WHERE user_type=? AND user_id=? AND state='active' AND used_at IS NULL"
		if s.db.Driver() == "pgx" || s.db.Driver() == "mysql" {
			query += " FOR UPDATE"
		}
		rows, err := tx.QueryContext(ctx, s.statement(query), userType, userID)
		if err != nil {
			return fmt.Errorf("read passkey recovery codes: %w", err)
		}
		var matched string
		for rows.Next() {
			var hash string
			if err := rows.Scan(&hash); err != nil {
				_ = rows.Close()
				return err
			}
			if subtle.ConstantTimeCompare([]byte(hash), []byte(wanted)) == 1 || subtle.ConstantTimeCompare([]byte(hash), []byte(legacyWanted)) == 1 {
				matched = hash
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if matched == "" {
			return errors.New("invalid or replayed recovery code")
		}
		result, err := tx.ExecContext(ctx, s.statement("UPDATE recovery_keys SET used_at=? WHERE user_type=? AND user_id=? AND key_hash=? AND state='active' AND used_at IS NULL"), time.Now().UTC().Unix(), userType, userID, matched)
		if err != nil {
			return fmt.Errorf("consume passkey recovery code: %w", err)
		}
		if affected, err := result.RowsAffected(); err != nil || affected != 1 {
			return errors.New("invalid or replayed recovery code")
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.recordMFAAuditFor(ctx, userType, userID, userType+".mfa_recovery_used")
	return nil
}

// DisableTOTP removes a factor only after TOTP or a one-time recovery code succeeds.
func (s *Service) DisableTOTP(ctx context.Context, adminID int64, code, recoveryCode string) error {
	return s.disableTOTP(ctx, "admin", adminID, code, recoveryCode)
}

// DisableUserTOTP removes a regular user's factor after a fresh authenticator or recovery code.
func (s *Service) DisableUserTOTP(ctx context.Context, userID int64, code, recoveryCode string) error {
	return s.disableTOTP(ctx, "user", userID, code, recoveryCode)
}

// DisableUserMFAByAdmin removes a moderated user's TOTP and recovery keys while
// preserving passkeys and revoking every browser session.
func (s *Service) DisableUserMFAByAdmin(ctx context.Context, userID int64) (int, error) {
	if s == nil || s.db == nil || !validMFAIdentity("user", userID) {
		return 0, errors.New("invalid MFA account")
	}
	var passkeyCount int
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var totpCount, recoveryCount int
		if err := tx.QueryRowContext(ctx, s.statement("SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=? AND state='active'"), userID).Scan(&totpCount); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, s.statement("SELECT COUNT(*) FROM recovery_keys WHERE user_type='user' AND user_id=? AND state='active' AND used_at IS NULL"), userID).Scan(&recoveryCount); err != nil {
			return err
		}
		if totpCount == 0 && recoveryCount == 0 {
			return ErrUserMFANotEnabled
		}
		if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM totp_secrets WHERE user_type='user' AND user_id=?"), userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM recovery_keys WHERE user_type='user' AND user_id=?"), userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM user_sessions WHERE user_id=?"), userID); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, s.statement("SELECT COUNT(*) FROM passkeys WHERE user_type='user' AND user_id=? AND state='active'"), userID).Scan(&passkeyCount)
	})
	if err != nil {
		return 0, err
	}
	return passkeyCount, nil
}

func (s *Service) disableTOTP(ctx context.Context, userType string, userID int64, code, recoveryCode string) error {
	if !validMFAIdentity(userType, userID) {
		return errors.New("invalid MFA account")
	}
	if code != "" {
		if err := s.VerifyTOTP(userType, userID, code); err != nil {
			return err
		}
	} else if err := s.UseRecoveryCode(userType, userID, recoveryCode); err != nil {
		return err
	}
	if err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state = 'active'"), userType, userID); err != nil {
			return fmt.Errorf("disable TOTP: %w", err)
		}
		var activePasskeys int
		if err := tx.QueryRowContext(ctx, s.statement("SELECT COUNT(*) FROM passkeys WHERE user_type=? AND user_id=? AND state='active'"), userType, userID).Scan(&activePasskeys); err != nil {
			return err
		}
		if activePasskeys == 0 {
			if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM recovery_keys WHERE user_type=? AND user_id=?"), userType, userID); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	s.recordMFAAuditFor(ctx, userType, userID, userType+".mfa_disabled")
	return nil
}

func (s *Service) encryptTOTPSecret(secret string) (string, error) {
	return config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, secret)
}

type previousTOTPKey struct {
	value     string
	available bool
	err       error
}

func (s *Service) loadPreviousTOTPKey(ctx context.Context) previousTOTPKey {
	if s.db == nil {
		return previousTOTPKey{err: errors.New("server database is unavailable")}
	}
	key, available, err := s.db.LoadPreviousEncryptionKey(ctx, s.cfg.Server.Security.EncryptionKey, time.Now().UTC())
	return previousTOTPKey{value: key, available: available, err: err}
}

func (s *Service) decryptTOTPSecret(ctx context.Context, userType string, userID int64, encoded string, previous previousTOTPKey, tx *sql.Tx) (string, error) {
	currentKey := s.cfg.Server.Security.EncryptionKey
	secret, err := config.DecryptSecret(currentKey, encoded)
	if err == nil {
		return secret, nil
	}
	if previous.err != nil || !previous.available {
		logger.Error(fmt.Sprintf("security.decrypt_failed table=totp_secrets row_id=%q", userType+":"+strconv.FormatInt(userID, 10)))
		return "", errors.New("TOTP secret could not be decrypted with an active key")
	}
	secret, err = config.DecryptSecret(previous.value, encoded)
	if err != nil {
		logger.Error(fmt.Sprintf("security.decrypt_failed table=totp_secrets row_id=%q", userType+":"+strconv.FormatInt(userID, 10)))
		return "", errors.New("TOTP secret could not be decrypted with an active key")
	}
	replacement, err := config.EncryptSecret(currentKey, secret)
	if err != nil {
		return "", errors.New("TOTP secret could not be migrated to the current key")
	}
	statement := s.statement("UPDATE totp_secrets SET secret=? WHERE user_type=? AND user_id=? AND secret=?")
	var result sql.Result
	if tx != nil {
		result, err = tx.ExecContext(ctx, statement, replacement, userType, userID, encoded)
	} else {
		result, err = s.writeUser(ctx, statement, replacement, userType, userID, encoded)
	}
	if err != nil {
		return "", fmt.Errorf("migrate TOTP secret: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return "", fmt.Errorf("check TOTP secret migration: %w", err)
	}
	if updated != 1 {
		return "", errors.New("TOTP secret changed during key migration")
	}
	return secret, nil
}

func matchTOTP(secret, code string, now time.Time) (int64, bool) {
	if len(code) != 6 {
		return 0, false
	}
	for _, char := range code {
		if char < '0' || char > '9' {
			return 0, false
		}
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return 0, false
	}
	current := now.Unix() / int64(totpPeriod.Seconds())
	valid := false
	var matched int64
	for offset := int64(-1); offset <= 1; offset++ {
		counter := current + offset
		candidate := totpAt(key, counter)
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			valid = true
			matched = counter
		}
	}
	return matched, valid
}

func totpAt(key []byte, counter int64) string {
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], uint64(counter))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(message[:])
	digest := mac.Sum(nil)
	index := digest[len(digest)-1] & 0x0f
	value := (uint32(digest[index])&0x7f)<<24 | uint32(digest[index+1])<<16 | uint32(digest[index+2])<<8 | uint32(digest[index+3])
	return fmt.Sprintf("%06d", value%1_000_000)
}

func (s *Service) newRecoveryCodes() ([]string, []string, error) {
	const count = 10
	codes := make([]string, 0, count)
	hashes := make([]string, 0, count)
	for i := 0; i < count; i++ {
		raw := make([]byte, 6)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, fmt.Errorf("generate recovery codes: %w", err)
		}
		plain := strings.ToUpper(hex.EncodeToString(raw))
		codes = append(codes, plain[:8]+"-"+plain[8:])
		hashes = append(hashes, s.hashRecoveryCode(plain))
	}
	return codes, hashes, nil
}

func (s *Service) hashRecoveryCode(code string) string {
	canonical := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	digest := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(digest[:])
}

func (s *Service) legacyHashRecoveryCode(code string) string {
	canonical := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	mac := hmac.New(sha256.New, s.recoveryKey)
	_, _ = mac.Write([]byte("postelyra:recovery:v1:" + canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

func validMFAIdentity(userType string, userID int64) bool {
	return userID > 0 && (userType == "admin" || userType == "user")
}

func (s *Service) recordMFAAuditFor(ctx context.Context, userType string, userID int64, action string) {
	if !validMFAIdentity(userType, userID) {
		return
	}
	fields := map[string]any{"actor_type": userType, "category": "security", "source": "web"}
	actorID := "system"
	if userType == "user" {
		subjectRef, err := s.db.GetOrCreatePrivacySubject(ctx, userID)
		if err != nil {
			actorID = "anonymous"
			fields["actor_type"] = "anonymous"
		} else {
			actorID = subjectRef
			fields["subject_ref"] = subjectRef
		}
	} else {
		fields["target_type"] = "admin"
	}
	logger.Audit(action, actorID, fields)
}
