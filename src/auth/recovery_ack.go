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
	"sort"
	"strconv"
	"time"
)

var errRecoveryAcknowledgmentInvalid = errors.New("recovery-key acknowledgment is invalid or expired")

// RecoveryKeyIssuance returns one-time recovery keys and the acknowledgment needed to activate a credential.
type RecoveryKeyIssuance struct {
	Codes                 []string `json:"recovery_keys"`
	AcknowledgmentID      string   `json:"acknowledgement_id"`
	PendingAcknowledgment bool     `json:"pending_acknowledgment"`
}

func recoveryHashesDigest(values []string) (string, error) {
	if len(values) == 0 {
		return "", errors.New("recovery-key set is empty")
	}
	canonical := append([]string(nil), values...)
	sort.Strings(canonical)
	digest := sha256.Sum256([]byte(joinRecoveryHashes(canonical)))
	return hex.EncodeToString(digest[:]), nil
}

func joinRecoveryHashes(values []string) string {
	var joined []byte
	for _, value := range values {
		joined = append(joined, value...)
		joined = append(joined, 0)
	}
	return string(joined)
}

func (s *Service) issueRecoveryAcknowledgment(ctx context.Context, tx *sql.Tx, userType string, userID int64, credentialType, credentialID string, recoveryHashes []string, createdAt int64) (string, error) {
	if tx == nil || !validMFAIdentity(userType, userID) || (credentialType != "totp" && credentialType != "passkey") || credentialID == "" || createdAt <= 0 || len(recoveryHashes) == 0 {
		return "", errors.New("pending MFA credential is invalid")
	}
	setID, err := recoveryHashesDigest(recoveryHashes)
	if err != nil {
		return "", err
	}
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate recovery-key acknowledgment: %w", err)
	}
	ackID := base64.RawURLEncoding.EncodeToString(value)
	hash := sha256.Sum256([]byte(ackID))
	if _, err := tx.ExecContext(ctx, s.statement(`DELETE FROM recovery_acknowledgements WHERE expires_at<=? OR used_at IS NOT NULL`), time.Now().UTC().Unix()); err != nil {
		return "", fmt.Errorf("prune expired acknowledgments: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.statement(`DELETE FROM recovery_acknowledgements WHERE user_type=? AND user_id=?`), userType, userID); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, s.statement(`INSERT INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,expires_at) VALUES(?,?,?,?,?,?,?)`), hex.EncodeToString(hash[:]), userType, userID, credentialType, credentialID, setID, createdAt+int64(userMFAPendingTTL.Seconds())); err != nil {
		return "", fmt.Errorf("save recovery acknowledgment: %w", err)
	}
	return ackID, nil
}

func (s *Service) AcknowledgeRecoveryKeys(ctx context.Context, userType string, userID int64, acknowledgmentID string, acknowledged bool) error {
	if !acknowledged || !validMFAIdentity(userType, userID) {
		return errRecoveryAcknowledgmentInvalid
	}
	decoded, err := base64.RawURLEncoding.DecodeString(acknowledgmentID)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != acknowledgmentID {
		return errRecoveryAcknowledgmentInvalid
	}
	wanted := sha256.Sum256([]byte(acknowledgmentID))
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var stored, kind, credentialID, setID string
		var expires int64
		err := tx.QueryRowContext(ctx, s.statement(`SELECT id_hash,credential_kind,credential_id,set_id,expires_at FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND used_at IS NULL AND expires_at>?`), userType, userID, time.Now().UTC().Unix()).Scan(&stored, &kind, &credentialID, &setID, &expires)
		if err != nil || subtle.ConstantTimeCompare([]byte(stored), []byte(hex.EncodeToString(wanted[:]))) != 1 {
			return errRecoveryAcknowledgmentInvalid
		}
		var result sql.Result
		switch kind {
		case "totp":
			id, parseErr := strconv.ParseInt(credentialID, 10, 64)
			if parseErr != nil || id < 1 {
				return errRecoveryAcknowledgmentInvalid
			}
			result, err = tx.ExecContext(ctx, s.statement(`UPDATE totp_secrets SET state='active',pending_expires_at=NULL WHERE id=? AND user_type=? AND user_id=? AND state='pending_ack' AND pending_expires_at>?`), id, userType, userID, time.Now().UTC().Unix())
		case "passkey":
			result, err = tx.ExecContext(ctx, s.statement(`UPDATE passkeys SET state='active',pending_expires_at=NULL WHERE id=? AND user_type=? AND user_id=? AND state='pending_ack' AND pending_expires_at>?`), credentialID, userType, userID, time.Now().UTC().Unix())
		default:
			return errRecoveryAcknowledgmentInvalid
		}
		if err != nil {
			return err
		}
		if n, e := result.RowsAffected(); e != nil || n != 1 {
			return errRecoveryAcknowledgmentInvalid
		}
		if _, err = tx.ExecContext(ctx, s.statement(`DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND state='active' AND set_id<>?`), userType, userID, setID); err != nil {
			return err
		}
		result, err = tx.ExecContext(ctx, s.statement(`UPDATE recovery_keys SET state='active' WHERE user_type=? AND user_id=? AND set_id=? AND state='pending_ack'`), userType, userID, setID)
		if err != nil {
			return err
		}
		if n, e := result.RowsAffected(); e != nil || n == 0 {
			return errRecoveryAcknowledgmentInvalid
		}
		result, err = tx.ExecContext(ctx, s.statement(`UPDATE recovery_acknowledgements SET used_at=? WHERE id_hash=? AND used_at IS NULL AND expires_at>?`), time.Now().UTC().Unix(), stored, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		if n, e := result.RowsAffected(); e != nil || n != 1 {
			return errRecoveryAcknowledgmentInvalid
		}
		return nil
	})
	if err == nil {
		s.recordMFAAuditFor(ctx, userType, userID, userType+".mfa_enabled")
	}
	return err
}
