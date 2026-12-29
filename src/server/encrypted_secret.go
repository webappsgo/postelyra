package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/logger"
)

type persistRotatedCiphertext func(context.Context, string, string) error

// decryptStoredSecret accepts current-key ciphertext or migrates a value that
// can only be opened by the wrapped previous key. Fallback plaintext is not
// returned until the caller has persisted the replacement ciphertext.
func (s *Server) decryptStoredSecret(ctx context.Context, ciphertext, table, rowID string, persist persistRotatedCiphertext) (string, error) {
	if s == nil || s.cfg == nil || s.db == nil || !s.db.HasServerStore() {
		return "", errors.New("encrypted secret storage is unavailable")
	}
	return decryptStoredSecret(ctx, s.db, s.cfg.Server.Security.EncryptionKey, ciphertext, table, rowID, persist)
}

func decryptStoredSecret(ctx context.Context, db *database.DB, currentKey, ciphertext, table, rowID string, persist persistRotatedCiphertext) (string, error) {
	if db == nil || !db.HasServerStore() {
		return "", errors.New("encrypted secret storage is unavailable")
	}
	plaintext, err := config.DecryptSecret(currentKey, ciphertext)
	if err == nil {
		return plaintext, nil
	}
	previousKey, available, err := db.LoadPreviousEncryptionKey(ctx, currentKey, time.Now().UTC())
	if err != nil || !available {
		logger.Error(fmt.Sprintf("security.decrypt_failed table=%s row_id=%q", table, rowID))
		return "", errors.New("encrypted secret could not be decrypted with an active key")
	}
	plaintext, err = config.DecryptSecret(previousKey, ciphertext)
	if err != nil {
		logger.Error(fmt.Sprintf("security.decrypt_failed table=%s row_id=%q", table, rowID))
		return "", errors.New("encrypted secret could not be decrypted with an active key")
	}
	if persist == nil {
		return "", errors.New("encrypted secret migration requires a persistence callback")
	}
	replacement, err := config.EncryptSecret(currentKey, plaintext)
	if err != nil {
		return "", errors.New("encrypted secret could not be migrated to the current key")
	}
	if err := persist(ctx, ciphertext, replacement); err != nil {
		return "", fmt.Errorf("persist migrated encrypted secret: %w", err)
	}
	return plaintext, nil
}

func persistAppSecretCiphertext(ctx context.Context, db *database.DB, name, expected, replacement string) error {
	result, err := serverExec(ctx, db, `UPDATE app_secrets SET value=?,updated_at=? WHERE name=? AND value=?`, replacement, time.Now().UTC().Format(time.RFC3339Nano), name, expected)
	if err != nil {
		return err
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if updated != 1 {
		return errors.New("application secret changed during key migration")
	}
	return nil
}
