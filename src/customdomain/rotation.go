package customdomain

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

type persistRotatedSecret func(context.Context, string, string) error

func (m *Manager) decryptStoredSecret(ctx context.Context, ciphertext, table, rowID string, persist persistRotatedSecret) (string, error) {
	plaintext, err := config.DecryptSecret(m.encryptionKey, ciphertext)
	if err == nil {
		return plaintext, nil
	}
	previousKey, available, err := m.db.LoadPreviousEncryptionKey(ctx, m.encryptionKey, time.Now().UTC())
	if err != nil || !available {
		logger.Error(fmt.Sprintf("security.decrypt_failed table=%s row_id=%q", table, rowID))
		return "", errors.New("encrypted custom-domain secret could not be decrypted with an active key")
	}
	plaintext, err = config.DecryptSecret(previousKey, ciphertext)
	if err != nil {
		logger.Error(fmt.Sprintf("security.decrypt_failed table=%s row_id=%q", table, rowID))
		return "", errors.New("encrypted custom-domain secret could not be decrypted with an active key")
	}
	if persist == nil {
		return "", errors.New("encrypted custom-domain secret migration requires persistence")
	}
	replacement, err := config.EncryptSecret(m.encryptionKey, plaintext)
	if err != nil {
		return "", errors.New("encrypted custom-domain secret could not be migrated")
	}
	if err := persist(ctx, ciphertext, replacement); err != nil {
		return "", fmt.Errorf("persist migrated custom-domain secret: %w", err)
	}
	return plaintext, nil
}

func (m *Manager) decryptDomainSecret(ctx context.Context, id int64, column, ciphertext string) (string, error) {
	if column != "ssl_cert_pem" && column != "ssl_key_pem" && column != "ssl_credentials" {
		return "", errors.New("custom-domain secret field is invalid")
	}
	return m.decryptStoredSecret(ctx, ciphertext, "custom_domains", fmt.Sprint(id), func(ctx context.Context, expected, replacement string) error {
		query := fmt.Sprintf("UPDATE custom_domains SET %s=?,updated_at=? WHERE id=? AND %s=?", column, column)
		result, err := m.db.WriteUsersExec(ctx, query, replacement, m.now().UTC().Unix(), id, expected)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return errors.New("custom-domain secret changed during key migration")
		}
		return nil
	})
}

func (m *Manager) decryptAppSecret(ctx context.Context, name, ciphertext string) (string, error) {
	return m.decryptStoredSecret(ctx, ciphertext, "app_secrets", name, func(ctx context.Context, expected, replacement string) error {
		result, err := m.db.WriteServerExec(ctx, `UPDATE app_secrets SET value=?,updated_at=? WHERE name=? AND value=?`, replacement, time.Now().UTC().Format(time.RFC3339Nano), name, expected)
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
	})
}
