package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func migrateLegacyMFAEncryption(db *database.DB, encryptionKey string) error {
	if db == nil || !db.HasServerStore() || !db.HasUsersStore() {
		return errors.New("server and user databases are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var totpCount, passkeyCount int
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM totp_secrets WHERE secret LIKE ?`, []any{"v1:%"}, &totpCount); err != nil {
		return fmt.Errorf("count legacy TOTP ciphertexts: %w", err)
	}
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM passkeys WHERE public_key LIKE ?`, []any{"v1:%"}, &passkeyCount); err != nil {
		return fmt.Errorf("count legacy passkey ciphertexts: %w", err)
	}
	if totpCount+passkeyCount == 0 {
		_, err := db.WriteServerExec(ctx, `DELETE FROM app_secrets WHERE name=?`, "totp_encryption_key")
		if err != nil {
			return fmt.Errorf("retire unused legacy TOTP encryption key: %w", err)
		}
		return nil
	}

	var encodedKey string
	if err := db.ReadServerRow(ctx, `SELECT value FROM app_secrets WHERE name=?`, []any{"totp_encryption_key"}, &encodedKey); err != nil {
		return errors.New("legacy MFA ciphertext exists without its encryption key")
	}
	legacyKey, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil || len(legacyKey) != 32 {
		return errors.New("legacy TOTP encryption key is invalid")
	}
	defer clear(legacyKey)

	if err := db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if err := migrateLegacyMFAColumn(ctx, tx, db, "totp_secrets", "secret", "postelyra:totp:v1", legacyKey, encryptionKey, true); err != nil {
			return err
		}
		return migrateLegacyMFAColumn(ctx, tx, db, "passkeys", "public_key", "postelyra:passkey:v1", legacyKey, encryptionKey, false)
	}); err != nil {
		return fmt.Errorf("migrate legacy MFA ciphertexts: %w", err)
	}

	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM totp_secrets WHERE secret LIKE ?`, []any{"v1:%"}, &totpCount); err != nil {
		return fmt.Errorf("verify legacy TOTP migration: %w", err)
	}
	if err := db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM passkeys WHERE public_key LIKE ?`, []any{"v1:%"}, &passkeyCount); err != nil {
		return fmt.Errorf("verify legacy passkey migration: %w", err)
	}
	if totpCount+passkeyCount != 0 {
		return errors.New("legacy MFA ciphertexts remain after migration")
	}
	if _, err := db.WriteServerExec(ctx, `DELETE FROM app_secrets WHERE name=?`, "totp_encryption_key"); err != nil {
		return fmt.Errorf("retire legacy TOTP encryption key: %w", err)
	}
	return nil
}

func migrateLegacyMFAColumn(ctx context.Context, tx *sql.Tx, db *database.DB, table, column, aad string, legacyKey []byte, encryptionKey string, encrypt bool) error {
	selectQuery := fmt.Sprintf("SELECT id,%s FROM %s WHERE %s LIKE ? ORDER BY id", column, table, column)
	rows, err := tx.QueryContext(ctx, db.Bind(selectQuery), "v1:%")
	if err != nil {
		return fmt.Errorf("read legacy %s ciphertexts: %w", table, err)
	}
	type record struct {
		id         any
		ciphertext string
	}
	var records []record
	for rows.Next() {
		var item record
		if err := rows.Scan(&item.id, &item.ciphertext); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan legacy %s ciphertext: %w", table, err)
		}
		records = append(records, item)
	}
	rowsErr := rows.Err()
	closeErr := rows.Close()
	if err := errors.Join(rowsErr, closeErr); err != nil {
		return fmt.Errorf("finish reading legacy %s ciphertexts: %w", table, err)
	}
	updateQuery := fmt.Sprintf("UPDATE %s SET %s=? WHERE id=? AND %s=?", table, column, column)
	for _, item := range records {
		plaintext, err := decryptLegacyMFASecret(legacyKey, item.ciphertext, aad)
		if err != nil {
			return fmt.Errorf("decrypt legacy %s record %d: %w", table, item.id, err)
		}
		migrated := string(plaintext)
		if encrypt {
			migrated, err = config.EncryptSecret(encryptionKey, migrated)
			if err != nil {
				clear(plaintext)
				return fmt.Errorf("encrypt %s record %d with the server key: %w", table, item.id, err)
			}
		} else if !json.Valid(plaintext) {
			clear(plaintext)
			return fmt.Errorf("legacy %s record %d is not serialized JSON", table, item.id)
		}
		clear(plaintext)
		result, err := tx.ExecContext(ctx, db.Bind(updateQuery), migrated, item.id, item.ciphertext)
		if err != nil {
			return fmt.Errorf("migrate %s record %d: %w", table, item.id, err)
		}
		updated, err := result.RowsAffected()
		if err != nil || updated != 1 {
			return fmt.Errorf("migrate %s record %d: expected one updated row, got %d (%v)", table, item.id, updated, err)
		}
	}
	return nil
}

func decryptLegacyMFASecret(key []byte, encoded, aad string) ([]byte, error) {
	if !strings.HasPrefix(encoded, "v1:") {
		return nil, errors.New("unsupported legacy MFA ciphertext")
	}
	sealed, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(encoded, "v1:"))
	if err != nil {
		return nil, errors.New("legacy MFA ciphertext encoding is invalid")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("legacy MFA encryption key is invalid")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || len(sealed) < aead.NonceSize() {
		return nil, errors.New("legacy MFA ciphertext is truncated")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(aad))
	if err != nil {
		return nil, errors.New("legacy MFA ciphertext could not be decrypted")
	}
	return plaintext, nil
}
