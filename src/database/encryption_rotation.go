package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

const encryptionRotationSecretName = "security.encryption_key_rotation"

// SetEncryptionKey validates and atomically publishes a key to DB and mirror
// readers. It is called only after the staged secrets file has been promoted.
func (db *DB) SetEncryptionKey(key string) error {
	if db == nil {
		return errors.New("database is unavailable")
	}
	if _, err := config.EncryptSecret(key, "key validation"); err != nil {
		return errors.New("database encryption key is invalid")
	}
	db.encryptionKeyMu.Lock()
	if db.mirror != nil {
		db.mirror.encryptionKeyMu.Lock()
	}
	db.encryptionKey = key
	if db.mirror != nil {
		db.mirror.encryptionKey = key
		db.mirror.encryptionKeyMu.Unlock()
	}
	db.encryptionKeyMu.Unlock()
	return nil
}

// CommitEncryptionKeyRotation stores both wrapped previous-key rows and, in
// cluster mode, the new key payload peers need to install in one transaction.
func (db *DB) CommitEncryptionKeyRotation(ctx context.Context, wrappedPreviousKey string, previousUntil time.Time, encryptedClusterPayload string, version int64, nodeID string, rotatedAt time.Time) error {
	if db == nil || !db.HasServerStore() {
		return errors.New("server database is unavailable")
	}
	if !strings.HasPrefix(wrappedPreviousKey, "enc:v1:") || previousUntil.IsZero() || version < 1 || strings.TrimSpace(nodeID) == "" || rotatedAt.IsZero() {
		return errors.New("invalid encryption key rotation state")
	}
	if db.includeClusterTables && !strings.HasPrefix(encryptedClusterPayload, "enc:v1:") {
		return errors.New("cluster encryption key rotation payload is invalid")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return db.WriteServer(ctx, func(tx *sql.Tx) error {
		for name, value := range map[string]string{
			"encryption_key_previous":       wrappedPreviousKey,
			"encryption_key_previous_until": previousUntil.UTC().Format(time.RFC3339Nano),
		} {
			var count int
			if err := tx.QueryRowContext(ctx, db.bind(`SELECT COUNT(*) FROM app_secrets WHERE name=?`), name).Scan(&count); err != nil {
				return fmt.Errorf("read previous encryption key state: %w", err)
			}
			if count == 0 {
				if _, err := tx.ExecContext(ctx, db.bind(`INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`), name, value, rotatedAt.UTC().Format(time.RFC3339Nano)); err != nil {
					return fmt.Errorf("write previous encryption key state: %w", err)
				}
			} else if _, err := tx.ExecContext(ctx, db.bind(`UPDATE app_secrets SET value=?,updated_at=? WHERE name=?`), value, rotatedAt.UTC().Format(time.RFC3339Nano), name); err != nil {
				return fmt.Errorf("update previous encryption key state: %w", err)
			}
		}
		if !db.includeClusterTables {
			return nil
		}
		keyColumn := db.secretKeyColumn()
		var count int
		if err := tx.QueryRowContext(ctx, db.bind(`SELECT COUNT(*) FROM srv_secrets WHERE `+keyColumn+`=?`), encryptionRotationSecretName).Scan(&count); err != nil {
			return fmt.Errorf("read cluster encryption key rotation state: %w", err)
		}
		stamp := rotatedAt.UTC().Format(time.RFC3339Nano)
		if count == 0 {
			_, err := tx.ExecContext(ctx, db.bind(`INSERT INTO srv_secrets (`+keyColumn+`,value_enc,version,updated_at,updated_by) VALUES(?,?,?,?,?)`), encryptionRotationSecretName, encryptedClusterPayload, version, stamp, nodeID)
			return err
		}
		_, err := tx.ExecContext(ctx, db.bind(`UPDATE srv_secrets SET value_enc=?,version=?,updated_at=?,updated_by=? WHERE `+keyColumn+`=?`), encryptedClusterPayload, version, stamp, nodeID, encryptionRotationSecretName)
		return err
	})
}

// PutEncryptionKeyRotation stores an already encrypted cluster rotation row.
func (db *DB) PutEncryptionKeyRotation(ctx context.Context, encryptedUnderOld string, version int64, nodeID string) error {
	if db == nil || !db.HasServerStore() || !db.includeClusterTables {
		return errors.New("cluster server database is unavailable")
	}
	if !strings.HasPrefix(encryptedUnderOld, "enc:v1:") || version < 1 || strings.TrimSpace(nodeID) == "" {
		return errors.New("invalid cluster encryption key rotation state")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	keyColumn := db.secretKeyColumn()
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	return db.WriteServer(ctx, func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, db.bind(`SELECT COUNT(*) FROM srv_secrets WHERE `+keyColumn+`=?`), encryptionRotationSecretName).Scan(&count); err != nil {
			return err
		}
		if count == 0 {
			_, err := tx.ExecContext(ctx, db.bind(`INSERT INTO srv_secrets (`+keyColumn+`,value_enc,version,updated_at,updated_by) VALUES(?,?,?,?,?)`), encryptionRotationSecretName, encryptedUnderOld, version, stamp, nodeID)
			return err
		}
		_, err := tx.ExecContext(ctx, db.bind(`UPDATE srv_secrets SET value_enc=?,version=?,updated_at=?,updated_by=? WHERE `+keyColumn+`=?`), encryptedUnderOld, version, stamp, nodeID, encryptionRotationSecretName)
		return err
	})
}

// ReadEncryptionKeyRotation returns the opaque cluster payload and its target version.
func (db *DB) ReadEncryptionKeyRotation(ctx context.Context) (string, int64, error) {
	var ciphertext string
	var version int64
	if db == nil || !db.HasServerStore() || !db.includeClusterTables {
		return "", 0, errors.New("cluster server database is unavailable")
	}
	keyColumn := db.secretKeyColumn()
	err := db.ReadServerRow(ctx, `SELECT value_enc,version FROM srv_secrets WHERE `+keyColumn+`=?`, []any{encryptionRotationSecretName}, &ciphertext, &version)
	if err != nil {
		return "", 0, err
	}
	if !strings.HasPrefix(ciphertext, "enc:v1:") || version < 1 {
		return "", 0, errors.New("cluster encryption key rotation state is invalid")
	}
	return ciphertext, version, nil
}

// DeleteEncryptionKeyRotation removes the row only if its version still matches.
func (db *DB) DeleteEncryptionKeyRotation(ctx context.Context, expectedVersion int64) error {
	if db == nil || !db.HasServerStore() || !db.includeClusterTables || expectedVersion < 1 {
		return errors.New("cluster server database is unavailable")
	}
	result, err := db.WriteServerExec(ctx, `DELETE FROM srv_secrets WHERE `+db.secretKeyColumn()+`=? AND version=?`, encryptionRotationSecretName, expectedVersion)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err == nil && changed == 0 {
		return ErrClusterSecretConflict
	}
	return nil
}

type encryptedRotationRow struct {
	keys     []string
	value    string
	oldValue string
	version  int64
	eligible bool
}

type encryptedRotationTable struct {
	table, keyColumn, valueColumn string
	store                         string
	versionColumn                 string
}

// ReencryptEncryptionKeyData migrates all database ciphertext that uses the
// canonical key. Each page is independently committed with conditional writes.
func (db *DB) ReencryptEncryptionKeyData(ctx context.Context, currentKey, previousKey string, newVersion int64) error {
	if db == nil || !db.Ready() || newVersion < 1 {
		return errors.New("database encryption rotation is unavailable")
	}
	for _, key := range []string{currentKey, previousKey} {
		if _, err := config.EncryptSecret(key, "key validation"); err != nil {
			return errors.New("database encryption rotation key material is invalid")
		}
	}
	tables := []encryptedRotationTable{
		{table: "security_reports", keyColumn: "tracking_id", valueColumn: "body_enc", store: "server"},
		{table: "security_reports", keyColumn: "tracking_id", valueColumn: "contact_enc", store: "server"},
		{table: "totp_secrets", keyColumn: "id", valueColumn: "secret", store: "users"},
		{table: "custom_domains", keyColumn: "id", valueColumn: "ssl_credentials", store: "users"},
		{table: "custom_domains", keyColumn: "id", valueColumn: "ssl_cert_pem", store: "users"},
		{table: "custom_domains", keyColumn: "id", valueColumn: "ssl_key_pem", store: "users"},
		{table: "agent_instructions", keyColumn: "agent_id,seq", valueColumn: "envelope", store: "users"},
		{table: "mail_transports", keyColumn: "id", valueColumn: "password", store: "users"},
		{table: "mail_dkim_keys", keyColumn: "id", valueColumn: "private_key", store: "users"},
		{table: "mail_native_queue", keyColumn: "id", valueColumn: "encrypted_message", store: "users", versionColumn: "encryption_key_version"},
		{table: "mail_agent_dsn_jobs", keyColumn: "agent_id,queue_id", valueColumn: "encrypted_message", store: "users", versionColumn: "encryption_key_version"},
		{table: "mail_agent_dsn_jobs", keyColumn: "agent_id,queue_id", valueColumn: "encrypted_failures", store: "users", versionColumn: "encryption_key_version"},
		{table: "mail_event_webhooks", keyColumn: "id", valueColumn: "signing_secret", store: "users"},
		{table: "privacy_cleanup_outbox", keyColumn: "id", valueColumn: "reference_enc", store: "users"},
	}
	for _, table := range tables {
		if err := db.reencryptRotationColumn(ctx, table, currentKey, previousKey, newVersion); err != nil {
			return err
		}
	}
	if err := db.reencryptAgentConfigJSON(ctx, currentKey, previousKey); err != nil {
		return err
	}
	return nil
}

func (db *DB) reencryptRotationColumn(ctx context.Context, table encryptedRotationTable, currentKey, previousKey string, newVersion int64) error {
	read := db.ReadUsersRows
	write := db.WriteUsers
	if table.store == "server" {
		read = db.ReadServerRows
		write = db.WriteServer
	}
	keyColumns := strings.Split(table.keyColumn, ",")
	var after []string
	for {
		batchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		where := `1=1`
		args := make([]any, 0, len(keyColumns)+1)
		if len(after) == 1 {
			where += ` AND ` + keyColumns[0] + `>?`
			args = append(args, after[0])
		} else if len(after) == 2 {
			where += ` AND (` + keyColumns[0] + `>? OR (` + keyColumns[0] + `=? AND ` + keyColumns[1] + `>?))`
			args = append(args, after[0], after[0], after[1])
		}
		query := `SELECT ` + table.keyColumn + `,` + table.valueColumn
		if table.versionColumn != "" {
			query += `,` + table.versionColumn
		}
		query += ` FROM ` + table.table + ` WHERE ` + where + ` ORDER BY ` + table.keyColumn + db.rotationBatchLimit()
		var batch []encryptedRotationRow
		var pageCount int
		var pageLast []string
		err := read(batchCtx, query, args, func(rows *sql.Rows) error {
			for rows.Next() {
				pageCount++
				row := encryptedRotationRow{}
				row.keys = make([]string, len(keyColumns))
				dest := make([]any, 0, len(keyColumns)+2)
				for index := range keyColumns {
					dest = append(dest, &row.keys[index])
				}
				var encrypted sql.NullString
				dest = append(dest, &encrypted)
				if table.versionColumn != "" {
					dest = append(dest, &row.version)
				}
				if err := rows.Scan(dest...); err != nil {
					return err
				}
				pageLast = append(pageLast[:0], row.keys...)
				if !encrypted.Valid || encrypted.String == "" {
					continue
				}
				row.value = encrypted.String
				row.oldValue = row.value
				batch = append(batch, row)
			}
			return rows.Err()
		})
		if err != nil {
			cancel()
			return fmt.Errorf("read encrypted rotation rows from %s.%s: %w", table.store, table.table, err)
		}
		if pageCount == 0 {
			cancel()
			return nil
		}
		for index := range batch {
			row := &batch[index]
			if !strings.HasPrefix(row.value, "enc:v1:") {
				continue
			}
			row.eligible = true
			plaintext, needsMigration, err := decryptRotationValue(currentKey, previousKey, row.value)
			if err != nil {
				cancel()
				return fmt.Errorf("cannot decrypt %s.%s during key rotation", table.table, table.valueColumn)
			}
			if !needsMigration {
				continue
			}
			replacement, err := config.EncryptSecret(currentKey, plaintext)
			if err != nil {
				cancel()
				return err
			}
			row.value = replacement
		}
		err = write(batchCtx, func(tx *sql.Tx) error {
			for _, row := range batch {
				if !row.eligible {
					continue
				}
				whereParts := make([]string, 0, len(keyColumns)+1)
				args := []any{row.value}
				for index, column := range keyColumns {
					whereParts = append(whereParts, column+`=?`)
					args = append(args, row.keys[index])
				}
				whereParts = append(whereParts, table.valueColumn+`=?`)
				args = append(args, row.oldValue)
				where := strings.Join(whereParts, ` AND `)
				set := table.valueColumn + `=?`
				if table.versionColumn != "" {
					set += `,` + table.versionColumn + `=?`
					args = append([]any{row.value, newVersion}, args[1:]...)
				}
				result, err := tx.ExecContext(batchCtx, db.bind(`UPDATE `+table.table+` SET `+set+` WHERE `+where), args...)
				if err != nil {
					return err
				}
				if affected, err := result.RowsAffected(); err == nil && affected == 0 {
					return errors.New("encrypted row changed during key rotation")
				}
			}
			return nil
		})
		cancel()
		if err != nil {
			return fmt.Errorf("update encrypted rotation rows in %s.%s: %w", table.store, table.table, err)
		}
		after = pageLast
		if pageCount < 100 {
			return nil
		}
	}
}

func decryptRotationValue(currentKey, previousKey, value string) (string, bool, error) {
	if !strings.HasPrefix(value, "enc:v1:") {
		return "", false, errors.New("encrypted rotation value has an unsupported format")
	}
	if plaintext, err := config.DecryptSecret(currentKey, value); err == nil {
		return plaintext, false, nil
	}
	plaintext, err := config.DecryptSecret(previousKey, value)
	return plaintext, err == nil, err
}

func (db *DB) reencryptAgentConfigJSON(ctx context.Context, currentKey, previousKey string) error {
	return db.reencryptUsersJSONColumn(ctx, "agents", "id", "config_json", currentKey, previousKey)
}

func (db *DB) reencryptUsersJSONColumn(ctx context.Context, table, keyColumn, valueColumn, currentKey, previousKey string) error {
	var after string
	for {
		batchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		query := `SELECT ` + keyColumn + `,` + valueColumn + ` FROM ` + table + ` WHERE 1=1`
		args := []any{}
		if after != "" {
			query += ` AND ` + keyColumn + `>?`
			args = append(args, after)
		}
		query += ` ORDER BY ` + keyColumn + db.rotationBatchLimit()
		var entries []encryptedRotationRow
		err := db.ReadUsersRows(batchCtx, query, args, func(rows *sql.Rows) error {
			for rows.Next() {
				var row encryptedRotationRow
				row.keys = make([]string, 1)
				if err := rows.Scan(&row.keys[0], &row.oldValue); err != nil {
					return err
				}
				entries = append(entries, row)
			}
			return rows.Err()
		})
		if err != nil {
			cancel()
			return err
		}
		if len(entries) == 0 {
			cancel()
			return nil
		}
		for index := range entries {
			if !strings.Contains(entries[index].oldValue, "enc:v1:") {
				continue
			}
			var value any
			if err := json.Unmarshal([]byte(entries[index].oldValue), &value); err != nil {
				cancel()
				return fmt.Errorf("decode agent configuration during key rotation: %w", err)
			}
			updated, changed, err := reencryptJSONStrings(value, currentKey, previousKey)
			if err != nil {
				cancel()
				return errors.New("agent configuration contains unreadable encrypted data")
			}
			if changed {
				encoded, err := json.Marshal(updated)
				if err != nil {
					cancel()
					return err
				}
				entries[index].value = string(encoded)
			}
		}
		err = db.WriteUsers(batchCtx, func(tx *sql.Tx) error {
			for _, row := range entries {
				if row.value == "" {
					continue
				}
				result, err := tx.ExecContext(batchCtx, db.bind(`UPDATE `+table+` SET `+valueColumn+`=? WHERE `+keyColumn+`=? AND `+valueColumn+`=?`), row.value, row.keys[0], row.oldValue)
				if err != nil {
					return err
				}
				if affected, err := result.RowsAffected(); err == nil && affected == 0 {
					return errors.New("agent configuration changed during key rotation")
				}
			}
			return nil
		})
		cancel()
		if err != nil {
			return err
		}
		after = entries[len(entries)-1].keys[0]
		if len(entries) < 100 {
			return nil
		}
	}
}

func (db *DB) rotationBatchLimit() string {
	if db != nil && db.driver == "sqlserver" {
		return ` OFFSET 0 ROWS FETCH NEXT 100 ROWS ONLY`
	}
	return ` LIMIT 100`
}

func reencryptJSONStrings(value any, currentKey, previousKey string) (any, bool, error) {
	changed := false
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			updated, childChanged, err := reencryptJSONStrings(child, currentKey, previousKey)
			if err != nil {
				return nil, false, err
			}
			typed[key] = updated
			changed = changed || childChanged
		}
	case []any:
		for index, child := range typed {
			updated, childChanged, err := reencryptJSONStrings(child, currentKey, previousKey)
			if err != nil {
				return nil, false, err
			}
			typed[index] = updated
			changed = changed || childChanged
		}
	case string:
		if strings.HasPrefix(typed, "enc:v1:") {
			plaintext, migrate, err := decryptRotationValue(currentKey, previousKey, typed)
			if err != nil {
				return nil, false, err
			}
			if migrate {
				encrypted, err := config.EncryptSecret(currentKey, plaintext)
				return encrypted, true, err
			}
		}
	}
	return value, changed, nil
}

// LoadPreviousEncryptionKey returns the wrapped key only while its recorded
// grace period is active. The plaintext key is returned to the caller in
// memory and is never persisted by this method.
func (db *DB) LoadPreviousEncryptionKey(ctx context.Context, currentKey string, now time.Time) (string, bool, error) {
	if db == nil || !db.HasServerStore() {
		return "", false, errors.New("server database is unavailable")
	}
	var wrapped, untilValue string
	wrapped, wrappedErr := db.ReadAppSecret(ctx, "encryption_key_previous")
	untilValue, untilErr := db.ReadAppSecret(ctx, "encryption_key_previous_until")
	if errors.Is(wrappedErr, sql.ErrNoRows) && errors.Is(untilErr, sql.ErrNoRows) {
		return "", false, nil
	}
	if wrappedErr != nil || untilErr != nil {
		if errors.Is(wrappedErr, sql.ErrNoRows) || errors.Is(untilErr, sql.ErrNoRows) {
			return "", false, errors.New("previous encryption key state is incomplete")
		}
		return "", false, errors.New("previous encryption key state cannot be read")
	}
	until, err := time.Parse(time.RFC3339Nano, untilValue)
	if err != nil {
		return "", false, errors.New("previous encryption key expiry is invalid")
	}
	if !now.Before(until) {
		return "", false, nil
	}
	previousKey, err := config.DecryptSecret(currentKey, wrapped)
	if err != nil {
		return "", false, errors.New("previous encryption key cannot be unwrapped with the current key")
	}
	if _, err := config.EncryptSecret(previousKey, "key validation"); err != nil {
		return "", false, errors.New("previous encryption key has invalid key material")
	}
	return previousKey, true, nil
}
