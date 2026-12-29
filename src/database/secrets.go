package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

var ErrClusterSecretConflict = errors.New("cluster secret changed since it was read")

// ensureClusterSecretsSchema creates the encrypted cluster-wide secrets table.
func (db *DB) ensureClusterSecretsSchema() error {
	keyColumn := db.secretKeyColumn()
	valueType := "TEXT"
	if db.driver == "sqlserver" {
		valueType = "NVARCHAR(MAX)"
	}
	statement := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS srv_secrets (
		%s VARCHAR(255) PRIMARY KEY,
		value_enc %s NOT NULL,
		version BIGINT NOT NULL,
		updated_at VARCHAR(64) NOT NULL,
		updated_by VARCHAR(255) NOT NULL
	)`, keyColumn, valueType)
	if db.driver == "sqlserver" {
		statement = strings.Replace(statement, "CREATE TABLE IF NOT EXISTS", "IF OBJECT_ID(N'srv_secrets', N'U') IS NULL CREATE TABLE", 1)
	}
	return db.execSchema(db.serverStore, statement)
}

func (db *DB) secretKeyColumn() string {
	switch db.driver {
	case "mysql", "libsql", "turso", "sqlite":
		return "`key`"
	case "sqlserver":
		return "[key]"
	case "pgx":
		return `"key"`
	default:
		return "key"
	}
}

// ClusterSecret is a decrypted cluster secret and its database version.
type ClusterSecret struct {
	Value   string
	Version int64
}

func isEncryptionKeyClusterSecret(name string) bool {
	switch name {
	case "security.encryption_key", "security.encryption_key_version", "server.security.encryption_key", "server.security.encryption_key_version":
		return true
	default:
		return false
	}
}

// PutClusterSecret encrypts and stores a cluster secret, incrementing its version.
func (db *DB) PutClusterSecret(ctx context.Context, name, value, encryptionKey, nodeID string) (int64, error) {
	return db.putClusterSecret(ctx, name, value, encryptionKey, nodeID, nil)
}

// PutClusterSecretAtVersion updates a secret only if its row still has the
// version observed by the caller. expectedVersion zero means the row is absent.
func (db *DB) PutClusterSecretAtVersion(ctx context.Context, name, value, encryptionKey, nodeID string, expectedVersion int64) (int64, error) {
	return db.putClusterSecret(ctx, name, value, encryptionKey, nodeID, &expectedVersion)
}

func (db *DB) putClusterSecret(ctx context.Context, name, value, encryptionKey, nodeID string, expectedVersion *int64) (int64, error) {
	if strings.TrimSpace(name) == "" || isEncryptionKeyClusterSecret(name) {
		return 0, fmt.Errorf("invalid cluster secret key")
	}
	if strings.TrimSpace(nodeID) == "" {
		return 0, fmt.Errorf("cluster secret node id is required")
	}
	encrypted, err := config.EncryptSecret(encryptionKey, value)
	if err != nil {
		return 0, fmt.Errorf("encrypt cluster secret %q: %w", name, err)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	keyColumn := db.secretKeyColumn()
	var version int64
	err = db.withSerializableRetry(ctx, db.serverStore, 3, func(tx *sql.Tx) error {
		if expectedVersion != nil {
			var currentVersion int64
			readErr := tx.QueryRowContext(ctx, db.bind("SELECT version FROM srv_secrets WHERE "+keyColumn+" = ?"), name).Scan(&currentVersion)
			if errors.Is(readErr, sql.ErrNoRows) {
				currentVersion = 0
			} else if readErr != nil {
				return readErr
			}
			if currentVersion != *expectedVersion {
				return ErrClusterSecretConflict
			}
		}
		if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM srv_secrets").Scan(&version); err != nil {
			return err
		}
		version++
		var exists int
		err := tx.QueryRowContext(ctx, db.bind("SELECT COUNT(*) FROM srv_secrets WHERE "+keyColumn+" = ?"), name).Scan(&exists)
		if err != nil {
			return err
		}
		if exists == 0 {
			_, err = tx.ExecContext(ctx, db.bind("INSERT INTO srv_secrets ("+keyColumn+", value_enc, version, updated_at, updated_by) VALUES (?, ?, ?, ?, ?)"), name, encrypted, version, time.Now().UTC().Format(time.RFC3339Nano), nodeID)
			return err
		}
		_, err = tx.ExecContext(ctx, db.bind("UPDATE srv_secrets SET value_enc = ?, version = ?, updated_at = ?, updated_by = ? WHERE "+keyColumn+" = ?"), encrypted, version, time.Now().UTC().Format(time.RFC3339Nano), nodeID, name)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store cluster secret %q: %w", name, err)
	}
	return version, nil
}

// LoadClusterSecrets returns every cluster secret decrypted with the shared key.
func (db *DB) LoadClusterSecrets(ctx context.Context, encryptionKey, nodeID string) (map[string]ClusterSecret, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	keyColumn := db.secretKeyColumn()
	type encryptedClusterSecret struct {
		name       string
		ciphertext string
		version    int64
	}
	rowsData := make([]encryptedClusterSecret, 0)
	err := db.ReadServer(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, "SELECT "+keyColumn+", value_enc, version FROM srv_secrets ORDER BY "+keyColumn)
		if err != nil {
			return err
		}
		defer common.CloseOnReturn(rows, "close cluster secret rows")
		for rows.Next() {
			var name, encrypted string
			var version int64
			if err := rows.Scan(&name, &encrypted, &version); err != nil {
				return err
			}
			if isEncryptionKeyClusterSecret(name) {
				continue
			}
			rowsData = append(rowsData, encryptedClusterSecret{name: name, ciphertext: encrypted, version: version})
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("load cluster secrets: %w", err)
	}
	if err := db.removeEncryptionKeyClusterSecrets(ctx); err != nil {
		return nil, fmt.Errorf("remove server encryption material from cluster secret store: %w", err)
	}
	secrets := make(map[string]ClusterSecret, len(rowsData))
	var previousKey string
	previousKeyLoaded := false
	previousKeyAvailable := false
	for _, entry := range rowsData {
		value, err := config.DecryptSecret(encryptionKey, entry.ciphertext)
		if err == nil {
			secrets[entry.name] = ClusterSecret{Value: value, Version: entry.version}
			continue
		}
		if !previousKeyLoaded {
			previousKey, previousKeyAvailable, err = db.LoadPreviousEncryptionKey(ctx, encryptionKey, time.Now().UTC())
			previousKeyLoaded = true
		}
		if err != nil || !previousKeyAvailable {
			logger.Error(fmt.Sprintf("security.decrypt_failed table=srv_secrets row_id=%q", entry.name))
			return nil, fmt.Errorf("cluster secret %q cannot be decrypted with an active key", entry.name)
		}
		value, err = config.DecryptSecret(previousKey, entry.ciphertext)
		if err != nil {
			logger.Error(fmt.Sprintf("security.decrypt_failed table=srv_secrets row_id=%q", entry.name))
			return nil, fmt.Errorf("cluster secret %q cannot be decrypted with an active key", entry.name)
		}
		if strings.TrimSpace(nodeID) == "" {
			return nil, errors.New("cluster secret migration requires a node ID")
		}
		version, err := db.PutClusterSecretAtVersion(ctx, entry.name, value, encryptionKey, nodeID, entry.version)
		if err != nil {
			return nil, fmt.Errorf("persist migrated cluster secret %q: %w", entry.name, err)
		}
		secrets[entry.name] = ClusterSecret{Value: value, Version: version}
	}
	return secrets, nil
}

func (db *DB) removeEncryptionKeyClusterSecrets(ctx context.Context) error {
	keyColumn := db.secretKeyColumn()
	statement := db.bind("DELETE FROM srv_secrets WHERE " + keyColumn + " IN (?, ?, ?, ?)")
	return db.withSerializableRetry(ctx, db.serverStore, 3, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, statement,
			"security.encryption_key", "security.encryption_key_version",
			"server.security.encryption_key", "server.security.encryption_key_version",
		)
		return err
	})
}

// ClusterSecretsVersion returns the greatest row version for change detection.
func (db *DB) ClusterSecretsVersion(ctx context.Context) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var version int64
	err := db.ReadServer(ctx, func(query ReadQuerier) error {
		return query.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM srv_secrets").Scan(&version)
	})
	if err != nil {
		return 0, fmt.Errorf("read cluster secrets version: %w", err)
	}
	return version, nil
}

// SeedClusterSecrets initializes an empty cluster secret table once. An
// existing table is authoritative and is never overwritten by a joining node.
func (db *DB) SeedClusterSecrets(ctx context.Context, values map[string]string, encryptionKey, nodeID string) (bool, error) {
	if !db.ClusterConfigEnabled() || db.serverStore == nil {
		return false, ErrClusterConfigUnavailable
	}
	if ctx == nil {
		return false, fmt.Errorf("cluster secrets context is required")
	}
	if strings.TrimSpace(nodeID) == "" {
		return false, fmt.Errorf("cluster secrets node id is required")
	}
	keys := make([]string, 0, len(values))
	for name := range values {
		if strings.TrimSpace(name) == "" || isEncryptionKeyClusterSecret(name) {
			return false, fmt.Errorf("invalid cluster secret key")
		}
		keys = append(keys, name)
	}
	sort.Strings(keys)
	writeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var seeded bool
	err := db.withSerializableRetry(writeCtx, db.serverStore, 3, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(writeCtx, "UPDATE srv_config_meta SET version = version WHERE id = 1"); err != nil {
			return err
		}
		var count int64
		if err := tx.QueryRowContext(writeCtx, "SELECT COUNT(*) FROM srv_secrets").Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return nil
		}
		keyColumn := db.secretKeyColumn()
		for index, name := range keys {
			encrypted, err := config.EncryptSecret(encryptionKey, values[name])
			if err != nil {
				return fmt.Errorf("encrypt cluster secret %q: %w", name, err)
			}
			statement := db.bind("INSERT INTO srv_secrets (" + keyColumn + ", value_enc, version, updated_at, updated_by) VALUES (?, ?, ?, ?, ?)")
			if _, err := tx.ExecContext(writeCtx, statement, name, encrypted, index+1, time.Now().UTC().Format(time.RFC3339Nano), nodeID); err != nil {
				return err
			}
		}
		seeded = len(keys) > 0
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("seed cluster secrets: %w", err)
	}
	return seeded, nil
}

// EnsureAppSecret returns a persisted 32-byte application secret, creating it atomically when absent.
func (db *DB) EnsureAppSecret(name string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var value string
	readErr := db.ReadServerRow(ctx, `SELECT value FROM app_secrets WHERE name=?`, []any{name}, &value)
	if readErr == nil {
		secret, err := base64.StdEncoding.DecodeString(value)
		if err != nil || len(secret) != 32 {
			return nil, fmt.Errorf("invalid persisted application secret %q", name)
		}
		return secret, nil
	}
	if !errors.Is(readErr, sql.ErrNoRows) {
		return nil, fmt.Errorf("read application secret %q: %w", name, readErr)
	}
	if db.mirror != nil {
		degraded, _, _, _ := db.mirror.status()
		if degraded {
			return nil, fmt.Errorf("application secret %q is missing from the degraded mirror", name)
		}
	}
	generated := make([]byte, 32)
	if _, err := rand.Read(generated); err != nil {
		return nil, fmt.Errorf("generate application secret %q: %w", name, err)
	}
	value = base64.StdEncoding.EncodeToString(generated)
	writeErr := db.WriteServer(ctx, func(tx *sql.Tx) error {
		query := "INSERT INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(name) DO NOTHING"
		switch db.driver {
		case "mysql":
			query = "INSERT IGNORE INTO app_secrets (name, value, updated_at) VALUES (?, ?, ?)"
		case "sqlserver":
			query = "MERGE INTO app_secrets WITH (HOLDLOCK) AS target USING (VALUES (?, ?, ?)) AS source(name, value, updated_at) ON target.name=source.name WHEN NOT MATCHED THEN INSERT (name, value, updated_at) VALUES (source.name, source.value, source.updated_at);"
		}
		if _, err := tx.ExecContext(ctx, db.bind(query), name, value, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("persist application secret: %w", err)
		}
		return nil
	})
	if writeErr != nil {
		return nil, fmt.Errorf("initialize application secret %q: %w", name, writeErr)
	}
	if err := db.ReadServerRow(ctx, `SELECT value FROM app_secrets WHERE name=?`, []any{name}, &value); err != nil {
		return nil, fmt.Errorf("read initialized application secret %q: %w", name, err)
	}
	secret, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(secret) != 32 {
		return nil, fmt.Errorf("invalid persisted application secret %q", name)
	}
	return secret, nil
}
