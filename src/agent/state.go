package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/database"
)

type State struct {
	store    *database.Store
	spoolKey []byte
}

func OpenState(dataDir string) (*State, error) {
	if err := ensurePrivateDirectory(filepath.Join(dataDir, "db")); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, "db", "agent.db")
	spoolKey, err := loadOrCreateSpoolKey(filepath.Join(dataDir, "db", "mail-spool.key"))
	if err != nil {
		return nil, err
	}
	for _, candidate := range []string{path, path + "-wal", path + "-shm"} {
		if err := secureAgentDatabaseFile(candidate); err != nil {
			return nil, err
		}
	}
	store, err := database.OpenSQLite(path, 2)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = store.Close()
		return nil, agentErrorf("agent.cli.error.secure_agent_database", "secure agent database", nil, err)
	}
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), `CREATE TABLE IF NOT EXISTS agent_state (state_key TEXT PRIMARY KEY, state_value TEXT NOT NULL, updated_at INTEGER NOT NULL)`)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(context.Background(), `CREATE TABLE IF NOT EXISTS agent_samples (id INTEGER PRIMARY KEY AUTOINCREMENT, recorded_at TEXT NOT NULL, body TEXT NOT NULL)`)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(context.Background(), `CREATE TABLE IF NOT EXISTS agent_mail_spool (id TEXT PRIMARY KEY, agent_id TEXT NOT NULL DEFAULT '', encrypted_payload BLOB NOT NULL, message_size INTEGER NOT NULL, storage_bytes INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER NOT NULL, created_at INTEGER NOT NULL)`)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(context.Background(), `PRAGMA table_info(agent_mail_spool)`)
		if err != nil {
			return err
		}
		hasAgentID := false
		for rows.Next() {
			var sequence, notNull, primaryKey int
			var name, columnType string
			var defaultValue sql.NullString
			if err := rows.Scan(&sequence, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = rows.Close()
				return err
			}
			if name == "agent_id" {
				hasAgentID = true
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if !hasAgentID {
			if _, err := tx.ExecContext(context.Background(), `ALTER TABLE agent_mail_spool ADD COLUMN agent_id TEXT NOT NULL DEFAULT ''`); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(context.Background(), `UPDATE agent_mail_spool SET agent_id=COALESCE((SELECT state_value FROM agent_state WHERE state_key='agent_id'),'') WHERE agent_id=''`)
		return err
	}); err != nil {
		_ = store.Close()
		return nil, err
	}
	for _, candidate := range []string{path, path + "-wal", path + "-shm"} {
		if err := secureAgentDatabaseFile(candidate); err != nil {
			_ = store.Close()
			return nil, err
		}
	}
	return &State{store: store, spoolKey: spoolKey}, nil
}

func secureAgentDatabaseFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("agent database path must be a regular file")
	}
	owned, err := common.FileOwnedByCurrentUser(path)
	if err != nil || !owned {
		return errors.New("agent database file must be owned by the agent user")
	}
	if info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return agentErrorf("agent.cli.error.secure_agent_database_file", "secure agent database file", nil, err)
		}
	}
	return nil
}

func (s *State) Close() error {
	if s == nil || s.store == nil {
		return nil
	}
	return s.store.Close()
}

func (s *State) Get(key string) (string, error) {
	if s == nil || s.store == nil {
		return "", errors.New("agent state is not open")
	}
	var value string
	err := s.store.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRowContext(context.Background(), `SELECT state_value FROM agent_state WHERE state_key=?`, key).Scan(&value)
	})
	return value, err
}

func (s *State) Set(values map[string]string) error {
	if s == nil || s.store == nil {
		return errors.New("agent state is not open")
	}
	return s.store.Write(context.Background(), func(tx *sql.Tx) error {
		for key, value := range values {
			if _, err := tx.ExecContext(context.Background(), `INSERT INTO agent_state(state_key,state_value,updated_at) VALUES(?,?,?) ON CONFLICT(state_key) DO UPDATE SET state_value=excluded.state_value,updated_at=excluded.updated_at`, key, value, time.Now().UTC().Unix()); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *State) PinRegistration(enrollment Enrollment) error {
	key, err := base64.RawURLEncoding.DecodeString(enrollment.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || enrollment.AgentID == "" || enrollment.KeyID == "" {
		return errors.New("registration signing key is invalid")
	}
	digest := sha256.Sum256(key)
	if enrollment.KeyID != hex.EncodeToString(digest[:])[:16] {
		return errors.New("registration signing key id does not match its public key")
	}
	return s.Set(map[string]string{"agent_id": enrollment.AgentID, "signing_kid": enrollment.KeyID, "signing_public_key": enrollment.PublicKey, "signing_public_key." + enrollment.KeyID: enrollment.PublicKey, "signing_revoked." + enrollment.KeyID: "false", "last_sequence": "0"})
}

func (s *State) Pin(keyID, encoded string) (ed25519.PublicKey, int64, error) {
	if s == nil || s.store == nil {
		return nil, 0, errors.New("agent state is not open")
	}
	var keyText, sequence string
	err := s.store.Read(context.Background(), func(q database.ReadQuerier) error {
		for key, dest := range map[string]*string{"signing_public_key." + keyID: &keyText, "last_sequence": &sequence} {
			if err := q.QueryRowContext(context.Background(), `SELECT state_value FROM agent_state WHERE state_key=?`, key).Scan(dest); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	revoked, err := s.Get("signing_revoked." + keyID)
	if err != nil || revoked == "true" {
		return nil, 0, errors.New("instruction used an untrusted signing key")
	}
	if encoded != "" && encoded != keyText {
		return nil, 0, errors.New("signing key changed without a signed rollover")
	}
	key, err := base64.RawURLEncoding.DecodeString(keyText)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, 0, errors.New("pinned signing key is corrupt")
	}
	var last int64
	if _, err := fmt.Sscan(sequence, &last); err != nil {
		return nil, 0, errors.New("agent instruction sequence is corrupt")
	}
	return ed25519.PublicKey(key), last, nil
}

func (s *State) TrustKey(keyID, encoded string) error {
	if keyID == "" {
		return errors.New("signing key id is required")
	}
	key, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("new signing key is invalid")
	}
	return s.Set(map[string]string{"signing_public_key." + keyID: encoded, "signing_revoked." + keyID: "false"})
}

func (s *State) RevokeKey(keyID string) error {
	if keyID == "" {
		return errors.New("signing key id is required")
	}
	if _, err := s.Get("signing_public_key." + keyID); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	return s.Set(map[string]string{"signing_revoked." + keyID: "true"})
}

func (s *State) RecordSequence(sequence int64) error {
	current, err := s.Get("last_sequence")
	if err != nil {
		return err
	}
	var last int64
	if _, err := fmt.Sscan(current, &last); err != nil || sequence <= last {
		return errors.New("instruction sequence is not increasing")
	}
	return s.Set(map[string]string{"last_sequence": fmt.Sprint(sequence)})
}

func (s *State) QueueSample(sample []byte, limit int) error {
	if limit < 1 {
		return errors.New("agent sample buffer limit must be positive")
	}
	var decoded map[string]json.RawMessage
	if len(sample) == 0 || json.Unmarshal(sample, &decoded) != nil {
		return errors.New("agent sample is invalid")
	}
	if _, ok := decoded["custom_metrics"]; !ok {
		return errors.New("agent sample is missing custom metrics")
	}
	return s.store.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(context.Background(), `INSERT INTO agent_samples(recorded_at,body) VALUES(?,?)`, time.Now().UTC().Format(time.RFC3339Nano), string(sample)); err != nil {
			return err
		}
		_, err := tx.ExecContext(context.Background(), `DELETE FROM agent_samples WHERE id NOT IN (SELECT id FROM agent_samples ORDER BY id DESC LIMIT ?)`, limit)
		return err
	})
}

func (s *State) PendingSamples(limit int) ([]json.RawMessage, error) {
	if limit < 1 {
		return nil, errors.New("agent report batch limit must be positive")
	}
	items := make([]json.RawMessage, 0, limit)
	err := s.store.Read(context.Background(), func(q database.ReadQuerier) (resultErr error) {
		rows, err := q.QueryContext(context.Background(), `SELECT body FROM agent_samples ORDER BY id ASC LIMIT ?`, limit)
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, rows.Close()) }()
		for rows.Next() {
			var body string
			if err := rows.Scan(&body); err != nil {
				return err
			}
			if !json.Valid([]byte(body)) {
				return errors.New("stored agent sample is corrupt")
			}
			items = append(items, json.RawMessage(body))
		}
		return rows.Err()
	})
	return items, err
}

func (s *State) DeleteSamples(count int) error {
	if count < 0 {
		return errors.New("agent sample deletion count is invalid")
	}
	return s.store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), `DELETE FROM agent_samples WHERE id IN (SELECT id FROM agent_samples ORDER BY id ASC LIMIT ?)`, count)
		return err
	})
}

func (s *State) SaveBackupConfig(cfg BackupMXConfig) error {
	cfg.SMTPUsername, cfg.SMTPPassword = "", ""
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.Set(map[string]string{"backup_mx_config": string(encoded)})
}

func (s *State) BackupConfig() (BackupMXConfig, error) {
	var cfg BackupMXConfig
	encoded, err := s.Get("backup_mx_config")
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal([]byte(encoded), &cfg); err != nil {
		return cfg, errors.New("stored backup MX configuration is invalid")
	}
	return cfg, cfg.ValidateStored()
}
