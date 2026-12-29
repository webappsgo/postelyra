package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

const encryptionKeyGracePeriod = 30 * 24 * time.Hour

type encryptionKeyClusterPayload struct {
	Key       string `json:"key"`
	Version   int    `json:"version"`
	RotatedAt string `json:"rotated_at"`
}

func (s *Server) rotateEncryptionKey(ctx context.Context, actor, reason, sourceIP string) error {
	s.encryptionRotationMu.Lock()
	defer s.encryptionRotationMu.Unlock()
	if s.db == nil || !s.db.HasServerStore() {
		return errors.New("primary server database is unavailable")
	}
	if err := s.ensureSecretRotationAvailable(ctx); err != nil {
		return err
	}
	if s.cfg == nil || strings.TrimSpace(s.cfg.Server.Security.EncryptionKey) == "" {
		return errors.New("server encryption key is unavailable")
	}
	if _, available, err := s.db.LoadPreviousEncryptionKey(ctx, s.cfg.Server.Security.EncryptionKey, time.Now().UTC()); err != nil {
		return err
	} else if available {
		return errors.New("a previous encryption key is still inside its grace period")
	}
	if _, err := s.db.ReadAppSecret(ctx, "encryption_key_previous"); err == nil {
		return errors.New("a previous encryption key must be retired before another rotation")
	} else if !errors.Is(err, sql.ErrNoRows) {
		return errors.New("previous encryption key state could not be checked")
	}
	configPath := config.GetConfigPath()
	if strings.TrimSpace(configPath) == "" {
		return errors.New("active secrets configuration file is unavailable")
	}
	oldKey := s.cfg.Server.Security.EncryptionKey
	var keyBytes [32]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		return fmt.Errorf("generate encryption key: %w", err)
	}
	newKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	for i := range keyBytes {
		keyBytes[i] = 0
	}
	rotatedAt := time.Now().UTC()
	version := s.cfg.Server.Security.EncryptionKeyVersion + 1
	if version < 2 {
		version = 2
	}
	intent := secretRotationAuditIntent{Actor: actor, Reason: reason, SourceIP: sourceIP, StartedAt: rotatedAt.Format(time.RFC3339Nano)}
	intentBytes, err := json.Marshal(intent)
	if err != nil {
		return fmt.Errorf("encode rotation audit intent: %w", err)
	}
	if err := s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		return writeAppSecretTx(ctx, tx, s.profileQuery, "encryption_key_rotation_audit", string(intentBytes), rotatedAt.Format(time.RFC3339Nano))
	}); err != nil {
		return fmt.Errorf("persist rotation audit intent: %w", err)
	}
	stage, err := config.StageEncryptionKeyRotationAt(configPath, oldKey, newKey, rotatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("stage encryption key rotation: %w", err)
	}
	wrappedPrevious, err := config.EncryptSecret(newKey, oldKey)
	if err != nil {
		return errors.New("wrap previous encryption key")
	}
	payload, err := json.Marshal(encryptionKeyClusterPayload{Key: newKey, Version: stage.Version, RotatedAt: stage.RotatedAt})
	if err != nil {
		return fmt.Errorf("encode cluster encryption-key rotation: %w", err)
	}
	clusterCiphertext, err := config.EncryptSecret(oldKey, string(payload))
	if err != nil {
		return errors.New("encrypt cluster encryption-key rotation")
	}
	nodeID := strings.TrimSpace(s.cfg.Server.Cluster.ID)
	if nodeID == "" {
		nodeID = "local"
	}
	if err := s.db.CommitEncryptionKeyRotation(ctx, wrappedPrevious, rotatedAt.Add(encryptionKeyGracePeriod), clusterCiphertext, int64(stage.Version), nodeID, rotatedAt); err != nil {
		return fmt.Errorf("persist previous encryption key: %w", err)
	}
	if err := config.PromoteEncryptionKeyRotationStage(configPath); err != nil {
		return fmt.Errorf("promote encryption-key rotation: %w", err)
	}
	if err := s.finishEncryptionKeyRotation(ctx, oldKey, stage, intent, false); err != nil {
		return err
	}
	return nil
}

func (s *Server) recoverEncryptionKeyRotation(ctx context.Context) error {
	if s == nil || s.db == nil || !s.db.HasServerStore() || s.cfg == nil {
		return nil
	}
	s.encryptionRotationMu.Lock()
	defer s.encryptionRotationMu.Unlock()
	var raw string
	err := s.db.ReadServerRow(ctx, s.profileQuery(`SELECT value FROM app_secrets WHERE name=?`), []any{"encryption_key_rotation_audit"}, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		if config.GetConfigPath() != "" {
			configPath := config.GetConfigPath()
			_, exists, stageErr := config.InspectEncryptionKeyRotationStage(configPath)
			if stageErr != nil {
				if !errors.Is(stageErr, os.ErrNotExist) {
					logger.Warn("uncommitted encryption-key rotation stage could not be inspected")
				}
				return nil
			}
			if exists {
				if err := config.RemoveEncryptionKeyRotationStage(configPath); err != nil {
					logger.Warn("uncommitted encryption-key rotation stage could not be removed")
				}
			}
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("read pending encryption-key rotation intent: %w", err)
	}
	var intent secretRotationAuditIntent
	if err := json.Unmarshal([]byte(raw), &intent); err != nil || intent.Actor == "" || intent.Reason == "" || intent.StartedAt == "" {
		return errors.New("pending encryption-key rotation intent is invalid")
	}
	configPath := config.GetConfigPath()
	if strings.TrimSpace(configPath) == "" {
		return errors.New("pending encryption-key rotation has no active configuration path")
	}
	stage, exists, err := config.InspectEncryptionKeyRotationStage(configPath)
	if err != nil {
		return fmt.Errorf("inspect encryption-key rotation stage: %w", err)
	}
	if !exists {
		previous, available, loadErr := s.db.LoadPreviousEncryptionKey(ctx, s.cfg.Server.Security.EncryptionKey, time.Now().UTC())
		if loadErr != nil {
			return loadErr
		}
		if !available {
			if _, previousErr := s.db.ReadAppSecret(ctx, "encryption_key_previous"); previousErr == nil {
				return errors.New("pending encryption-key rotation exceeded its grace period before migration completed")
			} else if !errors.Is(previousErr, sql.ErrNoRows) {
				return errors.New("pending previous encryption-key state could not be checked")
			}
			if _, err := s.db.WriteServerExec(ctx, `DELETE FROM app_secrets WHERE name=?`, "encryption_key_rotation_audit"); err != nil {
				return err
			}
			return nil
		}
		stage = config.EncryptionKeyRotationStage{Key: s.cfg.Server.Security.EncryptionKey, Version: s.cfg.Server.Security.EncryptionKeyVersion, RotatedAt: s.cfg.Server.Security.EncryptionKeyRotatedAt}
		return s.finishEncryptionKeyRotation(ctx, previous, stage, intent, true)
	}
	oldKey := s.cfg.Server.Security.EncryptionKey
	if _, available, loadErr := s.db.LoadPreviousEncryptionKey(ctx, stage.Key, time.Now().UTC()); loadErr != nil {
		return loadErr
	} else if !available {
		wrapped, wrapErr := config.EncryptSecret(stage.Key, oldKey)
		if wrapErr != nil {
			return errors.New("wrap previous encryption key during recovery")
		}
		payload, marshalErr := json.Marshal(encryptionKeyClusterPayload{Key: stage.Key, Version: stage.Version, RotatedAt: stage.RotatedAt})
		if marshalErr != nil {
			return marshalErr
		}
		clusterCiphertext, encryptErr := config.EncryptSecret(oldKey, string(payload))
		if encryptErr != nil {
			return errors.New("encrypt cluster rotation during recovery")
		}
		rotatedAt, parseErr := time.Parse(time.RFC3339Nano, stage.RotatedAt)
		if parseErr != nil {
			return errors.New("staged encryption-key timestamp is invalid")
		}
		nodeID := s.cfg.Server.Cluster.ID
		if nodeID == "" {
			nodeID = "local"
		}
		if err := s.db.CommitEncryptionKeyRotation(ctx, wrapped, rotatedAt.Add(encryptionKeyGracePeriod), clusterCiphertext, int64(stage.Version), nodeID, rotatedAt); err != nil {
			return err
		}
	}
	if err := config.PromoteEncryptionKeyRotationStage(configPath); err != nil {
		return fmt.Errorf("promote recovered encryption-key rotation: %w", err)
	}
	return s.finishEncryptionKeyRotation(ctx, oldKey, stage, intent, true)
}

func (s *Server) finishEncryptionKeyRotation(ctx context.Context, previousKey string, stage config.EncryptionKeyRotationStage, intent secretRotationAuditIntent, recovered bool) error {
	if err := s.db.SetEncryptionKey(stage.Key); err != nil {
		return err
	}
	s.cfg.Server.Security.EncryptionKey = stage.Key
	s.cfg.Server.Security.EncryptionKeyVersion = stage.Version
	s.cfg.Server.Security.EncryptionKeyRotatedAt = stage.RotatedAt
	s.cfg.Security.EncryptionKey = stage.Key
	s.cfg.Security.EncryptionKeyVersion = stage.Version
	s.cfg.Security.EncryptionKeyRotatedAt = stage.RotatedAt
	if global := config.Get(); global != nil && global != s.cfg {
		global.Server.Security.EncryptionKey = stage.Key
		global.Server.Security.EncryptionKeyVersion = stage.Version
		global.Server.Security.EncryptionKeyRotatedAt = stage.RotatedAt
		global.Security.EncryptionKey = stage.Key
		global.Security.EncryptionKeyVersion = stage.Version
		global.Security.EncryptionKeyRotatedAt = stage.RotatedAt
	}
	if err := s.db.ReencryptEncryptionKeyData(ctx, stage.Key, previousKey, int64(stage.Version)); err != nil {
		return fmt.Errorf("re-encrypt database values: %w", err)
	}
	if err := s.reencryptReadyPrivacyExports(ctx, stage.Key, previousKey); err != nil {
		return fmt.Errorf("re-encrypt privacy exports: %w", err)
	}
	if s.domains != nil {
		if err := s.domains.ConfigureACME(s.cfg.Server.SSL.ACMEEmail(), bool(s.cfg.Server.SSL.ACMEStaging()), stage.Key, s.cfg.Server.Features.CustomDomains.SSLRenewalDays, !bool(s.cfg.Server.SSL.Enabled) && s.cfg.Server.Port != 443); err != nil {
			return fmt.Errorf("refresh custom-domain encryption key: %w", err)
		}
	}
	if s.globalACMESnapshot() != nil {
		manager, err := newGlobalACME(s.db, s.cfg.Server.SSL.ACMEEmail(), s.cfg.Server.FQDN, stage.Key, bool(s.cfg.Server.SSL.ACMEStaging()), s.globalACMEDomainSnapshot)
		if err != nil {
			return fmt.Errorf("refresh server ACME encryption key: %w", err)
		}
		s.setGlobalACME(manager)
	}
	event := map[string]any{"reason": intent.Reason, "source_ip": intent.SourceIP, "started_at": intent.StartedAt, "version": stage.Version, "recovered": recovered}
	if intent.Actor == "anonymous" {
		event["actor_type"] = "admin"
	}
	logger.Audit("security.encryption_key_rotated", intent.Actor, event)
	if _, err := s.db.WriteServerExec(ctx, `DELETE FROM app_secrets WHERE name=?`, "encryption_key_rotation_audit"); err != nil {
		return fmt.Errorf("clear encryption-key rotation audit intent: %w", err)
	}
	return nil
}

func (s *Server) reencryptReadyPrivacyExports(ctx context.Context, currentKey, previousKey string) error {
	return s.db.ReadUsersRows(ctx, `SELECT id FROM privacy_requests WHERE kind='export' AND state='ready' ORDER BY id`, nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			path, err := s.privacyExportPath(id)
			if err != nil {
				return err
			}
			info, err := os.Lstat(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return errors.New("privacy export is not a regular file")
			}
			contents, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			replacement, changed, err := config.ReencryptSecretForCurrentKey(strings.TrimSpace(string(contents)), currentKey, previousKey)
			if err != nil {
				return fmt.Errorf("privacy export %s cannot be migrated", id)
			}
			if !changed {
				continue
			}
			if err := replaceEncryptedExport(path, []byte(replacement)); err != nil {
				return fmt.Errorf("replace privacy export %s: %w", id, err)
			}
		}
		return rows.Err()
	})
}

func replaceEncryptedExport(path string, contents []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".privacy-export-rotation-*.tmp")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(contents); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	return errors.Join(syncErr, closeErr)
}

func (s *Server) syncClusterEncryptionKeyRotation(ctx context.Context) error {
	if !s.clusterConfigMode() || s.db == nil || !s.db.ClusterConfigEnabled() {
		return nil
	}
	s.encryptionRotationMu.Lock()
	defer s.encryptionRotationMu.Unlock()
	ciphertext, version, err := s.db.ReadEncryptionKeyRotation(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if version > int64(s.cfg.Server.Security.EncryptionKeyVersion) {
		plain, err := config.DecryptSecret(s.cfg.Server.Security.EncryptionKey, ciphertext)
		if err != nil {
			previousKey, available, previousErr := s.db.LoadPreviousEncryptionKey(ctx, s.cfg.Server.Security.EncryptionKey, time.Now().UTC())
			if previousErr != nil || !available {
				return errors.New("cluster encryption-key rotation cannot be opened with an active key")
			}
			plain, err = config.DecryptSecret(previousKey, ciphertext)
		}
		if err != nil {
			return errors.New("cluster encryption-key rotation payload is unreadable")
		}
		var payload encryptionKeyClusterPayload
		if err := json.Unmarshal([]byte(plain), &payload); err != nil || payload.Key == "" || payload.Version != int(version) || payload.RotatedAt == "" {
			return errors.New("cluster encryption-key rotation payload is invalid")
		}
		configPath := config.GetConfigPath()
		if configPath == "" {
			return errors.New("cluster encryption-key rotation requires an active configuration file")
		}
		stage, err := config.StageEncryptionKeyRotationAt(configPath, s.cfg.Server.Security.EncryptionKey, payload.Key, payload.RotatedAt)
		if err != nil {
			return err
		}
		if int64(stage.Version) != version {
			return errors.New("cluster encryption-key rotation version does not match local configuration")
		}
		if err := config.PromoteEncryptionKeyRotationStage(configPath); err != nil {
			return err
		}
		if err := s.db.SetEncryptionKey(stage.Key); err != nil {
			return err
		}
		s.cfg.Server.Security.EncryptionKey = stage.Key
		s.cfg.Server.Security.EncryptionKeyVersion = stage.Version
		s.cfg.Server.Security.EncryptionKeyRotatedAt = stage.RotatedAt
		s.cfg.Security.EncryptionKey = stage.Key
		s.cfg.Security.EncryptionKeyVersion = stage.Version
		s.cfg.Security.EncryptionKeyRotatedAt = stage.RotatedAt
		if global := config.Get(); global != nil && global != s.cfg {
			global.Server.Security.EncryptionKey = stage.Key
			global.Server.Security.EncryptionKeyVersion = stage.Version
			global.Server.Security.EncryptionKeyRotatedAt = stage.RotatedAt
			global.Security.EncryptionKey = stage.Key
			global.Security.EncryptionKeyVersion = stage.Version
			global.Security.EncryptionKeyRotatedAt = stage.RotatedAt
		}
		if s.domains != nil {
			if err := s.domains.ConfigureACME(s.cfg.Server.SSL.ACMEEmail(), bool(s.cfg.Server.SSL.ACMEStaging()), stage.Key, s.cfg.Server.Features.CustomDomains.SSLRenewalDays, !bool(s.cfg.Server.SSL.Enabled) && s.cfg.Server.Port != 443); err != nil {
				return err
			}
		}
		if s.globalACMESnapshot() != nil {
			manager, err := newGlobalACME(s.db, s.cfg.Server.SSL.ACMEEmail(), s.cfg.Server.FQDN, stage.Key, bool(s.cfg.Server.SSL.ACMEStaging()), s.globalACMEDomainSnapshot)
			if err != nil {
				return err
			}
			s.setGlobalACME(manager)
		}
	}
	var versions []int64
	if err := s.db.ReadServerRows(ctx, s.profileQuery(`SELECT server_security_encryption_key_version FROM nodes WHERE status<>? ORDER BY id`), []any{"offline"}, func(rows *sql.Rows) error {
		for rows.Next() {
			var nodeVersion int64
			if err := rows.Scan(&nodeVersion); err != nil {
				return err
			}
			versions = append(versions, nodeVersion)
		}
		return rows.Err()
	}); err != nil {
		return err
	}
	if len(versions) == 0 {
		return nil
	}
	for _, nodeVersion := range versions {
		if nodeVersion < version {
			return nil
		}
	}
	return s.db.DeleteEncryptionKeyRotation(ctx, version)
}
