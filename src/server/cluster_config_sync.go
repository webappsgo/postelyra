package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/logger"
)

const (
	clusterConfigPollInterval      = 5 * time.Second
	clusterConfigReconcileInterval = 5 * time.Minute
)

func (s *Server) initializeClusterConfig() error {
	if !s.clusterConfigMode() {
		return nil
	}
	if s.db == nil || !s.db.ClusterConfigEnabled() {
		return database.ErrClusterConfigUnavailable
	}
	configPath := config.GetConfigPath()
	if configPath == "" {
		return errors.New("cluster configuration requires an active configuration file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	seed, err := config.ClusterSharedSettings(s.cfg)
	if err != nil {
		return err
	}
	nodeID := strings.TrimSpace(s.cfg.Server.Cluster.ID)
	if nodeID == "" {
		nodeID = defaultNodeID()
	}
	if _, err := s.db.InitializeClusterConfig(ctx, seed, nodeID); err != nil {
		return err
	}
	if err := s.initializeClusterSecrets(ctx, configPath, nodeID); err != nil {
		return err
	}
	if err := s.syncClusterConfig(ctx, true); err != nil {
		return err
	}
	if err := s.syncClusterSecrets(ctx, true); err != nil {
		return err
	}
	if err := s.syncClusterEncryptionKeyRotation(ctx); err != nil {
		return err
	}
	s.clusterConfigInitialized = true
	return nil
}

func (s *Server) runClusterConfigSync(ctx context.Context) {
	if !s.clusterConfigMode() {
		return
	}
	poll := time.NewTicker(clusterConfigPollInterval)
	reconcile := time.NewTicker(clusterConfigReconcileInterval)
	defer poll.Stop()
	defer reconcile.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			if !s.clusterConfigInitialized {
				if err := s.initializeClusterConfig(); err != nil {
					s.logClusterConfigSyncFailure()
				}
				continue
			}
			if err := s.syncClusterConfig(ctx, false); err != nil {
				s.logClusterConfigSyncFailure()
			}
			if err := s.syncClusterSecrets(ctx, false); err != nil {
				s.logClusterConfigSyncFailure()
			}
			if err := s.syncClusterEncryptionKeyRotation(ctx); err != nil {
				s.logClusterConfigSyncFailure()
			}
		case <-reconcile.C:
			if !s.clusterConfigInitialized {
				if err := s.initializeClusterConfig(); err != nil {
					s.logClusterConfigSyncFailure()
				}
				continue
			}
			if err := s.syncClusterConfig(ctx, true); err != nil {
				s.logClusterConfigSyncFailure()
			}
			if err := s.syncClusterSecrets(ctx, true); err != nil {
				s.logClusterConfigSyncFailure()
			}
			if err := s.syncClusterEncryptionKeyRotation(ctx); err != nil {
				s.logClusterConfigSyncFailure()
			}
		}
	}
}

func (s *Server) initializeClusterSecrets(ctx context.Context, configPath, nodeID string) error {
	if !s.clusterConfigMode() || s.db == nil || !s.db.ClusterConfigEnabled() {
		return database.ErrClusterConfigUnavailable
	}
	values, err := config.ClusterSecretValues(configPath)
	if err != nil {
		return err
	}
	writeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := s.db.SeedClusterSecrets(writeCtx, values, s.cfg.Server.Security.EncryptionKey, nodeID); err != nil {
		return err
	}
	return nil
}

func (s *Server) syncClusterSecrets(ctx context.Context, force bool) error {
	if !s.clusterConfigMode() {
		return nil
	}
	if s.db == nil || !s.db.ClusterConfigEnabled() {
		return database.ErrClusterConfigUnavailable
	}
	s.clusterConfigMu.Lock()
	defer s.clusterConfigMu.Unlock()
	readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	version, err := s.db.ClusterSecretsVersion(readCtx)
	if err != nil {
		cancel()
		return err
	}
	if !force && version == s.clusterSecretsVersion {
		cancel()
		return nil
	}
	nodeID := strings.TrimSpace(s.cfg.Server.Cluster.ID)
	if nodeID == "" {
		nodeID = defaultNodeID()
	}
	secrets, err := s.db.LoadClusterSecrets(readCtx, s.cfg.Server.Security.EncryptionKey, nodeID)
	cancel()
	if err != nil {
		return err
	}
	configPath := config.GetConfigPath()
	if configPath == "" {
		return errors.New("cluster secrets require an active configuration file")
	}
	values := make(map[string]string, len(secrets))
	for key, entry := range secrets {
		values[key] = entry.Value
	}
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	previous, readErr := os.ReadFile(secretsPath)
	previousExists := readErr == nil
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return fmt.Errorf("snapshot secrets file before cluster sync: %w", readErr)
	}
	if err := config.WriteClusterSecrets(configPath, values); err != nil {
		return err
	}
	next, err := config.LoadFiles(configPath)
	if err != nil {
		reloadErr := fmt.Errorf("reload shared secrets: %w", err)
		if restoreErr := config.RestoreClusterSecrets(configPath, previous, previousExists); restoreErr != nil {
			return errors.Join(reloadErr, fmt.Errorf("restore previous secrets file: %w", restoreErr))
		}
		return reloadErr
	}
	s.handleConfigReload(config.ConfigReload{Snapshot: next})
	*s.cfg = *next
	s.clusterSecretsVersion = version
	return nil
}

func (s *Server) persistLocalClusterSecrets(ctx context.Context, configPath, nodeID string) error {
	if !s.clusterConfigMode() || s.db == nil || !s.db.ClusterConfigEnabled() {
		return database.ErrClusterConfigUnavailable
	}
	local, err := config.ClusterSecretValues(configPath)
	if err != nil {
		return err
	}
	writeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	shared, err := s.db.LoadClusterSecrets(writeCtx, s.cfg.Server.Security.EncryptionKey, nodeID)
	if err != nil {
		return err
	}
	localKeys := make([]string, 0, len(local))
	for key := range local {
		localKeys = append(localKeys, key)
	}
	sort.Strings(localKeys)
	for _, key := range localKeys {
		value := local[key]
		entry, exists := shared[key]
		if exists && entry.Value == value {
			continue
		}
		expectedVersion := int64(0)
		if exists {
			expectedVersion = entry.Version
		}
		if _, err := s.db.PutClusterSecretAtVersion(writeCtx, key, value, s.cfg.Server.Security.EncryptionKey, nodeID, expectedVersion); errors.Is(err, database.ErrClusterSecretConflict) {
			logger.Warn("local cluster secret change lost to a concurrent database update")
			logger.Audit("config.secret_changed", "system", map[string]any{"key": key, "node": nodeID, "source": "cluster", "conflict": true})
			continue
		} else if err != nil {
			return err
		}
		logger.Audit("config.secret_changed", "system", map[string]any{"key": key, "node": nodeID, "source": "cluster"})
	}
	sharedKeys := make([]string, 0, len(shared))
	for key := range shared {
		sharedKeys = append(sharedKeys, key)
	}
	sort.Strings(sharedKeys)
	for _, key := range sharedKeys {
		if _, exists := local[key]; exists {
			continue
		}
		entry := shared[key]
		if _, err := s.db.PutClusterSecretAtVersion(writeCtx, key, "null", s.cfg.Server.Security.EncryptionKey, nodeID, entry.Version); errors.Is(err, database.ErrClusterSecretConflict) {
			logger.Warn("local cluster secret removal lost to a concurrent database update")
			logger.Audit("config.secret_changed", "system", map[string]any{"key": key, "node": nodeID, "source": "cluster", "conflict": true})
			continue
		} else if err != nil {
			return err
		}
		logger.Audit("config.secret_changed", "system", map[string]any{"key": key, "node": nodeID, "source": "cluster"})
	}
	return s.syncClusterSecrets(writeCtx, true)
}

func (s *Server) syncClusterConfig(ctx context.Context, force bool) error {
	if !s.clusterConfigMode() {
		return nil
	}
	if s.db == nil || !s.db.ClusterConfigEnabled() {
		return database.ErrClusterConfigUnavailable
	}
	s.clusterConfigMu.Lock()
	defer s.clusterConfigMu.Unlock()
	readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	entries, version, err := s.db.ReadClusterConfig(readCtx)
	cancel()
	if err != nil {
		return fmt.Errorf("read shared configuration: %w", err)
	}
	if !force && version == s.clusterConfigVersion {
		s.clusterConfigFailureLogged = false
		return nil
	}
	values := make(map[string]string, len(entries))
	for _, entry := range entries {
		values[entry.Key] = entry.Value
	}
	configPath := config.GetConfigPath()
	if configPath == "" {
		return errors.New("cluster configuration requires an active configuration file")
	}
	if err := config.WriteClusterConfig(configPath, values); err != nil {
		return err
	}
	next, err := config.LoadFiles(configPath)
	if err != nil {
		return fmt.Errorf("reload shared configuration: %w", err)
	}
	s.handleConfigReload(config.ConfigReload{Snapshot: next})
	*s.cfg = *next
	s.refreshURLResolver()
	s.clusterConfigVersion = version
	s.clusterConfigFailureLogged = false
	return nil
}

func (s *Server) logClusterConfigSyncFailure() {
	s.clusterConfigMu.Lock()
	if s.clusterConfigFailureLogged {
		s.clusterConfigMu.Unlock()
		return
	}
	s.clusterConfigFailureLogged = true
	s.clusterConfigMu.Unlock()
	logger.Warn("cluster configuration sync failed; retaining the last applied settings")
}

func (s *Server) persistClusterConfigUpdates(ctx context.Context, updates map[string]database.ClusterConfigUpdate, updatedBy string) error {
	if !s.clusterConfigMode() || s.db == nil || !s.db.ClusterConfigEnabled() {
		return database.ErrClusterConfigUnavailable
	}
	if _, err := s.db.PutClusterConfigBatch(ctx, updates, updatedBy); err != nil {
		return err
	}
	return s.syncClusterConfig(ctx, true)
}

func (s *Server) persistSharedConfigSettings(ctx context.Context, values map[string]any, updatedBy string) error {
	if !s.clusterConfigMode() || s.db == nil || !s.db.ClusterConfigEnabled() {
		return database.ErrClusterConfigUnavailable
	}
	if ctx == nil {
		return errors.New("shared configuration context is required")
	}
	if len(values) == 0 {
		return errors.New("shared configuration update is empty")
	}
	writeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	entries, _, err := s.db.ReadClusterConfig(writeCtx)
	if err != nil {
		return fmt.Errorf("read shared configuration revisions: %w", err)
	}
	revisions := make(map[string]int64, len(entries))
	for _, entry := range entries {
		revisions[entry.Key] = entry.Revision
	}
	updates := make(map[string]database.ClusterConfigUpdate, len(values))
	for key, value := range values {
		if !config.IsSharedClusterConfigKey(key) {
			return fmt.Errorf("configuration key %q is node-local or secret", key)
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("encode shared configuration key %q: %w", key, err)
		}
		updates[key] = database.ClusterConfigUpdate{Value: string(encoded), ExpectedRevision: revisions[key]}
	}
	return s.persistClusterConfigUpdates(writeCtx, updates, updatedBy)
}

func (s *Server) persistClusterConfigSnapshot(ctx context.Context, candidate *config.Config, updatedBy string) error {
	if candidate == nil || !s.clusterConfigMode() || s.db == nil || !s.db.ClusterConfigEnabled() {
		return database.ErrClusterConfigUnavailable
	}
	current, err := config.ClusterSharedSettings(s.cfg)
	if err != nil {
		return err
	}
	next, err := config.ClusterSharedSettings(candidate)
	if err != nil {
		return err
	}
	writeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	entries, _, err := s.db.ReadClusterConfig(writeCtx)
	if err != nil {
		return fmt.Errorf("read shared configuration revisions: %w", err)
	}
	revisions := make(map[string]int64, len(entries))
	for _, entry := range entries {
		revisions[entry.Key] = entry.Revision
	}
	updates := make(map[string]database.ClusterConfigUpdate)
	for key, value := range next {
		if current[key] == value {
			continue
		}
		updates[key] = database.ClusterConfigUpdate{Value: value, ExpectedRevision: revisions[key]}
	}
	if len(updates) == 0 {
		return nil
	}
	return s.persistClusterConfigUpdates(writeCtx, updates, updatedBy)
}

func (s *Server) clusterConfigMode() bool {
	if s == nil || s.cfg == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(s.cfg.Server.Database.Driver)) {
	case "pgx", "postgres", "postgresql", "mysql", "mariadb", "mssql", "sqlserver":
		return true
	default:
		return false
	}
}

func cloneConfig(source *config.Config) (*config.Config, error) {
	data, err := json.Marshal(source)
	if err != nil {
		return nil, fmt.Errorf("encode configuration snapshot: %w", err)
	}
	var clone config.Config
	if err := json.Unmarshal(data, &clone); err != nil {
		return nil, fmt.Errorf("decode configuration snapshot: %w", err)
	}
	return &clone, nil
}
