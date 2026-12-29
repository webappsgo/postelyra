package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

func (s *Service) RecoverPrimaryAdminCredentials(ctx context.Context, request *http.Request, token, password string) (string, error) {
	s.setupRecoveryMu.Lock()
	defer s.setupRecoveryMu.Unlock()

	scope, err := s.SetupTokenScope(token)
	if err != nil || scope != "credentials" {
		return "", errors.New("credentials recovery is not pending")
	}
	tokenPath, err := s.setupTokenPath()
	if err != nil {
		return "", err
	}
	marker, err := os.ReadFile(tokenPath)
	if err != nil {
		return "", fmt.Errorf("read credentials recovery marker: %w", err)
	}
	restoreRecovery := strings.Contains("\n"+string(marker)+"\n", "\nreplaced:restore\n")
	policy := s.cfg.Server.Security.Password
	policy.MinLength = max(policy.MinLength, 12)
	if config.ValidatePassword(password, policy) != nil {
		return "", errors.New("recovery password does not meet policy")
	}
	passwordHash, err := HashPassword(password)
	if err != nil {
		return "", fmt.Errorf("hash recovered administrator password: %w", err)
	}
	apiToken, err := randomAPIToken()
	if err != nil {
		return "", err
	}
	tokenHash := sha256.Sum256([]byte(apiToken))
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	var adminID int64
	if err := s.readUserRow(ctx, s.statement("SELECT id FROM admins WHERE is_primary=1 LIMIT 1"), nil, &adminID); err != nil {
		return "", fmt.Errorf("read primary administrator: %w", err)
	}
	now := time.Now().UTC().Unix()
	err = s.db.WriteUsersWithOptions(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		query := s.statement("UPDATE admins SET password=?,password_changed_at=?,temporary_password=0,failed_attempts=0,locked_until=NULL,updated_at=? WHERE id=? AND is_primary=1")
		result, err := tx.ExecContext(ctx, query, passwordHash, now, now, adminID)
		if err != nil {
			return fmt.Errorf("replace primary administrator password: %w", err)
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return errors.New("primary administrator changed during recovery")
		}
		if _, err := tx.ExecContext(ctx, s.statement("DELETE FROM tokens WHERE owner_type='admin' AND owner_id=? AND scope='profile'"), adminID); err != nil {
			return fmt.Errorf("revoke primary administrator profile tokens: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.statement("INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,created_at) VALUES('admin',?,?,?,?, 'profile',?)"), adminID, "credentials recovery", hex.EncodeToString(tokenHash[:]), apiToken[:8], now); err != nil {
			return fmt.Errorf("issue recovered profile token: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if _, err := s.writeServer(ctx, s.statement("DELETE FROM admin_sessions WHERE admin_id=?"), adminID); err != nil {
		return "", fmt.Errorf("revoke primary administrator sessions: %w", err)
	}
	if err := os.Remove(tokenPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("remove consumed recovery token: %w", err)
	}
	logger.AuditRequest(request, "admin.credentials_recovered", "anonymous", map[string]any{"actor_type": "admin", "ip": clientIP(request), "source": "setup_token", "category": "security", "target_type": "admin", "primary": true})
	if restoreRecovery {
		logger.AuditRequest(request, "admin.restore_verified", "anonymous", map[string]any{"actor_type": "admin", "ip": clientIP(request), "source": "setup_token", "category": "security", "target_type": "admin", "primary": true})
	}
	return apiToken, nil
}

func (s *Service) ConsumeRestoreSetupToken(request *http.Request, token string) error {
	scope, err := s.SetupTokenScope(token)
	if err != nil || scope != "restore" {
		return errors.New("restore verification is not pending")
	}
	tokenPath, err := s.setupTokenPath()
	if err != nil {
		return err
	}
	var adminID int64
	if err := s.readUserRow(request.Context(), s.statement("SELECT id FROM admins WHERE is_primary=1 LIMIT 1"), nil, &adminID); err != nil {
		return fmt.Errorf("read restored primary administrator: %w", err)
	}
	if err := os.Remove(tokenPath); err != nil {
		return fmt.Errorf("consume restore verification token: %w", err)
	}
	logger.AuditRequest(request, "admin.restore_verified", "anonymous", map[string]any{"actor_type": "admin", "ip": clientIP(request), "source": "setup_token", "category": "security", "target_type": "admin", "primary": true})
	return nil
}

func (s *Service) primaryAdminRecoveryPending(ctx context.Context, adminID int64) (bool, error) {
	var primary bool
	if err := s.readUserRow(ctx, s.statement("SELECT is_primary FROM admins WHERE id=?"), []any{adminID}, &primary); err != nil {
		return false, err
	}
	if !primary {
		return false, nil
	}
	if config.GetConfigPath() == "" {
		return false, nil
	}
	tokenPath, err := s.setupTokenPath()
	if err != nil {
		return true, err
	}
	info, err := os.Lstat(tokenPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return true, errors.New("setup recovery marker is not a private regular file")
	}
	stored, err := os.ReadFile(tokenPath)
	if err != nil {
		return true, err
	}
	scope, _, err := parseSetupTokenRecord(string(stored))
	if err != nil {
		return true, err
	}
	return scope == "restore" || scope == "credentials", nil
}
