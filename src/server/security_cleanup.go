package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/logger"
)

func (s *Server) cleanupSecurityReports(ctx context.Context) error {
	if s.db == nil || !s.db.HasServerStore() {
		return errors.New("security report database is unavailable")
	}
	retentionDays := s.cfg.Server.Security.Reports.RetentionDays
	if retentionDays < 1 {
		retentionDays = 365
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays)
	result, err := serverExec(ctx, s.db, s.profileQuery(`DELETE FROM security_reports WHERE closed_at IS NOT NULL AND closed_at < ?`), cutoff)
	if err != nil {
		return err
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	logger.Audit("security.report_retention_cleanup", "system", map[string]interface{}{"source": "scheduler", "deleted_reports": deleted, "retention_days": retentionDays})
	ipDeleted, ipBlockRetention, ipErr := s.cleanupIPBlockHistory(ctx, time.Now().UTC())
	if ipErr == nil {
		logger.Audit("security.ip_block_history_cleanup", "system", map[string]interface{}{"source": "scheduler", "deleted_blocks": ipDeleted, "retention_days": ipBlockRetention})
	}
	_, snapshotCleanupErr := s.db.CleanupPremigrationSnapshots(ctx, time.Now().UTC())
	auditCleanupErr := s.cleanupOrganizationAuditEvents(ctx)
	secretCleanupErr := s.cleanupExpiredPreviousSecrets(ctx, time.Now().UTC())
	if strings.TrimSpace(config.GetConfigPath()) == "" {
		return errors.Join(auditCleanupErr, secretCleanupErr, snapshotCleanupErr, ipErr)
	}
	keyCleanupErr := s.cleanupRetiredSecurityPrivateKey(ctx, time.Now().UTC())
	return errors.Join(auditCleanupErr, secretCleanupErr, snapshotCleanupErr, keyCleanupErr, ipErr)
}

func (s *Server) cleanupExpiredPreviousSecrets(ctx context.Context, now time.Time) error {
	if s.db == nil || !s.db.HasServerStore() {
		return errors.New("application-secret database is unavailable")
	}
	encryptionKeyRetired := false
	err := s.db.WriteServer(ctx, func(tx *sql.Tx) error {
		for _, name := range []string{"installation_secret", "encryption_key", "cookie_signing_key", "csrf_token_secret"} {
			expiresName := name + "_previous_until"
			var expiry string
			err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT value FROM app_secrets WHERE name=?`), expiresName).Scan(&expiry)
			if err == sql.ErrNoRows {
				continue
			}
			if err != nil {
				return fmt.Errorf("read previous %s expiry: %w", name, err)
			}
			until, err := time.Parse(time.RFC3339Nano, expiry)
			if err != nil {
				return fmt.Errorf("invalid previous %s expiry", name)
			}
			if now.Before(until) {
				continue
			}
			if _, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM app_secrets WHERE name IN (?,?)`), name+"_previous", expiresName); err != nil {
				return fmt.Errorf("retire previous %s secret: %w", name, err)
			}
			if name == "encryption_key" {
				encryptionKeyRetired = true
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if encryptionKeyRetired && s.db.ClusterConfigEnabled() && s.cfg.Server.Security.EncryptionKeyVersion > 0 {
		if err := s.db.DeleteEncryptionKeyRotation(ctx, int64(s.cfg.Server.Security.EncryptionKeyVersion)); err != nil && !errors.Is(err, database.ErrClusterSecretConflict) {
			return fmt.Errorf("retire cluster encryption-key rotation state: %w", err)
		}
	}
	return nil
}

func (s *Server) cleanupIPBlockHistory(ctx context.Context, now time.Time) (int64, int, error) {
	retentionDays := s.cfg.Server.Security.IPBlock.HistoryRetentionDays
	if retentionDays < 1 || retentionDays > 3650 {
		retentionDays = 90
	}
	cutoff := now.UTC().AddDate(0, 0, -retentionDays).Unix()
	result, err := serverExec(ctx, s.db, s.profileQuery(`DELETE FROM security_ip_blocks WHERE block_type<>'permanent' AND ((released_at IS NOT NULL AND released_at < ?) OR (released_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ? AND expires_at < ?))`), cutoff, now.UTC().Unix(), cutoff)
	if err != nil {
		return 0, retentionDays, err
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, retentionDays, err
	}
	historyCutoff := cutoff
	historyResult, err := serverExec(ctx, s.db, s.profileQuery(`DELETE FROM security_ip_block_history WHERE block_type<>'permanent' AND ((released_at IS NOT NULL AND released_at < ?) OR (released_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ? AND expires_at < ?))`), historyCutoff, now.UTC().Unix(), historyCutoff)
	if err != nil {
		return deleted, retentionDays, err
	}
	historyDeleted, err := historyResult.RowsAffected()
	return deleted + historyDeleted, retentionDays, err
}
