package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

type maintenanceState struct {
	Reason      string    `json:"reason"`
	Message     string    `json:"message"`
	Since       time.Time `json:"since"`
	Attempts    int       `json:"attempts"`
	Exhausted   bool      `json:"exhausted"`
	LastAttempt time.Time `json:"last_attempt,omitempty"`
	NextAttempt time.Time `json:"next_attempt,omitempty"`
}

type criticalComponentFailure struct {
	reason  string
	message string
}

func (failure criticalComponentFailure) Error() string { return failure.message }

func (s *Server) checkCriticalComponents(ctx context.Context) error {
	if s.db == nil || !s.db.HasServerStore() {
		return criticalComponentFailure{reason: "database_connection", message: "Database connection is unavailable"}
	}
	if !s.db.HasUsersStore() {
		return criticalComponentFailure{reason: "users_database_connection", message: "Users database connection is unavailable"}
	}
	if err := s.db.PingServer(ctx); err != nil {
		return criticalComponentFailure{reason: "server_database_connection", message: "server database connection failed"}
	}
	if err := probeDatabaseWrite(ctx, s.db.WriteServer, s.profileQuery); err != nil {
		log.Printf("[ERROR] Database write health probe failed: database=server error=%v", err)
		return criticalComponentFailure{reason: "server_database_write", message: "server database write failed"}
	}
	if !s.db.StoresShared() {
		if err := s.db.PingUsers(ctx); err != nil {
			return criticalComponentFailure{reason: "users_database_connection", message: "users database connection failed"}
		}
		if err := probeDatabaseWrite(ctx, s.db.WriteUsers, s.profileQuery); err != nil {
			log.Printf("[ERROR] Database write health probe failed: database=users error=%v", err)
			return criticalComponentFailure{reason: "users_database_write", message: "users database write failed"}
		}
	}
	logDir := s.logDirectory
	if logDir != "" {
		if err := probeRequiredDirectory(logDir); err != nil {
			return err
		}
	}
	_, tempDir := s.cleanupPaths()
	if tempDir != "" && tempDir != logDir {
		if err := probeRequiredDirectory(tempDir); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) updateCriticalComponentState(ctx context.Context, retryAttempt bool) error {
	err := s.checkCriticalComponents(ctx)
	if err == nil {
		s.clearMaintenanceFailure()
		return nil
	}
	var failure criticalComponentFailure
	if errors.As(err, &failure) {
		s.setMaintenanceFailure(failure.reason, failure.message, retryAttempt)
		return err
	}
	s.setMaintenanceFailure("database_write", "Database health check failed", retryAttempt)
	return err
}

func probeDatabaseWrite(ctx context.Context, write func(context.Context, func(*sql.Tx) error) error, query func(string) string) error {
	var identifier [16]byte
	if _, err := rand.Read(identifier[:]); err != nil {
		return fmt.Errorf("generate database probe ID: %w", err)
	}
	id := hex.EncodeToString(identifier[:])
	return write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, query(`INSERT INTO maintenance_probe (id) VALUES (?)`), id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, query(`DELETE FROM maintenance_probe WHERE id = ?`), id)
		return err
	})
}

func probeRequiredDirectory(directory string) error {
	if _, err := os.ReadDir(directory); err != nil {
		return criticalComponentFailure{reason: "file_read", message: "Required application directory cannot be read"}
	}
	file, err := os.CreateTemp(directory, ".postelyra-health-*")
	if err != nil {
		return criticalComponentFailure{reason: "file_write", message: "Required application directory cannot be written"}
	}
	name := file.Name()
	defer func() { _ = os.Remove(name) }()
	payload := []byte("postelyra health probe")
	if _, err := file.Write(payload); err != nil {
		_ = file.Close()
		return criticalComponentFailure{reason: "file_write", message: "Required application directory cannot be written"}
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return criticalComponentFailure{reason: "file_write", message: "Required application directory cannot be synchronized"}
	}
	if err := file.Close(); err != nil {
		return criticalComponentFailure{reason: "file_write", message: "Required application file cannot be closed"}
	}
	actual, err := os.ReadFile(name)
	if err != nil || !bytes.Equal(actual, payload) {
		return criticalComponentFailure{reason: "file_read", message: "Required application file cannot be read"}
	}
	return nil
}

// SetCleanupPaths caches the startup-resolved directories used by disk cleanup.
func (s *Server) SetCleanupPaths(backupDir, tempDir string) {
	s.maintenanceMu.Lock()
	s.cleanupBackupDir = backupDir
	s.cleanupTempDir = tempDir
	s.maintenanceMu.Unlock()
}

// BeginOnlineRestore marks the instance unavailable while its data is replaced.
func (s *Server) BeginOnlineRestore() {
	s.maintenanceMu.Lock()
	s.maintenance = maintenanceState{Reason: "backup_restore", Message: "A verified backup is being restored", Since: time.Now().UTC()}
	s.maintenanceMu.Unlock()
}

func (s *Server) cleanupPaths() (string, string) {
	s.maintenanceMu.RLock()
	defer s.maintenanceMu.RUnlock()
	return s.cleanupBackupDir, s.cleanupTempDir
}

func (s *Server) setMaintenanceFailure(reason, message string, retryAttempt bool) {
	s.maintenanceMu.Lock()
	entered := false
	if s.maintenance.Reason != reason || s.maintenance.Message != message {
		if s.maintenance.Reason == "" {
			entered = true
			log.Printf("[ERROR] entering maintenance mode: reason=%s", reason)
		}
		s.maintenance = maintenanceState{Reason: reason, Message: message, Since: time.Now().UTC()}
	}
	if !retryAttempt {
		s.maintenanceMu.Unlock()
		if entered {
			s.notifyMaintenanceTransition("maintenance_entered", message, "")
		}
		return
	}
	if s.maintenance.Exhausted {
		s.maintenanceMu.Unlock()
		if entered {
			s.notifyMaintenanceTransition("maintenance_entered", message, "")
		}
		return
	}
	maximum := 0
	if s.cfg != nil {
		maximum = s.cfg.Server.Maintenance.SelfHealing.MaxAttempts
	}
	if maximum > 0 && s.maintenance.Attempts >= maximum {
		s.maintenance.Exhausted = true
		s.maintenance.NextAttempt = time.Time{}
		state := s.maintenance
		s.maintenanceMu.Unlock()
		if entered {
			s.notifyMaintenanceTransition("maintenance_entered", message, "")
		}
		s.reportMaintenanceExhaustion(state)
		return
	}
	s.maintenance.Attempts++
	s.maintenance.LastAttempt = time.Now().UTC()
	interval := maintenanceRetryInterval(s.cfg)
	s.maintenance.Exhausted = maximum > 0 && s.maintenance.Attempts >= maximum
	if !s.maintenance.Exhausted {
		s.maintenance.NextAttempt = time.Now().UTC().Add(interval)
	}
	state := s.maintenance
	newlyExhausted := state.Exhausted
	s.maintenanceMu.Unlock()
	if entered {
		s.notifyMaintenanceTransition("maintenance_entered", message, "")
	}
	if newlyExhausted {
		s.reportMaintenanceExhaustion(state)
	}
}

func (s *Server) reportMaintenanceExhaustion(state maintenanceState) {
	logger.Audit("server.self_healing_exhausted", "system", map[string]interface{}{"reason": state.Reason, "attempts": state.Attempts})
	if strings.Contains(state.Reason, "database") && (s.cfg == nil || strings.TrimSpace(s.cfg.Server.Contact.Admin.Email) == "") {
		logger.Error("Self-healing is exhausted and contact.admin.email is empty; no maintenance notification can be sent")
		return
	}
	if !s.emailTransportAvailable() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.notifyMaintenanceExhausted(ctx, state.Attempts); err != nil {
		logger.Warn("maintenance exhaustion email notification failed")
	}
}

func (s *Server) clearMaintenanceFailure() {
	s.maintenanceMu.Lock()
	if s.maintenance.Exhausted {
		s.maintenanceMu.Unlock()
		return
	}
	previous := s.maintenance
	wasActive := previous.Reason != ""
	s.maintenance = maintenanceState{}
	s.maintenanceMu.Unlock()
	if wasActive {
		log.Println("[INFO] Critical component recovered; leaving maintenance mode")
		duration := time.Since(previous.Since).Round(time.Second).String()
		s.notifyMaintenanceTransition("maintenance_recovered", previous.Message, duration)
	}
}

func (s *Server) notifyMaintenanceTransition(event, cause, duration string) {
	if s.cfg == nil {
		return
	}
	setting := s.cfg.Server.Maintenance.Notify.OnEnter
	if event == "maintenance_recovered" {
		setting = s.cfg.Server.Maintenance.Notify.OnExit
	}
	if setting == nil || !bool(*setting) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.notifyMaintenanceState(ctx, event, cause, duration); err != nil {
		logger.Warn("maintenance state email notification failed")
	}
}

func (s *Server) maintenanceSnapshot() maintenanceState {
	s.maintenanceMu.RLock()
	defer s.maintenanceMu.RUnlock()
	return s.maintenance
}

func (s *Server) monitorCriticalComponents(ctx context.Context) {
	ticker := time.NewTicker(maintenanceRetryInterval(s.cfg))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !s.maintenanceSnapshot().Exhausted {
				checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				if s.db == nil && databaseUnavailableMaintenance(s.maintenanceSnapshot()) && s.databaseRecoveryCheck != nil {
					if err := s.databaseRecoveryCheck(checkCtx); err == nil {
						cancel()
						logger.Info("database recovered; requesting service restart")
						s.RequestServiceRestart()
						return
					} else {
						logger.Warn("database recovery attempt failed: setting=db.url")
					}
				}
				if err := s.updateCriticalComponentState(checkCtx, true); err != nil {
					log.Printf("[ERROR] Critical component health check failed: %v", err)
				}
				cancel()
			}
			cleanupCtx, cleanupCancel := context.WithTimeout(ctx, 2*time.Minute)
			if err := s.cleanupDiskPressure(cleanupCtx); err != nil {
				logger.Warnf("disk-pressure cleanup failed: %v", err)
			}
			cleanupCancel()
		}
	}
}

func maintenanceRetryInterval(cfg *config.Config) time.Duration {
	if cfg != nil {
		if interval, err := config.ParseDuration(cfg.Server.Maintenance.SelfHealing.RetryInterval); err == nil && interval > 0 {
			return interval
		}
	}
	return 30 * time.Second
}
