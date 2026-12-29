package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/backup"
	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
	"gopkg.in/yaml.v3"
)

const staleTempAge = 24 * time.Hour

type cleanupSpaceReport struct {
	freedBytes int64
	removed    int
	errors     []error
}

func (s *Server) cleanupDiskPressure(ctx context.Context) error {
	if s.cfg == nil {
		return errors.New("disk cleanup configuration is unavailable")
	}
	backupDir, tempDir := s.cleanupPaths()
	targets := []string{s.logDirectory, tempDir, backupDir}
	threshold := s.cfg.Server.Maintenance.Cleanup.DiskThreshold
	if threshold <= 0 || threshold > 100 {
		threshold = 90
	}
	pressured := false
	for _, target := range targets {
		if strings.TrimSpace(target) == "" {
			continue
		}
		usage, exists, err := directoryUsagePercent(target)
		if err != nil {
			logger.Warnf("disk-pressure usage check failed: %v", err)
			continue
		}
		if exists && usage > float64(threshold) {
			pressured = true
			break
		}
	}
	if !pressured {
		return nil
	}

	retentionDays := s.cfg.Server.Maintenance.Cleanup.LogRetentionDays
	if retentionDays <= 0 {
		retentionDays = 7
	}
	cutoff := time.Now().UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour)
	report := cleanupSpaceReport{}
	if strings.TrimSpace(s.logDirectory) != "" {
		report.add(removeOldFiles(ctx, s.logDirectory, cutoff, activeLogFilesFor(s.auditLogFile())))
	}
	if strings.TrimSpace(tempDir) != "" {
		report.add(removeOldFiles(ctx, tempDir, time.Now().UTC().Add(-staleTempAge), nil))
	}
	if strings.TrimSpace(backupDir) != "" {
		deleted, freed, err := s.applyBackupRetention(ctx, backupDir)
		if err != nil {
			report.errors = append(report.errors, err)
		}
		report.freedBytes += freed
		report.removed += len(deleted)
	}

	fields := map[string]interface{}{"freed_bytes": report.freedBytes, "removed_files": report.removed, "threshold_percent": threshold}
	if len(report.errors) > 0 {
		fields["error_count"] = len(report.errors)
		logger.Warnf("disk-pressure cleanup freed %d bytes after removing %d files; %d errors: %v", report.freedBytes, report.removed, len(report.errors), errors.Join(report.errors...))
	} else {
		logger.Infof("disk-pressure cleanup freed %d bytes after removing %d files", report.freedBytes, report.removed)
	}
	logger.Audit("maintenance.disk_cleanup_completed", "system", fields)
	return errors.Join(report.errors...)
}

var activeLogFiles = map[string]bool{
	"access.log":   true,
	"audit.log":    true,
	"debug.log":    true,
	"error.log":    true,
	"security.log": true,
	"server.log":   true,
}

func activeLogFilesFor(auditFile string) map[string]bool {
	active := make(map[string]bool, len(activeLogFiles)+1)
	for name := range activeLogFiles {
		active[name] = true
	}
	if config.IsValidAuditFileName(auditFile) {
		active[auditFile] = true
	}
	return active
}

func (r *cleanupSpaceReport) add(freed int64, removed int, err error) {
	r.freedBytes += freed
	r.removed += removed
	if err != nil {
		r.errors = append(r.errors, err)
	}
}

func directoryUsagePercent(directory string) (float64, bool, error) {
	info, err := os.Lstat(directory)
	if os.IsNotExist(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("inspect cleanup directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return 0, false, errors.New("cleanup path is not a real directory")
	}
	total, _, available, err := common.FilesystemCapacity(directory)
	if err != nil {
		return 0, false, fmt.Errorf("read cleanup filesystem usage: %w", err)
	}
	if total == 0 {
		return 0, false, errors.New("cleanup filesystem reports zero blocks")
	}
	return filesystemUsagePercent(total, available), true, nil
}

func filesystemUsagePercent[T ~int64 | ~uint64](blocks uint64, available T) float64 {
	if blocks == 0 {
		return 0
	}
	var free uint64
	if available > 0 {
		free = uint64(available)
		if free > blocks {
			free = blocks
		}
	}
	used := blocks - free
	return float64(used) * 100 / float64(blocks)
}

func removeOldFiles(ctx context.Context, root string, cutoff time.Time, excluded map[string]bool) (int64, int, error) {
	info, err := os.Lstat(root)
	if os.IsNotExist(err) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, fmt.Errorf("inspect cleanup directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return 0, 0, errors.New("cleanup path is not a real directory")
	}
	var freed int64
	removed := 0
	var failures []error
	err = filepath.WalkDir(root, func(filename string, entry os.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			failures = append(failures, fmt.Errorf("walk cleanup directory: %w", walkErr))
			return nil
		}
		if filename == root || entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || excluded[entry.Name()] {
			return nil
		}
		fileInfo, err := os.Lstat(filename)
		if err != nil {
			failures = append(failures, fmt.Errorf("inspect cleanup file: %w", err))
			return nil
		}
		if !fileInfo.Mode().IsRegular() || !fileInfo.ModTime().Before(cutoff) {
			return nil
		}
		if err := os.Remove(filename); err != nil {
			failures = append(failures, fmt.Errorf("remove expired cleanup file: %w", err))
			return nil
		}
		freed += fileInfo.Size()
		removed++
		return nil
	})
	if err != nil {
		failures = append(failures, fmt.Errorf("walk cleanup directory: %w", err))
	}
	return freed, removed, errors.Join(failures...)
}

func (s *Server) applyBackupRetention(ctx context.Context, directory string) ([]string, int64, error) {
	directoryInfo, err := os.Lstat(directory)
	if os.IsNotExist(err) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("inspect backup retention directory: %w", err)
	}
	if directoryInfo.Mode()&os.ModeSymlink != 0 || !directoryInfo.IsDir() {
		return nil, 0, errors.New("backup retention path is not a real directory")
	}
	configPath := config.GetConfigPath()
	if strings.TrimSpace(configPath) == "" {
		return nil, 0, errors.New("backup retention configuration path is unavailable")
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, 0, fmt.Errorf("read backup retention configuration: %w", err)
	}
	var root struct {
		Server struct {
			Backup struct {
				Retention map[string]any `yaml:"retention"`
			} `yaml:"backup"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, 0, fmt.Errorf("parse backup retention configuration: %w", err)
	}
	policy := backup.ParseRetentionPolicy(root.Server.Backup.Retention)
	password, err := readBackupEncryptionPassword(filepath.Join(filepath.Dir(configPath), "secrets.yml"), s.cfg.Server.Security.EncryptionKey)
	if err != nil {
		return nil, 0, err
	}
	initialSizes := make(map[string]int64)
	entries, err := os.ReadDir(directory)
	if err != nil && !os.IsNotExist(err) {
		return nil, 0, fmt.Errorf("inspect backup retention directory: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc") {
			continue
		}
		if info, statErr := os.Lstat(filepath.Join(directory, name)); statErr == nil && info.Mode().IsRegular() {
			initialSizes[name] = info.Size()
		}
	}
	deleted, err := backup.ApplyRetention(ctx, directory, password, policy)
	var freed int64
	for _, name := range deleted {
		freed += initialSizes[filepath.Base(name)]
	}
	if err != nil {
		return deleted, freed, fmt.Errorf("apply configured backup retention: %w", err)
	}
	if password == "" {
		entries, readErr := os.ReadDir(directory)
		if readErr != nil && !os.IsNotExist(readErr) {
			return deleted, freed, fmt.Errorf("inspect retained backups: %w", readErr)
		}
		for _, entry := range entries {
			if !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 && strings.HasSuffix(entry.Name(), ".tar.gz.enc") {
				return deleted, freed, errors.New("encrypted backups were preserved because the backup encryption password is unavailable")
			}
		}
	}
	return deleted, freed, nil
}

func readBackupEncryptionPassword(filename, encryptionKey string) (string, error) {
	info, err := os.Lstat(filename)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect backup encryption secret: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("backup encryption secret is not a private regular file")
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return "", fmt.Errorf("read backup encryption secret: %w", err)
	}
	var root struct {
		Server struct {
			Backup struct {
				EncryptionPassword string `yaml:"encryption_password"`
			} `yaml:"backup"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &root); err != nil {
		return "", fmt.Errorf("parse backup encryption secret: %w", err)
	}
	if root.Server.Backup.EncryptionPassword == "" {
		return "", nil
	}
	return config.DecryptSecret(encryptionKey, root.Server.Backup.EncryptionPassword)
}
