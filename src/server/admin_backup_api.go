package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/backup"
	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
	"github.com/webappsgo/postelyra/src/paths"
	"github.com/webappsgo/postelyra/src/scheduler"
	"gopkg.in/yaml.v3"
)

const (
	adminBackupDefaultLimit = 50
	adminBackupMaxLimit     = 100
	adminBackupMaxBody      = 1 << 20
)

type adminBackupSummary struct {
	ID        string    `json:"id"`
	Filename  string    `json:"filename"`
	Size      int64     `json:"size"`
	Modified  time.Time `json:"modified_at"`
	Date      time.Time `json:"date"`
	Encrypted bool      `json:"encrypted"`
	Type      string    `json:"type"`
}

type adminBackupSettings struct {
	Enabled       bool   `json:"enabled"`
	Schedule      string `json:"schedule"`
	MaxBackups    int    `json:"max_backups"`
	KeepWeekly    int    `json:"keep_weekly"`
	KeepMonthly   int    `json:"keep_monthly"`
	KeepYearly    int    `json:"keep_yearly"`
	MaxTotalSize  string `json:"max_total_size"`
	HourlyEnabled bool   `json:"hourly_enabled"`
}

type adminBackupSettingsPatch struct {
	Enabled       *bool   `json:"enabled"`
	Schedule      *string `json:"schedule"`
	MaxBackups    *int    `json:"max_backups"`
	KeepWeekly    *int    `json:"keep_weekly"`
	KeepMonthly   *int    `json:"keep_monthly"`
	KeepYearly    *int    `json:"keep_yearly"`
	MaxTotalSize  *string `json:"max_total_size"`
	HourlyEnabled *bool   `json:"hourly_enabled"`
}

type adminBackupCreateRequest struct {
	Password    string `json:"password"`
	Filename    string `json:"filename"`
	IncludeSSL  bool   `json:"include_ssl"`
	IncludeData bool   `json:"include_data"`
}

type adminBackupRestoreRequest struct {
	BackupFile              string `json:"backup_file"`
	Password                string `json:"password"`
	ScheduledBackupPassword string `json:"scheduled_backup_password"`
	Confirm                 string `json:"confirm"`
}

type adminBackupTestRequest struct {
	BackupFile string `json:"backup_file"`
	Password   string `json:"password"`
}

// handleAdminBackupAPI dispatches the operator backup API route family.
// Each method/path pair is registered separately in the API registry.
func (s *Server) handleAdminBackupAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A Server Admin token is required.", `Bearer realm="postelyra"`)
		return
	}
	if s.db == nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Backup storage is unavailable.")
		return
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	base := "/api/" + s.cfg.Server.APIVersion + "/server/" + s.cfg.Server.AdminPath + "/backup"
	if s.cfg.Server.APIVersion == "" {
		base = "/api/v1/server/" + s.cfg.Server.AdminPath + "/backup"
	}
	switch {
	case path == base+"/settings":
		s.handleAdminBackupSettingsAPI(w, r, principal)
	case path == base+"/restore":
		s.handleAdminBackupRestoreAPI(w, r, principal)
	case path == base+"/test":
		s.handleAdminBackupTestAPI(w, r, principal)
	case path == base:
		s.handleAdminBackupCollectionAPI(w, r, principal)
	case strings.HasSuffix(path, "/download"):
		s.handleAdminBackupDownloadAPI(w, r)
	default:
		s.handleAdminBackupItemAPI(w, r, principal)
	}
}

func (s *Server) handleAdminBackupCollectionAPI(w http.ResponseWriter, r *http.Request, principal Principal) {
	directory := s.adminBackupDirectory()
	switch r.Method {
	case http.MethodGet:
		archives, err := listBackupCandidates(directory)
		if err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "The backup directory could not be read.")
			return
		}
		limit, offset, valid := adminBackupPagination(r)
		if !valid {
			writeBearerError(w, http.StatusBadRequest, "INVALID_PAGINATION", "Use a limit from 1 to 100 and a nonnegative offset.", "")
			return
		}
		items := make([]adminBackupSummary, 0, len(archives))
		for _, archive := range archives {
			item, err := backupSummary(directory, archive)
			if err != nil {
				continue
			}
			items = append(items, item)
		}
		if offset > len(items) {
			offset = len(items)
		}
		end := offset + limit
		if end > len(items) {
			end = len(items)
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": items[offset:end], "pagination": map[string]int{"limit": limit, "offset": offset, "total": len(items)}})
	case http.MethodPost:
		var input adminBackupCreateRequest
		if !decodeBackupAPIJSON(w, r, &input) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The backup request body is invalid.", "")
			return
		}
		if len(input.Password) > 1024 || strings.ContainsAny(input.Password, "\r\n\x00") || (input.Filename != "" && !validBackupID(input.Filename)) {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "The backup filename or password is invalid.", "")
			return
		}
		cfgPath := config.GetConfigPath()
		if cfgPath == "" {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "The server configuration path is unavailable.")
			return
		}
		appPaths := paths.GetDefaultPaths()
		if s.applicationPaths != nil {
			copy := *s.applicationPaths
			appPaths = &copy
		}
		appPaths.Backup = directory
		password := input.Password
		compliance, encryptionEnabled, policyErr := backupPolicyFromFile(cfgPath)
		if policyErr != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Backup policy could not be read.")
			return
		}
		if password == "" {
			password, policyErr = storedBackupPassword(cfgPath, s.cfg.Server.Security.EncryptionKey)
			if policyErr != nil {
				writeProfileAPIError(w, http.StatusServiceUnavailable, "The stored backup password could not be read.")
				return
			}
		}
		if compliance && password == "" {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Compliance mode requires an encrypted backup password.", "")
			return
		}
		if encryptionEnabled && password == "" {
			writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Encrypted backup requires a password.", "")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
		defer cancel()
		created, err := backup.Create(ctx, backup.Options{
			Paths: appPaths, ProjectName: "postelyra", AppVersion: currentBuild.Version,
			CreatedBy: principal.Username, ConfigFile: cfgPath, Driver: s.db.Driver(),
			Database: s.db, Password: password, ComplianceMode: compliance,
			IncludeSSL: input.IncludeSSL, IncludeData: input.IncludeData, Filename: input.Filename,
			ExternalCert: externalBackupTLSPath(appPaths, s.cfg.Server.SSL.CertFile),
			ExternalKey:  externalBackupTLSPath(appPaths, s.cfg.Server.SSL.KeyFile),
		})
		if err != nil {
			logger.Warnf("admin backup creation failed: %v", err)
			writeProfileAPIError(w, http.StatusServiceUnavailable, "The backup could not be created.")
			return
		}
		name := filepath.Base(created)
		s.auditRequest(r, "backup.created", principal.Username, map[string]any{"filename": name, "encrypted": strings.HasSuffix(name, ".enc")})
		item, err := backupSummary(appPaths.Backup, backupCandidate{name: name})
		if err != nil {
			writeJSON(w, http.StatusCreated, map[string]any{"success": true, "data": map[string]string{"filename": name}})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"success": true, "data": item})
	default:
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
	}
}

func (s *Server) handleAdminBackupItemAPI(w http.ResponseWriter, r *http.Request, principal Principal) {
	name := chi.URLParam(r, "id")
	if !validBackupID(name) {
		writeProfileAPIError(w, http.StatusBadRequest, "The backup identifier is invalid.")
		return
	}
	directory := s.adminBackupDirectory()
	archives, err := listBackupCandidates(directory)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The backup directory could not be read.")
		return
	}
	var candidate *backupCandidate
	for index := range archives {
		if archives[index].name == name {
			candidate = &archives[index]
			break
		}
	}
	if candidate == nil {
		writeProfileAPIError(w, http.StatusNotFound, "The backup was not found.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		item, err := backupSummary(directory, *candidate)
		if err != nil {
			writeProfileAPIError(w, http.StatusNotFound, "The backup was not found.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": item})
	case http.MethodDelete:
		if !isIncrementalBackupName(name) && backupHasIncremental(directory) {
			writeBearerError(w, http.StatusConflict, "BACKUP_IN_USE", "The incremental backup depends on a full backup that cannot be removed.", "")
			return
		}
		if err := os.Remove(filepath.Join(directory, name)); err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "The backup could not be deleted.")
			return
		}
		s.auditRequest(r, "backup.deleted", principal.Username, map[string]any{"filename": name})
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]string{"deleted": name}})
	default:
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
	}
}

func (s *Server) handleAdminBackupDownloadAPI(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "id")
	if !validBackupID(name) || r.Method != http.MethodGet {
		writeProfileAPIError(w, http.StatusBadRequest, "The backup download request is invalid.")
		return
	}
	directory := s.adminBackupDirectory()
	filename := filepath.Join(directory, name)
	info, err := os.Lstat(filename)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		writeProfileAPIError(w, http.StatusNotFound, "The backup was not found.")
		return
	}
	file, err := os.Open(filename)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The backup could not be opened.")
		return
	}
	defer common.CloseOnReturn(file, "close downloaded backup archive")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	http.ServeContent(w, r, name, info.ModTime(), file)
}

func (s *Server) handleAdminBackupTestAPI(w http.ResponseWriter, r *http.Request, principal Principal) {
	if r.Method != http.MethodPost {
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	var input adminBackupTestRequest
	if !decodeBackupAPIJSON(w, r, &input) || input.BackupFile != "" && !validBackupID(input.BackupFile) || len(input.Password) > 1024 || strings.ContainsAny(input.Password, "\r\n\x00") {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Provide a valid backup_file and password.", "")
		return
	}
	directory := s.adminBackupDirectory()
	archives, err := listBackupCandidates(directory)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Backup archives could not be read.")
		return
	}
	var selected []backupCandidate
	if input.BackupFile == "" {
		selected = defaultBackupTestCandidates(archives, "postelyra")
	} else {
		for _, archive := range archives {
			if archive.name == input.BackupFile {
				selected = append(selected, archive)
				break
			}
		}
	}
	if len(selected) == 0 {
		writeProfileAPIError(w, http.StatusNotFound, "No available backup matches the selection.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	var checks []pageField
	results := make([]map[string]any, 0, len(selected))
	failed := false
	for _, candidate := range selected {
		filename := filepath.Join(directory, candidate.name)
		archiveChecks, manifest, verifyErr := s.verifyAdminBackupArchive(ctx, filename, candidate.name, input.Password)
		checks = append(checks, archiveChecks...)
		if verifyErr != nil {
			failed = true
			s.auditRequest(r, "backup.test_failed", principal.Username, map[string]any{"filename": candidate.name, "check": "verification"})
			reason := "verification_failed"
			if errors.Is(verifyErr, errBackupTestPasswordMismatch) {
				reason = "password_mismatch"
			}
			results = append(results, map[string]any{"filename": candidate.name, "passed": false, "reason": reason})
			continue
		}
		s.auditRequest(r, "backup.test_passed", principal.Username, map[string]any{"filename": candidate.name, "type": manifest.Type})
		results = append(results, map[string]any{"filename": candidate.name, "passed": true, "type": manifest.Type, "encrypted": manifest.Encrypted, "sha256": manifest.SHA256})
	}
	if failed {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "BACKUP_INVALID", "message": "Backup verification failed for one or more selected archives.", "data": map[string]any{"archives": results, "checks": checks}})
		return
	}
	data := map[string]any{"archives": results, "checks": checks}
	if len(results) == 1 {
		data["filename"] = results[0]["filename"]
		data["type"] = results[0]["type"]
		data["encrypted"] = results[0]["encrypted"]
		data["sha256"] = results[0]["sha256"]
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": data})
}

func (s *Server) handleAdminBackupRestoreAPI(w http.ResponseWriter, r *http.Request, principal Principal) {
	if r.Method != http.MethodPost {
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	var input adminBackupRestoreRequest
	if !decodeBackupAPIJSON(w, r, &input) || !validBackupID(input.BackupFile) || input.Confirm != "RESTORE" || len(input.Password) > 1024 || strings.ContainsAny(input.Password, "\r\n\x00") || len(input.ScheduledBackupPassword) > 1024 || strings.ContainsAny(input.ScheduledBackupPassword, "\r\n\x00") {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Provide a valid backup_file, passwords when required, and confirm RESTORE.", "")
		return
	}
	filename, err := findBackupFilename(s.adminBackupDirectory(), input.BackupFile)
	if err != nil {
		writeProfileAPIError(w, http.StatusNotFound, "The backup was not found.")
		return
	}
	if matched, err := backup.PasswordMatchesArchive(filename, input.Password); err != nil || !matched {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "The backup password is missing or incorrect.", "")
		return
	}
	manifest, err := backup.Verify(r.Context(), filename, input.Password, s.adminRestoreLimits())
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "BACKUP_INVALID", "The backup failed verification.", "")
		return
	}
	if manifest.Encrypted && input.ScheduledBackupPassword == "" {
		writeBearerError(w, http.StatusBadRequest, "SCHEDULED_BACKUP_PASSWORD_REQUIRED", "Provide a new scheduled-backup password for future encrypted backups.", "")
		return
	}
	if !manifest.Encrypted && input.ScheduledBackupPassword != "" {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "An unencrypted restore does not accept a scheduled-backup password.", "")
		return
	}
	if s.restoreCoordinator == nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The server restore lifecycle is unavailable.")
		return
	}
	s.auditRequest(r, "backup.restore_requested", principal.Username, map[string]any{"filename": filepath.Base(filename)})
	writeJSON(w, http.StatusAccepted, map[string]any{"success": true, "data": map[string]any{"status": "accepted", "filename": filepath.Base(filename)}})
	s.restoreCoordinator(filename, input.Password, input.ScheduledBackupPassword, principal.Username)
}

func (s *Server) handleAdminBackupSettingsAPI(w http.ResponseWriter, r *http.Request, principal Principal) {
	filename := config.GetConfigPath()
	if filename == "" {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The server configuration path is unavailable.")
		return
	}
	if r.Method == http.MethodGet {
		settings, err := readAdminBackupSettings(filename)
		if err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Backup settings could not be read.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": settings})
		return
	}
	if r.Method != http.MethodPatch {
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	var patch adminBackupSettingsPatch
	if !decodeBackupAPIJSON(w, r, &patch) || (patch.Enabled == nil && patch.Schedule == nil && patch.MaxBackups == nil && patch.KeepWeekly == nil && patch.KeepMonthly == nil && patch.KeepYearly == nil && patch.MaxTotalSize == nil && patch.HourlyEnabled == nil) {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Provide at least one valid backup setting.", "")
		return
	}
	if !validBackupSettingsPatch(patch) {
		writeBearerError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Backup retention settings are invalid.", "")
		return
	}
	if (patch.Enabled != nil || patch.Schedule != nil || patch.HourlyEnabled != nil) && s.scheduler == nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The scheduler is unavailable.")
		return
	}
	settings, err := updateAdminBackupSettings(filename, patch)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Backup settings could not be saved.")
		return
	}
	if patch.Enabled != nil || patch.Schedule != nil {
		if err := s.scheduler.UpdateTask("backup_daily", settings.Schedule, &settings.Enabled); err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Daily backup scheduling could not be updated.")
			return
		}
	}
	if patch.HourlyEnabled != nil {
		if err := s.scheduler.UpdateTask("backup_hourly", "", &settings.HourlyEnabled); err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Hourly backup scheduling could not be updated.")
			return
		}
	}
	s.auditRequest(r, "backup.settings_updated", principal.Username, map[string]any{"hourly_enabled": settings.HourlyEnabled})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": settings})
}

func decodeBackupAPIJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, adminBackupMaxBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return false
	}
	var trailing any
	return errors.Is(decoder.Decode(&trailing), io.EOF)
}

func adminBackupPagination(r *http.Request) (int, int, bool) {
	limit := adminBackupDefaultLimit
	offset := 0
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > adminBackupMaxLimit {
			return 0, 0, false
		}
		limit = parsed
	}
	if value := r.URL.Query().Get("offset"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 0 {
			return 0, 0, false
		}
		offset = parsed
	}
	return limit, offset, true
}

func backupSummary(directory string, candidate backupCandidate) (adminBackupSummary, error) {
	filename := filepath.Join(directory, candidate.name)
	info, err := os.Lstat(filename)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		if err == nil {
			err = errors.New("backup is not a regular file")
		}
		return adminBackupSummary{}, err
	}
	item := adminBackupSummary{ID: candidate.name, Filename: candidate.name, Size: info.Size(), Modified: info.ModTime().UTC(), Date: candidate.date.UTC(), Encrypted: strings.HasSuffix(candidate.name, ".enc"), Type: "full"}
	if strings.Contains(candidate.name, "-daily") || strings.Contains(candidate.name, "-hourly") {
		item.Type = "incremental"
	}
	return item, nil
}

func validBackupID(name string) bool {
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name && !strings.ContainsAny(name, "/\\\\\x00\r\n")
}

func (s *Server) adminBackupDirectory() string {
	if s.backupDirectory != "" {
		return s.backupDirectory
	}
	return paths.GetDefaultPaths().Backup
}

func (s *Server) adminRestoreLimits() backup.Limits {
	if s.cfg == nil {
		return backup.ConfiguredRestoreLimits("", "", 0, 0)
	}
	limits := s.cfg.Server.Restore
	return backup.ConfiguredRestoreLimits(limits.MaxArchiveSize, limits.MaxExpandedSize, limits.MaxFiles, limits.MaxPathLength)
}

func findBackupFilename(directory, name string) (string, error) {
	if !validBackupID(name) {
		return "", os.ErrNotExist
	}
	archives, err := listBackupCandidates(directory)
	if err != nil {
		return "", err
	}
	for _, archive := range archives {
		if archive.name == name {
			return filepath.Join(directory, name), nil
		}
	}
	return "", os.ErrNotExist
}

func isIncrementalBackupName(name string) bool {
	return strings.Contains(name, "-daily") || strings.Contains(name, "-hourly")
}

func backupHasIncremental(directory string) bool {
	archives, err := listBackupCandidates(directory)
	if err != nil {
		return true
	}
	for _, archive := range archives {
		if isIncrementalBackupName(archive.name) {
			return true
		}
	}
	return false
}

func backupPolicyFromFile(filename string) (bool, bool, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return false, false, err
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return false, false, err
	}
	serverConfig, _ := document["server"].(map[string]any)
	complianceConfig, _ := serverConfig["compliance"].(map[string]any)
	compliance := false
	for _, value := range complianceConfig {
		if configuredBackupBool(value) {
			compliance = true
			break
		}
	}
	backupConfig, _ := serverConfig["backup"].(map[string]any)
	encryptionConfig, _ := backupConfig["encryption"].(map[string]any)
	return compliance, configuredBackupBool(encryptionConfig["enabled"]), nil
}

func configuredBackupBool(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		parsed, err := config.ParseBool(typed, false)
		return err == nil && parsed
	default:
		return false
	}
}

func storedBackupPassword(configPath, encryptionKey string) (string, error) {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), "secrets.yml"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var document struct {
		Server struct {
			Backup struct {
				EncryptionPassword string `yaml:"encryption_password"`
			} `yaml:"backup"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		return "", err
	}
	value := document.Server.Backup.EncryptionPassword
	if value == "" {
		return "", nil
	}
	return config.DecryptSecret(encryptionKey, value)
}

func externalBackupTLSPath(appPaths *paths.Paths, configured string) string {
	configured = strings.TrimSpace(configured)
	if configured == "" {
		return ""
	}
	filename := configured
	if !filepath.IsAbs(filename) {
		filename = filepath.Join(appPaths.Config, filename)
	}
	filename = filepath.Clean(filename)
	relative, err := filepath.Rel(appPaths.SSL, filename)
	if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative) {
		return ""
	}
	return filename
}

func readAdminBackupSettings(filename string) (adminBackupSettings, error) {
	document, _, _, err := readBackupYAMLDocument(filename)
	if err != nil {
		return adminBackupSettings{}, err
	}
	root := document.Content[0]
	server := backupYAMLMappingValue(root, "server")
	backupNode := backupYAMLMappingValue(server, "backup")
	retention := backupYAMLMappingValue(backupNode, "retention")
	settings := adminBackupSettings{Enabled: true, Schedule: "0 2 * * *", MaxBackups: 1, MaxTotalSize: "10%"}
	settings.Enabled = backupYAMLBool(backupNode, "enabled", settings.Enabled)
	settings.Schedule = backupYAMLString(backupNode, "schedule", settings.Schedule)
	settings.MaxBackups = backupYAMLInt(retention, "max_backups", settings.MaxBackups)
	settings.KeepWeekly = backupYAMLInt(retention, "keep_weekly", 0)
	settings.KeepMonthly = backupYAMLInt(retention, "keep_monthly", 0)
	settings.KeepYearly = backupYAMLInt(retention, "keep_yearly", 0)
	settings.MaxTotalSize = backupYAMLString(retention, "max_total_size", settings.MaxTotalSize)
	settings.HourlyEnabled = backupYAMLBool(backupNode, "hourly_enabled", false)
	return settings, nil
}

func validBackupSettingsPatch(patch adminBackupSettingsPatch) bool {
	if patch.Schedule != nil && scheduler.ValidateSchedule(*patch.Schedule) != nil {
		return false
	}
	if patch.MaxBackups != nil && (*patch.MaxBackups < 1 || *patch.MaxBackups > 365) {
		return false
	}
	for _, rule := range []struct {
		value *int
		max   int
	}{{patch.KeepWeekly, 52}, {patch.KeepMonthly, 12}, {patch.KeepYearly, 10}} {
		if rule.value != nil && (*rule.value < 0 || *rule.value > rule.max) {
			return false
		}
	}
	if patch.MaxTotalSize != nil {
		value := strings.TrimSpace(*patch.MaxTotalSize)
		if len(value) > 32 || !backup.ValidateRetentionSize(value) {
			return false
		}
	}
	return true
}

func updateAdminBackupSettings(filename string, patch adminBackupSettingsPatch) (adminBackupSettings, error) {
	document, original, existed, err := readBackupYAMLDocument(filename)
	if err != nil {
		return adminBackupSettings{}, err
	}
	root := document.Content[0]
	server := backupEnsureYAMLMapping(root, "server")
	backupNode := backupEnsureYAMLMapping(server, "backup")
	retention := backupEnsureYAMLMapping(backupNode, "retention")
	if patch.Enabled != nil {
		backupSetYAMLValue(backupNode, "enabled", strconv.FormatBool(*patch.Enabled), "!!bool")
	}
	if patch.Schedule != nil {
		backupSetYAMLValue(backupNode, "schedule", strings.TrimSpace(*patch.Schedule), "!!str")
	}
	if patch.MaxBackups != nil {
		backupSetYAMLValue(retention, "max_backups", strconv.Itoa(*patch.MaxBackups), "!!int")
	}
	if patch.KeepWeekly != nil {
		backupSetYAMLValue(retention, "keep_weekly", strconv.Itoa(*patch.KeepWeekly), "!!int")
	}
	if patch.KeepMonthly != nil {
		backupSetYAMLValue(retention, "keep_monthly", strconv.Itoa(*patch.KeepMonthly), "!!int")
	}
	if patch.KeepYearly != nil {
		backupSetYAMLValue(retention, "keep_yearly", strconv.Itoa(*patch.KeepYearly), "!!int")
	}
	if patch.MaxTotalSize != nil {
		backupSetYAMLValue(retention, "max_total_size", strings.TrimSpace(*patch.MaxTotalSize), "!!str")
	}
	if patch.HourlyEnabled != nil {
		backupSetYAMLValue(backupNode, "hourly_enabled", strconv.FormatBool(*patch.HourlyEnabled), "!!bool")
	}
	updated, err := yaml.Marshal(&document)
	if err != nil {
		return adminBackupSettings{}, err
	}
	if err := replaceBackupConfigFile(filename, updated, original, existed); err != nil {
		return adminBackupSettings{}, err
	}
	return readAdminBackupSettings(filename)
}

func readBackupYAMLDocument(filename string) (yaml.Node, []byte, bool, error) {
	data, err := os.ReadFile(filename)
	existed := err == nil
	if errors.Is(err, os.ErrNotExist) {
		data = []byte("server:\n")
	} else if err != nil {
		return yaml.Node{}, nil, false, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return yaml.Node{}, nil, false, err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return yaml.Node{}, nil, false, errors.New("server configuration must be a YAML mapping")
	}
	return document, data, existed, nil
}

func replaceBackupConfigFile(filename string, updated, original []byte, existed bool) error {
	info, err := os.Lstat(filename)
	mode := os.FileMode(0600)
	if err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("server configuration must be a regular file")
		}
		mode = info.Mode().Perm()
	} else if !errors.Is(err, os.ErrNotExist) || existed {
		return err
	}
	directory := filepath.Dir(filename)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".server-backup-*.tmp")
	if err != nil {
		return err
	}
	temporaryName := temporary.Name()
	defer common.RemoveOnReturn(temporaryName, "remove temporary backup settings file")
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(updated); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryName, filename); err != nil {
		return err
	}
	directoryHandle, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(directoryHandle, "close backup settings directory")
	return directoryHandle.Sync()
}

func backupYAMLMappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}

func backupEnsureYAMLMapping(node *yaml.Node, key string) *yaml.Node {
	if child := backupYAMLMappingValue(node, key); child != nil {
		if child.Kind == yaml.MappingNode {
			return child
		}
		child.Kind = yaml.MappingNode
		child.Tag = "!!map"
		child.Value = ""
		child.Content = nil
		return child
	}
	keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	valueNode := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	node.Content = append(node.Content, keyNode, valueNode)
	return valueNode
}

func backupSetYAMLValue(node *yaml.Node, key, value, tag string) {
	if existing := backupYAMLMappingValue(node, key); existing != nil {
		existing.Value = value
		existing.Tag = tag
		return
	}
	node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value})
}

func backupYAMLInt(node *yaml.Node, key string, fallback int) int {
	value := backupYAMLString(node, key, "")
	if parsed, err := strconv.Atoi(value); err == nil {
		return parsed
	}
	return fallback
}

func backupYAMLString(node *yaml.Node, key, fallback string) string {
	value := backupYAMLMappingValue(node, key)
	if value == nil {
		return fallback
	}
	return value.Value
}

func backupYAMLBool(node *yaml.Node, key string, fallback bool) bool {
	value := backupYAMLMappingValue(node, key)
	if value == nil {
		return fallback
	}
	parsed, err := config.ParseBool(value.Value, fallback)
	if err != nil {
		return fallback
	}
	return parsed
}
