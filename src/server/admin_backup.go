package server

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/backup"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
	"github.com/webappsgo/postelyra/src/paths"
)

type backupSecretRecord struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (s *Server) handleAdminBackupDeletePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "The backup deletion request is invalid.")
		return
	}
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
		return
	}
	id := chi.URLParam(r, "id")
	if !validBackupID(id) || subtle.ConstantTimeCompare([]byte(r.FormValue("confirm")), []byte(id)) != 1 {
		s.writeFailure(w, r, http.StatusBadRequest, "Type the exact backup id to confirm deletion.")
		return
	}
	directory := s.adminBackupDirectory()
	archives, err := listBackupCandidates(directory)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Backup directory could not be read.")
		return
	}
	found := false
	for _, archive := range archives {
		if subtle.ConstantTimeCompare([]byte(archive.name), []byte(id)) == 1 {
			found = true
			break
		}
	}
	if !found {
		s.writeFailure(w, r, http.StatusNotFound, "The backup was not found.")
		return
	}
	if !isIncrementalBackupName(id) && backupHasIncremental(directory) {
		s.writeFailure(w, r, http.StatusConflict, "A full backup with dependent incremental backups cannot be deleted.")
		return
	}
	filename := filepath.Join(directory, id)
	info, err := os.Lstat(filename)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		s.writeFailure(w, r, http.StatusNotFound, "The backup was not found.")
		return
	}
	if err := os.Remove(filename); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The backup could not be deleted.")
		return
	}
	principal, _ := requestPrincipal(s, r)
	s.auditRequest(r, "backup.deleted", principal.Username, map[string]any{"filename": id, "interface": "web"})
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/backup", http.StatusSeeOther)
}

type backupCandidate struct {
	name string
	date time.Time
	mod  time.Time
}

var errBackupTestPasswordMismatch = errors.New("password_mismatch")

var backupDateInName = regexp.MustCompile(`(_backup_|-(daily|hourly)-?)([0-9]{4}-[0-9]{2}-[0-9]{2})(_([0-9]{6}))?`)

func adminBackupDeleteForms(pagePath string, archives []backupCandidate) []adminForm {
	base := strings.TrimSuffix(pagePath, "/")
	forms := make([]adminForm, 0, len(archives))
	for _, archive := range archives {
		forms = append(forms, adminForm{
			Heading: "Delete " + archive.name,
			Action:  base + "/" + archive.name + "/delete",
			Submit:  "Delete backup",
			Fields:  []adminFormField{{Name: "confirm", Label: "Type the backup id to confirm: " + archive.name, Required: true}},
		})
	}
	return forms
}

func (s *Server) handleAdminBackup(w http.ResponseWriter, r *http.Request) {
	backupDirectory := s.backupDirectory
	if backupDirectory == "" {
		backupDirectory = paths.GetDefaultPaths().Backup
	}
	archives, err := listBackupCandidates(backupDirectory)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Backup directory could not be read.")
		return
	}
	if r.Method == http.MethodGet {
		backupSettings, settingsErr := readAdminBackupSettings(config.GetConfigPath())
		if settingsErr != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Backup settings could not be read.")
			return
		}
		compliance, encryptionEnabled, policyErr := backupPolicyFromFile(config.GetConfigPath())
		if policyErr != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Backup encryption settings could not be read.")
			return
		}
		options := []formOption{{Value: "", Label: "Default backup set", Selected: true}}
		for _, archive := range archives {
			options = append(options, formOption{Value: archive.name, Label: archive.name})
		}
		encryptionStatus := "Disabled"
		if encryptionEnabled {
			encryptionStatus = "Enabled; new backups use the stored password"
		}
		message := ""
		if r.URL.Query().Get("saved") == "1" {
			message = "Backup encryption settings were saved."
		} else if r.URL.Query().Get("created") == "1" {
			message = "Backup created and verified successfully."
		}
		lead := "Manage backup encryption and verify archives without changing live data. Incremental archives are verified with their full base."
		if compliance && !encryptionEnabled {
			lead = "Compliance mode requires an encryption password before backups can run. Set one below."
		}
		s.renderAdminPage(w, r, adminPageData{
			Title: "Backup", Lead: lead, Message: message,
			SectionTitle: "Backup verification", Form: &adminForm{Action: strings.TrimSuffix(r.URL.Path, "/") + "/test", Submit: "Test backup", Fields: []adminFormField{
				{Name: "backup_file", Label: "Archive", Options: options},
				{Name: "password", Label: "Backup password (if encrypted)", Type: "password"},
			}},
			SecondaryForm: &adminForm{Action: strings.TrimSuffix(r.URL.Path, "/") + "/password", Submit: "Save encryption password", Fields: []adminFormField{
				{Name: "current_password", Label: "Current administrator password", Type: "password", Required: true},
				{Name: "password", Label: "New backup encryption password", Type: "password", Required: true},
				{Name: "confirm_password", Label: "Confirm backup encryption password", Type: "password", Required: true},
			}},
			TertiaryForm: &adminForm{Action: r.URL.Path, Submit: "Create backup", Fields: []adminFormField{
				{Name: "action", Type: "hidden", Value: "create_backup"},
				{Name: "password", Label: "Backup password (optional)", Type: "password"},
			}},
			Paragraphs: []string{"The password is encrypted at rest in secrets.yml and is never returned by the API. Old encrypted backups continue to require their original password.", "Restore archives from the form below after verification."},
			Fields:     []pageField{{Label: "Available backups", Value: fmt.Sprint(len(archives))}, {Label: "Encryption", Value: encryptionStatus}},
			AdditionalForms: append(adminBackupDeleteForms(r.URL.Path, archives),
				adminForm{Heading: "Schedule and retention", Action: r.URL.Path, Submit: "Save backup settings", Fields: []adminFormField{
					{Name: "action", Type: "hidden", Value: "save_settings"},
					{Name: "enabled", Label: "Enable daily scheduled backups", Type: "checkbox", Checked: backupSettings.Enabled},
					{Name: "schedule", Label: "Daily backup cron schedule", Value: backupSettings.Schedule, Required: true},
					{Name: "max_backups", Label: "Daily full backups to keep (1–365)", Type: "number", Value: fmt.Sprint(backupSettings.MaxBackups), Required: true},
					{Name: "keep_weekly", Label: "Sunday backups to keep (0–52)", Type: "number", Value: fmt.Sprint(backupSettings.KeepWeekly), Required: true},
					{Name: "keep_monthly", Label: "First-of-month backups to keep (0–12)", Type: "number", Value: fmt.Sprint(backupSettings.KeepMonthly), Required: true},
					{Name: "keep_yearly", Label: "January 1 backups to keep (0–10)", Type: "number", Value: fmt.Sprint(backupSettings.KeepYearly), Required: true},
					{Name: "max_total_size", Label: "Maximum backup storage (for example 10%, 50G, or off)", Value: backupSettings.MaxTotalSize, Required: true},
					{Name: "hourly_enabled", Label: "Enable hourly incremental backups", Type: "checkbox", Checked: backupSettings.HourlyEnabled},
				}},
				adminForm{Heading: "Restore backup", Action: strings.TrimSuffix(r.URL.Path, "/") + "/restore", Submit: "Restore backup", Fields: []adminFormField{
					{Name: "backup_file", Label: "Backup archive", Options: options, Required: true},
					{Name: "password", Label: "Backup password (if encrypted)", Type: "password"},
					{Name: "scheduled_backup_password", Label: "New scheduled-backup password (required for encrypted archives)", Type: "password"},
					{Name: "confirm", Label: "Type RESTORE to confirm", Required: true},
				}},
				adminForm{Heading: "Remove backup encryption password", Action: strings.TrimSuffix(r.URL.Path, "/") + "/password/remove", Submit: "Remove encryption password", Fields: []adminFormField{
					{Name: "current_password", Label: "Current administrator password", Type: "password", Required: true},
				}},
			),
		})
		return
	}
	if r.Method != http.MethodPost {
		s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "Backup test request is invalid.")
		return
	}
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
		return
	}
	requestPath := strings.TrimSuffix(r.URL.Path, "/")
	adminBackupPath := "/server/" + s.cfg.Server.AdminPath + "/backup"
	if requestPath == adminBackupPath+"/password" || requestPath == adminBackupPath+"/password/remove" {
		principal, err := s.verifyAdminSensitivePassword(r.Context(), r, r.FormValue("current_password"))
		if err != nil {
			s.writeFailure(w, r, http.StatusForbidden, "The current administrator password is incorrect.")
			return
		}
		compliance, _, err := backupPolicyFromFile(config.GetConfigPath())
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Backup encryption policy could not be read.")
			return
		}
		password := r.FormValue("password")
		if requestPath == adminBackupPath+"/password" {
			confirmation := r.FormValue("confirm_password")
			if password == "" || subtle.ConstantTimeCompare([]byte(password), []byte(confirmation)) != 1 || len(password) > 1024 || strings.ContainsAny(password, "\r\n\x00") {
				s.writeFailure(w, r, http.StatusUnprocessableEntity, "Backup encryption password confirmation does not match or is invalid.")
				return
			}
		} else {
			if compliance {
				s.writeFailure(w, r, http.StatusConflict, "Compliance requires encrypted backups.")
				return
			}
			password = ""
		}
		if err := config.UpdateBackupEncryptionPassword(s.cfg.Server.Security.EncryptionKey, password, compliance); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Backup encryption settings could not be saved.")
			return
		}
		s.auditRequest(r, "backup.encryption_password_updated", principal.Username, map[string]any{"enabled": password != "", "action": requestPath})
		http.Redirect(w, r, adminBackupPath+"?saved=1", http.StatusSeeOther)
		return
	}
	if requestPath == adminBackupPath {
		switch r.FormValue("action") {
		case "save_settings":
			s.handleAdminBackupRetention(w, r)
			return
		case "create_backup":
			s.createAdminBackup(w, r, backupDirectory)
			return
		default:
			s.writeFailure(w, r, http.StatusUnprocessableEntity, "Choose a supported backup action.")
			return
		}
	}
	if requestPath != adminBackupPath+"/test" {
		s.writeFailure(w, r, http.StatusBadRequest, "Choose a supported backup action.")
		return
	}
	selected := strings.TrimSpace(r.FormValue("backup_file"))
	password := r.FormValue("password")
	var selectedCandidates []backupCandidate
	if selected == "" {
		selectedCandidates = defaultBackupTestCandidates(archives, "postelyra")
	} else {
		for index := range archives {
			if subtle.ConstantTimeCompare([]byte(archives[index].name), []byte(selected)) == 1 {
				selectedCandidates = append(selectedCandidates, archives[index])
				break
			}
		}
	}
	if len(selectedCandidates) == 0 {
		s.renderAdminBackupResult(w, r, "No available backup matches the selection.", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	results := make([]pageField, 0, len(selectedCandidates)*4)
	passed := 0
	for _, candidate := range selectedCandidates {
		archivePath := filepath.Join(backupDirectory, candidate.name)
		archiveResults, manifest, verifyErr := s.verifyAdminBackupArchive(ctx, archivePath, candidate.name, password)
		results = append(results, archiveResults...)
		if verifyErr != nil {
			s.auditRequest(r, "backup.test_failed", backupTestActor(s, r), map[string]interface{}{"filename": candidate.name, "check": "verification"})
			continue
		}
		passed++
		if manifest.Type == "incremental" {
			results = append(results, pageField{Label: "Incremental base", Value: manifest.BaseBackup + " verified and applied", StatusClass: "status-ok"})
		}
		s.auditRequest(r, "backup.test_passed", backupTestActor(s, r), map[string]interface{}{"filename": candidate.name, "type": manifest.Type})
	}
	if passed != len(selectedCandidates) {
		s.renderAdminBackupResult(w, r, fmt.Sprintf("Backup verification failed for %d of %d archive(s).", len(selectedCandidates)-passed, len(selectedCandidates)), results)
		return
	}
	s.renderAdminBackupResult(w, r, fmt.Sprintf("All %d selected backup archive(s) passed verification.", passed), results)
}

func (s *Server) verifyAdminBackupArchive(ctx context.Context, archivePath, archiveName, password string) ([]pageField, backup.Manifest, error) {
	results := []pageField{{Label: "Archive", Value: archiveName}}
	unencrypted, matchErr := backup.PasswordMatchesArchive(archivePath, "")
	if matchErr == nil && unencrypted {
		password = ""
	} else if matchErr == nil {
		var matched bool
		matched, matchErr = backup.PasswordMatchesArchive(archivePath, password)
		if !matched && matchErr == nil {
			matchErr = errBackupTestPasswordMismatch
		}
	}
	if matchErr != nil {
		message := "The backup password is missing or incorrect."
		if !errors.Is(matchErr, errBackupTestPasswordMismatch) {
			message = "The backup encryption header could not be read."
		}
		results = append(results, pageField{Label: "Encryption", Value: message, StatusClass: "status-error"})
		if !errors.Is(matchErr, errBackupTestPasswordMismatch) {
			return results, backup.Manifest{}, matchErr
		}
		return results, backup.Manifest{}, errBackupTestPasswordMismatch
	}
	results = append(results, pageField{Label: "Encryption", Value: "Password accepted", StatusClass: "status-ok"})
	manifest, err := backup.Verify(ctx, archivePath, password, backup.Limits{})
	if err != nil {
		results = append(results, pageField{Label: "Manifest and checksums", Value: "Failed: " + err.Error(), StatusClass: "status-error"})
		return results, backup.Manifest{}, err
	}
	results = append(results, pageField{Label: "Manifest and checksums", Value: "Valid", StatusClass: "status-ok"})
	tempRoot, err := backupTestTempRoot()
	if err != nil {
		results = append(results, pageField{Label: "Content extraction", Value: "Failed to prepare a private temporary directory.", StatusClass: "status-error"})
		return results, backup.Manifest{}, err
	}
	stage, err := os.MkdirTemp(tempRoot, "mail-")
	if err != nil {
		results = append(results, pageField{Label: "Content extraction", Value: "Failed to prepare a private temporary directory.", StatusClass: "status-error"})
		return results, backup.Manifest{}, err
	}
	defer func() {
		if err := os.RemoveAll(stage); err != nil {
			logger.Warn("backup test temporary files could not be removed")
		}
	}()
	contents := filepath.Join(stage, "contents")
	manifest, err = backup.Extract(ctx, archivePath, password, contents, backup.Limits{})
	if err != nil {
		results = append(results, pageField{Label: "Content extraction", Value: "Failed: " + err.Error(), StatusClass: "status-error"})
		return results, backup.Manifest{}, err
	}
	results = append(results, pageField{Label: "Content extraction", Value: "Valid; contents were extracted to private temporary storage", StatusClass: "status-ok"})
	if manifest.Type == "incremental" {
		results = append(results, pageField{Label: "Incremental base", Value: manifest.BaseBackup + " verified and applied", StatusClass: "status-ok"})
	}
	if err := s.verifyBackupPGP(contents, &results); err != nil {
		return results, backup.Manifest{}, err
	}
	return results, manifest, nil
}

func defaultBackupTestCandidates(candidates []backupCandidate, projectName string) []backupCandidate {
	var full []backupCandidate
	var incrementals []backupCandidate
	for _, candidate := range candidates {
		name := strings.TrimSuffix(candidate.name, ".enc")
		if name == projectName+"-daily.tar.gz" || name == projectName+"-hourly.tar.gz" {
			incrementals = append(incrementals, candidate)
			continue
		}
		full = append(full, candidate)
	}
	if len(full) == 0 {
		return nil
	}
	sort.Slice(full, func(i, j int) bool {
		if full[i].date.Equal(full[j].date) {
			return full[i].mod.After(full[j].mod)
		}
		return full[i].date.After(full[j].date)
	})
	selected := []backupCandidate{full[0]}
	return append(selected, incrementals...)
}

func (s *Server) createAdminBackup(w http.ResponseWriter, r *http.Request, backupDirectory string) {
	if s.db == nil || !s.db.HasServerStore() || s.applicationPaths == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Backup storage or database is unavailable.")
		return
	}
	configPath := config.GetConfigPath()
	if configPath == "" {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The server configuration path is unavailable.")
		return
	}
	compliance, encryptionEnabled, err := backupPolicyFromFile(configPath)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Backup encryption policy could not be read.")
		return
	}
	password := r.FormValue("password")
	if len(password) > 1024 || strings.ContainsAny(password, "\r\n\x00") {
		s.writeFailure(w, r, http.StatusBadRequest, "The backup password is invalid.")
		return
	}
	if password == "" {
		password, err = storedBackupPassword(configPath, s.cfg.Server.Security.EncryptionKey)
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "The stored backup password could not be read.")
			return
		}
	}
	if compliance && password == "" || encryptionEnabled && password == "" {
		s.writeFailure(w, r, http.StatusBadRequest, "Set an encryption password before creating backups.")
		return
	}
	appPaths := *s.applicationPaths
	appPaths.Backup = backupDirectory
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	principal, _ := requestPrincipal(s, r)
	filename, err := backup.Create(ctx, backup.Options{
		Paths: &appPaths, ProjectName: "postelyra", AppVersion: currentBuild.Version,
		CreatedBy: principal.Username, ConfigFile: configPath, Driver: s.db.Driver(),
		Database: s.db, Password: password, ComplianceMode: compliance,
		ExternalCert: externalBackupTLSPath(&appPaths, s.cfg.Server.SSL.CertFile),
		ExternalKey:  externalBackupTLSPath(&appPaths, s.cfg.Server.SSL.KeyFile),
	})
	if err != nil {
		logger.Warnf("admin backup creation failed: %v", err)
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The backup could not be created.")
		return
	}
	name := filepath.Base(filename)
	s.auditRequest(r, "backup.created", principal.Username, map[string]any{"filename": name, "encrypted": strings.HasSuffix(name, ".enc")})
	http.Redirect(w, r, r.URL.Path+"?created=1", http.StatusSeeOther)
}

func backupTestActor(s *Server, r *http.Request) string {
	if s.auth != nil {
		if principal, ok := s.auth.Authenticate(r); ok && principal.Kind == "admin" && principal.Username != "" {
			return principal.Username
		}
	}
	return "admin"
}

func (s *Server) verifyBackupPGP(contents string, results *[]pageField) error {
	privatePath := filepath.Join(contents, "security", "pgp.priv.asc.enc")
	publicPath := filepath.Join(contents, "security", "pgp.pub.asc")
	privateCiphertext, privateErr := os.ReadFile(privatePath)
	public, publicErr := os.ReadFile(publicPath)
	if errors.Is(privateErr, os.ErrNotExist) && errors.Is(publicErr, os.ErrNotExist) {
		*results = append(*results, pageField{Label: "OpenPGP keypair", Value: "No project keypair is present; check skipped"})
		return nil
	}
	if privateErr != nil || publicErr != nil {
		*results = append(*results, pageField{Label: "OpenPGP keypair", Value: "Public and encrypted private key files must both be present", StatusClass: "status-error"})
		return errors.New("incomplete OpenPGP keypair")
	}
	secretFile, err := os.ReadFile(filepath.Join(contents, "app_secrets.json"))
	if err != nil {
		*results = append(*results, pageField{Label: "OpenPGP keypair", Value: "Application secrets are missing", StatusClass: "status-error"})
		return err
	}
	var secrets []backupSecretRecord
	if err := json.Unmarshal(secretFile, &secrets); err != nil {
		*results = append(*results, pageField{Label: "OpenPGP keypair", Value: "Application secrets are invalid", StatusClass: "status-error"})
		return err
	}
	var installationSecret []byte
	for _, item := range secrets {
		if item.Name == "installation_secret" {
			installationSecret, err = base64.StdEncoding.DecodeString(item.Value)
			break
		}
	}
	if err != nil || len(installationSecret) != 32 {
		wipeBytes(installationSecret)
		*results = append(*results, pageField{Label: "OpenPGP keypair", Value: "The backup installation secret is missing or invalid", StatusClass: "status-error"})
		return errors.New("invalid backup installation secret")
	}
	defer wipeBytes(installationSecret)
	private, err := decryptSecurityPrivateKey(installationSecret, privateCiphertext)
	if err != nil {
		*results = append(*results, pageField{Label: "OpenPGP keypair", Value: "The private key could not be decrypted with the backup installation secret", StatusClass: "status-error"})
		return err
	}
	defer wipeBytes(private)
	privateFingerprint, err := securityKeyFingerprint(private)
	if err != nil {
		*results = append(*results, pageField{Label: "OpenPGP keypair", Value: "The private key is invalid", StatusClass: "status-error"})
		return err
	}
	publicFingerprint, err := securityKeyFingerprint(public)
	if err != nil || !strings.EqualFold(privateFingerprint, publicFingerprint) {
		*results = append(*results, pageField{Label: "OpenPGP keypair", Value: "Public and private key fingerprints do not match", StatusClass: "status-error"})
		return errors.New("OpenPGP key fingerprints do not match")
	}
	*results = append(*results, pageField{Label: "OpenPGP keypair", Value: "Private key decrypted; public fingerprint matches", StatusClass: "status-ok"})
	return nil
}

func listBackupCandidates(directory string) ([]backupCandidate, error) {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	candidates := make([]backupCandidate, 0)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc") {
			continue
		}
		info, err := os.Lstat(filepath.Join(directory, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		candidate := backupCandidate{name: name, mod: info.ModTime()}
		if match := backupDateInName.FindStringSubmatch(name); len(match) > 3 {
			layout := "2006-01-02"
			value := match[3]
			if len(match) > 5 && match[5] != "" {
				layout = "2006-01-02_150405"
				value += "_" + match[5]
			}
			candidate.date, _ = time.ParseInLocation(layout, value, time.UTC)
		}
		if candidate.date.IsZero() {
			candidate.date = candidate.mod
		}
		candidates = append(candidates, candidate)
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].date.Equal(candidates[j].date) {
			return candidates[i].mod.After(candidates[j].mod)
		}
		return candidates[i].date.After(candidates[j].date)
	})
	return candidates, nil
}

func backupTestTempRoot() (string, error) {
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Path == "" {
		return "", errors.New("module build information is unavailable")
	}
	parts := strings.Split(info.Main.Path, "/")
	if len(parts) < 2 {
		return "", errors.New("module organization cannot be determined")
	}
	organization := parts[len(parts)-2]
	root := filepath.Join(os.TempDir(), organization)
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	if err := os.Chmod(root, 0700); err != nil {
		return "", err
	}
	return root, nil
}

func (s *Server) renderAdminBackupResult(w http.ResponseWriter, r *http.Request, message string, fields []pageField) {
	if s.auth != nil {
		if principal, ok := s.auth.Authenticate(r); ok && principal.Kind == "admin" && principal.ID > 0 {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			success := message == "Backup passed all checks."
			event, kind, title, summary := "backup_failed", "error", "Backup verification failed", "A backup did not pass verification. Review the Test Backup page for details."
			if success {
				event, kind, title, summary = "backup_complete", "success", "Backup verification passed", "A backup passed all verification checks."
			}
			if err := s.createAdminNotification(ctx, principal.ID, event, kind, title, summary, "/server/"+s.cfg.Server.AdminPath+"/backup"); err != nil {
				logger.Warn("backup test notification could not be stored")
			}
		}
	}
	s.renderAdminPage(w, r, adminPageData{Title: "Test Backup", Lead: message, SectionTitle: "Verification results", Message: message, Fields: fields})
}
