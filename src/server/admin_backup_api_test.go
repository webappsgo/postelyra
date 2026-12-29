package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/backup"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/paths"
	"github.com/webappsgo/postelyra/src/scheduler"
)

func TestAdminBackupAPIFullLifecycle(t *testing.T) {
	root := t.TempDir()
	configDirectory := filepath.Join(root, "config")
	dataDirectory := filepath.Join(root, "data")
	backupDirectory := filepath.Join(root, "backups")
	for _, directory := range []string{configDirectory, dataDirectory, backupDirectory} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	configPath := filepath.Join(configDirectory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  backup: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })

	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(dataDirectory, "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}

	appPaths := &paths.Paths{Config: configDirectory, Data: dataDirectory, Cache: filepath.Join(root, "cache"), Temp: filepath.Join(root, "tmp"), Log: filepath.Join(root, "log"), Backup: backupDirectory, SSL: filepath.Join(configDirectory, "ssl"), Security: filepath.Join(dataDirectory, "security"), DBDir: dataDirectory}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	s.SetApplicationPaths(appPaths)
	scheduled, err := scheduler.New(db)
	if err != nil {
		t.Fatal(err)
	}
	scheduled.RegisterTask("backup_daily", "Daily Backup", "0 2 * * *", func(context.Context) error { return nil }, true)
	scheduled.RegisterTask("backup_hourly", "Hourly Backup", "@hourly", func(context.Context) error { return nil }, false)
	s.SetScheduler(scheduled)
	t.Cleanup(scheduled.Stop)
	base := "/api/v1/server/administration/backup"
	request := func(method, path, body, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}

	if got := request(http.MethodGet, base, "", ""); got.Code != http.StatusUnauthorized {
		t.Fatalf("backup API without bearer token = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodGet, base, "", "adm_test-token"); got.Code != http.StatusOK || !strings.Contains(compactJSONBody(got.Body.Bytes()), `"total":0`) {
		t.Fatalf("list empty backups = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodGet, base+"?limit=0", "", "adm_test-token"); got.Code != http.StatusBadRequest {
		t.Fatalf("invalid backup pagination = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodGet, base+"/missing.tar.gz", "", "adm_test-token"); got.Code != http.StatusNotFound {
		t.Fatalf("get missing backup = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodPost, base+"/test", `{"backup_file":"missing.tar.gz"}`, "adm_test-token"); got.Code != http.StatusNotFound {
		t.Fatalf("test missing backup = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodPost, base+"/restore", `{"backup_file":"missing.tar.gz","confirm":"RESTORE"}`, "adm_test-token"); got.Code != http.StatusNotFound {
		t.Fatalf("restore missing backup = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodPost, base+"/restore", `{"backup_file":"missing.tar.gz","confirm":"restore"}`, "adm_test-token"); got.Code != http.StatusBadRequest {
		t.Fatalf("restore without typed confirmation = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}

	if got := request(http.MethodGet, base+"/settings", "", "adm_test-token"); got.Code != http.StatusOK || !strings.Contains(compactJSONBody(got.Body.Bytes()), `"max_backups":1`) {
		t.Fatalf("read backup settings = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodPatch, base+"/settings", `{"enabled":false,"schedule":"0 4 * * *","hourly_enabled":true,"max_backups":4,"max_total_size":"2GB"}`, "adm_test-token"); got.Code != http.StatusOK || !strings.Contains(compactJSONBody(got.Body.Bytes()), `"hourly_enabled":true`) || !strings.Contains(compactJSONBody(got.Body.Bytes()), `"schedule":"0 4 * * *"`) {
		t.Fatalf("update backup settings = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if task, err := scheduled.TaskStatus("backup_daily"); err != nil || task.Enabled || task.Schedule != "0 4 * * *" {
		t.Fatalf("daily task after updating backup settings = %#v, %v", task, err)
	}
	if task, err := scheduled.TaskStatus("backup_hourly"); err != nil || !task.Enabled {
		t.Fatalf("hourly task after enabling backup setting = %#v, %v", task, err)
	}
	if got := request(http.MethodPatch, base+"/settings", `{"max_backups":0}`, "adm_test-token"); got.Code != http.StatusBadRequest {
		t.Fatalf("reject invalid backup settings = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	settingsBytes, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(settingsBytes), "enabled: false") || !strings.Contains(string(settingsBytes), `schedule: 0 4 * * *`) || !strings.Contains(string(settingsBytes), "hourly_enabled: true") || !strings.Contains(string(settingsBytes), "max_backups: 4") || strings.Contains(string(settingsBytes), `max_backups: "4"`) {
		t.Fatalf("backup settings were not persisted: %s, %v", settingsBytes, err)
	}
	webPageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/backup", nil)
	webPageRequest.Header.Set("X-Test-Identity", "admin")
	webPageRequest.Header.Set("Accept", "text/html")
	webPageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(webPageResponse, webPageRequest)
	if webPageResponse.Code != http.StatusOK || !strings.Contains(webPageResponse.Body.String(), `action="/server/administration/backup"`) || strings.Contains(webPageResponse.Body.String(), `action="/server/administration/backup/settings"`) || !strings.Contains(webPageResponse.Body.String(), `name="action"`) || !strings.Contains(webPageResponse.Body.String(), `value="create_backup"`) || !strings.Contains(webPageResponse.Body.String(), `value="save_settings"`) {
		t.Fatalf("backup page settings action = %d %s", webPageResponse.Code, compactJSONBody(webPageResponse.Body.Bytes()))
	}
	unchangedSettings, err := readAdminBackupSettings(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"", "&action=unsupported"} {
		invalidBody := "csrf_token=csrf&enabled=1&schedule=0+5+%2A+%2A+%2A&max_backups=6&keep_weekly=1&keep_monthly=1&keep_yearly=1&max_total_size=3GB&hourly_enabled=1" + action
		invalidRequest := httptest.NewRequest(http.MethodPost, "/server/administration/backup", strings.NewReader(invalidBody))
		invalidRequest.Header.Set("X-Test-Identity", "admin")
		invalidRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		invalidResponse := httptest.NewRecorder()
		s.router.ServeHTTP(invalidResponse, invalidRequest)
		if invalidResponse.Code != http.StatusUnprocessableEntity {
			t.Fatalf("reject backup action %q = %d %s", action, invalidResponse.Code, compactJSONBody(invalidResponse.Body.Bytes()))
		}
		currentSettings, readErr := readAdminBackupSettings(configPath)
		if readErr != nil || currentSettings != unchangedSettings {
			t.Fatalf("invalid backup action %q changed settings: %#v, %v", action, currentSettings, readErr)
		}
	}
	webSettingsRequest := httptest.NewRequest(http.MethodPost, "/server/administration/backup", strings.NewReader("csrf_token=csrf&action=save_settings&enabled=1&schedule=0+5+%2A+%2A+%2A&max_backups=6&keep_weekly=1&keep_monthly=1&keep_yearly=1&max_total_size=3GB&hourly_enabled=1"))
	webSettingsRequest.Header.Set("X-Test-Identity", "admin")
	webSettingsRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	webSettingsRequest.Header.Set("Accept", "text/html")
	webSettingsResponse := httptest.NewRecorder()
	s.router.ServeHTTP(webSettingsResponse, webSettingsRequest)
	if webSettingsResponse.Code != http.StatusSeeOther || webSettingsResponse.Header().Get("Location") != "/server/administration/backup?saved=1" {
		t.Fatalf("save backup settings through page action = %d location=%q body=%s", webSettingsResponse.Code, webSettingsResponse.Header().Get("Location"), compactJSONBody(webSettingsResponse.Body.Bytes()))
	}
	webSettings, err := readAdminBackupSettings(configPath)
	if err != nil || !webSettings.Enabled || webSettings.Schedule != "0 5 * * *" || webSettings.MaxBackups != 6 || !webSettings.HourlyEnabled {
		t.Fatalf("backup settings saved through page action = %#v, %v", webSettings, err)
	}

	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index + 1)
	}
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
	createdPath, err := backup.Create(context.Background(), backup.Options{Paths: appPaths, ProjectName: "postelyra", AppVersion: "test", CreatedBy: "panel-user", ConfigFile: configPath, Driver: "sqlite", Database: db})
	if err != nil {
		t.Fatal(err)
	}
	encryptedPath, err := backup.Create(context.Background(), backup.Options{
		Paths: appPaths, ProjectName: "postelyra", AppVersion: "test", CreatedBy: "panel-user",
		ConfigFile: configPath, Driver: "sqlite", Database: db,
		Password: "archive-password", Filename: "postelyra_backup_2099-12-31_235959.tar.gz",
	})
	if err != nil {
		t.Fatalf("create encrypted backup fixture: %v", err)
	}
	filename := filepath.Base(createdPath)

	if got := request(http.MethodPost, base, `{"unexpected":true}`, "adm_test-token"); got.Code != http.StatusBadRequest {
		t.Fatalf("reject malformed create request = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	createdByAPI := request(http.MethodPost, base, `{"filename":"postelyra_backup_api_2025-01-02_010203.tar.gz"}`, "adm_test-token")
	if createdByAPI.Code != http.StatusCreated {
		t.Fatalf("create backup = %d %s", createdByAPI.Code, compactJSONBody(createdByAPI.Body.Bytes()))
	}
	var apiCreated struct {
		Data adminBackupSummary `json:"data"`
	}
	if err := json.Unmarshal(createdByAPI.Body.Bytes(), &apiCreated); err != nil || apiCreated.Data.Filename == "" {
		t.Fatalf("created backup response = %#v, %v", apiCreated, err)
	}
	if got := request(http.MethodGet, base, "", "adm_test-token"); got.Code != http.StatusOK || !strings.Contains(compactJSONBody(got.Body.Bytes()), filename) {
		t.Fatalf("list created backup = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodGet, base+"/"+filename, "", "adm_test-token"); got.Code != http.StatusOK || !strings.Contains(compactJSONBody(got.Body.Bytes()), filename) {
		t.Fatalf("get backup detail = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodGet, base+"/"+filename+"/download", "", "adm_test-token"); got.Code != http.StatusOK || got.Header().Get("Content-Disposition") == "" {
		t.Fatalf("download backup = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodPost, base+"/test", `{"backup_file":"`+filename+`"}`, "adm_test-token"); got.Code != http.StatusOK || !strings.Contains(compactJSONBody(got.Body.Bytes()), `"encrypted":false`) {
		t.Fatalf("test valid backup = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodPost, base+"/test", `{"password":"archive-password"}`, "adm_test-token"); got.Code != http.StatusOK || !strings.Contains(compactJSONBody(got.Body.Bytes()), `"archives":[`) || !strings.Contains(compactJSONBody(got.Body.Bytes()), `"passed":true`) {
		t.Fatalf("test default backup set = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	archiveBytes, err := os.ReadFile(createdPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"postelyra-daily.tar.gz", "postelyra-hourly.tar.gz"} {
		if err := os.WriteFile(filepath.Join(backupDirectory, name), archiveBytes, 0600); err != nil {
			t.Fatalf("create incremental fixture %s: %v", name, err)
		}
	}
	failedSet := request(http.MethodPost, base+"/test", `{"password":"wrong-password"}`, "adm_test-token")
	failedSetBody := compactJSONBody(failedSet.Body.Bytes())
	if failedSet.Code != http.StatusBadRequest || !strings.Contains(failedSetBody, "password_mismatch") || !strings.Contains(failedSetBody, `"passed":false`) || !strings.Contains(failedSetBody, `"passed":true`) {
		t.Fatalf("continue testing after password mismatch = %d %s", failedSet.Code, failedSetBody)
	}
	for _, name := range []string{"postelyra-daily.tar.gz", "postelyra-hourly.tar.gz"} {
		if err := os.Remove(filepath.Join(backupDirectory, name)); err != nil {
			t.Fatal(err)
		}
	}
	var restoredFilename, restoredPassword, restoredScheduledPassword, restoredActor string
	s.SetRestoreCoordinator(func(filename, password, scheduledPassword, actor string) {
		restoredFilename, restoredPassword, restoredScheduledPassword, restoredActor = filename, password, scheduledPassword, actor
	})
	if got := request(http.MethodPost, base+"/restore", `{"backup_file":"`+filename+`","confirm":"RESTORE"}`, "adm_test-token"); got.Code != http.StatusAccepted {
		t.Fatalf("accept verified restore = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if restoredFilename != createdPath || restoredPassword != "" || restoredScheduledPassword != "" || restoredActor != "panel-user" {
		t.Fatalf("restore coordinator input = (%q, %q, %q, %q)", restoredFilename, restoredPassword, restoredScheduledPassword, restoredActor)
	}
	encryptedName := filepath.Base(encryptedPath)
	missingScheduled := request(http.MethodPost, base+"/restore", `{"backup_file":"`+encryptedName+`","password":"archive-password","confirm":"RESTORE"}`, "adm_test-token")
	if missingScheduled.Code != http.StatusBadRequest || !strings.Contains(compactJSONBody(missingScheduled.Body.Bytes()), "SCHEDULED_BACKUP_PASSWORD_REQUIRED") {
		t.Fatalf("encrypted restore without new scheduled password = %d %s", missingScheduled.Code, compactJSONBody(missingScheduled.Body.Bytes()))
	}
	acceptedEncrypted := request(http.MethodPost, base+"/restore", `{"backup_file":"`+encryptedName+`","password":"archive-password","scheduled_backup_password":"next-backup-password","confirm":"RESTORE"}`, "adm_test-token")
	if acceptedEncrypted.Code != http.StatusAccepted || restoredFilename != encryptedPath || restoredPassword != "archive-password" || restoredScheduledPassword != "next-backup-password" {
		t.Fatalf("encrypted restore coordination = %d (%q, %q, %q): %s", acceptedEncrypted.Code, restoredFilename, restoredPassword, restoredScheduledPassword, compactJSONBody(acceptedEncrypted.Body.Bytes()))
	}
	webRestoreRequest := httptest.NewRequest(http.MethodPost, "/server/administration/backup/restore", strings.NewReader("csrf_token=csrf&backup_file="+filename+"&confirm=RESTORE"))
	webRestoreRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	webRestoreRequest.Header.Set("Accept", "text/html")
	webRestoreRequest.Header.Set("X-Test-Identity", "admin")
	webRestoreResponse := httptest.NewRecorder()
	s.handleAdminBackupRestorePage(webRestoreResponse, webRestoreRequest)
	if webRestoreResponse.Code != http.StatusAccepted || restoredFilename != createdPath || restoredActor != "panel-user" || !strings.Contains(webRestoreResponse.Body.String(), `http-equiv="refresh" content="5;url=/server/administration/backup"`) {
		t.Fatalf("web restore coordination = %d (%q, %q): %s", webRestoreResponse.Code, restoredFilename, restoredActor, compactJSONBody(webRestoreResponse.Body.Bytes()))
	}
	webEncryptedMissingPassword := httptest.NewRequest(http.MethodPost, "/server/administration/backup/restore", strings.NewReader("csrf_token=csrf&backup_file="+encryptedName+"&password=archive-password&confirm=RESTORE"))
	webEncryptedMissingPassword.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	webEncryptedMissingPassword.Header.Set("Accept", "text/html")
	webEncryptedMissingPassword.Header.Set("X-Test-Identity", "admin")
	webEncryptedMissingResponse := httptest.NewRecorder()
	s.handleAdminBackupRestorePage(webEncryptedMissingResponse, webEncryptedMissingPassword)
	if webEncryptedMissingResponse.Code != http.StatusBadRequest || !strings.Contains(compactJSONBody(webEncryptedMissingResponse.Body.Bytes()), "scheduled-backup password") {
		t.Fatalf("web encrypted restore without new scheduled password = %d %s", webEncryptedMissingResponse.Code, compactJSONBody(webEncryptedMissingResponse.Body.Bytes()))
	}
	webEncryptedRestore := httptest.NewRequest(http.MethodPost, "/server/administration/backup/restore", strings.NewReader("csrf_token=csrf&backup_file="+encryptedName+"&password=archive-password&scheduled_backup_password=next-backup-password&confirm=RESTORE"))
	webEncryptedRestore.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	webEncryptedRestore.Header.Set("Accept", "text/html")
	webEncryptedRestore.Header.Set("X-Test-Identity", "admin")
	webEncryptedResponse := httptest.NewRecorder()
	s.handleAdminBackupRestorePage(webEncryptedResponse, webEncryptedRestore)
	if webEncryptedResponse.Code != http.StatusAccepted || restoredFilename != encryptedPath || restoredPassword != "archive-password" || restoredScheduledPassword != "next-backup-password" {
		t.Fatalf("web encrypted restore coordination = %d (%q, %q, %q): %s", webEncryptedResponse.Code, restoredFilename, restoredPassword, restoredScheduledPassword, compactJSONBody(webEncryptedResponse.Body.Bytes()))
	}
	incremental := "postelyra-daily.tar.gz"
	if err := os.WriteFile(filepath.Join(backupDirectory, incremental), []byte("incremental fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := request(http.MethodDelete, base+"/"+filename, "", "adm_test-token"); got.Code != http.StatusConflict {
		t.Fatalf("delete full while an incremental exists = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodDelete, base+"/"+incremental, "", "adm_test-token"); got.Code != http.StatusOK {
		t.Fatalf("delete incremental while its full exists = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodDelete, base+"/"+filename, "", "adm_test-token"); got.Code != http.StatusOK || !strings.Contains(compactJSONBody(got.Body.Bytes()), `"deleted"`) {
		t.Fatalf("delete backup = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
	if got := request(http.MethodDelete, base+"/"+apiCreated.Data.Filename, "", "adm_test-token"); got.Code != http.StatusOK {
		t.Fatalf("delete API-created backup = %d %s", got.Code, compactJSONBody(got.Body.Bytes()))
	}
}

func TestAdminBackupAPISettingsRejectMalformedAndPreservesYAML(t *testing.T) {
	directory := t.TempDir()
	filename := filepath.Join(directory, "server.yml")
	content := "server:\n  app_name: Example\n  backup:\n    retention:\n      max_backups: 3\n"
	if err := os.WriteFile(filename, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := updateAdminBackupSettings(filename, adminBackupSettingsPatch{KeepWeekly: intPointer(2)})
	if err != nil || settings.KeepWeekly != 2 || settings.MaxBackups != 3 {
		t.Fatalf("update nested settings = %#v, %v", settings, err)
	}
	updated, err := os.ReadFile(filename)
	if err != nil || !strings.Contains(string(updated), "app_name: Example") {
		t.Fatalf("unrelated YAML was not preserved: %s, %v", updated, err)
	}
	newFilename := filepath.Join(directory, "new", "server.yml")
	createdSettings, err := updateAdminBackupSettings(newFilename, adminBackupSettingsPatch{HourlyEnabled: boolPointer(true)})
	if err != nil || !createdSettings.HourlyEnabled {
		created, _ := os.ReadFile(newFilename)
		t.Fatalf("create configuration with updated settings = %#v, %v; file=%s", createdSettings, err, created)
	}
	if _, err := os.Stat(newFilename); err != nil {
		t.Fatalf("configuration file was not created: %v", err)
	}
}

func intPointer(value int) *int    { return &value }
func boolPointer(value bool) *bool { return &value }
