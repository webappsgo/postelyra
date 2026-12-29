package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestListBackupCandidatesFiltersAndOrdersArchives(t *testing.T) {
	directory := t.TempDir()
	for _, name := range []string{
		"mail_backup_2025-01-01.tar.gz",
		"mail-daily-2025-01-03.tar.gz.enc",
		"mail-hourly-2025-01-02_010203.tar.gz",
		"not-a-backup.txt",
	} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(directory, "directory_backup_2025-01-04.tar.gz"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(directory, "mail_backup_2025-01-01.tar.gz"), filepath.Join(directory, "link_backup_2025-01-05.tar.gz")); err != nil {
		t.Fatal(err)
	}
	archives, err := listBackupCandidates(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(archives) != 3 || archives[0].name != "mail-daily-2025-01-03.tar.gz.enc" || archives[1].name != "mail-hourly-2025-01-02_010203.tar.gz" || archives[2].name != "mail_backup_2025-01-01.tar.gz" {
		t.Fatalf("backup candidates = %#v", archives)
	}
	if empty, err := listBackupCandidates(filepath.Join(directory, "missing")); err != nil || len(empty) != 0 {
		t.Fatalf("missing backup directory = %#v, %v", empty, err)
	}
	file := filepath.Join(directory, "not-a-directory")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := listBackupCandidates(file); err == nil {
		t.Fatal("listBackupCandidates accepted a regular file as a directory")
	}
}

func TestDefaultBackupTestCandidatesSelectsNewestFullAndAvailableIncrementals(t *testing.T) {
	candidates := []backupCandidate{
		{name: "postelyra_backup_2025-01-01_010101.tar.gz", date: time.Date(2025, 1, 1, 1, 1, 1, 0, time.UTC)},
		{name: "postelyra_backup_2025-01-02_010101.tar.gz.enc", date: time.Date(2025, 1, 2, 1, 1, 1, 0, time.UTC)},
		{name: "postelyra-daily.tar.gz.enc"},
		{name: "postelyra-hourly.tar.gz"},
		{name: "other-daily.tar.gz"},
	}
	got := defaultBackupTestCandidates(candidates, "postelyra")
	want := []string{"postelyra_backup_2025-01-02_010101.tar.gz.enc", "postelyra-daily.tar.gz.enc", "postelyra-hourly.tar.gz"}
	if len(got) != len(want) {
		t.Fatalf("default backup set = %#v, want %#v", got, want)
	}
	for index := range want {
		if got[index].name != want[index] {
			t.Errorf("default backup set[%d] = %q, want %q", index, got[index].name, want[index])
		}
	}
}

func TestCreateAdminBackupFailsClosedWhenStorageIsUnavailable(t *testing.T) {
	server := testServer()
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup", nil)
	response := httptest.NewRecorder()
	server.createAdminBackup(response, request, t.TempDir())
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Backup storage or database is unavailable.") {
		t.Fatalf("backup with unavailable storage = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestVerifyBackupPGPValidatesKeypairAgainstInstallationSecret(t *testing.T) {
	server, db := newRecoveryTestServer(t)
	server.cfg.Server.AppName = "Postelyra Test"
	server.cfg.Server.Contact.Security.Email = "security@example.test"
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(filepath.Join(t.TempDir(), "server.yml"))
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	material, err := server.generateSecurityKeyMaterial()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := db.EnsureAppSecret("installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	defer wipeBytes(secret)
	contents := filepath.Join(t.TempDir(), "contents")
	security := filepath.Join(contents, "security")
	if err := os.MkdirAll(security, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(security, "pgp.priv.asc.enc"), material.privateEncrypted, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(security, "pgp.pub.asc"), material.publicArmored, 0600); err != nil {
		t.Fatal(err)
	}
	secretData, err := json.Marshal([]backupSecretRecord{{Name: "installation_secret", Value: base64.StdEncoding.EncodeToString(secret)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(contents, "app_secrets.json"), secretData, 0600); err != nil {
		t.Fatal(err)
	}
	var results []pageField
	if err := server.verifyBackupPGP(contents, &results); err != nil || len(results) != 1 || results[0].StatusClass != "status-ok" {
		t.Fatalf("valid backup OpenPGP keypair = %#v, %v", results, err)
	}

	if err := os.WriteFile(filepath.Join(security, "pgp.pub.asc"), []byte("not the matching public key"), 0600); err != nil {
		t.Fatal(err)
	}
	results = nil
	if err := server.verifyBackupPGP(contents, &results); err == nil || len(results) != 1 || results[0].StatusClass != "status-error" {
		t.Fatalf("mismatched backup keypair = %#v, %v", results, err)
	}
}

func TestVerifyBackupPGPHandlesAbsentIncompleteAndInvalidMaterial(t *testing.T) {
	server := testServer()
	contents := t.TempDir()
	var results []pageField
	if err := server.verifyBackupPGP(contents, &results); err != nil || len(results) != 1 || !strings.Contains(results[0].Value, "No project keypair") {
		t.Fatalf("absent OpenPGP keypair = %#v, %v", results, err)
	}
	security := filepath.Join(contents, "security")
	if err := os.MkdirAll(security, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(security, "pgp.pub.asc"), []byte("public"), 0600); err != nil {
		t.Fatal(err)
	}
	results = nil
	if err := server.verifyBackupPGP(contents, &results); err == nil || len(results) != 1 || results[0].StatusClass != "status-error" {
		t.Fatalf("incomplete OpenPGP keypair = %#v, %v", results, err)
	}
	if err := os.WriteFile(filepath.Join(security, "pgp.priv.asc.enc"), []byte("ciphertext"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(contents, "app_secrets.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	results = nil
	if err := server.verifyBackupPGP(contents, &results); err == nil || !strings.Contains(results[0].Value, "secrets are invalid") {
		t.Fatalf("malformed backup application secrets = %#v, %v", results, err)
	}
	if err := os.WriteFile(filepath.Join(contents, "app_secrets.json"), []byte(`[]`), 0600); err != nil {
		t.Fatal(err)
	}
	results = nil
	if err := server.verifyBackupPGP(contents, &results); err == nil || !strings.Contains(results[0].Value, "installation secret is missing or invalid") {
		t.Fatalf("missing backup installation secret = %#v, %v", results, err)
	}
}

func TestAdminBackupPageAndSelectionErrors(t *testing.T) {
	server := NewWithAuthenticator(testServer().cfg, nil, panelTestAuth{})
	server.backupDirectory = t.TempDir()
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	archive := "mail_backup_2025-01-01.tar.gz.enc"
	if err := os.WriteFile(filepath.Join(server.backupDirectory, archive), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/backup", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.handleAdminBackup(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Backup") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Daily backup cron schedule") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Sunday backups") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Type RESTORE to confirm") || !strings.Contains(response.Body.String(), "/backup/"+archive+"/delete") {
		t.Fatalf("GET backup test page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	post := func(values string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/server/administration/backup/test", strings.NewReader(values))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "text/plain")
		out := httptest.NewRecorder()
		server.handleAdminBackup(out, req)
		return out
	}
	if response := post("csrf_token=bad"); response.Code != http.StatusForbidden {
		t.Fatalf("backup test without CSRF = %d", response.Code)
	}
	if response := post("csrf_token=csrf&backup_file=missing.tar.gz"); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "No available backup matches") {
		t.Fatalf("unknown backup selection = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := post("csrf_token=csrf&backup_file=" + archive); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "encryption header could not be read") {
		t.Fatalf("invalid encrypted backup = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := post("csrf_token=csrf"); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "encryption header could not be read") {
		t.Fatalf("default backup selection = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	deleteRequest := httptest.NewRequest(http.MethodPost, "/server/administration/backup/"+archive+"/delete", strings.NewReader("csrf_token=csrf&confirm="+archive))
	deleteRequest.Header.Set("X-Test-Identity", "admin")
	deleteRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	deleteResponse := httptest.NewRecorder()
	server.router.ServeHTTP(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusSeeOther {
		t.Fatalf("delete backup action = %d %s", deleteResponse.Code, compactJSONBody(deleteResponse.Body.Bytes()))
	}
	if _, err := os.Stat(filepath.Join(server.backupDirectory, archive)); !os.IsNotExist(err) {
		t.Fatalf("backup remains after deletion, stat error = %v", err)
	}
	root, err := backupTestTempRoot()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("backup temp root permissions = %o, want 700", info.Mode().Perm())
	}
}

func TestAdminBackupEncryptionPasswordPageStoresAndRemovesPassword(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  app_name: Example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(root, "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	currentPassword := "Current admin password 123"
	passwordHash, err := auth.HashPassword(currentPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (id,username,password,role,is_primary,enabled) VALUES (7,'panel-user',?,'admin',1,1)`, passwordHash); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index + 1)
	}
	server := NewWithAuthenticator(cfg, db, panelTestAuth{})
	server.cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
	server.backupDirectory = filepath.Join(root, "backups")
	if err := os.MkdirAll(server.backupDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	post := func(path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Accept", "text/html")
		request.Header.Set("X-Test-Identity", "admin")
		response := httptest.NewRecorder()
		server.handleAdminBackup(response, request)
		return response
	}

	if response := post("/server/administration/backup/password", "csrf_token=bad&current_password=Current+admin+password+123&password=secret&confirm_password=secret"); response.Code != http.StatusForbidden {
		t.Fatalf("password update without CSRF = %d", response.Code)
	}
	if response := post("/server/administration/backup/password", "csrf_token=csrf&current_password=wrong&password=secret&confirm_password=other"); response.Code != http.StatusForbidden {
		t.Fatalf("password update with invalid current password = %d", response.Code)
	}
	if response := post("/server/administration/backup/password", "csrf_token=csrf&current_password=Current+admin+password+123&password=secret&confirm_password=other"); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched password confirmation = %d", response.Code)
	}
	if response := post("/server/administration/backup/password", "csrf_token=csrf&current_password=Current+admin+password+123&password=secret&confirm_password=secret"); response.Code != http.StatusSeeOther {
		t.Fatalf("save backup encryption password = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	secretFile := filepath.Join(root, "secrets.yml")
	secretData, err := os.ReadFile(secretFile)
	if err != nil || strings.Contains(string(secretData), "secret") || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatalf("backup password was not encrypted: %s, %v", secretData, err)
	}
	if response := post("/server/administration/backup/password/remove", "csrf_token=csrf&current_password=Current+admin+password+123"); response.Code != http.StatusSeeOther {
		t.Fatalf("remove backup encryption password = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if secretData, err = os.ReadFile(secretFile); err != nil || strings.Contains(string(secretData), "encryption_password") {
		t.Fatalf("backup password was not removed: %s, %v", secretData, err)
	}

	if err := os.WriteFile(configPath, []byte("server:\n  compliance:\n    gdpr: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if response := post("/server/administration/backup/password/remove", "csrf_token=csrf&current_password=Current+admin+password+123"); response.Code != http.StatusConflict {
		t.Fatalf("compliance mode allowed password removal = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
