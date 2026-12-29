package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestSetupConsumesTokenCreatesHashedCredentialsAndLogin(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: sqlite\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config.SetConfigPath(configPath)
	cfg := &config.Config{}
	cfg.Server.AppName = "postelyra"
	cfg.Server.Timezone = "UTC"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(directory, "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	const setupToken = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(setupToken))
	setupTokenPath := filepath.Join(directory, "setup_token.txt")
	if err := os.WriteFile(setupTokenPath, []byte(hex.EncodeToString(digest[:])+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	service, err := New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.VerifySetupToken(setupToken); err != nil {
		t.Fatalf("VerifySetupToken valid token: %v", err)
	}
	request := httptest.NewRequest("POST", "/server/administration/setup", nil)
	request.RemoteAddr = "192.0.2.10:1234"
	if _, err := service.CompleteSetup(httptest.NewRecorder(), request, SetupInput{
		Token: setupToken, Username: "settings", Email: "admin@example.test",
		Password: "correct horse battery staple 123!", AppName: "Mail Admin",
		Mode: "production", Timezone: "UTC", HTTPSMode: "disabled",
	}); err == nil {
		t.Fatal("setup accepted an admin username that collides with a fixed admin route")
	}
	response := httptest.NewRecorder()
	result, err := service.CompleteSetup(response, request, SetupInput{
		Token: setupToken, Username: "steward", Email: "admin@example.test",
		Password: "correct horse battery staple 123!", AppName: "Mail Admin",
		Mode: "production", Timezone: "UTC", HTTPSMode: "disabled",
	})
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	if len(result.APIToken) != 36 || !strings.HasPrefix(result.APIToken, "adm_") {
		t.Fatalf("generated API token length = %d", len(result.APIToken))
	}
	if _, err := os.Stat(setupTokenPath); !os.IsNotExist(err) {
		t.Fatalf("setup token file still exists: %v", err)
	}
	var passwordHash, tokenHash string
	if err := queryUsersForTest(db, "SELECT password FROM admins WHERE username = ?", "steward").Scan(&passwordHash); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(passwordHash, "$argon2id$") {
		t.Fatalf("admin password is not Argon2id: %q", passwordHash)
	}
	apiDigest := sha256.Sum256([]byte(result.APIToken))
	if err := queryUsersForTest(db, "SELECT token_hash FROM tokens WHERE owner_type = 'admin'").Scan(&tokenHash); err != nil {
		t.Fatal(err)
	}
	if tokenHash != hex.EncodeToString(apiDigest[:]) || tokenHash == result.APIToken {
		t.Fatal("API token was not stored only as a SHA-256 hash")
	}
	apiRequest := httptest.NewRequest("GET", "/api/v1/server/administration/steward/profile", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+result.APIToken)
	apiPrincipal, ok := service.AuthenticateAPI(apiRequest)
	if !ok || apiPrincipal.ID == 0 || apiPrincipal.Kind != "admin" || apiPrincipal.Scope != "global" {
		t.Fatalf("API bearer authentication = (%#v, %v)", apiPrincipal, ok)
	}
	var lastUsed int64
	if err := queryUsersForTest(db, "SELECT last_used_at FROM tokens WHERE owner_type = 'admin'").Scan(&lastUsed); err != nil || lastUsed == 0 {
		t.Fatalf("API token last_used_at = %d, err=%v", lastUsed, err)
	}
	if _, ok := service.AuthenticateAPICheck(apiRequest); !ok {
		t.Fatal("side-effect-free API token check rejected a valid token")
	}
	var checkedLastUsed int64
	if err := queryUsersForTest(db, "SELECT last_used_at FROM tokens WHERE owner_type = 'admin'").Scan(&checkedLastUsed); err != nil || checkedLastUsed != lastUsed {
		t.Fatalf("API token check changed last_used_at from %d to %d, err=%v", lastUsed, checkedLastUsed, err)
	}
	if _, err := execUsersForTest(db, "UPDATE tokens SET expires_at = ? WHERE owner_type = 'admin'", time.Now().Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if _, ok := service.AuthenticateAPI(apiRequest); ok {
		t.Fatal("expired API token was accepted")
	}
	apiRequest.Header.Set("Authorization", "Bearer malformed")
	if _, ok := service.AuthenticateAPI(apiRequest); ok {
		t.Fatal("malformed API token was accepted")
	}
	loginRequest := httptest.NewRequest("POST", "/server/auth/login", strings.NewReader("username=steward&password=correct+horse+battery+staple+123%21&remember_me=true"))
	loginRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRequest.RemoteAddr = "192.0.2.10:1234"
	loginResponse := httptest.NewRecorder()
	if err := service.Login(loginResponse, loginRequest); err != nil {
		t.Fatalf("Login after setup: %v", err)
	}
	cookies := loginResponse.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("login cookie count = %d", len(cookies))
	}
	if cookies[0].MaxAge < 29*24*60*60 || cookies[0].MaxAge > 30*24*60*60 {
		t.Fatalf("login cookie Max-Age = %d, want fixed 30 days", cookies[0].MaxAge)
	}
	loginRequest.AddCookie(cookies[0])
	principal, ok := service.Authenticate(loginRequest)
	if !ok || principal.Username != "steward" || principal.Kind != "admin" {
		t.Fatalf("authenticated setup account = (%#v, %v)", principal, ok)
	}
	if required, err := service.SetupRequired(); err != nil || required {
		t.Fatalf("SetupRequired = (%v, %v)", required, err)
	}
}

func TestSetupRecoveryReplacesPrimaryCredentials(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: sqlite\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config.SetConfigPath(configPath)
	cfg := &config.Config{}
	cfg.Server.AppName = "postelyra"
	cfg.Server.Timezone = "UTC"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(directory, "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	service, err := New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	const firstToken = "0123456789abcdef0123456789abcdef"
	writeTestSetupToken(t, directory, firstToken)
	request := httptest.NewRequest("POST", "/server/administration/setup", nil)
	if _, err := service.CompleteSetup(httptest.NewRecorder(), request, SetupInput{Token: firstToken, Username: "steward", Email: "admin@example.test", Password: "correct horse battery staple 123!", AppName: "Mail Admin", Mode: "production", Timezone: "UTC", HTTPSMode: "disabled"}); err != nil {
		t.Fatalf("initial setup: %v", err)
	}
	var primaryID int64
	if err := queryUsersForTest(db, "SELECT id FROM admins WHERE is_primary = 1").Scan(&primaryID); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, "UPDATE admins SET password = '' WHERE id = ?", primaryID); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, "DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ?", primaryID); err != nil {
		t.Fatal(err)
	}
	const recoveryToken = "abcdef0123456789abcdef0123456789"
	writeTestSetupToken(t, directory, recoveryToken)
	if required, err := service.SetupRequired(); err != nil || !required {
		t.Fatalf("SetupRequired after recovery reset = (%v, %v)", required, err)
	}
	result, err := service.CompleteSetup(httptest.NewRecorder(), request, SetupInput{Token: recoveryToken, Username: "steward", Email: "admin@example.test", Password: "another correct horse battery 456!", AppName: "Mail Admin", Mode: "production", Timezone: "UTC", HTTPSMode: "disabled"})
	if err != nil {
		t.Fatalf("recovery setup: %v", err)
	}
	if result.APIToken == "" {
		t.Fatal("recovery setup did not issue a replacement API token")
	}
	var recoveredID int64
	var password string
	if err := queryUsersForTest(db, "SELECT id, password FROM admins WHERE is_primary = 1").Scan(&recoveredID, &password); err != nil {
		t.Fatal(err)
	}
	if recoveredID != primaryID || !strings.HasPrefix(password, "$argon2id$") {
		t.Fatalf("recovered primary admin = id %d, password %q", recoveredID, password)
	}
	if required, err := service.SetupRequired(); err != nil || required {
		t.Fatalf("SetupRequired after recovery = (%v, %v)", required, err)
	}
}

func writeTestSetupToken(t *testing.T, directory, token string) {
	t.Helper()
	digest := sha256.Sum256([]byte(token))
	if err := os.WriteFile(filepath.Join(directory, "setup_token.txt"), []byte(hex.EncodeToString(digest[:])+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestSetBackupSecretEncryptsPasswordAtRest(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "secrets.yml")
	key := "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	if err := setBackupSecret(filename, key, "backup-secret-value"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "backup-secret-value") {
		t.Fatal("backup password was written in plaintext")
	}
	index := strings.Index(string(data), "enc:v1:")
	if index < 0 {
		t.Fatalf("encrypted backup password is missing: %s", data)
	}
	encrypted := strings.TrimSpace(strings.SplitN(string(data[index:]), "\n", 2)[0])
	password, err := config.DecryptSecret(key, encrypted)
	if err != nil || password != "backup-secret-value" {
		t.Fatalf("decrypted backup password = (%q, %v)", password, err)
	}
}
