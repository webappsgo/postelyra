package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestRecoverPrimaryAdminCredentialsPreservesUnrelatedState(t *testing.T) {
	previousConfigPath := config.GetConfigPath()
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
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
	const setupToken = "0123456789abcdef0123456789abcdef"
	const oldProfileToken = "adm_0123456789abcdefghijklmnopqrstuv"
	const unrelatedToken = "adm_zyxwvutsrqponmlkjihgfedcba987654"
	passwordHash, err := HashPassword("previous password 123!")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO admins(id,username,password,email,is_primary) VALUES(1,'steward',?,'admin@example.test',1)`, passwordHash); err != nil {
		t.Fatal(err)
	}
	oldDigest := sha256.Sum256([]byte(oldProfileToken))
	unrelatedDigest := sha256.Sum256([]byte(unrelatedToken))
	if _, err := execUsersForTest(db, `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope) VALUES('admin',1,'old profile',?,?, 'profile'),('admin',1,'other',?,?, 'mail')`, hex.EncodeToString(oldDigest[:]), oldProfileToken[:8], hex.EncodeToString(unrelatedDigest[:]), unrelatedToken[:8]); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO totp_secrets(user_type,user_id,secret,state) VALUES('admin',1,'preserved-encrypted-secret','active')`); err != nil {
		t.Fatal(err)
	}
	if _, err := execServerForTest(db, `INSERT INTO admin_sessions(id,admin_id,ip_address,expires_at) VALUES('session-one',1,'192.0.2.1',4102444800)`); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(setupToken))
	tokenPath := filepath.Join(directory, "setup_token.txt")
	if err := os.WriteFile(tokenPath, []byte("recovery:credentials:"+hex.EncodeToString(digest[:])+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sessionRecorder := httptest.NewRecorder()
	sessionRequest := httptest.NewRequest("GET", "/server/administration", nil)
	if err := service.createSession(sessionRecorder, sessionRequest, account{id: 1, username: "steward", role: "admin", typeName: "admin", enabled: true}); err != nil {
		t.Fatal(err)
	}
	activeSession := httptest.NewRequest("GET", "/server/administration", nil)
	for _, cookie := range sessionRecorder.Result().Cookies() {
		activeSession.AddCookie(cookie)
	}
	if _, ok := service.Authenticate(activeSession); ok {
		t.Fatal("primary administrator session was accepted while credential recovery was pending")
	}
	apiRequest := httptest.NewRequest("GET", "/api/v1/server/administration/profile", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+oldProfileToken)
	if _, ok := service.AuthenticateAPICheck(apiRequest); ok {
		t.Fatal("primary administrator API token was accepted while credential recovery was pending")
	}
	loginRequest := httptest.NewRequest("POST", "/server/auth/login", strings.NewReader("username=steward&password=previous+password+123%21"))
	loginRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := service.Login(httptest.NewRecorder(), loginRequest); err == nil {
		t.Fatal("primary administrator login succeeded while credential recovery was pending")
	}
	type recoveryResult struct {
		token string
		err   error
	}
	start := make(chan struct{})
	results := make(chan recoveryResult, 2)
	for range 2 {
		go func() {
			<-start
			request := httptest.NewRequest("POST", "/server/administration/setup/recovery", nil)
			request.RemoteAddr = "192.0.2.10:1234"
			token, err := service.RecoverPrimaryAdminCredentials(context.Background(), request, setupToken, "new secure administrator password 456!")
			results <- recoveryResult{token: token, err: err}
		}()
	}
	close(start)
	var newToken string
	successes := 0
	for range 2 {
		result := <-results
		if result.err == nil {
			successes++
			newToken = result.token
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent credential recovery successes=%d, want exactly one", successes)
	}
	if newToken == "" || newToken == oldProfileToken {
		t.Fatal("recovery did not return a new profile token")
	}
	var username, email, storedPassword string
	if err := queryUsersForTest(db, `SELECT username,email,password FROM admins WHERE id=1`).Scan(&username, &email, &storedPassword); err != nil {
		t.Fatal(err)
	}
	if username != "steward" || email != "admin@example.test" {
		t.Fatalf("primary administrator identity changed: username=%q email=%q", username, email)
	}
	valid, err := VerifyPassword(storedPassword, "new secure administrator password 456!")
	if err != nil || !valid {
		t.Fatalf("recovered password check: valid=%t err=%v", valid, err)
	}
	var tokenCount, sessionCount, mfaCount int
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM tokens WHERE owner_type='admin' AND owner_id=1 AND scope='profile'`).Scan(&tokenCount); err != nil || tokenCount != 1 {
		t.Fatalf("profile token count=%d err=%v", tokenCount, err)
	}
	newDigest := sha256.Sum256([]byte(newToken))
	var storedTokenHash string
	if err := queryUsersForTest(db, `SELECT token_hash FROM tokens WHERE owner_type='admin' AND owner_id=1 AND scope='profile'`).Scan(&storedTokenHash); err != nil || storedTokenHash != hex.EncodeToString(newDigest[:]) {
		t.Fatalf("replacement profile token hash=%q err=%v", storedTokenHash, err)
	}
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM tokens WHERE owner_type='admin' AND owner_id=1 AND scope='mail'`).Scan(&tokenCount); err != nil || tokenCount != 1 {
		t.Fatalf("unrelated token count=%d err=%v", tokenCount, err)
	}
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM totp_secrets WHERE user_type='admin' AND user_id=1 AND secret='preserved-encrypted-secret' AND state='active'`).Scan(&mfaCount); err != nil || mfaCount != 1 {
		t.Fatalf("MFA state count=%d err=%v", mfaCount, err)
	}
	if err := queryServerForTest(db, `SELECT COUNT(*) FROM admin_sessions WHERE admin_id=1`).Scan(&sessionCount); err != nil || sessionCount != 0 {
		t.Fatalf("session count=%d err=%v", sessionCount, err)
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Fatalf("recovery marker remains: %v", err)
	}
}

func TestSetupTokenScopeRequiresMatchingRecoveryMarker(t *testing.T) {
	previousConfigPath := config.GetConfigPath()
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: sqlite\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config.SetConfigPath(configPath)
	cfg := &config.Config{}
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
	const token = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(token))
	if err := os.WriteFile(filepath.Join(directory, "setup_token.txt"), []byte("recovery:restore:"+hex.EncodeToString(digest[:])+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if scope, err := service.SetupTokenScope(token); err != nil || scope != "restore" {
		t.Fatalf("restore scope=(%q,%v)", scope, err)
	}
	if _, err := service.RecoverPrimaryAdminCredentials(context.Background(), httptest.NewRequest("POST", "/", nil), token, "new secure administrator password 456!"); err == nil {
		t.Fatal("credentials recovery accepted a restore-scoped token")
	}
	if _, err := execUsersForTest(db, `INSERT INTO admins(id,username,password,is_primary) VALUES(1,'steward','preserved-password',1)`); err != nil {
		t.Fatal(err)
	}
	if err := service.ConsumeRestoreSetupToken(httptest.NewRequest("POST", "/server/administration/setup", nil), token); err != nil {
		t.Fatalf("ConsumeRestoreSetupToken: %v", err)
	}
	if err := service.VerifySetupToken(token); err == nil {
		t.Fatal("restore verification token remained valid after consumption")
	}
}
