package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
)

func TestAdminEncryptionKeyPageOffersSensitiveRotationForm(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/encryption", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("encryption page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if !strings.Contains(response.Body.String(), "/security/secrets/encryption_key/rotate") || !strings.Contains(response.Body.String(), "name=\"password\"") || !strings.Contains(response.Body.String(), "Type ROTATE") {
		t.Fatal("encryption page did not expose the required sensitive rotation form")
	}
	s.cfg.Server.Security.EncryptionKeyRotatedAt = "2026-01-02T03:04:05Z"
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "2026") {
		t.Fatalf("encryption page did not display the recorded rotation time: %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestInstallationSecretRotationReencryptsDependentKeyAndKeepsGraceValue(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	old, err := db.EnsureAppSecret("installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	oldEncoded := base64.StdEncoding.EncodeToString(old)
	if err := s.rotateInstallationSecret(t.Context(), "panel-user", "scheduled security maintenance", "192.0.2.10"); err != nil {
		t.Fatalf("rotate installation secret: %v", err)
	}
	var currentEncoded string
	if err := db.ReadServerRow(t.Context(), `SELECT value FROM app_secrets WHERE name=?`, []any{"installation_secret"}, &currentEncoded); err != nil {
		t.Fatal(err)
	}
	if currentEncoded == oldEncoded {
		t.Fatal("installation secret did not change")
	}
	var previousEncoded, expiry string
	if err := db.ReadServerRow(t.Context(), `SELECT value FROM app_secrets WHERE name=?`, []any{"installation_secret_previous"}, &previousEncoded); err != nil {
		t.Fatal(err)
	}
	if err := db.ReadServerRow(t.Context(), `SELECT value FROM app_secrets WHERE name=?`, []any{"installation_secret_previous_until"}, &expiry); err != nil {
		t.Fatal(err)
	}
	if previousEncoded != oldEncoded {
		t.Fatal("previous installation secret was not retained for grace reads")
	}
	until, err := time.Parse(time.RFC3339Nano, expiry)
	if err != nil || time.Until(until) < installationSecretGracePeriod-time.Minute {
		t.Fatalf("previous secret expiry = %q, err=%v", expiry, err)
	}
	var auditIntent int
	if err := db.ReadServerRow(t.Context(), `SELECT COUNT(*) FROM app_secrets WHERE name=?`, []any{"installation_secret_rotation_audit"}, &auditIntent); err != nil {
		t.Fatal(err)
	}
	if auditIntent != 0 {
		t.Fatal("completed rotation retained its audit intent")
	}
	if err := s.rotateInstallationSecret(t.Context(), "panel-user", "second rotation inside grace", "192.0.2.10"); err == nil {
		t.Fatal("second rotation inside grace period was accepted")
	}
}

func TestEncryptionKeyRotationPromotesConfigAndKeepsPreviousKey(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	oldKey := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	if err := db.SetEncryptionKey(oldKey); err != nil {
		t.Fatal(err)
	}
	s.cfg.Server.Security.EncryptionKey = oldKey
	s.cfg.Server.Security.EncryptionKeyVersion = 1
	s.cfg.Security.EncryptionKey = oldKey
	s.cfg.Security.EncryptionKeyVersion = 1
	configPath := filepath.Join(t.TempDir(), "server.yml")
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("security:\n  encryption_key: "+oldKey+"\n  encryption_key_version: 1\n  encryption_key_rotated_at: \"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := s.RotateSecret(t.Context(), "encryption_key", "panel-user", "routine key hygiene", "192.0.2.10"); err != nil {
		t.Fatalf("rotate encryption key: %v", err)
	}
	contents, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	stagePath := secretsPath + ".new"
	if _, err := os.Lstat(stagePath); !os.IsNotExist(err) {
		t.Fatalf("rotation stage remains after promotion: %v", err)
	}
	if strings.Contains(string(contents), oldKey) || s.cfg.Server.Security.EncryptionKey == oldKey || s.cfg.Server.Security.EncryptionKeyVersion != 2 {
		t.Fatal("active configuration or runtime state did not adopt the new key and version")
	}
	wrappedPrevious, err := db.ReadAppSecret(t.Context(), "encryption_key_previous")
	if err != nil {
		t.Fatal(err)
	}
	previousKey, err := config.DecryptSecret(s.cfg.Server.Security.EncryptionKey, wrappedPrevious)
	if err != nil || previousKey != oldKey {
		t.Fatalf("previous encryption key was not wrapped under the new key: err=%v", err)
	}
	var previousUntil string
	if err := db.ReadServerRow(t.Context(), `SELECT value FROM app_secrets WHERE name=?`, []any{"encryption_key_previous_until"}, &previousUntil); err != nil {
		t.Fatal(err)
	}
	until, err := time.Parse(time.RFC3339Nano, previousUntil)
	if err != nil || time.Until(until) < encryptionKeyGracePeriod-time.Minute {
		t.Fatalf("previous key expiry = %q, err=%v", previousUntil, err)
	}
	if err := s.RotateSecret(t.Context(), "encryption_key", "panel-user", "second rotation during grace", "192.0.2.10"); err == nil {
		t.Fatal("second encryption-key rotation during grace was accepted")
	}
}

func TestEncryptionKeyRotationRecoversStagedKeyAfterInterruptedCommit(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	oldKey := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	newKey := base64.StdEncoding.EncodeToString([]byte("abcdef0123456789abcdef0123456789"))
	if err := db.SetEncryptionKey(oldKey); err != nil {
		t.Fatal(err)
	}
	s.cfg.Server.Security.EncryptionKey = oldKey
	s.cfg.Server.Security.EncryptionKeyVersion = 1
	s.cfg.Security.EncryptionKey = oldKey
	s.cfg.Security.EncryptionKeyVersion = 1
	configPath := filepath.Join(t.TempDir(), "server.yml")
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("security:\n  encryption_key: "+oldKey+"\n  encryption_key_version: 1\n  encryption_key_rotated_at: \"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rotatedAt := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := config.StageEncryptionKeyRotationAt(configPath, oldKey, newKey, rotatedAt); err != nil {
		t.Fatal(err)
	}
	intent := secretRotationAuditIntent{Actor: "panel-user", Reason: "interrupted rotation recovery", SourceIP: "local", StartedAt: rotatedAt}
	intentBytes, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteServerExec(t.Context(), `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, "encryption_key_rotation_audit", string(intentBytes), rotatedAt); err != nil {
		t.Fatal(err)
	}

	if err := s.recoverEncryptionKeyRotation(t.Context()); err != nil {
		t.Fatalf("recover staged encryption-key rotation: %v", err)
	}
	if s.cfg.Server.Security.EncryptionKey != newKey || s.cfg.Server.Security.EncryptionKeyVersion != 2 {
		t.Fatal("recovery did not activate the staged key and version")
	}
	contents, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), oldKey) || !strings.Contains(string(contents), newKey) {
		t.Fatal("recovery did not promote the staged secrets file")
	}
	wrappedPrevious, err := db.ReadAppSecret(t.Context(), "encryption_key_previous")
	if err != nil {
		t.Fatal(err)
	}
	previousKey, err := config.DecryptSecret(newKey, wrappedPrevious)
	if err != nil || previousKey != oldKey {
		t.Fatalf("recovery did not retain the previous key for grace reads: err=%v", err)
	}
	var remaining int
	if err := db.ReadServerRow(t.Context(), `SELECT COUNT(*) FROM app_secrets WHERE name=?`, []any{"encryption_key_rotation_audit"}, &remaining); err != nil || remaining != 0 {
		t.Fatalf("recovered rotation intent count=%d error=%v", remaining, err)
	}
	if _, err := os.Lstat(secretsPath + ".new"); !os.IsNotExist(err) {
		t.Fatalf("recovered stage remains after promotion: %v", err)
	}
}

func TestSecretRotationRefusesDegradedClusterNodes(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	if !db.ClusterConfigEnabled() {
		t.Skip("requires a shared remote cluster database")
	}
	s.cfg.Server.Cluster.ClusterID = "cluster-1"
	if _, err := testServerStore(t, db).Exec(`INSERT INTO nodes (id,hostname,status) VALUES ('node-degraded','node.example.test','degraded')`); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureSecretRotationAvailable(t.Context()); err == nil || !strings.Contains(err.Error(), "node-degraded") {
		t.Fatalf("degraded cluster node was not named in refusal: %v", err)
	}
	if _, err := testServerStore(t, db).Exec(`UPDATE nodes SET status='healthy' WHERE id='node-degraded'`); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureSecretRotationAvailable(t.Context()); err != nil {
		t.Fatalf("healthy cluster refused secret rotation: %v", err)
	}
}

func TestInstallationSecretRotationRecoveryClearsAuditIntent(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	intent := `{"actor":"admin","reason":"recovered rotation","source_ip":"local","started_at":"2026-12-16T12:00:00Z"}`
	if _, err := db.WriteServerExec(t.Context(), `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, "installation_secret_rotation_audit", intent, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := s.recoverInstallationSecretRotationAudit(t.Context()); err != nil {
		t.Fatalf("recover installation-secret audit intent: %v", err)
	}
	var remaining int
	if err := db.ReadServerRow(t.Context(), `SELECT COUNT(*) FROM app_secrets WHERE name=?`, []any{"installation_secret_rotation_audit"}, &remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatal("recovered audit intent was not removed after emitting the audit event")
	}
}

func TestAdminSecretRotationRequiresFreshPasswordAndTypedConfirmation(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	hash, err := auth.HashPassword("secret rotation admin password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(id,username,password,enabled) VALUES(7,'panel-user',?,1)`, hash); err != nil {
		t.Fatal(err)
	}
	post := func(values url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/server/administration/security/secrets/installation_secret/rotate", strings.NewReader(values.Encode()))
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	valid := url.Values{"csrf_token": {"csrf"}, "password": {"secret rotation admin password"}, "confirm": {"ROTATE"}, "reason": {"routine key hygiene"}}
	if response := post(url.Values{"csrf_token": {"invalid"}, "password": {"secret rotation admin password"}, "confirm": {"ROTATE"}, "reason": {"routine key hygiene"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid CSRF rotation = %d", response.Code)
	}
	wrongPassword := url.Values{"csrf_token": {"csrf"}, "password": {"incorrect password"}, "confirm": {"ROTATE"}, "reason": {"routine key hygiene"}}
	if response := post(wrongPassword); response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-password rotation = %d", response.Code)
	}
	missingConfirmation := url.Values{"csrf_token": {"csrf"}, "password": {"secret rotation admin password"}, "confirm": {"rotate"}, "reason": {"routine key hygiene"}}
	if response := post(missingConfirmation); response.Code != http.StatusBadRequest {
		t.Fatalf("untyped rotation confirmation = %d", response.Code)
	}
	if response := post(valid); response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/security/keypair?status=secret-rotated" {
		t.Fatalf("confirmed installation secret rotation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
