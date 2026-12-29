package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestNewMigratesLegacyMFASecretsToServerEncryptionKey(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	legacyKey := []byte(strings.Repeat("l", 32))
	legacyValue, err := encryptLegacyMFAFixture(legacyKey, "legacy-totp-secret", "postelyra:totp:v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteServerExec(context.Background(), `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, "totp_encryption_key", base64.StdEncoding.EncodeToString(legacyKey), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO totp_secrets(user_type,user_id,secret,state) VALUES('admin',1,?,'active')`, legacyValue); err != nil {
		t.Fatal(err)
	}
	legacyCredential, err := encryptLegacyMFAFixture(legacyKey, `{"id":"legacy-credential"}`, "postelyra:passkey:v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO passkeys(id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state) VALUES('legacy-id','legacy-credential','admin',1,'Legacy',?,'example.test',?,'active')`, legacyCredential, `{"id":"legacy-credential"}`); err != nil {
		t.Fatal(err)
	}

	if _, err := New(db, cfg); err != nil {
		t.Fatalf("New: %v", err)
	}
	var migrated string
	if err := db.ReadUsersRow(context.Background(), `SELECT secret FROM totp_secrets WHERE user_type='admin' AND user_id=1`, nil, &migrated); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(migrated, "enc:v1:") {
		t.Fatalf("migrated TOTP ciphertext format = %q", migrated)
	}
	plaintext, err := config.DecryptSecret(cfg.Server.Security.EncryptionKey, migrated)
	if err != nil || plaintext != "legacy-totp-secret" {
		t.Fatalf("migrated TOTP plaintext = %q, err=%v", plaintext, err)
	}
	var migratedCredential string
	if err := db.ReadUsersRow(context.Background(), `SELECT public_key FROM passkeys WHERE id='legacy-id'`, nil, &migratedCredential); err != nil {
		t.Fatal(err)
	}
	if migratedCredential != `{"id":"legacy-credential"}` {
		t.Fatalf("migrated passkey JSON = %q", migratedCredential)
	}
	var oldKeyRows int
	if err := db.ReadServerRow(context.Background(), `SELECT COUNT(*) FROM app_secrets WHERE name=?`, []any{"totp_encryption_key"}, &oldKeyRows); err != nil || oldKeyRows != 0 {
		t.Fatalf("legacy TOTP key rows = %d, err=%v", oldKeyRows, err)
	}
}

func TestNewFailsClosedWhenLegacyTOTPKeyIsMissing(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO totp_secrets(user_type,user_id,secret,state) VALUES('admin',1,'v1:unavailable','active')`); err != nil {
		t.Fatal(err)
	}
	if _, err := New(db, cfg); err == nil {
		t.Fatal("New accepted legacy TOTP ciphertext without its key")
	}
	var preserved string
	if err := db.ReadUsersRow(context.Background(), `SELECT secret FROM totp_secrets WHERE user_type='admin' AND user_id=1`, nil, &preserved); err != nil || preserved != "v1:unavailable" {
		t.Fatalf("legacy TOTP ciphertext after failed migration = %q, err=%v", preserved, err)
	}
}

func encryptLegacyMFAFixture(key []byte, plaintext, aad string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plaintext), []byte(aad))
	return "v1:" + base64.RawStdEncoding.EncodeToString(sealed), nil
}
