package auth

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestTOTPMatchingEncryptionAndRecoveryHashing(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("01234567890123456789"))
	code := totpAt([]byte("01234567890123456789"), time.Now().Unix()/30)
	if _, valid := matchTOTP(secret, code, time.Now()); !valid {
		t.Fatal("matchTOTP rejected a current code")
	}
	if _, valid := matchTOTP(secret, "bad", time.Now()); valid {
		t.Fatal("matchTOTP accepted malformed code")
	}
	cfg := &config.Config{}
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("t", 32)))
	service := &Service{cfg: cfg, recoveryKey: []byte(strings.Repeat("r", 32))}
	encrypted, err := service.encryptTOTPSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := service.decryptTOTPSecret(context.Background(), "user", 1, encrypted, previousTOTPKey{}, nil)
	if err != nil || decrypted != secret {
		t.Fatalf("TOTP secret round trip = %q, %v", decrypted, err)
	}
	if !strings.HasPrefix(encrypted, "enc:v1:") {
		t.Fatalf("TOTP secret format = %q, want enc:v1:", encrypted)
	}
	codeHash := service.hashRecoveryCode("abcd-1234-efgh-5678")
	if codeHash != service.hashRecoveryCode("ABCD1234EFGH5678") {
		t.Fatal("recovery code normalization is inconsistent")
	}
	if codeHash == "ABCD1234EFGH5678" {
		t.Fatal("recovery code was stored in plaintext")
	}
}

func TestTOTPSecretFallbackPersistsCurrentKeyCiphertext(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "totp-key-rotation.db")
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("c", 32)))
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	ctx := context.Background()
	previousKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("p", 32)))
	wrapped, err := config.EncryptSecret(cfg.Server.Security.EncryptionKey, previousKey)
	if err != nil {
		t.Fatalf("wrap previous key: %v", err)
	}
	now := time.Now().UTC()
	for name, value := range map[string]string{
		"encryption_key_previous":       wrapped,
		"encryption_key_previous_until": now.Add(time.Hour).Format(time.RFC3339Nano),
	} {
		if _, err := db.WriteServerExec(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, name, value, now.Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("store previous-key state: %v", err)
		}
	}
	const secret = "JBSWY3DPEHPK3PXP"
	ciphertext, err := config.EncryptSecret(previousKey, secret)
	if err != nil {
		t.Fatalf("encrypt TOTP secret with previous key: %v", err)
	}
	if _, err := db.WriteUsersExec(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,created_at) VALUES(?,?,?,'active',?)`, "user", 41, ciphertext, now.Unix()); err != nil {
		t.Fatalf("store TOTP secret: %v", err)
	}
	service := &Service{db: db, cfg: cfg}
	decrypted, err := service.decryptTOTPSecret(ctx, "user", 41, ciphertext, service.loadPreviousTOTPKey(ctx), nil)
	if err != nil || decrypted != secret {
		t.Fatalf("decrypt TOTP secret = (%q, %v), want migrated value", decrypted, err)
	}
	var migrated string
	if err := db.ReadUsersRow(ctx, `SELECT secret FROM totp_secrets WHERE user_type=? AND user_id=?`, []any{"user", 41}, &migrated); err != nil {
		t.Fatalf("read migrated TOTP secret: %v", err)
	}
	if migrated == ciphertext {
		t.Fatal("TOTP secret ciphertext was not migrated")
	}
	if got, err := config.DecryptSecret(cfg.Server.Security.EncryptionKey, migrated); err != nil || got != secret {
		t.Fatalf("migrated TOTP secret does not use current key: (%q, %v)", got, err)
	}
}
