package server

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestDecryptStoredSecretMigratesPreviousKeyBeforeReturningPlaintext(t *testing.T) {
	configuration := &config.Config{}
	configuration.Server.Database.Driver = "sqlite"
	configuration.Server.Database.Name = filepath.Join(t.TempDir(), "secret-fallback.db")
	configuration.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(repeatByte(3, 32))
	db, err := database.Connect(configuration)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	ctx := context.Background()
	previousKey := base64.StdEncoding.EncodeToString(repeatByte(4, 32))
	wrapped, err := config.EncryptSecret(configuration.Server.Security.EncryptionKey, previousKey)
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

	const plaintext = "persisted sensitive value"
	oldCiphertext, err := config.EncryptSecret(previousKey, plaintext)
	if err != nil {
		t.Fatalf("encrypt with previous key: %v", err)
	}
	server := &Server{cfg: configuration, db: db}
	var persisted string
	got, err := server.decryptStoredSecret(ctx, oldCiphertext, "test_secrets", "row-7", func(_ context.Context, expected, replacement string) error {
		if expected != oldCiphertext {
			t.Fatal("migration callback received unexpected prior ciphertext")
		}
		persisted = replacement
		return nil
	})
	if err != nil || got != plaintext {
		t.Fatalf("decryptStoredSecret() = (%q, %v), want the plaintext", got, err)
	}
	if persisted == "" || persisted == oldCiphertext {
		t.Fatal("fallback read did not persist replacement ciphertext")
	}
	if migrated, err := config.DecryptSecret(configuration.Server.Security.EncryptionKey, persisted); err != nil || migrated != plaintext {
		t.Fatalf("persisted value is not readable by the current key: (%q, %v)", migrated, err)
	}
}

func TestDecryptStoredSecretRequiresPersistenceForFallback(t *testing.T) {
	configuration := &config.Config{}
	configuration.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(repeatByte(5, 32))
	configuration.Server.Database.Driver = "sqlite"
	configuration.Server.Database.Name = filepath.Join(t.TempDir(), "secret-fallback-no-persist.db")
	db, err := database.Connect(configuration)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	previousKey := base64.StdEncoding.EncodeToString(repeatByte(6, 32))
	wrapped, err := config.EncryptSecret(configuration.Server.Security.EncryptionKey, previousKey)
	if err != nil {
		t.Fatalf("wrap previous key: %v", err)
	}
	now := time.Now().UTC()
	for name, value := range map[string]string{
		"encryption_key_previous":       wrapped,
		"encryption_key_previous_until": now.Add(time.Hour).Format(time.RFC3339Nano),
	} {
		if _, err := db.WriteServerExec(context.Background(), `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, name, value, now.Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("store previous-key state: %v", err)
		}
	}
	ciphertext, err := config.EncryptSecret(previousKey, "must not be returned before migration")
	if err != nil {
		t.Fatalf("encrypt with previous key: %v", err)
	}
	server := &Server{cfg: configuration, db: db}
	if plaintext, err := server.decryptStoredSecret(context.Background(), ciphertext, "test_secrets", "row-8", nil); err == nil || plaintext != "" {
		t.Fatalf("fallback without persistence = (%q, %v), want an error and no plaintext", plaintext, err)
	}
}

func repeatByte(value byte, count int) []byte {
	result := make([]byte, count)
	for index := range result {
		result[index] = value
	}
	return result
}
