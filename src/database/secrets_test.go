package database

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestClusterSecretsAreEncryptedAndVersioned(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "cluster-secrets.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.ensureClusterSecretsSchema(); err != nil {
		t.Fatalf("ensure cluster secrets schema: %v", err)
	}
	encryptionKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	ctx := context.Background()
	version, err := db.PutClusterSecret(ctx, "db.password", "private-value", encryptionKey, "node-a")
	if err != nil || version != 1 {
		t.Fatalf("first PutClusterSecret version=%d err=%v", version, err)
	}
	version, err = db.PutClusterSecret(ctx, "db.password", "updated-value", encryptionKey, "node-b")
	if err != nil || version != 2 {
		t.Fatalf("second PutClusterSecret version=%d err=%v", version, err)
	}
	version, err = db.PutClusterSecret(ctx, "server.cache.password", "cache-value", encryptionKey, "node-a")
	if err != nil || version != 3 {
		t.Fatalf("third PutClusterSecret version=%d err=%v", version, err)
	}
	var encrypted string
	if err := testStoreQueryRow(db.serverStore, `SELECT value_enc FROM srv_secrets WHERE `+db.secretKeyColumn()+` = ?`, "db.password").Scan(&encrypted); err != nil {
		t.Fatalf("read stored secret: %v", err)
	}
	if !strings.HasPrefix(encrypted, "enc:v1:") || strings.Contains(encrypted, "updated-value") {
		t.Fatalf("stored secret is not encrypted: %q", encrypted)
	}
	legacyEncryptedKey, err := config.EncryptSecret(encryptionKey, "legacy-encryption-key")
	if err != nil {
		t.Fatalf("encrypt legacy key for migration test: %v", err)
	}
	for _, name := range []string{"security.encryption_key", "security.encryption_key_version", "server.security.encryption_key", "server.security.encryption_key_version"} {
		if _, err := db.serverStore.exec(ctx, `INSERT INTO srv_secrets (`+db.secretKeyColumn()+`,value_enc,version,updated_at,updated_by) VALUES (?,?,?,?,?)`, name, legacyEncryptedKey, 4, "2026-01-01T00:00:00Z", "legacy-node"); err != nil {
			t.Fatalf("insert legacy secret %s: %v", name, err)
		}
	}
	secrets, err := db.LoadClusterSecrets(ctx, encryptionKey, "node-test")
	if err != nil {
		t.Fatalf("LoadClusterSecrets: %v", err)
	}
	if got := secrets["db.password"]; got.Value != "updated-value" || got.Version != 2 {
		t.Fatalf("loaded secret = %#v", got)
	}
	for _, name := range []string{"security.encryption_key", "security.encryption_key_version", "server.security.encryption_key", "server.security.encryption_key_version"} {
		if _, exists := secrets[name]; exists {
			t.Errorf("loaded legacy encryption material %s", name)
		}
		var count int
		if err := testStoreQueryRow(db.serverStore, `SELECT COUNT(*) FROM srv_secrets WHERE `+db.secretKeyColumn()+` = ?`, name).Scan(&count); err != nil || count != 0 {
			t.Errorf("legacy encryption material %s remains in srv_secrets: count=%d err=%v", name, count, err)
		}
	}
	version, err = db.ClusterSecretsVersion(ctx)
	if err != nil || version != 3 {
		t.Fatalf("ClusterSecretsVersion=%d err=%v", version, err)
	}
}

func TestClusterSecretRejectsEncryptionKeyAndMissingNode(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "cluster-secrets-validation.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.ensureClusterSecretsSchema(); err != nil {
		t.Fatalf("ensure cluster secrets schema: %v", err)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, name := range []string{"security.encryption_key", "security.encryption_key_version", "server.security.encryption_key", "server.security.encryption_key_version"} {
		if _, err := db.PutClusterSecret(context.Background(), name, "secret", key, "node-a"); err == nil {
			t.Errorf("encryption material %s must not be stored in srv_secrets", name)
		}
	}
	if _, err := db.PutClusterSecret(context.Background(), "server.cache.password", "secret", key, " "); err == nil {
		t.Fatal("empty node id must be rejected")
	}
}

func TestClusterSecretCompareAndSetRejectsStaleVersion(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "cluster-secret-cas.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.ensureClusterSecretsSchema(); err != nil {
		t.Fatalf("ensure cluster secrets schema: %v", err)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	ctx := context.Background()
	if _, err := db.PutClusterSecretAtVersion(ctx, "server.token", `"first"`, key, "node-a", 0); err != nil {
		t.Fatalf("insert absent cluster secret: %v", err)
	}
	if _, err := db.PutClusterSecretAtVersion(ctx, "server.token", `"stale"`, key, "node-b", 0); !errors.Is(err, ErrClusterSecretConflict) {
		t.Fatalf("stale write error = %v, want ErrClusterSecretConflict", err)
	}
	secrets, err := db.LoadClusterSecrets(ctx, key, "node-test")
	if err != nil {
		t.Fatalf("LoadClusterSecrets: %v", err)
	}
	if got := secrets["server.token"].Value; got != `"first"` {
		t.Fatalf("stale write replaced secret with %q", got)
	}
}

func TestLoadPreviousEncryptionKeyRequiresCompleteWrappedUnexpiredState(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "previous-encryption-key.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	ctx := context.Background()
	currentKey := base64.StdEncoding.EncodeToString(bytesOf(1, 32))
	previousKey := base64.StdEncoding.EncodeToString(bytesOf(2, 32))
	now := time.Date(2026, time.December, 17, 12, 0, 0, 0, time.UTC)
	if key, ok, err := db.LoadPreviousEncryptionKey(ctx, currentKey, now); err != nil || ok || key != "" {
		t.Fatalf("missing previous key = (%q, %t, %v), want empty state", key, ok, err)
	}

	wrapped, err := config.EncryptSecret(currentKey, previousKey)
	if err != nil {
		t.Fatalf("wrap previous key: %v", err)
	}
	put := func(name, value string) {
		t.Helper()
		if _, err := db.WriteServerExec(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, name, value, now.Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("store previous-key state: %v", err)
		}
	}
	put("encryption_key_previous", wrapped)
	put("encryption_key_previous_until", now.Add(time.Hour).Format(time.RFC3339Nano))
	key, ok, err := db.LoadPreviousEncryptionKey(ctx, currentKey, now)
	if err != nil || !ok || key != previousKey {
		t.Fatalf("active previous key = (%q, %t, %v), want the unwrapped key", key, ok, err)
	}

	if _, err := db.WriteServerExec(ctx, `UPDATE app_secrets SET value=? WHERE name=?`, now.Format(time.RFC3339Nano), "encryption_key_previous_until"); err != nil {
		t.Fatalf("expire previous-key state: %v", err)
	}
	if key, ok, err := db.LoadPreviousEncryptionKey(ctx, currentKey, now); err != nil || ok || key != "" {
		t.Fatalf("expired previous key = (%q, %t, %v), want unavailable", key, ok, err)
	}

	if _, err := db.WriteServerExec(ctx, `UPDATE app_secrets SET value=? WHERE name=?`, "invalid-expiry", "encryption_key_previous_until"); err != nil {
		t.Fatalf("corrupt expiry: %v", err)
	}
	if _, _, err := db.LoadPreviousEncryptionKey(ctx, currentKey, now); err == nil {
		t.Fatal("invalid expiry metadata must fail closed")
	}

	if _, err := db.WriteServerExec(ctx, `DELETE FROM app_secrets WHERE name=?`, "encryption_key_previous_until"); err != nil {
		t.Fatalf("remove expiry row: %v", err)
	}
	if _, _, err := db.LoadPreviousEncryptionKey(ctx, currentKey, now); err == nil {
		t.Fatal("incomplete previous-key state must fail closed")
	}
}

func bytesOf(value byte, count int) []byte {
	result := make([]byte, count)
	for index := range result {
		result[index] = value
	}
	return result
}

func TestLoadClusterSecretsMigratesPreviousKeyCiphertextBeforeReturning(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "cluster-secret-rotation.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	if err := db.ensureClusterSecretsSchema(); err != nil {
		t.Fatalf("ensureClusterSecretsSchema: %v", err)
	}
	ctx := context.Background()
	currentKey := base64.StdEncoding.EncodeToString(bytesOf('c', 32))
	previousKey := base64.StdEncoding.EncodeToString(bytesOf('p', 32))
	wrapper, err := config.EncryptSecret(currentKey, previousKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for name, value := range map[string]string{
		"encryption_key_previous":       wrapper,
		"encryption_key_previous_until": now.Add(time.Hour).Format(time.RFC3339Nano),
	} {
		if _, err := db.WriteServerExec(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, name, value, now.Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("store previous-key state: %v", err)
		}
	}
	const name = "server.email.smtp.password"
	const secret = "smtp-private-password"
	version, err := db.PutClusterSecret(ctx, name, secret, previousKey, "node-old")
	if err != nil {
		t.Fatalf("store previous-key cluster secret: %v", err)
	}
	secrets, err := db.LoadClusterSecrets(ctx, currentKey, "node-current")
	if err != nil {
		t.Fatalf("load and migrate cluster secrets: %v", err)
	}
	entry, ok := secrets[name]
	if !ok || entry.Value != secret || entry.Version <= version {
		t.Fatalf("migrated cluster secret = %#v, present=%t, initial version=%d", entry, ok, version)
	}
	var encrypted string
	if err := testStoreQueryRow(db.serverStore, `SELECT value_enc FROM srv_secrets WHERE `+db.secretKeyColumn()+`=?`, name).Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	if migrated, err := config.DecryptSecret(currentKey, encrypted); err != nil || migrated != secret {
		t.Fatalf("persisted cluster secret was not migrated to the current key: %v", err)
	}
}
