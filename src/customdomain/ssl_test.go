package customdomain

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"golang.org/x/crypto/acme/autocert"
)

func TestACMEDatabaseCacheEncryptsAndDeletesEntries(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "acme-cache.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(db)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	if err := manager.ConfigureACME("admin@example.net", true, key, 12, true); err != nil {
		t.Fatal(err)
	}
	cache := manager.acme.Cache
	ctx := context.Background()
	if _, err := cache.Get(ctx, "account+key"); !errors.Is(err, autocert.ErrCacheMiss) {
		t.Fatalf("missing cache entry = %v, want cache miss", err)
	}
	secret := []byte("autocert-private-state")
	if err := cache.Put(ctx, "account+key", secret); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := queryServerForTest(db, `SELECT value FROM app_secrets WHERE name=?`, "acme_cache_"+hashCacheKey("account+key")).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, string(secret)) || !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatalf("stored ACME cache value is not encrypted: %q", stored)
	}
	loaded, err := cache.Get(ctx, "account+key")
	if err != nil || string(loaded) != string(secret) {
		t.Fatalf("loaded cache = %q, %v", loaded, err)
	}
	previousKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("p", 32)))
	wrappedPreviousKey, err := config.EncryptSecret(key, previousKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for name, value := range map[string]string{
		"encryption_key_previous":       wrappedPreviousKey,
		"encryption_key_previous_until": now.Add(time.Hour).Format(time.RFC3339Nano),
	} {
		if _, err := db.WriteServerExec(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, name, value, now.Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("store previous-key state: %v", err)
		}
	}
	previousCiphertext, err := config.EncryptSecret(previousKey, string(secret))
	if err != nil {
		t.Fatal(err)
	}
	cacheName := "acme_cache_" + hashCacheKey("account+key")
	if _, err := db.WriteServerExec(ctx, `UPDATE app_secrets SET value=? WHERE name=?`, previousCiphertext, cacheName); err != nil {
		t.Fatal(err)
	}
	loaded, err = cache.Get(ctx, "account+key")
	if err != nil || string(loaded) != string(secret) {
		t.Fatalf("previous-key cache value = %q, %v", loaded, err)
	}
	if err := queryServerForTest(db, `SELECT value FROM app_secrets WHERE name=?`, cacheName).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if migrated, err := config.DecryptSecret(key, stored); err != nil || migrated != string(secret) {
		t.Fatalf("ACME cache value was not migrated to the current key: %v", err)
	}
	if err := cache.Delete(ctx, "account+key"); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Get(ctx, "account+key"); !errors.Is(err, autocert.ErrCacheMiss) {
		t.Fatalf("deleted cache entry = %v, want cache miss", err)
	}
}

func TestACMEHostPolicyRequiresVerifiedActiveOwnedDomain(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "acme-policy.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(db)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	if err := manager.ConfigureACME("", false, key, 7, false); err != nil {
		t.Fatal(err)
	}
	if err := manager.acmeHostPolicy(context.Background(), "missing.example.net"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown host policy = %v, want ErrNotFound", err)
	}
	_, err = execUsersForTest(db, `INSERT INTO custom_domains (owner_type,owner_id,domain,verification_status,verification_token,status) VALUES ('user',7,'pending.example.net','pending','hidden','pending')`)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.acmeHostPolicy(context.Background(), "pending.example.net"); !errors.Is(err, ErrDomainUnavailable) {
		t.Fatalf("pending host policy = %v, want ErrDomainUnavailable", err)
	}
}
