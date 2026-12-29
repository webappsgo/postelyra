package customdomain

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestPendingVerificationRetryAndExpiredCleanup(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "maintenance.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO users (id,username,password) VALUES (7,'alice','hash')`); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(db)
	if err != nil {
		t.Fatal(err)
	}
	allow := config.Boolean(true)
	manager.Configure(config.CustomDomainsConfig{AllowSubdomain: &allow, VerificationTTL: "1h"})
	now := time.Now().UTC()
	manager.now = func() time.Time { return now }
	manager.SetTXTLookup(func(context.Context, string) ([]string, error) { return nil, nil })
	item, _, err := manager.Create(context.Background(), "user", 7, "mail.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.RetryPending(context.Background()); err != nil {
		t.Fatalf("RetryPending without a published TXT record: %v", err)
	}
	var checks int
	if err := queryUsersForTest(db, `SELECT check_count FROM custom_domains WHERE id=?`, item.ID).Scan(&checks); err != nil || checks != 1 {
		t.Fatalf("verification retry count = %d, %v", checks, err)
	}
	now = now.Add(2 * time.Hour)
	removed, err := manager.CleanupExpired(context.Background())
	if err != nil || removed != 1 {
		t.Fatalf("CleanupExpired = (%d, %v), want (1, nil)", removed, err)
	}
	if _, err := manager.Get(context.Background(), "user", 7, item.Name); err != ErrNotFound {
		t.Fatalf("Get after expiry cleanup = %v, want ErrNotFound", err)
	}
}
