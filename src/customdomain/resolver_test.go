package customdomain

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestResolverCacheWildcardAndLifecycleFiltering(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "resolver.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		id     int
		domain string
		wild   int
		verify string
		status string
	}{{1, "example.net", 0, "verified", "active"}, {2, "*.wild.example.net", 1, "verified", "active"}, {3, "pending.example.net", 0, "pending", "pending"}, {4, "suspended.example.net", 0, "verified", "suspended"}} {
		_, err := execUsersForTest(db, `INSERT INTO custom_domains (id,owner_type,owner_id,domain,is_apex,is_wildcard,verification_status,status,verification_token) VALUES (?, 'user', 1, ?, 0, ?, ?, ?, 'secret')`, row.id, row.domain, row.wild, row.verify, row.status)
		if err != nil {
			t.Fatalf("insert test domain %q: %v", row.domain, err)
		}
	}
	resolver, err := NewResolver(db, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	resolver.now = func() time.Time { return now }
	ctx := context.Background()
	for _, test := range []struct{ host, want string }{{"EXAMPLE.NET:443", "example.net"}, {"shop.wild.example.net.", "*.wild.example.net"}} {
		got, err := resolver.Resolve(ctx, test.host)
		if err != nil || got.Name != test.want {
			t.Fatalf("Resolve(%q) = %#v, %v; want %q", test.host, got, err, test.want)
		}
	}
	for _, host := range []string{"pending.example.net", "suspended.example.net", "not-registered.example.net", "deep.shop.wild.example.net"} {
		if _, err := resolver.Resolve(ctx, host); !errors.Is(err, ErrNotFound) {
			t.Errorf("Resolve(%q) = %v, want ErrNotFound", host, err)
		}
	}
	if _, err := resolver.Resolve(ctx, "example.net"); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `UPDATE custom_domains SET status='suspended' WHERE domain='example.net'`); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(ctx, "example.net"); err != nil {
		t.Fatalf("cached resolution before invalidation: %v", err)
	}
	resolver.Invalidate("example.net:443")
	if _, err := resolver.Resolve(ctx, "example.net"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resolution after invalidation = %v, want ErrNotFound", err)
	}
	resolver.cache["expired.example"] = cacheEntry{domain: Domain{Name: "expired.example"}, expires: now}
	resolver.Prune()
	if _, ok := resolver.cache["expired.example"]; ok {
		t.Fatal("Prune retained an expired cache entry")
	}
}
