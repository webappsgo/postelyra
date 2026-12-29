package customdomain

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestDomainVerificationLifecycleIsOwnerScoped(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "custom-domains.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `INSERT INTO orgs (id,slug,name,owner_id) VALUES (3,'acme','Acme',7)`); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(db)
	if err != nil {
		t.Fatal(err)
	}
	allow := config.Boolean(true)
	manager.Configure(config.CustomDomainsConfig{AllowApex: &allow, AllowSubdomain: &allow, VerificationTTL: "24h"})
	manager.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
	var txt []string
	manager.lookupTXT = func(_ context.Context, name string) ([]string, error) {
		if name != "_verify.mail.example.net" {
			t.Errorf("TXT lookup name = %q", name)
		}
		return txt, nil
	}
	ctx := context.Background()
	item, token, err := manager.Create(ctx, "org", 3, "Mail.Example.Net.")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if item.Name != "mail.example.net" || item.Status != "pending" || item.VerificationStatus != "pending" || len(token) < 40 || !strings.HasPrefix(token, "verify_") {
		t.Fatalf("created domain = %#v, token length %d", item, len(token))
	}
	if _, _, err := manager.Create(ctx, "org", 3, "mail.example.net"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate Create = %v, want ErrConflict", err)
	}
	if _, _, err := manager.Create(ctx, "org", 99, "other.example.net"); !errors.Is(err, ErrDenied) {
		t.Fatalf("Create for missing owner = %v, want ErrDenied", err)
	}
	if _, _, err := manager.Create(ctx, "org", 3, "host.local"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Create for reserved domain = %v, want ErrNotFound", err)
	}
	if _, err := manager.Verify(ctx, "org", 4, item.Name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-owner Verify = %v, want ErrNotFound", err)
	}
	if _, err := manager.Verify(ctx, "org", 3, item.Name); err == nil {
		t.Fatal("Verify accepted a missing TXT token")
	}
	items, err := manager.List(ctx, "org", 3)
	if err != nil || len(items) != 1 || items[0].CheckCount != 1 || items[0].Status != "pending" {
		t.Fatalf("List after failed verification = %#v, %v", items, err)
	}
	txt = []string{"unrelated", token}
	verified, err := manager.Verify(ctx, "org", 3, item.Name)
	if err != nil || verified.VerificationStatus != "verified" || verified.Status != "active" || verified.VerifiedAt == nil || !verified.VerifiedAt.Equal(time.Unix(1_700_000_000, 0).UTC()) {
		t.Fatalf("Verify = %#v, %v", verified, err)
	}
	txt = nil
	rechecked, err := manager.Verify(ctx, "org", 3, item.Name)
	if !errors.Is(err, ErrTXTRecordMissing) || rechecked.VerificationStatus != "pending" {
		t.Fatalf("ownership recheck without TXT proof = %#v, %v; want pending and ErrTXTRecordMissing", rechecked, err)
	}
	if err := manager.Delete(ctx, "org", 3, item.Name); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := manager.Get(ctx, "org", 3, item.Name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Delete = %v, want ErrNotFound", err)
	}
}

func TestNormalizeDomainAndOwnershipValidation(t *testing.T) {
	for _, value := range []string{"", "localhost", "127.0.0.1", "*.example.net", "-bad.example.net", "bad-.example.net", "bad..example.net", "host.example.test", "host.example.invalid", "host.example.local"} {
		if _, err := normalizeDomain(value); !errors.Is(err, ErrNotFound) {
			t.Errorf("normalizeDomain(%q) error = %v, want ErrNotFound", value, err)
		}
	}
	for _, value := range []string{"example.net", "mail.example.net"} {
		if normalized, err := normalizeDomain(value); err != nil || normalized != value {
			t.Errorf("normalizeDomain(%q) = %q, %v", value, normalized, err)
		}
	}
	if _, err := NewManager(nil); err == nil {
		t.Fatal("NewManager accepted a nil database")
	}
}

func TestDomainPolicyLimitsWildcardAndVerificationExpiry(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "custom-domain-policy.db")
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
	if _, err := execUsersForTest(db, `INSERT INTO orgs (id,slug,name,owner_id) VALUES (3,'acme','Acme',7)`); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(db)
	if err != nil {
		t.Fatal(err)
	}
	allow := config.Boolean(true)
	allowWildcard := config.Boolean(true)
	maxUser := 1
	maxOrg := 0
	settings := config.CustomDomainsConfig{
		MaxDomainsPerUser: &maxUser,
		MaxDomainsPerOrg:  &maxOrg,
		AllowApex:         &allow,
		AllowSubdomain:    &allow,
		AllowWildcard:     &allowWildcard,
		VerificationTTL:   "1h",
		Reserved:          []string{"blocked.example.net", "*.internal.example.net"},
		BlockedPatterns:   []string{`.*\.(gov|mil|edu)$`},
	}
	manager.Configure(settings)
	now := time.Now().UTC()
	manager.now = func() time.Time { return now }
	manager.SetTXTLookup(func(context.Context, string) ([]string, error) { return nil, nil })
	ctx := context.Background()
	item, _, err := manager.Create(ctx, "user", 7, "home.example.net")
	if err != nil {
		t.Fatalf("Create user domain: %v", err)
	}
	if _, _, err := manager.Create(ctx, "user", 7, "other.example.net"); !errors.Is(err, ErrLimit) {
		t.Fatalf("Create over user limit = %v, want ErrLimit", err)
	}
	for _, name := range []string{"blocked.example.net", "api.internal.example.net", "school.example.gov"} {
		if _, _, err := manager.Create(ctx, "org", 3, name); !errors.Is(err, ErrNotFound) {
			t.Errorf("Create reserved domain %q = %v, want ErrNotFound", name, err)
		}
	}
	wildcard, _, err := manager.Create(ctx, "org", 3, "*.wild.example.net")
	if err != nil || wildcard.Name != "*.wild.example.net" {
		t.Fatalf("Create allowed wildcard = %#v, %v", wildcard, err)
	}
	now = now.Add(2 * time.Hour)
	if _, err := manager.VerificationToken(ctx, "user", 7, item.Name); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired VerificationToken = %v, want ErrExpired", err)
	}
	expired, err := manager.Verify(ctx, "user", 7, item.Name)
	if !errors.Is(err, ErrExpired) || expired.VerificationStatus != "failed" {
		t.Fatalf("expired Verify = %#v, %v", expired, err)
	}
}
