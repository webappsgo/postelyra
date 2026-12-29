package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestReverseProxyRoutePersistence(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "reverse-proxy.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	ctx := context.Background()
	created := time.Date(2026, time.December, 15, 12, 30, 0, 0, time.FixedZone("test", -5*60*60))
	want := ReverseProxyRoute{
		ID:        "proxy_0123456789abcdef0123456789abcdef",
		DomainID:  42,
		Hostname:  "mail.example.net",
		Upstream:  "https://10.0.0.8:8443",
		Enabled:   true,
		CreatedBy: "admin:7",
		CreatedAt: created,
	}
	if err := db.CreateReverseProxyRoute(ctx, want); err != nil {
		t.Fatalf("CreateReverseProxyRoute: %v", err)
	}

	got, err := db.GetReverseProxyRoute(ctx, want.ID)
	if err != nil {
		t.Fatalf("GetReverseProxyRoute: %v", err)
	}
	if got.ID != want.ID || got.DomainID != want.DomainID || got.Hostname != want.Hostname || got.Upstream != want.Upstream || !got.Enabled || got.CreatedBy != want.CreatedBy || !got.CreatedAt.Equal(created.UTC()) || !got.UpdatedAt.Equal(created.UTC()) {
		t.Fatalf("stored route = %#v, want %#v", got, want)
	}

	items, err := db.ListReverseProxyRoutes(ctx, 50, 0)
	if err != nil || len(items) != 1 || items[0].ID != want.ID {
		t.Fatalf("ListReverseProxyRoutes = %#v, %v", items, err)
	}
	byHost, err := db.GetEnabledReverseProxyRouteByHostname(ctx, want.Hostname)
	if err != nil || byHost.ID != want.ID {
		t.Fatalf("GetEnabledReverseProxyRouteByHostname = %#v, %v", byHost, err)
	}

	if err := db.CreateReverseProxyRoute(ctx, ReverseProxyRoute{
		ID: "proxy_duplicate_domain", DomainID: want.DomainID, Hostname: "other.example.net",
		Upstream: "http://10.0.0.9", CreatedBy: "admin:7",
	}); err == nil {
		t.Fatal("CreateReverseProxyRoute accepted a second route for one custom domain")
	}
	if err := db.CreateReverseProxyRoute(ctx, ReverseProxyRoute{
		ID: "proxy_duplicate_host", DomainID: 43, Hostname: want.Hostname,
		Upstream: "http://10.0.0.9", CreatedBy: "admin:7",
	}); err == nil {
		t.Fatal("CreateReverseProxyRoute accepted a hostname conflict")
	}
	if err := db.CreateReverseProxyRoute(ctx, ReverseProxyRoute{
		ID: "proxy_bad_host", DomainID: 44, Hostname: "Upper.example.net",
		Upstream: "http://10.0.0.9", CreatedBy: "admin:7",
	}); err == nil {
		t.Fatal("CreateReverseProxyRoute accepted a noncanonical hostname")
	}

	updated := created.Add(time.Minute)
	if err := db.UpdateReverseProxyRoute(ctx, want.ID, "http://127.0.0.1:8080", false, updated); err != nil {
		t.Fatalf("UpdateReverseProxyRoute: %v", err)
	}
	if _, err := db.GetEnabledReverseProxyRouteByHostname(ctx, want.Hostname); err != sql.ErrNoRows {
		t.Fatalf("disabled route lookup error = %v, want sql.ErrNoRows", err)
	}
	got, err = db.GetReverseProxyRoute(ctx, want.ID)
	if err != nil || got.Upstream != "http://127.0.0.1:8080" || got.Enabled || !got.UpdatedAt.Equal(updated.UTC()) {
		t.Fatalf("updated route = %#v, %v", got, err)
	}
	if err := db.UpdateReverseProxyRoute(ctx, "missing", "http://127.0.0.1:8080", true, updated); err != sql.ErrNoRows {
		t.Fatalf("missing update error = %v, want sql.ErrNoRows", err)
	}
	if err := db.DeleteReverseProxyRoute(ctx, want.ID); err != nil {
		t.Fatalf("DeleteReverseProxyRoute: %v", err)
	}
	if _, err := db.GetReverseProxyRoute(ctx, want.ID); err != sql.ErrNoRows {
		t.Fatalf("deleted route lookup error = %v, want sql.ErrNoRows", err)
	}
}
