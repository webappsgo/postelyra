package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestReverseProxyRouteChangesAreVisibleAcrossSharedStoreConnections(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")

	primary, err := Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.Close() })
	if err := primary.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	follower, err := Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = follower.Close() })

	ctx := context.Background()
	route := ReverseProxyRoute{
		ID: "proxy_cluster_shared", DomainID: 17, Hostname: "apps.example.test",
		Upstream: "http://10.20.0.12:8080", Enabled: true, CreatedBy: "server-admin",
		CreatedAt: time.Now().UTC(),
	}
	if err := primary.CreateReverseProxyRoute(ctx, route); err != nil {
		t.Fatalf("primary creates shared route: %v", err)
	}
	if got, err := follower.GetEnabledReverseProxyRouteByHostname(ctx, route.Hostname); err != nil || got.ID != route.ID {
		t.Fatalf("follower reads primary route = %#v, %v", got, err)
	}

	if err := primary.UpdateReverseProxyRoute(ctx, route.ID, route.Upstream, false, time.Now().UTC()); err != nil {
		t.Fatalf("primary disables shared route: %v", err)
	}
	if _, err := follower.GetEnabledReverseProxyRouteByHostname(ctx, route.Hostname); err != sql.ErrNoRows {
		t.Fatalf("follower sees disabled route error = %v, want sql.ErrNoRows", err)
	}

	if err := primary.DeleteReverseProxyRoute(ctx, route.ID); err != nil {
		t.Fatalf("primary deletes shared route: %v", err)
	}
	if _, err := follower.GetReverseProxyRoute(ctx, route.ID); err != sql.ErrNoRows {
		t.Fatalf("follower reads deleted route error = %v, want sql.ErrNoRows", err)
	}
}
