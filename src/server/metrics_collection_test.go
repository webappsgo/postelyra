package server

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	appmetrics "github.com/webappsgo/postelyra/src/server/metrics"
)

func TestCollectDatabaseMetricsRefreshesSessionsAndBusinessCounts(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if _, err := testServerStore(t, db).Exec(`INSERT INTO admin_sessions (id, admin_id, ip_address, expires_at) VALUES ('admin-session', 1, '127.0.0.1', ?)`, now+3600); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (username, password, enabled, last_login) VALUES ('active-user', 'hash', 1, ?)`, now); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO user_sessions (id, user_id, ip_address, expires_at) VALUES ('user-session', 1, '127.0.0.1', ?)`, now+3600); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix) VALUES ('user', 1, 'active', 'hash', 'usr_')`); err != nil {
		t.Fatal(err)
	}
	metrics, err := appmetrics.New(appmetrics.Options{ProjectName: "postelyra", Metrics: config.DefaultMetricsConfig()})
	if err != nil {
		t.Fatal(err)
	}
	(&Server{db: db}).collectDatabaseMetrics(context.Background(), metrics)
	if got := testutil.ToFloat64(metrics.AuthSessionsActive); got != 2 {
		t.Errorf("active sessions = %v, want 2", got)
	}
	if got := testutil.ToFloat64(metrics.UsersTotal); got != 1 {
		t.Errorf("users total = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.UsersActive); got != 1 {
		t.Errorf("active users = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.APITokensActive); got != 1 {
		t.Errorf("active API tokens = %v, want 1", got)
	}
}
