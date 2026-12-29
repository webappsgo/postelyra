package server

import (
	"context"
	"errors"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestClusterConfigModeUsesConfiguredRemoteDriver(t *testing.T) {
	for _, test := range []struct {
		driver string
		want   bool
	}{
		{driver: "sqlite"},
		{driver: "libsql"},
		{driver: "postgresql", want: true},
		{driver: "mysql", want: true},
		{driver: "mssql", want: true},
	} {
		t.Run(test.driver, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Server.Database.Driver = test.driver
			if got := (&Server{cfg: cfg}).clusterConfigMode(); got != test.want {
				t.Fatalf("clusterConfigMode() = %t, want %t", got, test.want)
			}
		})
	}
	if (&Server{}).clusterConfigMode() {
		t.Fatal("clusterConfigMode() = true for a server without configuration")
	}
}

func TestClusterConfigDegradesWithoutRemoteDatabaseHandle(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "postgresql"
	s := &Server{cfg: cfg}
	if err := s.initializeClusterConfig(); !errors.Is(err, database.ErrClusterConfigUnavailable) {
		t.Fatalf("initializeClusterConfig() error = %v, want unavailable", err)
	}
	if err := s.syncClusterConfig(context.Background(), false); !errors.Is(err, database.ErrClusterConfigUnavailable) {
		t.Fatalf("syncClusterConfig() error = %v, want unavailable", err)
	}
	if err := s.persistClusterConfigUpdates(context.Background(), nil, "admin"); !errors.Is(err, database.ErrClusterConfigUnavailable) {
		t.Fatalf("persistClusterConfigUpdates() error = %v, want unavailable", err)
	}
	if err := s.persistSharedConfigSettings(context.Background(), map[string]any{"server.app_name": "updated"}, "admin"); !errors.Is(err, database.ErrClusterConfigUnavailable) {
		t.Fatalf("persistSharedConfigSettings() error = %v, want unavailable", err)
	}
	if err := s.persistClusterConfigSnapshot(context.Background(), &config.Config{}, "admin"); !errors.Is(err, database.ErrClusterConfigUnavailable) {
		t.Fatalf("persistClusterConfigSnapshot() error = %v, want unavailable", err)
	}
}

func TestCloneConfigCopiesNestedValues(t *testing.T) {
	source := &config.Config{}
	source.Server.AppName = "postelyra"
	source.Server.Compliance = map[string]bool{"gdpr": true}
	clone, err := cloneConfig(source)
	if err != nil {
		t.Fatalf("cloneConfig() error = %v", err)
	}
	clone.Server.AppName = "changed"
	clone.Server.Compliance["gdpr"] = false
	if source.Server.AppName != "postelyra" || !source.Server.Compliance["gdpr"] {
		t.Fatalf("cloneConfig() shared mutable values with source: %+v", source.Server)
	}
}
