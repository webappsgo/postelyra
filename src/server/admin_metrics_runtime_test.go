package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestMetricsSettingsLoaderAndUpdaterProtectTokens(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: sqlite\n  name: ':memory:'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	previous := map[string]string{}
	for name, token := range loaded.Server.Metrics.Auth.Tokens {
		previous[name] = token
	}
	view, err := loadMetricsSettings(context.Background())
	if err != nil || !view.PrometheusTokenPresent || !view.GrafanaTokenPresent {
		t.Fatalf("loadMetricsSettings = %#v, err=%v", view, err)
	}
	if err := saveMetricsSettings(context.Background(), metricsAdminPageUpdate{Enabled: false, RootAliasesEnabled: false, IncludeSystem: false, IncludeRuntime: true, RotateGrafana: true}); err != nil {
		t.Fatalf("saveMetricsSettings: %v", err)
	}
	updated := config.Get().Server.Metrics
	if updated.Enabled || updated.Root.Enabled || updated.IncludeSystem || !updated.IncludeRuntime {
		t.Fatalf("updated metrics configuration = %#v", updated)
	}
	if updated.Auth.Tokens["prometheus"] != previous["prometheus"] || updated.Auth.Tokens["loki"] != previous["loki"] || updated.Auth.Tokens["grafana"] == previous["grafana"] {
		t.Fatal("metrics update did not preserve unmodified tokens and rotate only Grafana")
	}
	if err := saveMetricsSettings(context.Background(), metricsAdminPageUpdate{PrometheusToken: "mtr_0123456789ABCDEFGHIJKLMNOPQRSTUV", GrafanaToken: "", RotateGrafana: false}); err != nil {
		t.Fatalf("save custom metrics token: %v", err)
	}
	updated = config.Get().Server.Metrics
	if updated.Auth.Tokens["prometheus"] != "mtr_0123456789ABCDEFGHIJKLMNOPQRSTUV" || updated.Auth.Tokens["grafana"] == "" {
		t.Fatal("custom token replacement or blank-field rotation failed")
	}
}
