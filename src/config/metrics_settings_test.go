package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMetricsDefaultsAndTokenMigration(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	prometheusToken, err := newMetricsToken()
	if err != nil {
		t.Fatal(err)
	}
	grafanaToken, err := newMetricsToken()
	if err != nil {
		t.Fatal(err)
	}
	lokiToken, err := newMetricsToken()
	if err != nil {
		t.Fatal(err)
	}
	legacy := "db:\n  driver: sqlite\n  name: ':memory:'\nserver:\n  metrics:\n    auth:\n      tokens:\n        prometheus: " + prometheusToken + "\n        grafana: " + grafanaToken + "\n        loki: " + lokiToken + "\n"
	if err := os.WriteFile(configPath, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	settings := cfg.Server.Metrics
	if !settings.Enabled || !settings.Root.Enabled || !settings.IncludeSystem || !settings.IncludeRuntime || settings.Auth.AllowUnauthenticated {
		t.Fatalf("metrics defaults = %#v", settings)
	}
	for name, want := range map[string]string{"prometheus": prometheusToken, "grafana": grafanaToken, "loki": lokiToken} {
		if settings.Auth.Tokens[name] != want {
			t.Errorf("%s token = %q", name, settings.Auth.Tokens[name])
		}
	}
	serverConfig, err := os.ReadFile(configPath)
	if err != nil || strings.Contains(string(serverConfig), prometheusToken) || strings.Contains(string(serverConfig), grafanaToken) || strings.Contains(string(serverConfig), lokiToken) {
		t.Fatalf("legacy server.yml token values were not removed: %s, error %v", serverConfig, err)
	}
	secrets, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil || !strings.Contains(string(secrets), prometheusToken) || !strings.Contains(string(secrets), grafanaToken) || !strings.Contains(string(secrets), lokiToken) {
		t.Fatalf("metrics tokens were not moved to secrets.yml: %s, error %v", secrets, err)
	}
	encoded, err := json.Marshal(settings)
	if err != nil || strings.Contains(string(encoded), prometheusToken) {
		t.Fatalf("JSON exposed a metrics token: %s, error %v", encoded, err)
	}
}

func TestUpdateMetricsConfigPersistsSettingsAndPrivateTokens(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	settings := DefaultMetricsConfig()
	settings.Enabled = false
	settings.Root.Enabled = false
	settings.Auth.AllowUnauthenticated = true
	settings.IncludeSystem = false
	settings.IncludeRuntime = false
	settings.Auth.Tokens = map[string]string{}
	if err := UpdateMetricsConfig(settings); err != nil {
		t.Fatalf("UpdateMetricsConfig: %v", err)
	}
	area, err := os.ReadFile(filepath.Join(directory, "server.d", "metrics.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(area), "allow_unauthenticated: true") {
		t.Fatalf("metrics.yml includes tokens or omits settings: %s", area)
	}
	secrets, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	var tokenCount int
	for _, line := range strings.Split(string(secrets), "\n") {
		if strings.Contains(line, "mtr_") {
			tokenCount++
		}
	}
	if tokenCount != 3 {
		t.Fatalf("secrets.yml contains %d metrics tokens, want 3", tokenCount)
	}
	info, err := os.Stat(filepath.Join(directory, "secrets.yml"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %v, error %v", info.Mode().Perm(), err)
	}
	loaded, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if loaded.Server.Metrics.Enabled || loaded.Server.Metrics.Root.Enabled || !loaded.Server.Metrics.Auth.AllowUnauthenticated || loaded.Server.Metrics.IncludeSystem || loaded.Server.Metrics.IncludeRuntime {
		t.Fatalf("reloaded metrics settings = %#v", loaded.Server.Metrics)
	}
}

func TestUpdateMetricsConfigRejectsInvalidBuckets(t *testing.T) {
	settings := DefaultMetricsConfig()
	settings.DurationBuckets = []float64{1, 0.5}
	if err := UpdateMetricsConfig(settings); err == nil {
		t.Fatal("UpdateMetricsConfig accepted unsorted histogram buckets")
	}
}
