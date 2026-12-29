package config

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestConfigWatcherReloadsDropInsAndAssets(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\ndb:\n  driver: sqlite\n  name: ':memory:'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	initial, err := LoadFiles(configPath)
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan ConfigReload, 2)
	assetsDir := filepath.Join(dir, "data", "assets")
	watcher, err := NewConfigWatcher(configPath, initial, func(event ConfigReload) { events <- event }, assetsDir)
	if err != nil {
		t.Fatal(err)
	}
	watcher.interval = time.Hour
	if watcher.fingerprint, err = configFileFingerprint(configPath, assetsDir); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(areaDir, "20-local.yml")
	if err := os.WriteFile(dropIn, []byte("server:\n  mode: debug\n  port: 64001\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := watcher.pollOnce(); err != nil {
		t.Fatal(err)
	}
	first := <-events
	if first.Snapshot.Server.Mode != "debug" {
		t.Fatalf("reloaded mode = %q, want debug", first.Snapshot.Server.Mode)
	}
	if !slices.Contains(first.HotReload, "server.mode") {
		t.Fatalf("hot changes = %v, want server.mode", first.HotReload)
	}
	if !slices.Contains(first.RestartNeeded, "server.port") {
		t.Fatalf("restart changes = %v, want server.port", first.RestartNeeded)
	}
	if !slices.Contains(first.ChangedFiles, dropIn) {
		t.Fatalf("changed files = %v, want %s", first.ChangedFiles, dropIn)
	}
	if pending, settings := watcher.PendingRestart(); !pending || !slices.Contains(settings, "server.port") {
		t.Fatalf("pending restart = %t, %v; want server.port", pending, settings)
	}

	assetPath := filepath.Join(assetsDir, "logo.svg")
	if err := os.MkdirAll(filepath.Dir(assetPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(assetPath, []byte("<svg/>"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := watcher.pollOnce(); err != nil {
		t.Fatal(err)
	}
	assetEvent := <-events
	if !assetEvent.AssetsChanged {
		t.Fatalf("asset change not reported: %#v", assetEvent)
	}

	if err := os.Remove(dropIn); err != nil {
		t.Fatal(err)
	}
	if err := watcher.pollOnce(); err != nil {
		t.Fatal(err)
	}
	removed := <-events
	if removed.Snapshot.Server.Mode != "production" {
		t.Fatalf("mode after drop-in removal = %q, want production", removed.Snapshot.Server.Mode)
	}
}

func TestConfigWatcherClassifiesReloadCategories(t *testing.T) {
	previous := &Config{}
	next := &Config{}
	next.Server.Port = 8080
	next.Server.Address = "0.0.0.0"
	next.Server.Mode = "debug"
	next.Server.AdminPath = "admin"
	next.Server.Limits.ReadTimeout = "20s"
	hot, graceful, restart := classifyConfigChanges(previous, next)
	for _, key := range []string{"server.mode"} {
		if !slices.Contains(hot, key) {
			t.Errorf("hot changes %v do not contain %s", hot, key)
		}
	}
	for _, key := range []string{"server.admin_path", "server.limits.read_timeout"} {
		if !slices.Contains(graceful, key) {
			t.Errorf("graceful changes %v do not contain %s", graceful, key)
		}
	}
	for _, key := range []string{"server.port", "server.address"} {
		if !slices.Contains(restart, key) {
			t.Errorf("restart changes %v do not contain %s", restart, key)
		}
	}
}

func TestConfigWatcherStopsAfterContextCancellation(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	initial, err := LoadFiles(configPath)
	if err != nil {
		t.Fatal(err)
	}
	watcher, err := NewConfigWatcher(configPath, initial, nil)
	if err != nil {
		t.Fatal(err)
	}
	watcher.interval = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	if err := watcher.Start(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-watcher.Done():
	case <-time.After(time.Second):
		t.Fatal("watcher did not stop after context cancellation")
	}
	if err := watcher.Start(context.Background()); err == nil {
		t.Fatal("watcher accepted a second start")
	}
}

func TestConfigWatcherClassifiesDatabaseSettingsAsRestartRequired(t *testing.T) {
	previous := &Config{}
	next := &Config{}
	next.Database.Driver = "pgx"
	next.Database.URL = "postgres://db.example.test/mail"
	hot, graceful, restart := classifyConfigChanges(previous, next)
	if len(hot) != 0 || len(graceful) != 0 {
		t.Fatalf("database changes classified as hot=%v graceful=%v", hot, graceful)
	}
	if !slices.Contains(restart, "db.driver") || !slices.Contains(restart, "db.url") {
		t.Fatalf("database changes not restart-required: %v", restart)
	}
}
