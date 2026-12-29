package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestResolveServerAddressVerifiesProjectAndPersistsFirstPrimary(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"postelyra"}}`))
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "cli.yml")
	cfg := &cliConfig{}
	if err := resolveServerAddress(flags{server: server.URL}, path, cfg, &clusterSession{}, "en", true); err != nil {
		t.Fatalf("resolve explicit server: %v", err)
	}
	if cfg.Server.Primary != server.URL {
		t.Fatalf("resolved primary = %q, want %q", cfg.Server.Primary, server.URL)
	}
	reloaded, err := loadConfig(path)
	if err != nil || reloaded.Server.Primary != server.URL {
		t.Fatalf("persisted primary = %q, err %v", reloaded.Server.Primary, err)
	}
}

func TestResolveServerAddressRejectsDifferentProject(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"another-project"}}`))
	}))
	defer server.Close()
	cfg := &cliConfig{}
	err := resolveServerAddress(flags{server: server.URL}, filepath.Join(t.TempDir(), "cli.yml"), cfg, &clusterSession{}, "en", true)
	if err == nil {
		t.Fatal("server autodiscovery accepted a different project")
	}
}

func TestResolveTokenUsesProjectEnvironmentBeforeConfig(t *testing.T) {
	t.Setenv("POSTELYRA_TOKEN", "environment-token")
	t.Setenv("TOKEN", "generic-token")
	cfg := &cliConfig{}
	cfg.Auth.Token = "config-token"
	token, err := resolveToken(flags{}, cfg, filepath.Join(t.TempDir(), "cli.yml"))
	if err != nil || token != "environment-token" {
		t.Fatalf("resolved token = %q, err %v", token, err)
	}
}
