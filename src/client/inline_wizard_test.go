package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInteractiveSetupWithoutTTYIsUsageError(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	err := run(nil, strings.NewReader(""), &strings.Builder{}, &strings.Builder{})
	var usage usageError
	if !errors.As(err, &usage) || exitCode(err) != 2 || !strings.Contains(err.Error(), "server.primary in cli.yml") {
		t.Fatalf("non-interactive setup error = %v", err)
	}
}

func TestInlineWizardChecksConnectionAndSavesSelectedProfile(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/healthz" || r.Method != http.MethodGet {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"cluster":{"nodes":[]}}}`))
	}))
	defer server.Close()

	configPath := filepath.Join(t.TempDir(), "profile.yml")
	cfg := &cliConfig{}
	input := strings.NewReader(server.URL + "\n\nY\nn\n")
	var output strings.Builder
	if err := runInlineWizard(input, &output, configPath, cfg, true, "en"); err != nil {
		t.Fatalf("runInlineWizard: %v", err)
	}
	if cfg.Server.Primary != server.URL || cfg.Auth.Token != "" {
		t.Fatalf("wizard config = %#v", cfg)
	}
	loaded, err := loadConfig(configPath)
	if err != nil || loaded.Server.Primary != server.URL || loaded.Auth.Token != "" {
		t.Fatalf("saved profile = %#v, err=%v", loaded, err)
	}
	if !strings.Contains(output.String(), "Connection successful") || strings.Contains(output.String(), "API token (optional): \n") {
		t.Fatalf("wizard output = %q", output.String())
	}
}

func TestInlineWizardDoesNotPersistWhenSaveIsDeclined(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"cluster":{"nodes":[]}}}`))
	}))
	defer server.Close()

	configRoot := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configRoot)
	configPath := filepath.Join(t.TempDir(), "profile.yml")
	cfg := &cliConfig{}
	input := strings.NewReader(server.URL + "\n\nN\ny\n")
	if err := runInlineWizard(input, &strings.Builder{}, configPath, cfg, true, "en"); err != nil {
		t.Fatalf("runInlineWizard: %v", err)
	}
	if cfg.Server.Primary != server.URL {
		t.Fatalf("in-memory server URL = %q", cfg.Server.Primary)
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("profile was written despite declining save: err=%v", err)
	}
	defaultPath := filepath.Join(configRoot, "webappsgo", "postelyra", "cli.yml")
	if _, err := os.Stat(defaultPath); !os.IsNotExist(err) {
		t.Fatalf("default profile was written despite declining save: err=%v", err)
	}
}
