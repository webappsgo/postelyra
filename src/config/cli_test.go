package config

import (
	"path/filepath"
	"testing"
)

func TestLoadParsesCLIAndResolvesRuntimePaths(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "config")
	dataDir := filepath.Join(t.TempDir(), "data")
	cfg, err := Load([]string{"--config", configDir, "--data", dataDir, "--port", "8080,8443", "--mode", "debug", "--baseurl", "/mail/", "--shell", "completions", "bash"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Paths.Config != configDir || cfg.ConfigFile != filepath.Join(configDir, "server.yml") {
		t.Fatalf("configuration paths = %#v, config file %q", cfg.Paths, cfg.ConfigFile)
	}
	if cfg.Paths.Data != dataDir || cfg.Paths.Security != filepath.Join(dataDir, "security") || cfg.Paths.DBDir != filepath.Join(dataDir, "db") {
		t.Fatalf("data paths = %#v", cfg.Paths)
	}
	if cfg.CLI.Port != 8080 || cfg.CLI.HTTPSPort != 8443 || cfg.CLI.Mode != "debug" || cfg.CLI.BaseURL != "/mail" {
		t.Fatalf("parsed options = %#v", cfg.CLI)
	}
	if len(cfg.CLI.Args) != 13 || len(cfg.CLI.CommandArgs) != 1 || cfg.CLI.CommandArgs[0] != "bash" {
		t.Fatalf("preserved args = %#v, command args = %#v", cfg.CLI.Args, cfg.CLI.CommandArgs)
	}
}

func TestLoadParsesHelpAndRejectsInvalidCommands(t *testing.T) {
	cfg, err := Load([]string{"--help"})
	if err != nil || !cfg.CLI.Help {
		t.Fatalf("Load --help = (%#v, %v), want Help true", cfg.CLI, err)
	}
	if _, err := Load([]string{"unexpected"}); err == nil {
		t.Fatal("Load accepted an unexpected positional argument")
	}
	if _, err := Load([]string{"--shell", "completions", "bash", "extra"}); err == nil {
		t.Fatal("Load accepted extra completion arguments")
	}
}
