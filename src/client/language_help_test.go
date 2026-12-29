package main

import (
	"path/filepath"
	"testing"
)

func TestResolveHelpLanguageUsesBootstrapPrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	cfg := &cliConfig{Lang: "de"}
	if err := saveConfig(path, cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	t.Setenv("LC_ALL", "fr_FR.UTF-8")
	t.Setenv("LANG", "es_ES.UTF-8")
	if got := resolveHelpLanguage([]string{"--config", path}); got != "fr" {
		t.Fatalf("bootstrap help language = %q, want fr", got)
	}
	if got := resolveHelpLanguage([]string{"--config", path, "--lang", "it"}); got != "it" {
		t.Fatalf("explicit help language = %q, want it", got)
	}
}
