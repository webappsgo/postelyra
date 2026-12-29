package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateUpdateSettingsPersistsValidatedPolicy(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  app_name: Mail\n  update:\n    branch: stable\n    custom: keep\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	previousConfig := Get()
	configStateMu.Lock()
	globalConfig = &Config{}
	configStateMu.Unlock()
	t.Cleanup(func() {
		configStateMu.Lock()
		globalConfig = previousConfig
		configStateMu.Unlock()
	})
	settings := UpdateSettings{Branch: "rolling", AutoInstall: true, DeferDays: 14, CLIMinVersion: "2.1.0", AgentMinVersion: "20261201120000-beta"}
	if err := UpdateUpdateSettings(settings); err != nil {
		t.Fatalf("UpdateUpdateSettings: %v", err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"app_name: Mail", "custom: keep", "branch: devel", "auto_install: true", "defer_days: 14", "cli_min_version: 2.1.0", "agent_min_version: 20261201120000-beta"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("saved update config is missing %q: %s", expected, data)
		}
	}
	if got := globalConfig.Server.Update; got.Branch != "devel" || !bool(got.AutoInstall) || got.DeferDays != 14 || got.CLIMinVersion != "2.1.0" || got.AgentMinVersion != "20261201120000-beta" {
		t.Fatalf("runtime update settings = %#v", got)
	}
}

func TestUpdateUpdateSettingsRejectsInvalidPolicyWithoutWriting(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	before := []byte("server:\n  update:\n    branch: stable\n")
	if err := os.WriteFile(configPath, before, 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	for _, settings := range []UpdateSettings{
		{Branch: "nightly"},
		{Branch: "stable", DeferDays: 366},
		{Branch: "stable", CLIMinVersion: "20261201120000-beta"},
		{Branch: "beta", AgentMinVersion: "not-a-version"},
	} {
		if err := UpdateUpdateSettings(settings); err == nil {
			t.Errorf("UpdateUpdateSettings accepted %#v", settings)
		}
		got, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(before) {
			t.Fatalf("invalid update settings changed config: %s", got)
		}
	}
}
