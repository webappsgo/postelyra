package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestBlocklistSourceYAMLDefaultsAndValidation(t *testing.T) {
	var source BlocklistSourceConfig
	if err := yaml.Unmarshal([]byte("id: test\ntype: ip\nurl: https://lists.example.test/ips\n"), &source); err != nil {
		t.Fatal(err)
	}
	if !source.Enabled || source.Format != "auto" {
		t.Fatalf("source defaults = %+v", source)
	}
	if err := yaml.Unmarshal([]byte("id: test\ntype: ip\nurl: https://lists.example.test/ips\nenabled: false\n"), &source); err != nil {
		t.Fatal(err)
	}
	if source.Enabled {
		t.Fatal("explicit disabled source was enabled")
	}

	for name, settings := range map[string]BlocklistConfig{
		"action":         {Action: "allow"},
		"duplicate id":   {Action: "reject", ExtraSources: []BlocklistSourceConfig{{ID: "same", Type: "ip", URL: "https://lists.example.test/a"}, {ID: "same", Type: "ip", URL: "https://lists.example.test/b"}}},
		"invalid source": {Action: "reject", ExtraSources: []BlocklistSourceConfig{{ID: "../bad", Type: "ip", URL: "https://lists.example.test/a"}}},
	} {
		if err := ValidateBlocklistConfig(settings); err == nil {
			t.Errorf("ValidateBlocklistConfig accepted %s", name)
		}
	}
	valid := BlocklistConfig{Action: "reject", ExtraSources: []BlocklistSourceConfig{{ID: "safe-source", Type: "ip", URL: "https://lists.example.test/a", Format: "cidr"}}}
	if err := ValidateBlocklistConfig(valid); err != nil {
		t.Fatalf("valid blocklist config rejected: %v", err)
	}
	if err := ValidateBlocklistSource(BlocklistSourceConfig{ID: "bad", Type: "domain", URL: "http://lists.example.test/a"}); err == nil {
		t.Fatal("insecure source URL was accepted")
	}
}

func TestUpdateBlocklistConfigWritesPrivateSettingsAndRejectsInvalidPaths(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	previousConfig := Get()
	SetConfigPath(configPath)
	t.Cleanup(func() {
		SetConfigPath(previousPath)
		configStateMu.Lock()
		globalConfig = previousConfig
		configStateMu.Unlock()
	})
	settings := DefaultBlocklistConfig()
	settings.ExtraSources = []BlocklistSourceConfig{{ID: "safe-source", Type: "ip", URL: "https://lists.example.test/a", Enabled: true}}
	if err := UpdateBlocklistConfig(settings); err != nil {
		t.Fatalf("UpdateBlocklistConfig: %v", err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(data), "safe-source") {
		t.Fatalf("updated blocklist config file = %s, %v", data, err)
	}
	info, err := os.Stat(configPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("blocklist config file mode = %v, %v", info, err)
	}

	SetConfigPath("")
	if err := UpdateBlocklistConfig(settings); err == nil {
		t.Fatal("missing active config path was accepted")
	}
	SetConfigPath(filepath.Join(directory, "missing.yml"))
	if err := UpdateBlocklistConfig(settings); err == nil {
		t.Fatal("missing config file was accepted")
	}
	malformed := filepath.Join(directory, "malformed.yml")
	if err := os.WriteFile(malformed, []byte("server: ["), 0600); err != nil {
		t.Fatal(err)
	}
	SetConfigPath(malformed)
	if err := UpdateBlocklistConfig(settings); err == nil {
		t.Fatal("malformed YAML was accepted")
	}
}
