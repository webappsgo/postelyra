package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateNetworkSettingsPersistsListenerAndTrustedProxies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("# preserve operator note\nserver:\n  mode: test\n  address: 127.0.0.1\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles(path); err != nil {
		t.Fatal(err)
	}
	restart, err := UpdateNetworkSettings("0.0.0.0", 9443, []string{"10.0.0.1", "192.0.2.0/24", "10.0.0.1"})
	if err != nil || !restart {
		t.Fatalf("UpdateNetworkSettings restart=%t err=%v", restart, err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(updated)
	for _, expected := range []string{"# preserve operator note", "address: 0.0.0.0", "port: 9443", "trusted_proxies:", "- 10.0.0.1", "- 192.0.2.0/24"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("updated config is missing %q: %s", expected, text)
		}
	}
	if strings.Count(text, "10.0.0.1") != 1 {
		t.Fatalf("trusted proxy duplicate was not removed: %s", text)
	}
	loaded, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Address != "0.0.0.0" || loaded.Server.Port != 9443 || len(loaded.Server.TrustedProxies) != 2 {
		t.Fatalf("network settings did not round-trip: %#v", loaded.Server)
	}
}

func TestUpdateNetworkSettingsRejectsInvalidProxyWithoutWriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := "server:\n  address: 127.0.0.1\n  port: 8080\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles(path); err != nil {
		t.Fatal(err)
	}
	if _, err := UpdateNetworkSettings("127.0.0.1", 8081, []string{"not a network"}); err == nil {
		t.Fatal("invalid trusted proxy was accepted")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != original {
		t.Fatalf("invalid update changed the config: %s", after)
	}
}
