package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPeekAuditPermissionSettingsUsesDropInOrderAndOnlyAuditKeys(t *testing.T) {
	configDir := t.TempDir()
	basePath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(basePath, []byte("server:\n  port: not-a-number\nlog:\n  audit:\n    file: base.log\n    group: readers\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{
		"20-local.yml": "log:\n  audit:\n    file: local.log\n",
		"cluster.yml":  "log:\n  audit:\n    group: auditors\n",
		"99-late.yml":  "log:\n  audit:\n    group: late\n",
	} {
		if err := os.WriteFile(filepath.Join(dropInDir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	settings := PeekAuditPermissionSettings(basePath)
	if settings.File != "local.log" || settings.Group != "auditors" || settings.GroupInvalid {
		t.Fatalf("unexpected merged audit permission settings: %#v", settings)
	}
}

func TestPeekAuditPermissionSettingsSkipsMalformedDropIn(t *testing.T) {
	configDir := t.TempDir()
	basePath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(basePath, []byte("log:\n  audit:\n    file: configured.log\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "broken.yml"), []byte("log: ["), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "cluster.yml"), []byte("log:\n  audit:\n    group: 42\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := PeekAuditPermissionSettings(basePath)
	if settings.File != "configured.log" || settings.FileInvalid || settings.Group != "" || !settings.GroupInvalid {
		t.Fatalf("malformed drop-in affected audit settings: %#v", settings)
	}
}

func TestValidAuditFileName(t *testing.T) {
	for _, name := range []string{"audit.log", "audit_2026-12.log", "A1.log"} {
		if !IsValidAuditFileName(name) {
			t.Errorf("valid audit filename rejected: %q", name)
		}
	}
	for _, name := range []string{"", ".hidden", "../audit.log", "audit/log", "bad name.log", strings.Repeat("a", 65)} {
		if IsValidAuditFileName(name) {
			t.Errorf("invalid audit filename accepted: %q", name)
		}
	}
}

func TestAuditLogConfigurationDefaultsAndDisabledValue(t *testing.T) {
	defaults := defaultConfig().Log.Audit
	if !defaults.Enabled || defaults.File != "audit.log" || defaults.Type != "json" || defaults.Rotate != "daily" || defaults.Keep != "none" || defaults.Compress {
		t.Fatalf("unexpected audit log defaults: %#v", defaults)
	}
	cfg := defaultConfig()
	decodeConfigWithDefaults([]byte("log:\n  audit:\n    enabled: false\n"), cfg, "server.yml")
	if cfg.Log.Audit.Enabled {
		t.Fatal("explicit audit.enabled=false was not applied")
	}
}
