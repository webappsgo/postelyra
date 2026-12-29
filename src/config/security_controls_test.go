package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateSecurityControlsPersistsAndPreservesOtherSettings(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	securityPath := filepath.Join(directory, "server.d", "security.yml")
	if err := os.MkdirAll(filepath.Dir(securityPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(securityPath, []byte("server:\n  security:\n    allowlist:\n      - cidr: 192.0.2.0/24\n    password:\n      min_length: 14\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath, previousConfig := GetConfigPath(), Get()
	SetConfigPath(configPath)
	configStateMu.Lock()
	globalConfig = &Config{}
	configStateMu.Unlock()
	t.Cleanup(func() {
		SetConfigPath(previousPath)
		configStateMu.Lock()
		globalConfig = previousConfig
		configStateMu.Unlock()
	})
	settings := SecurityControls{
		IPBlockEnabled: true, IPEscalation: false, IPBlockFirstDuration: "2h", IPBlockMaxDuration: "120h",
		SoftLockAttempts: 4, SoftLockWindow: "20m", SoftLockDuration: "20m",
		HardLockAttempts: 9, HardLockWindow: "2h", HardLockDuration: "2h",
		PermanentLockAttempts: 14, PermanentLockWindow: "48h", ReportsRetentionDays: 730,
	}
	if got, err := UpdateSecurityControls(settings); err != nil || got != settings {
		t.Fatalf("UpdateSecurityControls = %#v, %v", got, err)
	}
	data, err := os.ReadFile(securityPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"192.0.2.0/24", "min_length: 14", "soft_lock_attempts: 4", "first_duration: 2h", "retention_days: 730"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("security config lost %q: %s", expected, data)
		}
	}
	if globalConfig.Server.Security.AccountLockout.HardLockAttempts != 9 || globalConfig.Server.Security.Reports.RetentionDays != 730 {
		t.Fatalf("runtime security settings were not updated: %#v", globalConfig.Server.Security)
	}
}

func TestUpdateSecurityControlsRejectsInvalidThresholdsWithoutWriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	securityPath := filepath.Join(filepath.Dir(path), "server.d", "security.yml")
	if err := os.MkdirAll(filepath.Dir(securityPath), 0700); err != nil {
		t.Fatal(err)
	}
	before := []byte("server:\n  security:\n    account_lockout:\n      soft_lock_attempts: 5\n")
	if err := os.WriteFile(securityPath, before, 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(path)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	settings := SecurityControls{SoftLockAttempts: 10, HardLockAttempts: 9, PermanentLockAttempts: 15, IPBlockFirstDuration: "1h", IPBlockMaxDuration: "24h", SoftLockWindow: "15m", SoftLockDuration: "15m", HardLockWindow: "1h", HardLockDuration: "1h", PermanentLockWindow: "24h", ReportsRetentionDays: 365}
	if _, err := UpdateSecurityControls(settings); err == nil {
		t.Fatal("UpdateSecurityControls accepted decreasing lockout thresholds")
	}
	after, err := os.ReadFile(securityPath)
	if err != nil || string(after) != string(before) {
		t.Fatalf("invalid update changed security config: %q, %v", after, err)
	}
}
