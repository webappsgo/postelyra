package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateNotificationPolicyPersistsAndValidates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  mode: test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles(path); err != nil {
		t.Fatal(err)
	}
	settings := NotificationPolicyConfig{BackupSuccess: Boolean(true), BackupFailure: Boolean(true), SSLExpiring: Boolean(true), SSLExpiringDays: 7, SSLRenewalFailure: Boolean(true), SecurityAlerts: Boolean(true), UpdateAvailable: Boolean(false)}
	if err := UpdateNotificationPolicy(settings); err != nil {
		t.Fatal(err)
	}
	area, err := os.ReadFile(filepath.Join(filepath.Dir(path), "server.d", "notifications.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"backup_success: true", "ssl_expiring_days: 7", "update_available: false"} {
		if !strings.Contains(string(area), expected) {
			t.Fatalf("notification policy is missing %q: %s", expected, area)
		}
	}
	if err := UpdateNotificationRetention(90); err != nil {
		t.Fatal(err)
	}
	area, err = os.ReadFile(filepath.Join(filepath.Dir(path), "server.d", "notifications.yml"))
	if err != nil || !strings.Contains(string(area), "notify:") || !strings.Contains(string(area), "retention_days: 90") {
		t.Fatalf("notification retention was not persisted under notify: err=%v data=%s", err, area)
	}
	before := append([]byte(nil), area...)
	settings.SSLExpiringDays = 0
	if err := UpdateNotificationPolicy(settings); err == nil {
		t.Fatal("invalid SSL expiration threshold was accepted")
	}
	after, err := os.ReadFile(filepath.Join(filepath.Dir(path), "server.d", "notifications.yml"))
	if err != nil || string(after) != string(before) {
		t.Fatalf("invalid notification policy changed persisted settings: err=%v data=%s", err, after)
	}
	if err := UpdateNotificationRetention(3651); err == nil {
		t.Fatal("invalid notification retention was accepted")
	}
	settings.SSLExpiringDays = 5
	if err := UpdateNotificationPolicy(settings); err == nil {
		t.Fatal("unsupported SSL expiration notification threshold was accepted")
	}
}

func TestUpdateOperationalNotificationsPersistsAndValidates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  mode: test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles(path); err != nil {
		t.Fatal(err)
	}
	databaseEnabled := Boolean(false)
	diskEnabled := Boolean(true)
	settings := NotifyConfig{
		DatabaseError: NotificationDatabaseErrorConfig{Enabled: &databaseEnabled, Failures: 5, Repeat: "12h"},
		DiskLow:       NotificationDiskLowConfig{Enabled: &diskEnabled, ThresholdPercent: 90, Repeat: "6h"},
	}
	if err := UpdateOperationalNotifications(settings); err != nil {
		t.Fatal(err)
	}
	areaPath := filepath.Join(filepath.Dir(path), "server.d", "notifications.yml")
	area, err := os.ReadFile(areaPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"database_error:", "enabled: false", "failures: 5", "repeat: 12h", "threshold_percent: 90"} {
		if !strings.Contains(string(area), expected) {
			t.Fatalf("operational notification configuration is missing %q: %s", expected, area)
		}
	}
	before := append([]byte(nil), area...)
	settings.DiskLow.ThresholdPercent = 101
	if err := UpdateOperationalNotifications(settings); err == nil {
		t.Fatal("invalid disk threshold was accepted")
	}
	after, err := os.ReadFile(areaPath)
	if err != nil || string(after) != string(before) {
		t.Fatalf("invalid operational notification settings changed persisted state: err=%v data=%s", err, after)
	}
}

func TestUpdateNotificationEmailEventsUsesCanonicalKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  mode: test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles(path); err != nil {
		t.Fatal(err)
	}
	events := map[string]Boolean{"backup_complete": true, "welcome": false}
	if err := UpdateNotificationEmailEvents(events); err != nil {
		t.Fatal(err)
	}
	areaPath := filepath.Join(filepath.Dir(path), "server.d", "notifications.yml")
	area, err := os.ReadFile(areaPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"notify:", "events_backup_complete: true", "events_welcome: false"} {
		if !strings.Contains(string(area), expected) {
			t.Fatalf("canonical email event config is missing %q: %s", expected, area)
		}
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bool(cfg.Server.Notifications.Email.Events["backup_complete"]) || bool(cfg.Server.Notifications.Email.Events["welcome"]) {
		t.Fatalf("persisted canonical email events did not reload: %#v", cfg.Server.Notifications.Email.Events)
	}
}
