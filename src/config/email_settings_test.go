package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestUpdateNotificationEmailSeparatesSMTPPassword(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	password := "smtp-secret-value"
	settings := NotificationEmailConfig{
		SMTP: NotificationSMTPConfig{Host: "smtp.example.net", Port: 587, Username: "postelyra", TLS: "starttls"},
		From: NotificationFromConfig{Name: "Mail Admin", Email: "no-reply@example.net"},
	}
	if err := UpdateNotificationEmail(settings, &password); err != nil {
		t.Fatal(err)
	}
	area, err := os.ReadFile(filepath.Join(directory, "server.d", "notifications.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(area), password) || !strings.Contains(string(area), "smtp_host: smtp.example.net") || !strings.Contains(string(area), "from_email: no-reply@example.net") {
		t.Fatal("notifications.yml includes a secret or omits canonical SMTP settings")
	}
	secrets, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secrets), "smtp_password: smtp-secret-value") {
		t.Fatal("secrets.yml omitted the canonical SMTP password")
	}
	if err := UpdateNotificationEmail(settings, nil); err != nil {
		t.Fatal(err)
	}
	secrets, err = os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil || !strings.Contains(string(secrets), password) {
		t.Fatalf("omitting password did not preserve it, error %v", err)
	}
	empty := ""
	if err := UpdateNotificationEmail(settings, &empty); err != nil {
		t.Fatal(err)
	}
	secrets, err = os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secrets), password) || strings.Contains(string(secrets), "smtp_password:") {
		t.Fatal("clearing SMTP password left the credential in secrets.yml")
	}
}

func TestSMTPAvailabilityIsNotAConfigurationKey(t *testing.T) {
	settings := NotificationEmailConfig{Enabled: true, SMTP: NotificationSMTPConfig{Host: "smtp.example.net", Port: 587}}
	data, err := yaml.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "enabled:") {
		t.Fatalf("runtime SMTP availability was serialized as configuration: %s", data)
	}
	var loaded NotificationEmailConfig
	if err := yaml.Unmarshal([]byte("enabled: true\nsmtp:\n  host: smtp.example.net\n  port: 587\n"), &loaded); err != nil {
		t.Fatal(err)
	}
	if bool(loaded.Enabled) {
		t.Fatal("removed email enabled setting populated runtime SMTP state")
	}
}

func TestUpdateNotificationEmailRejectsInvalidTLSAndSender(t *testing.T) {
	settings := NotificationEmailConfig{SMTP: NotificationSMTPConfig{Port: 587, TLS: "plain-unencrypted"}}
	if err := UpdateNotificationEmail(settings, nil); err == nil {
		t.Fatal("invalid TLS mode was accepted")
	}
	settings.SMTP.TLS = "auto"
	settings.From.Email = "not an email"
	if err := UpdateNotificationEmail(settings, nil); err == nil {
		t.Fatal("invalid sender email was accepted")
	}
}

func TestUpdateNotificationEmailMigratesLegacyPasswordToSecrets(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	areaDirectory := filepath.Join(directory, "server.d")
	if err := os.Mkdir(areaDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	legacy := "server:\n  notifications:\n    email:\n      smtp:\n        password: legacy-password\n"
	if err := os.WriteFile(filepath.Join(areaDirectory, "notifications.yml"), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	settings := NotificationEmailConfig{SMTP: NotificationSMTPConfig{Port: 587, TLS: "auto"}, From: NotificationFromConfig{Email: "sender@example.net"}}
	if err := UpdateNotificationEmail(settings, nil); err != nil {
		t.Fatal(err)
	}
	area, err := os.ReadFile(filepath.Join(areaDirectory, "notifications.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(area), "legacy-password") {
		t.Fatalf("legacy SMTP password remains in notifications.yml: %s", area)
	}
	secrets, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil || !strings.Contains(string(secrets), "smtp_password: legacy-password") {
		t.Fatalf("legacy SMTP password was not migrated to the canonical secrets key, error %v", err)
	}
}
