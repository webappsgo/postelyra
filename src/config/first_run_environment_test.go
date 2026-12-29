package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSeedFirstRunEnvironmentPersistsValuesAndIgnoresLaterChanges(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	for name, value := range map[string]string{
		"APPLICATION_NAME":    "Initial title",
		"APPLICATION_TAGLINE": "Initial tagline",
		"DATABASE_URL":        "postgres://first:db-secret@db.example.test/mail",
		"DATABASE_DRIVER":     "sqlite",
		"CACHE_URL":           "valkey://:cache-secret@cache.example.test:6379/0",
		"I2P_ENABLED":         "false",
		"SMTP_HOST":           "smtp.example.test",
		"SMTP_PORT":           "2525",
		"SMTP_USERNAME":       "initial-user",
		"SMTP_PASSWORD":       "smtp-secret",
		"SMTP_TLS":            "starttls",
		"SMTP_FROM_NAME":      "Initial sender",
		"SMTP_FROM_EMAIL":     "sender@example.test",
	} {
		t.Setenv(name, value)
	}

	cfg := &Config{}
	enabled := Boolean(true)
	cfg.Server.I2P.Enabled = &enabled
	cfg.Server.Database.Driver = "pgx"
	cfg.Server.Database.URL = os.Getenv("DATABASE_URL")
	if err := SeedFirstRunEnvironment(cfg, configPath); err != nil {
		t.Fatalf("SeedFirstRunEnvironment: %v", err)
	}
	if cfg.Server.Database.URL != "" || cfg.Server.Cache.URL != "" || cfg.Server.Notifications.Email.SMTP.Password != "" {
		t.Fatal("credential values remained in the configuration to be written")
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"db-secret", "cache-secret", "smtp-secret"} {
		if !strings.Contains(string(secretData), secret) {
			t.Errorf("secrets.yml does not contain seeded credential %q", secret)
		}
	}
	if strings.Contains(string(data), "db-secret") || strings.Contains(string(data), "cache-secret") || strings.Contains(string(data), "smtp-secret") {
		t.Fatalf("credential leaked to server.yml: %s", data)
	}

	for name, value := range map[string]string{
		"APPLICATION_NAME":    "Changed title",
		"APPLICATION_TAGLINE": "Changed tagline",
		"DATABASE_URL":        "postgres://changed:changed-secret@db.example.test/mail",
		"DATABASE_DRIVER":     "mysql",
		"CACHE_URL":           "redis://changed.example.test:6379/1",
		"I2P_ENABLED":         "true",
		"SMTP_HOST":           "changed.example.test",
		"SMTP_PORT":           "465",
		"SMTP_USERNAME":       "changed-user",
		"SMTP_PASSWORD":       "changed-secret",
		"SMTP_TLS":            "tls",
		"SMTP_FROM_NAME":      "Changed sender",
		"SMTP_FROM_EMAIL":     "changed@example.test",
	} {
		t.Setenv(name, value)
	}
	loaded, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load after environment change: %v", err)
	}
	if loaded.Server.Branding.Title != "Initial title" || loaded.Server.Branding.Tagline != "Initial tagline" {
		t.Fatalf("branding changed after first run: %#v", loaded.Server.Branding)
	}
	if loaded.Server.Database.Driver != "pgx" || loaded.Server.Database.URL != "postgres://first:db-secret@db.example.test/mail" {
		t.Fatalf("database configuration changed after first run: %#v", loaded.Server.Database)
	}
	if loaded.Server.Cache.URL != "valkey://:cache-secret@cache.example.test:6379/0" {
		t.Fatalf("cache URL changed after first run: %q", loaded.Server.Cache.URL)
	}
	if bool(*loaded.Server.I2P.Enabled) {
		t.Fatal("I2P environment changed after first run")
	}
	settings := loaded.Server.Notifications.Email
	if settings.SMTP.Host != "smtp.example.test" || settings.SMTP.Port != 2525 || settings.SMTP.Username != "initial-user" || settings.SMTP.Password != "smtp-secret" || settings.SMTP.TLS != "starttls" || settings.From.Name != "Initial sender" || settings.From.Email != "sender@example.test" {
		t.Fatalf("SMTP environment changed after first run: %#v", settings)
	}
}

func TestSeedFirstRunEnvironmentUsesSeparateDatabaseAndCacheSettings(t *testing.T) {
	directory := t.TempDir()
	cfg := &Config{}
	for name, value := range map[string]string{
		"DB_TYPE": "pgx", "DB_HOST": "db.example.test", "DB_PORT": "5433",
		"DB_NAME": "mail", "DB_USER": "postelyra", "DB_PASSWORD": "db-secret",
		"DATABASE_DRIVER": "mysql", "CACHE_HOST": "cache.example.test", "CACHE_PORT": "6380",
		"CACHE_DB": "2", "CACHE_USER": "cache-user", "CACHE_PASSWORD": "cache-secret",
	} {
		t.Setenv(name, value)
	}
	if err := SeedFirstRunEnvironment(cfg, filepath.Join(directory, "server.yml")); err != nil {
		t.Fatalf("SeedFirstRunEnvironment: %v", err)
	}
	if cfg.Server.Database.Driver != "pgx" || cfg.Server.Database.Host != "db.example.test" || cfg.Server.Database.Port != 5433 || cfg.Server.Database.Name != "mail" || cfg.Server.Database.Username != "postelyra" || cfg.Server.Database.Password != "" {
		t.Fatalf("seeded database settings = %#v", cfg.Server.Database)
	}
	if cfg.Server.Cache.Type != "valkey" || cfg.Server.Cache.Host != "cache.example.test" || cfg.Server.Cache.Port != 6380 || cfg.Server.Cache.DB != 2 || cfg.Server.Cache.Username != "cache-user" || cfg.Server.Cache.Password != "" {
		t.Fatalf("seeded cache settings = %#v", cfg.Server.Cache)
	}
	secrets, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"db-secret", "cache-secret"} {
		if !strings.Contains(string(secrets), secret) {
			t.Errorf("secrets.yml missing %q", secret)
		}
	}
}

func TestSeedFirstRunEnvironmentStoresDatabaseTokenAsSecret(t *testing.T) {
	directory := t.TempDir()
	cfg := &Config{}
	cfg.Server.Database.Driver = "libsql"
	t.Setenv("DB_TOKEN", "libsql-init-token")
	if err := SeedFirstRunEnvironment(cfg, filepath.Join(directory, "server.yml")); err != nil {
		t.Fatalf("SeedFirstRunEnvironment: %v", err)
	}
	if cfg.Server.Database.Token != "" {
		t.Fatal("database token remained in the config that is written to server.yml")
	}
	secretData, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(secretData, &document); err != nil {
		t.Fatalf("parse secrets.yml: %v", err)
	}
	database, ok := document["db"].(map[string]any)
	if !ok || database["token"] != "libsql-init-token" {
		t.Fatal("secrets.yml did not retain the initialization token")
	}
}

func TestSeedFirstRunEnvironmentRejectsDatabaseHostWithoutDriver(t *testing.T) {
	for _, name := range []string{"DATABASE_URL", "DB_TYPE", "DATABASE_DRIVER"} {
		t.Setenv(name, "")
	}
	t.Setenv("DB_HOST", "db.example.test")
	cfg := &Config{}
	if err := SeedFirstRunEnvironment(cfg, filepath.Join(t.TempDir(), "server.yml")); err != nil {
		t.Fatalf("SeedFirstRunEnvironment: %v", err)
	}
	if !cfg.Server.Database.URLInvalid || cfg.Server.Database.URL != "invalid://DB_TYPE-required" {
		t.Fatalf("database without a type was not rejected: %#v", cfg.Server.Database)
	}
}

func TestSeedCacheUnixSocketUsesHostAndIgnoresPort(t *testing.T) {
	for name, value := range map[string]string{
		"CACHE_URL": "", "CACHE_TYPE": "valkey", "CACHE_HOST": "unix:///run/valkey/valkey.sock",
		"CACHE_PORT": "6380", "CACHE_DB": "3", "CACHE_USER": "operator", "CACHE_PASSWORD": "secret",
	} {
		t.Setenv(name, value)
	}
	cfg := &Config{}
	if err := SeedFirstRunEnvironment(cfg, filepath.Join(t.TempDir(), "server.yml")); err != nil {
		t.Fatal(err)
	}
	cache := cfg.Server.Cache
	if cache.Host != "unix:///run/valkey/valkey.sock" || cache.URL != "" || cache.Port != 0 || cache.DB != 3 || cache.Username != "operator" || cache.Password != "" {
		t.Fatalf("seeded cache configuration = %#v", cache)
	}
}
