package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestMigrateDatabaseURLSecretMovesCredentialFromEffectiveSource(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("app_name: Mail\ndb:\n  driver: postgres\n  name: mail\n  url: postgres://base:base-secret@db.example.test/mail\n"), 0600); err != nil {
		t.Fatal(err)
	}
	area := filepath.Join(directory, "server.d")
	if err := os.Mkdir(area, 0700); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(area, "20-database.yml")
	if err := os.WriteFile(dropIn, []byte("db:\n  url: postgres://override:top-secret@db.example.test/mail\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.Server.Database.URL = "postgres://override:top-secret@db.example.test/mail"
	if err := migrateDatabaseURLSecret(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	base, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	local, err := os.ReadFile(dropIn)
	if err != nil {
		t.Fatal(err)
	}
	secretBytes, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(base)+string(local), "base-secret") || strings.Contains(string(base)+string(local), "top-secret") {
		t.Fatal("database credentials remained in a configuration source")
	}
	var secrets map[string]any
	if err := yaml.Unmarshal(secretBytes, &secrets); err != nil {
		t.Fatal(err)
	}
	db, ok := secrets["db"].(map[string]any)
	if !ok || db["url"] != "postgres://override:top-secret@db.example.test/mail" {
		t.Fatalf("top-level db.url secret = %#v", secrets["db"])
	}
	if cfg.Server.Database.URL != "postgres://override:top-secret@db.example.test/mail" {
		t.Fatalf("runtime URL = %q", cfg.Server.Database.URL)
	}
}

func TestMigrateDatabaseURLSecretPreservesCanonicalURLSecret(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: pgx\n  url: postgres://legacy:secret@db.example.test/mail\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(directory, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("db:\n  url: postgres://legacy:secret@db.example.test/mail\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.Server.Database.URL = "postgres://legacy:secret@db.example.test/mail"
	if err := migrateDatabaseURLSecret(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	var secrets map[string]any
	if err := yaml.Unmarshal(data, &secrets); err != nil {
		t.Fatal(err)
	}
	db, ok := secrets["db"].(map[string]any)
	if !ok || db["url"] != "postgres://legacy:secret@db.example.test/mail" {
		t.Fatalf("canonical db.url secret was not preserved: %s", data)
	}
	if strings.Contains(string(data), "server:\n  database:") {
		t.Fatalf("legacy database secret path remains: %s", data)
	}
}
