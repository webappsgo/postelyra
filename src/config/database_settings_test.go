package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateDatabaseSettings(t *testing.T) {
	valid := []DatabaseSettings{
		{Driver: "sqlite", Name: "/tmp/postelyra.db"},
		{Driver: "libsql", URL: "libsql://example.turso.io", Token: "token"},
		{Driver: "postgres", Host: "db.example.test", Port: 5432, Name: "mail"},
		{Driver: "mysql", Host: "db.example.test", Port: 3306, Name: "mail"},
		{Driver: "mssql", Host: "db.example.test", Port: 1433, Name: "mail"},
	}
	for _, settings := range valid {
		if err := ValidateDatabaseSettings(settings); err != nil {
			t.Errorf("valid driver %s rejected: %v", settings.Driver, err)
		}
	}
	invalid := []DatabaseSettings{
		{Driver: "oracle", Host: "db"},
		{Driver: "postgres", Host: "db", Port: 65536},
		{Driver: "libsql"},
		{Driver: "postgres", URL: "mysql://db/name"},
		{Driver: "sqlite", Name: "db\n"},
		{Driver: "postgres", Host: "db", SSLMode: "unsafe"},
	}
	for _, settings := range invalid {
		if err := ValidateDatabaseSettings(settings); err == nil {
			t.Errorf("invalid settings accepted: %#v", settings)
		}
	}
}

func TestSaveDatabaseSettingsPreservesOmittedSecretsAndClearsExplicitEmpty(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: postgres\n  host: db.example.test\n  port: 5432\n  name: mail\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(directory, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("db:\n  password: old-password\n  token: old-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	settings := DatabaseSettings{Driver: "postgres", Host: "db.example.test", Port: 5432, Name: "mail"}
	if err := SaveDatabaseSettings(settings, nil, nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "old-password") || !strings.Contains(string(data), "old-token") {
		t.Fatalf("omitted secrets changed: %s", data)
	}
	empty := ""
	if err := SaveDatabaseSettings(settings, &empty, &empty); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "old-password") || strings.Contains(string(data), "old-token") {
		t.Fatalf("explicit empty secrets were not cleared: %s", data)
	}
}

func TestSaveDatabaseSettingsWritesEffectiveSourceWithoutCreatingDropIn(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: postgres\n  name: mail\n"), 0600); err != nil {
		t.Fatal(err)
	}
	area := filepath.Join(directory, "server.d")
	if err := os.Mkdir(area, 0700); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(area, "20-database.yml")
	if err := os.WriteFile(dropIn, []byte("db:\n  host: old.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	settings := DatabaseSettings{Driver: "postgres", Host: "new.example.test", Port: 5432, Name: "mail"}
	if err := SaveDatabaseSettings(settings, nil, nil); err != nil {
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
	if strings.Contains(string(base), "host: new.example.test") {
		t.Fatalf("host was written outside its supplier: %s", base)
	}
	if !strings.Contains(string(local), "host: new.example.test") {
		t.Fatalf("effective source did not receive host: %s", local)
	}
	if _, err := os.Stat(filepath.Join(area, "database.yml")); !os.IsNotExist(err) {
		t.Fatalf("unexpected generated database.yml: %v", err)
	}
}

func TestSaveDatabaseSettingsKeepsCredentialURLOnlyInSecrets(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: postgres\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	settings := DatabaseSettings{Driver: "postgres", URL: "postgres://operator:db-secret@db.example.test/mail"}
	if err := SaveDatabaseSettings(settings, nil, nil); err != nil {
		t.Fatal(err)
	}
	base, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(base), "db-secret") {
		t.Fatalf("credential-bearing URL leaked into config: %s", base)
	}
	if !strings.Contains(string(secrets), "db-secret") || !strings.Contains(string(secrets), "url:") {
		t.Fatalf("credential URL missing from top-level db secrets: %s", secrets)
	}
}

func TestSaveDatabaseSettingsDoesNotWriteGeneratedClusterConfig(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: postgres\n  name: mail\n"), 0600); err != nil {
		t.Fatal(err)
	}
	area := filepath.Join(directory, "server.d")
	if err := os.Mkdir(area, 0700); err != nil {
		t.Fatal(err)
	}
	clusterConfig := filepath.Join(area, "cluster.yml")
	if err := os.WriteFile(clusterConfig, []byte("# Generated from the cluster database.\ndb:\n  host: cluster.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	settings := DatabaseSettings{Driver: "postgres", Host: "node.example.test", Port: 5432, Name: "mail"}
	if err := SaveDatabaseSettings(settings, nil, nil); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(clusterConfig)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "cluster.example.test") || strings.Contains(string(contents), "node.example.test") {
		t.Fatalf("generated cluster config was modified: %s", contents)
	}
}
