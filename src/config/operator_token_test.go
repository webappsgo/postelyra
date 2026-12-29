package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOperatorTokenGeneratesAndMigratesSecret(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  token: adm_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var cfg Config
	if err := loadOperatorToken(directory, &cfg); err != nil {
		t.Fatal(err)
	}
	if !validOperatorToken(cfg.Server.Token) || cfg.Server.TokenGenerated {
		t.Fatalf("migrated operator token is invalid or incorrectly marked generated")
	}
	secretBytes, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretBytes), "token: "+cfg.Server.Token) {
		t.Fatal("secrets.yml does not contain the generated operator token")
	}
	secretInfo, err := os.Stat(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if secretInfo.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %04o, want 0600", secretInfo.Mode().Perm())
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(configBytes), "token:") {
		t.Fatal("inline operator token was not removed from server.yml")
	}
}

func TestLoadOperatorTokenPreservesAndRejectsExistingSecret(t *testing.T) {
	directory := t.TempDir()
	token := "adm_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
	secretPath := filepath.Join(directory, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("server:\n  token: "+token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	if err := loadOperatorToken(directory, cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Token != token || cfg.Server.TokenGenerated {
		t.Fatalf("existing operator token was not preserved or generated flag was set")
	}
	if err := os.WriteFile(secretPath, []byte("server:\n  token: adm_invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	invalid := &Config{}
	if err := loadOperatorToken(directory, invalid); err != nil {
		t.Fatalf("invalid saved operator token stopped configuration loading: %v", err)
	}
	if !invalid.OperatorTokenInvalid || invalid.Server.Token != "" {
		t.Fatal("invalid saved operator token did not fail closed")
	}
	secretBytes, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretBytes), "token: adm_invalid") {
		t.Fatal("invalid saved operator token was overwritten")
	}
}

func TestLoadOperatorTokenGeneratesMissingSecret(t *testing.T) {
	directory := t.TempDir()
	cfg := &Config{}
	if err := loadOperatorToken(directory, cfg); err != nil {
		t.Fatal(err)
	}
	if !validOperatorToken(cfg.Server.Token) || !cfg.Server.TokenGenerated {
		t.Fatalf("generated operator token is invalid or generated flag is false")
	}
}

func TestWriteOperatorTokenPreservesOtherSecretsAndRemovesInlineCopy(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	oldToken := "adm_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
	newToken := "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	if err := os.WriteFile(configPath, []byte("server:\n  token: "+oldToken+"\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), []byte("server:\n  token: "+oldToken+"\n  other: keep-me\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteOperatorToken(configPath, newToken); err != nil {
		t.Fatalf("WriteOperatorToken: %v", err)
	}
	var loaded Config
	if err := loadOperatorToken(directory, &loaded); err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Token != newToken {
		t.Fatal("rotated operator token was not persisted")
	}
	secretData, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "other: keep-me") || !strings.Contains(string(secretData), "token: "+newToken) {
		t.Fatal("operator-token rotation did not preserve unrelated secrets")
	}
	configData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(configData), oldToken) || strings.Contains(string(configData), newToken) || !strings.Contains(string(configData), "port: 8080") {
		t.Fatal("operator-token rotation left a plaintext token or removed unrelated settings")
	}
	info, err := os.Stat(filepath.Join(directory, "secrets.yml"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("rotated secrets permissions = %v, err %v", info, err)
	}
}
