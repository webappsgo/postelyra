package config

import (
	"encoding/base64"
	"gopkg.in/yaml.v3"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateBackupEncryptionPasswordStoresEncryptedSecretAndControlsRemoval(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  app_name: Example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(directory, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("db:\n  password: keep-me\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))

	if err := UpdateBackupEncryptionPassword(key, "private backup password", false); err != nil {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretData), "private backup password") || !strings.Contains(string(secretData), "enc:v1:") || !strings.Contains(string(secretData), "keep-me") {
		t.Fatalf("secrets were not encrypted and preserved: %s", secretData)
	}
	secretInfo, err := os.Stat(secretsPath)
	if err != nil || secretInfo.Mode().Perm() != 0600 {
		t.Fatalf("secrets permissions = %v, %v", secretInfo, err)
	}
	var secrets struct {
		Server struct {
			Backup struct {
				Password string `yaml:"encryption_password"`
			} `yaml:"backup"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(secretData, &secrets); err != nil {
		t.Fatal(err)
	}
	plain, err := DecryptSecret(key, secrets.Server.Backup.Password)
	if err != nil || plain != "private backup password" {
		t.Fatalf("decrypted backup password = %q, %v", plain, err)
	}
	serverData, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(serverData), "enabled: true") || !strings.Contains(string(serverData), "app_name: Example") {
		t.Fatalf("backup encryption flag/config preservation = %s, %v", serverData, err)
	}

	if err := UpdateBackupEncryptionPassword(key, "", true); err == nil {
		t.Fatal("compliance mode allowed removing encryption")
	}
	if err := UpdateBackupEncryptionPassword(key, "", false); err != nil {
		t.Fatal(err)
	}
	secretData, err = os.ReadFile(secretsPath)
	if err != nil || strings.Contains(string(secretData), "encryption_password") || !strings.Contains(string(secretData), "keep-me") {
		t.Fatalf("removed password left a secret or lost unrelated data: %s, %v", secretData, err)
	}
	serverData, err = os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(serverData), "enabled: false") {
		t.Fatalf("removing password did not disable encryption: %s, %v", serverData, err)
	}
}
