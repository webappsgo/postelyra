package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureAgentSigningKeyPersistsOnlyEncryptedPrivateKey(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	secretPath := filepath.Join(directory, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("server:\n  token: adm_existing\napp:\n  preserved: value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	encryptionKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	first, err := EnsureAgentSigningKey(configPath, encryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	second, err := EnsureAgentSigningKey(configPath, encryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Equal(second) || len(first) != ed25519.PrivateKeySize {
		t.Fatal("agent signing key did not persist across loads")
	}
	contents, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(contents)
	if !strings.Contains(text, "signing_key: enc:v1:") || !strings.Contains(text, "token: adm_existing") || !strings.Contains(text, "preserved: value") {
		t.Fatalf("secrets.yml did not preserve existing data and encrypted key: %s", text)
	}
	if strings.Contains(text, base64.RawURLEncoding.EncodeToString(first)) {
		t.Fatal("plaintext agent private key was written to secrets.yml")
	}
	info, err := os.Stat(secretPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secrets.yml permissions = %v, %v", info, err)
	}
}

func TestEnsureAgentSigningKeyRejectsWrongEncryptionKey(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	firstKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	secondMaterial := make([]byte, 32)
	secondMaterial[0] = 1
	secondKey := base64.StdEncoding.EncodeToString(secondMaterial)
	if _, err := EnsureAgentSigningKey(configPath, firstKey); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureAgentSigningKey(configPath, secondKey); err == nil {
		t.Fatal("agent signing key accepted an incorrect encryption key")
	}
}
