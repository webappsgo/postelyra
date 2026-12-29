package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSAMLProviderPrivateKeyIsEncryptedAndPreservesOtherSecrets(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	secretPath := filepath.Join(directory, "secrets.yml")
	seed := "server:\n  token: adm_example\n  auth:\n    saml:\n      providers:\n        - name: other\n          sp_private_key_pem: enc:v1:existing\napp:\n  key: preserved\n"
	if err := os.WriteFile(secretPath, []byte(seed), 0600); err != nil {
		t.Fatal(err)
	}
	encryptionKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	privateKey := "-----BEGIN PRIVATE KEY-----\nunique-private-key-material\n-----END PRIVATE KEY-----\n"
	if err := StoreSAMLProviderPrivateKey(configPath, encryptionKey, "workforce", privateKey); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "name: other") || !strings.Contains(string(data), "enc:v1:existing") || !strings.Contains(string(data), "key: preserved") || !strings.Contains(string(data), "sp_private_key_pem: enc:v1:") {
		t.Fatalf("SAML key update lost existing secrets or omitted encrypted key: %s", data)
	}
	if strings.Contains(string(data), "unique-private-key-material") {
		t.Fatal("plaintext SAML private key was persisted")
	}
	loaded, err := ReadSAMLProviderPrivateKey(configPath, encryptionKey, "workforce")
	if err != nil || loaded != privateKey {
		t.Fatalf("decrypted SAML key = %q, %v", loaded, err)
	}
	info, err := os.Stat(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestRemoveSAMLProviderPrivateKeyLeavesProviderAndOtherValues(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	secretPath := filepath.Join(directory, "secrets.yml")
	seed := "server:\n  auth:\n    saml:\n      providers:\n        - name: workforce\n          sp_private_key_pem: enc:v1:encrypted\n          keep: value\n        - name: other\n          sp_private_key_pem: enc:v1:other\n"
	if err := os.WriteFile(secretPath, []byte(seed), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveSAMLProviderPrivateKey(configPath, "workforce"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "name: workforce\n          sp_private_key_pem") || !strings.Contains(string(data), "name: workforce") || !strings.Contains(string(data), "keep: value") || !strings.Contains(string(data), "name: other") || !strings.Contains(string(data), "sp_private_key_pem: enc:v1:other") {
		t.Fatalf("removing SAML key changed another value or provider: %s", data)
	}
}

func TestReadSAMLProviderPrivateKeyRejectsPlaintext(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	secretPath := filepath.Join(directory, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("server:\n  auth:\n    saml:\n      providers:\n        - name: workforce\n          sp_private_key_pem: plaintext\n"), 0600); err != nil {
		t.Fatal(err)
	}
	encryptionKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := ReadSAMLProviderPrivateKey(configPath, encryptionKey, "workforce"); err == nil {
		t.Fatal("plaintext SAML key was accepted")
	}
}
