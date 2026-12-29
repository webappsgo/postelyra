package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClusterSecretsRoundTripPreservesEncryptionKeyAndComments(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	initial := "db:\n  password: db-password\n  url: postgres://user:secret@db.example.test/mail\nsecurity:\n  # Node bootstrap key stays local.\n  encryption_key: local-key\n  encryption_key_version: 2\nserver:\n  token: joining-node-token\n  notifications:\n    email:\n      smtp:\n        password: old-password\n"
	if err := os.WriteFile(secretsPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	values, err := ClusterSecretValues(configPath)
	if err != nil {
		t.Fatalf("ClusterSecretValues: %v", err)
	}
	if _, exists := values["security.encryption_key"]; exists {
		t.Fatal("encryption key was included in shared secrets")
	}
	if _, exists := values["security.encryption_key_version"]; exists {
		t.Fatal("encryption key version was included in shared secrets")
	}
	if values["db.password"] != `"db-password"` || values["db.url"] != `"postgres://user:secret@db.example.test/mail"` {
		t.Fatalf("database credentials were not exported as top-level db secrets: %#v", values)
	}
	if values["server.notifications.email.smtp.password"] != `"old-password"` {
		t.Fatalf("SMTP password JSON = %q", values["server.notifications.email.smtp.password"])
	}
	delete(values, "server.token")
	values["db.password"] = `"new-db-password"`
	values["server.notifications.email.smtp.password"] = `"new-password"`
	values["server.auth.oidc.providers.0.client_secret"] = `"provider-secret"`
	if err := WriteClusterSecrets(configPath, values); err != nil {
		t.Fatalf("WriteClusterSecrets: %v", err)
	}
	data, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"encryption_key: local-key", "encryption_key_version: 2", "Node bootstrap key stays local.", "password: new-password", "password: new-db-password", "client_secret: provider-secret"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("secrets file does not contain %q", want)
		}
	}
	if strings.Contains(string(data), "joining-node-token") {
		t.Fatal("node-local generated token survived authoritative cluster secret sync")
	}
	info, err := os.Stat(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets file mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestWriteClusterSecretsRejectsEncryptionMaterial(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	for _, key := range []string{"security.encryption_key", "security.encryption_key_version", "server.security.encryption_key"} {
		if err := WriteClusterSecrets(configPath, map[string]string{key: `"secret"`}); err == nil {
			t.Errorf("WriteClusterSecrets accepted %s", key)
		}
	}
}

func TestClusterSecretsRejectUnparseableFile(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	data := []byte("server: [broken\n")
	if err := os.WriteFile(secretsPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteClusterSecrets(configPath, map[string]string{"server.token": `"token"`}); err == nil {
		t.Fatal("WriteClusterSecrets accepted an unparseable secrets file")
	}
	got, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(data) {
		t.Fatal("unparseable secrets file was changed")
	}
}

func TestRestoreClusterSecretsRestoresSnapshot(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	previous := []byte("server:\n  token: old-token\n")
	if err := os.WriteFile(secretsPath, previous, 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteClusterSecrets(configPath, map[string]string{"server.token": `"new-token"`}); err != nil {
		t.Fatalf("WriteClusterSecrets: %v", err)
	}
	if err := RestoreClusterSecrets(configPath, previous, true); err != nil {
		t.Fatalf("RestoreClusterSecrets: %v", err)
	}
	got, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(previous) {
		t.Fatalf("restored secrets file = %q, want %q", got, previous)
	}

	if err := RestoreClusterSecrets(configPath, nil, false); err != nil {
		t.Fatalf("RestoreClusterSecrets for absent snapshot: %v", err)
	}
	if _, err := os.Stat(secretsPath); !os.IsNotExist(err) {
		t.Fatalf("new secrets file remains after rollback: stat error = %v", err)
	}
}
