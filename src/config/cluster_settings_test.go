package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyClusterBootstrapSeparatesCredentialsAndPersistsTLSPrivately(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  app_name: Mail\n  port: 8080\n  standalone_after_cluster_removal: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previous) })
	err := ApplyClusterBootstrap(ClusterBootstrap{
		Identity: ClusterIdentityConfig{ID: "mail-2", DisplayName: "Mail 2", PublicURL: "https://mail-2.example.test", ClusterID: "cluster_123"},
		Database: map[string]any{"driver": "pgx", "host": "db.example.test", "port": 5432, "name": "mail", "username": "mail", "sslmode": "require", "ssl_ca": "db-ca.pem"},
		Cache:    map[string]any{"type": "valkey", "host": "cache.example.test", "port": 6379, "tls": true, "tls_ca": "cache-ca.pem"},
		Secrets:  map[string]string{"db.password": "db-secret", "server.cache.password": "cache-secret", "security.encryption_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "security.encryption_key_version": "3"},
		TLSFiles: map[string]string{"db-ca.pem": "db-ca-data", "cache-ca.pem": "cache-ca-data"},
	})
	if err != nil {
		t.Fatal(err)
	}
	serverData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "db-secret") || strings.Contains(string(serverData), "cache-secret") {
		t.Fatal("connection credentials were written to server.yml")
	}
	if !strings.Contains(string(serverData), "cluster_id: cluster_123") {
		t.Fatalf("server.yml omitted cluster identity: %s", serverData)
	}
	if strings.Contains(string(serverData), "standalone_after_cluster_removal") {
		t.Fatalf("bootstrap retained standalone removal marker: %s", serverData)
	}
	secretsData, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"db-secret", "cache-secret", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="} {
		if !strings.Contains(string(secretsData), secret) {
			t.Fatalf("secrets.yml omitted %q", secret)
		}
	}
	if !strings.Contains(string(secretsData), "encryption_key_version: 3") {
		t.Fatalf("secrets.yml omitted an integer encryption key version: %s", secretsData)
	}
	for name, want := range map[string]string{"db-ca.pem": "db-ca-data", "cache-ca.pem": "cache-ca-data"} {
		path := filepath.Join(directory, "ssl", name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != want {
			t.Fatalf("TLS file %s=%q", name, data)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("TLS file mode=%04o", info.Mode().Perm())
		}
	}
}

func TestApplyClusterBootstrapRejectsInvalidIdentityBeforeWrites(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	before := []byte("server:\n  app_name: Mail\n")
	if err := os.WriteFile(configPath, before, 0600); err != nil {
		t.Fatal(err)
	}
	previous := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previous) })
	err := ApplyClusterBootstrap(ClusterBootstrap{Identity: ClusterIdentityConfig{ID: "Bad ID", DisplayName: "Mail", ClusterID: "cluster_123"}})
	if err == nil {
		t.Fatal("invalid node ID was accepted")
	}
	after, readErr := os.ReadFile(configPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(after) != string(before) {
		t.Fatal("invalid bootstrap changed server.yml")
	}
}

func TestApplyClusterBootstrapRemovesObsoleteConnectionCredentials(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  url: old-database-url\nserver:\n  cache:\n    url: old-cache-url\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(directory, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("db:\n  password: old-db-password\n  token: old-db-token\n  url: old-db-url\nserver:\n  cache:\n    password: old-cache-password\n    url: old-cache-url\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previous) })
	err := ApplyClusterBootstrap(ClusterBootstrap{
		Identity:             ClusterIdentityConfig{ID: "mail-2", DisplayName: "Mail 2", ClusterID: "cluster_123"},
		Database:             map[string]any{"driver": "pgx"},
		Cache:                map[string]any{"type": "valkey"},
		Secrets:              map[string]string{"db.url": "cluster-db-url"},
		DatabaseURL:          true,
		CachePasswordPresent: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	serverData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	secretsData, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, stale := range []string{"old-database-url", "old-cache-url", "old-db-password", "old-db-token", "old-db-url", "old-cache-password", "old-cache-url"} {
		if strings.Contains(string(serverData)+string(secretsData), stale) {
			t.Fatalf("bootstrap retained obsolete connection credential %q", stale)
		}
	}
	if !strings.Contains(string(secretsData), "cluster-db-url") {
		t.Fatal("bootstrap did not persist the incoming database URL")
	}
}

func TestResetClusterToStandaloneClearsClusterConnectionsAndSecrets(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	serverBefore := []byte("server:\n  cluster:\n    id: mail-2\n    cluster_id: cluster_123\n  standalone_after_cluster_removal: false\n  cache:\n    type: valkey\n    url: unix:///run/valkey.sock\ndb:\n  driver: pgx\n  url: postgres://cluster\n")
	secretsPath := filepath.Join(directory, "secrets.yml")
	secretsBefore := []byte("server:\n  token: admin-token\n  cache:\n    password: cache-secret\n  metrics:\n    auth:\n      tokens:\n        loki: metrics-token\n  webhooks:\n    alert_secret: hook-secret\n  email:\n    password: retained-email-secret\nsecurity:\n  encryption_key: cluster-key\n  encryption_key_version: 4\ndb:\n  password: db-secret\n  url: postgres://cluster\n")
	if err := os.WriteFile(configPath, serverBefore, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, secretsBefore, 0600); err != nil {
		t.Fatal(err)
	}
	previous := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previous) })
	databasePath := filepath.Join(directory, "db", "server.db")
	if err := ResetClusterToStandalone(databasePath); err != nil {
		t.Fatal(err)
	}
	serverData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"standalone_after_cluster_removal: true", "driver: sqlite", "url: " + databasePath, "type: memory"} {
		if !strings.Contains(string(serverData), expected) {
			t.Fatalf("standalone config omitted %q: %s", expected, serverData)
		}
	}
	for _, forbidden := range []string{"cluster_id:", "driver: pgx", "postgres://cluster", "unix:///run/valkey.sock"} {
		if strings.Contains(string(serverData), forbidden) {
			t.Fatalf("standalone config retained %q: %s", forbidden, serverData)
		}
	}
	secretsData, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"db-secret", "cache-secret", "postgres://cluster", "metrics-token", "hook-secret"} {
		if strings.Contains(string(secretsData), forbidden) {
			t.Fatalf("secrets retained %q: %s", forbidden, secretsData)
		}
	}
	if !strings.Contains(string(secretsData), "token: admin-token") {
		t.Fatalf("operator token was removed with cluster-only secrets: %s", secretsData)
	}
	if !strings.Contains(string(secretsData), "encryption_key: cluster-key") || !strings.Contains(string(secretsData), "encryption_key_version: 4") {
		t.Fatalf("local encryption material was removed during standalone reset: %s", secretsData)
	}
	if !strings.Contains(string(secretsData), "retained-email-secret") {
		t.Fatalf("unrelated email secret was removed: %s", secretsData)
	}
}

func TestClearClusterPrivateKeyRemovesOnlyTheExpectedRegularFile(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	securityDirectory := filepath.Join(directory, "security")
	if err := os.Mkdir(securityDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	privateKey := filepath.Join(securityDirectory, "pgp.priv.asc.enc")
	if err := os.WriteFile(privateKey, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	publicKey := filepath.Join(securityDirectory, "pgp.pub.asc")
	if err := os.WriteFile(publicKey, []byte("public"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previous) })
	if err := ClearClusterPrivateKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(privateKey); !os.IsNotExist(err) {
		t.Fatalf("private key still exists or stat failed: %v", err)
	}
	if _, err := os.Stat(publicKey); err != nil {
		t.Fatalf("public key was unexpectedly removed: %v", err)
	}
}
