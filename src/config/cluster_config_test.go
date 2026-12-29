package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClusterSharedSettingsExcludeNodeLocalValuesAndCredentials(t *testing.T) {
	cfg := &Config{}
	cfg.Server.Address = "127.0.0.1"
	cfg.Server.Port = 64580
	cfg.Server.FQDN = "node.example.test"
	cfg.Server.Mode = "production"
	cfg.Server.APIVersion = "v1"
	cfg.Server.BaseURL = "/panel"
	cfg.Server.TrustedProxies = []string{"192.0.2.1"}
	cfg.Server.Database.Driver = "postgres"
	cfg.Server.Database.URL = "postgres://user:database-password@db.example.test/mail"
	cfg.Server.Database.Password = "database-password"
	cfg.Server.Cache.Password = "cache-password"
	cfg.Server.Security.EncryptionKey = "encryption-key"
	cfg.Server.Cluster.ID = "node-1"
	cfg.Server.Cluster.ClusterID = "cluster-1"
	cfg.Server.Cluster.PruneAfter = "2h"
	cfg.Server.PublicOrigin = "https://mail.example.test"
	cfg.Server.Email.Password = "smtp-password"
	cfg.Server.Notifications.Email.SMTP.Password = "notification-password"
	cfg.Server.Auth.OIDC.Providers = []OIDCProviderConfig{{Name: "login", ClientSecret: "oidc-secret"}}
	cfg.Data.CVE.APIKey = "cve-api-key"

	settings, err := ClusterSharedSettings(cfg)
	if err != nil {
		t.Fatalf("ClusterSharedSettings() error = %v", err)
	}
	for _, key := range []string{"server.public_origin", "server.cluster.prune_after", "server.app_name"} {
		if _, ok := settings[key]; !ok {
			t.Errorf("shared setting %q is missing", key)
		}
	}
	for _, key := range []string{"server.address", "server.port", "server.fqdn", "server.mode", "server.api_version", "server.baseurl", "server.trusted_proxies", "db.driver", "db.url", "db.password", "server.database.driver", "server.cache.type", "server.cluster.id"} {
		if _, ok := settings[key]; ok {
			t.Errorf("node-local setting %q was shared", key)
		}
	}
	for key, value := range settings {
		var decoded any
		if err := json.Unmarshal([]byte(value), &decoded); err != nil {
			t.Errorf("shared setting %q is not JSON: %v", key, err)
		}
		for _, secret := range []string{"database-password", "cache-password", "encryption-key", "smtp-password", "notification-password", "oidc-secret", "cve-api-key"} {
			if strings.Contains(value, secret) {
				t.Errorf("secret value %q was included under %q", secret, key)
			}
		}
	}
}

func TestWriteClusterConfigLoadsAfterEveryLocalDropIn(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  app_name: base\n  public_origin: https://base.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	area := filepath.Join(directory, "server.d")
	if err := os.Mkdir(area, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(area, "zz-local.yml"), []byte("server:\n  app_name: local\n  public_origin: https://local.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	shared := map[string]string{
		"server.app_name":      "shared\n",
		"server.public_origin": "https://shared.example.com\n",
	}
	if err := WriteClusterConfig(configPath, shared); err != nil {
		t.Fatalf("WriteClusterConfig() error = %v", err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("LoadFiles() error = %v", err)
	}
	if cfg.Server.AppName != "shared" {
		t.Errorf("shared app name = %q, want shared", cfg.Server.AppName)
	}
	if cfg.Server.PublicOrigin != "https://shared.example.com" {
		t.Errorf("shared public origin = %q, want https://shared.example.com", cfg.Server.PublicOrigin)
	}
	info, err := os.Stat(filepath.Join(area, "cluster.yml"))
	if err != nil {
		t.Fatalf("stat generated cluster.yml: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("generated cluster.yml mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestWriteClusterConfigRejectsCredentialsAndNodeLocalKeys(t *testing.T) {
	for _, key := range []string{"server.database.password", "db.password", "db.url", "db.driver", "server.token", "server.port", "server.cluster.id", "bad key"} {
		t.Run(key, func(t *testing.T) {
			err := WriteClusterConfig(filepath.Join(t.TempDir(), "server.yml"), map[string]string{key: "value\n"})
			if err == nil {
				t.Fatalf("WriteClusterConfig(%q) error = nil", key)
			}
		})
	}
}
