package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateAndDeleteAuthProviderSeparatesSecret(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	accountsPath := filepath.Join(directory, "server.d", "accounts.yml")
	secretsPath := filepath.Join(directory, "secrets.yml")
	if err := os.MkdirAll(filepath.Dir(accountsPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(accountsPath, []byte("server:\n  auth:\n    local_login: true\n    oidc:\n      providers: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, []byte("app:\n  key: preserved\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath, previousConfig := GetConfigPath(), Get()
	SetConfigPath(configPath)
	configStateMu.Lock()
	globalConfig = &Config{}
	configStateMu.Unlock()
	t.Cleanup(func() {
		SetConfigPath(previousPath)
		configStateMu.Lock()
		globalConfig = previousConfig
		configStateMu.Unlock()
	})
	provider := OIDCProviderConfig{Name: "corp", DisplayName: "Corporate", Issuer: "https://id.example.test", ClientID: "mail", Enabled: ptrBoolean(true)}
	if err := UpdateAuthProvider("oidc", provider, "client-secret-value"); err != nil {
		t.Fatal(err)
	}
	accountData, err := os.ReadFile(accountsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(accountData), "client-secret-value") || strings.Contains(string(accountData), "client_secret") {
		t.Fatalf("provider secret leaked into accounts.yml: %s", accountData)
	}
	secretData, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "client-secret-value") || !strings.Contains(string(secretData), "preserved") {
		t.Fatalf("secret was not stored or unrelated values were lost: %s", secretData)
	}
	if len(globalConfig.Server.Auth.OIDC.Providers) != 1 || globalConfig.Server.Auth.OIDC.Providers[0].ClientSecret != "client-secret-value" {
		t.Fatal("runtime provider was not updated with its secret")
	}
	if err := DeleteAuthProvider("oidc", "corp"); err != nil {
		t.Fatal(err)
	}
	accountData, err = os.ReadFile(accountsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(accountData), "corp") {
		t.Fatalf("provider remained in accounts.yml: %s", accountData)
	}
	secretData, err = os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretData), "client-secret-value") || !strings.Contains(string(secretData), "preserved") {
		t.Fatalf("provider secret was not removed or unrelated secret was lost: %s", secretData)
	}
}

func TestUpdateSAMLProviderDoesNotRequireOAuthSecret(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	provider := SAMLProviderConfig{Name: "sso", IDPMetadataURL: "https://id.example.test/metadata"}
	if err := UpdateAuthProvider("saml", provider, ""); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "server.d", "accounts.yml"))
	if err != nil || !strings.Contains(string(data), "name: sso") {
		t.Fatalf("SAML provider was not persisted: %s, %v", data, err)
	}
	if err := UpdateAuthProviderFamilyEnabled("saml", true); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(filepath.Join(directory, "server.d", "accounts.yml"))
	if err != nil || !strings.Contains(string(data), "enabled: true") {
		t.Fatalf("SAML family enabled state was not persisted: %s, %v", data, err)
	}
}

func TestNormalizeAuthProviderRejectsReservedNewName(t *testing.T) {
	provider := OIDCProviderConfig{Name: "new", Issuer: "https://id.example.test", ClientID: "mail"}
	if _, err := NormalizeAuthProvider("oidc", provider, "client-secret"); err == nil {
		t.Fatal("NormalizeAuthProvider accepted the reserved provider name")
	}
}

func ptrBoolean(value bool) *Boolean { result := Boolean(value); return &result }
