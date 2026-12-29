package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func UpdateAuthProvider(kind string, provider any, secret string) error {
	var err error
	provider, err = NormalizeAuthProvider(kind, provider, secret)
	if err != nil {
		return fmt.Errorf("validate auth provider: %w", err)
	}
	name, secretKey, err := authProviderIdentity(kind, provider)
	if err != nil {
		return err
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	configDir := filepath.Dir(configPath)
	areaDir := configAreaDirectory(configDir)
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		return fmt.Errorf("create account configuration directory: %w", err)
	}
	if info, err := os.Lstat(areaDir); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("account configuration directory must be a real directory")
	}
	if err := os.Chmod(areaDir, 0700); err != nil {
		return fmt.Errorf("secure account configuration directory: %w", err)
	}
	accountsPath := filepath.Join(areaDir, "accounts.yml")
	accountsDoc, accountsBefore, accountsExisted, err := readConfigDocument(accountsPath)
	if err != nil {
		return fmt.Errorf("read accounts.yml: %w", err)
	}
	accountNode, err := providerYAMLNode(provider)
	if err != nil {
		return fmt.Errorf("encode auth provider: %w", err)
	}
	removeMappingKey(accountNode, secretKey)
	accountsRoot := accountsDoc.Content[0]
	accountsServer := ensureMapping(accountsRoot, "server")
	accountsAuth := ensureMapping(accountsServer, "auth")
	accountsFamily := ensureMapping(accountsAuth, kind)
	if existing := mappingValue(accountsFamily, "providers"); existing != nil && existing.Kind != yaml.SequenceNode {
		return fmt.Errorf("server.auth.%s.providers must be a list", kind)
	}
	upsertProviderNode(accountsFamily, accountNode, name)
	accountsBytes, err := yaml.Marshal(&accountsDoc)
	if err != nil {
		return fmt.Errorf("encode accounts.yml: %w", err)
	}
	if err := writePrivateConfig(accountsPath, accountsBytes); err != nil {
		return fmt.Errorf("save accounts.yml: %w", err)
	}
	if secretKey == "" {
		setRuntimeAuthProvider(kind, provider, "")
		return nil
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secretsDoc, _, _, err := readConfigDocument(secretsPath)
	if err != nil {
		_ = restoreConfigDocument(accountsPath, accountsBefore, accountsExisted)
		return fmt.Errorf("read secrets.yml: %w", err)
	}
	secretNode := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	setMappingScalar(secretNode, "name", name, "!!str")
	if strings.TrimSpace(secret) != "" {
		setMappingScalar(secretNode, secretKey, secret, "!!str")
	} else if current := providerSecretNode(secretsDoc.Content[0], kind, name, secretKey); current != "" {
		secret = current
		setMappingScalar(secretNode, secretKey, current, "!!str")
	} else {
		_ = restoreConfigDocument(accountsPath, accountsBefore, accountsExisted)
		return fmt.Errorf("auth provider secret is required")
	}
	secretsRoot := secretsDoc.Content[0]
	secretsServer := ensureMapping(secretsRoot, "server")
	secretsAuth := ensureMapping(secretsServer, "auth")
	secretsFamily := ensureMapping(secretsAuth, kind)
	upsertProviderNode(secretsFamily, secretNode, name)
	secretsBytes, err := yaml.Marshal(&secretsDoc)
	if err == nil {
		err = writePrivateConfig(secretsPath, secretsBytes)
	}
	if err != nil {
		_ = restoreConfigDocument(accountsPath, accountsBefore, accountsExisted)
		return fmt.Errorf("save auth provider secret: %w", err)
	}
	setRuntimeAuthProvider(kind, provider, secret)
	return nil
}

func UpdateAuthProviderFamilyEnabled(kind string, enabled bool) error {
	if !validAuthProviderKind(kind) {
		return fmt.Errorf("invalid auth provider kind")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	areaDir := configAreaDirectory(filepath.Dir(configPath))
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		return fmt.Errorf("create account configuration directory: %w", err)
	}
	if info, err := os.Lstat(areaDir); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("account configuration directory must be a real directory")
	}
	if err := os.Chmod(areaDir, 0700); err != nil {
		return fmt.Errorf("secure account configuration directory: %w", err)
	}
	path := filepath.Join(areaDir, "accounts.yml")
	document, _, _, err := readConfigDocument(path)
	if err != nil {
		return fmt.Errorf("read accounts.yml: %w", err)
	}
	family := ensureMapping(ensureMapping(ensureMapping(document.Content[0], "server"), "auth"), kind)
	setMappingScalar(family, "enabled", fmt.Sprint(enabled), "!!bool")
	data, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode accounts.yml: %w", err)
	}
	if err := writePrivateConfig(path, data); err != nil {
		return fmt.Errorf("save accounts.yml: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		switch kind {
		case "oidc":
			globalConfig.Server.Auth.OIDC.Enabled = Boolean(enabled)
		case "ldap":
			globalConfig.Server.Auth.LDAP.Enabled = Boolean(enabled)
		case "saml":
			globalConfig.Server.Auth.SAML.Enabled = Boolean(enabled)
		}
	}
	configStateMu.Unlock()
	return nil
}

func DeleteAuthProvider(kind, name string) error {
	if !validAuthProviderKind(kind) || !validAuthProviderName(name) {
		return fmt.Errorf("invalid auth provider")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	accountsPath := filepath.Join(configAreaDirectory(filepath.Dir(configPath)), "accounts.yml")
	accountsDoc, accountsBefore, accountsExisted, err := readConfigDocument(accountsPath)
	if err != nil {
		return fmt.Errorf("read accounts.yml: %w", err)
	}
	removeProviderNode(accountsDoc.Content[0], kind, name)
	accountsBytes, err := yaml.Marshal(&accountsDoc)
	if err != nil {
		return err
	}
	if err := writePrivateConfig(accountsPath, accountsBytes); err != nil {
		return err
	}
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	secretsDoc, _, _, err := readConfigDocument(secretsPath)
	if err != nil {
		_ = restoreConfigDocument(accountsPath, accountsBefore, accountsExisted)
		return fmt.Errorf("read secrets.yml: %w", err)
	}
	removeProviderNode(secretsDoc.Content[0], kind, name)
	secretsBytes, err := yaml.Marshal(&secretsDoc)
	if err == nil {
		err = writePrivateConfig(secretsPath, secretsBytes)
	}
	if err != nil {
		_ = restoreConfigDocument(accountsPath, accountsBefore, accountsExisted)
		return fmt.Errorf("save secrets.yml: %w", err)
	}
	removeRuntimeAuthProvider(kind, name)
	return nil
}

func providerYAMLNode(provider any) (*yaml.Node, error) {
	encoded, err := yaml.Marshal(provider)
	if err != nil {
		return nil, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(encoded, &document); err != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("auth provider must encode as a mapping")
	}
	return document.Content[0], nil
}

func authProviderIdentity(kind string, provider any) (string, string, error) {
	if !validAuthProviderKind(kind) {
		return "", "", fmt.Errorf("invalid auth provider kind")
	}
	var name string
	secretKey := "client_secret"
	switch value := provider.(type) {
	case OIDCProviderConfig:
		if kind != "oidc" {
			break
		}
		name = value.Name
	case LDAPProviderConfig:
		if kind != "ldap" {
			break
		}
		name, secretKey = value.Name, "bind_password"
	case SAMLProviderConfig:
		if kind != "saml" {
			break
		}
		name, secretKey = value.Name, ""
	default:
		return "", "", fmt.Errorf("auth provider has the wrong type")
	}
	if !validAuthProviderName(name) {
		return "", "", fmt.Errorf("auth provider name is invalid")
	}
	return name, secretKey, nil
}

func validAuthProviderKind(kind string) bool {
	return kind == "oidc" || kind == "ldap" || kind == "saml"
}

func upsertProviderNode(family *yaml.Node, provider *yaml.Node, name string) {
	list := mappingValue(family, "providers")
	if list == nil {
		list = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		setMappingNode(family, "providers", list)
	}
	for index, item := range list.Content {
		if item.Kind == yaml.MappingNode {
			if value := mappingValue(item, "name"); value != nil && value.Value == name {
				list.Content[index] = provider
				return
			}
		}
	}
	list.Content = append(list.Content, provider)
}

func providerSecretNode(root *yaml.Node, kind, name, key string) string {
	if key == "" {
		return ""
	}
	server := mappingValue(root, "server")
	auth := mappingValue(server, "auth")
	family := mappingValue(auth, kind)
	list := mappingValue(family, "providers")
	if list == nil || list.Kind != yaml.SequenceNode {
		return ""
	}
	for _, item := range list.Content {
		if item.Kind != yaml.MappingNode {
			continue
		}
		providerName := mappingValue(item, "name")
		if providerName != nil && providerName.Value == name {
			secret := mappingValue(item, key)
			if secret != nil && secret.Kind == yaml.ScalarNode {
				return secret.Value
			}
		}
	}
	return ""
}

func removeProviderNode(root *yaml.Node, kind, name string) {
	server := mappingValue(root, "server")
	auth := mappingValue(server, "auth")
	family := mappingValue(auth, kind)
	list := mappingValue(family, "providers")
	if list == nil || list.Kind != yaml.SequenceNode {
		return
	}
	filtered := list.Content[:0]
	for _, item := range list.Content {
		providerName := mappingValue(item, "name")
		if providerName == nil || providerName.Value != name {
			filtered = append(filtered, item)
		}
	}
	list.Content = filtered
}

func setRuntimeAuthProvider(kind string, provider any, secret string) {
	configStateMu.Lock()
	defer configStateMu.Unlock()
	if globalConfig == nil {
		return
	}
	switch kind {
	case "oidc":
		value := provider.(OIDCProviderConfig)
		value.ClientSecret = secret
		upsertOIDCProvider(&globalConfig.Server.Auth.OIDC.Providers, value)
	case "ldap":
		value := provider.(LDAPProviderConfig)
		value.BindPassword = secret
		upsertLDAPProvider(&globalConfig.Server.Auth.LDAP.Providers, value)
	case "saml":
		upsertSAMLProvider(&globalConfig.Server.Auth.SAML.Providers, provider.(SAMLProviderConfig))
	}
}

func removeRuntimeAuthProvider(kind, name string) {
	configStateMu.Lock()
	defer configStateMu.Unlock()
	if globalConfig == nil {
		return
	}
	switch kind {
	case "oidc":
		globalConfig.Server.Auth.OIDC.Providers = removeProviderByName(globalConfig.Server.Auth.OIDC.Providers, name, func(provider OIDCProviderConfig) string { return provider.Name })
	case "ldap":
		globalConfig.Server.Auth.LDAP.Providers = removeProviderByName(globalConfig.Server.Auth.LDAP.Providers, name, func(provider LDAPProviderConfig) string { return provider.Name })
	case "saml":
		globalConfig.Server.Auth.SAML.Providers = removeProviderByName(globalConfig.Server.Auth.SAML.Providers, name, func(provider SAMLProviderConfig) string { return provider.Name })
	}
}

func upsertOIDCProvider(items *[]OIDCProviderConfig, provider OIDCProviderConfig) {
	*items = upsertProvider(*items, provider, func(item OIDCProviderConfig) string { return item.Name })
}
func upsertLDAPProvider(items *[]LDAPProviderConfig, provider LDAPProviderConfig) {
	*items = upsertProvider(*items, provider, func(item LDAPProviderConfig) string { return item.Name })
}
func upsertSAMLProvider(items *[]SAMLProviderConfig, provider SAMLProviderConfig) {
	*items = upsertProvider(*items, provider, func(item SAMLProviderConfig) string { return item.Name })
}

func upsertProvider[T any](items []T, provider T, name func(T) string) []T {
	for index := range items {
		if name(items[index]) == name(provider) {
			items[index] = provider
			return items
		}
	}
	return append(items, provider)
}

func removeProviderByName[T any](items []T, target string, name func(T) string) []T {
	filtered := items[:0]
	for _, item := range items {
		if name(item) != target {
			filtered = append(filtered, item)
		}
	}
	return filtered
}
