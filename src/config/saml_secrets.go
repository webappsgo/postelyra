package config

import (
	"fmt"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// ReadSAMLProviderPrivateKey reads and decrypts one provider's signing key from secrets.yml.
func ReadSAMLProviderPrivateKey(configPath, encryptionKey, providerName string) (string, error) {
	if !validAuthProviderName(providerName) {
		return "", fmt.Errorf("invalid SAML provider name")
	}
	if configPath == "" {
		return "", fmt.Errorf("configuration path is not initialized")
	}
	document, _, exists, err := readConfigDocument(filepath.Join(filepath.Dir(configPath), "secrets.yml"))
	if err != nil {
		return "", fmt.Errorf("read secrets.yml: %w", err)
	}
	if !exists {
		return "", nil
	}
	value := providerSecretNode(document.Content[0], "saml", providerName, "sp_private_key_pem")
	if value == "" {
		return "", nil
	}
	return DecryptSecret(encryptionKey, value)
}

// StoreSAMLProviderPrivateKey encrypts and writes one provider's signing key to secrets.yml.
func StoreSAMLProviderPrivateKey(configPath, encryptionKey, providerName, privateKeyPEM string) error {
	if !validAuthProviderName(providerName) || privateKeyPEM == "" {
		return fmt.Errorf("invalid SAML provider private key")
	}
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	encrypted, err := EncryptSecret(encryptionKey, privateKeyPEM)
	if err != nil {
		return fmt.Errorf("encrypt SAML provider private key: %w", err)
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	document, _, _, err := readConfigDocument(path)
	if err != nil {
		return fmt.Errorf("read secrets.yml: %w", err)
	}
	root := document.Content[0]
	family := ensureMapping(ensureMapping(ensureMapping(root, "server"), "auth"), "saml")
	if existing := mappingValue(family, "providers"); existing != nil && existing.Kind != yaml.SequenceNode {
		return fmt.Errorf("server.auth.saml.providers must be a list")
	}
	provider := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	setMappingScalar(provider, "name", providerName, "!!str")
	setMappingScalar(provider, "sp_private_key_pem", encrypted, "!!str")
	upsertProviderNode(family, provider, providerName)
	data, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode secrets.yml: %w", err)
	}
	if err := writePrivateConfig(path, data); err != nil {
		return fmt.Errorf("save secrets.yml: %w", err)
	}
	return nil
}

// RemoveSAMLProviderPrivateKey removes one provider's generated signing key from secrets.yml.
func RemoveSAMLProviderPrivateKey(configPath, providerName string) error {
	if !validAuthProviderName(providerName) {
		return fmt.Errorf("invalid SAML provider name")
	}
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	document, _, existed, err := readConfigDocument(path)
	if err != nil || !existed {
		return err
	}
	root := document.Content[0]
	family := mappingValue(mappingValue(mappingValue(root, "server"), "auth"), "saml")
	list := mappingValue(family, "providers")
	if list == nil {
		return nil
	}
	if list.Kind != yaml.SequenceNode {
		return fmt.Errorf("server.auth.saml.providers must be a list")
	}
	changed := false
	for _, item := range list.Content {
		name := mappingValue(item, "name")
		if name == nil || name.Value != providerName {
			continue
		}
		if mappingValue(item, "sp_private_key_pem") != nil {
			removeMappingKey(item, "sp_private_key_pem")
			changed = true
		}
	}
	if !changed {
		return nil
	}
	data, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode secrets.yml: %w", err)
	}
	if err := writePrivateConfig(path, data); err != nil {
		return fmt.Errorf("save secrets.yml: %w", err)
	}
	return nil
}
