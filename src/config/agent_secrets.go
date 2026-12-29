package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// EnsureAgentSigningKey loads or creates the encrypted Ed25519 key used to
// sign the server's declarative agent instructions.
func EnsureAgentSigningKey(configPath, encryptionKey string) (ed25519.PrivateKey, error) {
	if configPath == "" || encryptionKey == "" {
		return nil, errors.New("agent signing key requires initialized configuration and encryption key")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()

	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	document, _, _, err := readConfigDocument(path)
	if err != nil {
		return nil, fmt.Errorf("read agent signing key: %w", err)
	}
	root := document.Content[0]
	server := ensureMapping(root, "server")
	agents := mappingValue(server, "agents")
	if agents != nil && agents.Kind != yaml.MappingNode {
		return nil, errors.New("server.agents secret must be a mapping")
	}
	if value := mappingValue(agents, "signing_key"); value != nil {
		if value.Tag != "!!str" {
			return nil, errors.New("server.agents.signing_key must be an encrypted string")
		}
		plaintext, err := DecryptSecret(encryptionKey, value.Value)
		if err != nil {
			return nil, fmt.Errorf("decrypt agent signing key: %w", err)
		}
		privateKey, err := base64.RawURLEncoding.DecodeString(plaintext)
		if err != nil || len(privateKey) != ed25519.PrivateKeySize {
			return nil, errors.New("stored agent signing key is invalid")
		}
		return ed25519.PrivateKey(privateKey), nil
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate agent signing key: %w", err)
	}
	encrypted, err := EncryptSecret(encryptionKey, base64.RawURLEncoding.EncodeToString(privateKey))
	if err != nil {
		return nil, fmt.Errorf("encrypt agent signing key: %w", err)
	}
	agents = ensureMapping(server, "agents")
	setMappingScalar(agents, "signing_key", encrypted, "!!str")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return nil, fmt.Errorf("encode agent signing key: %w", err)
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return nil, fmt.Errorf("save agent signing key: %w", err)
	}
	return privateKey, nil
}
