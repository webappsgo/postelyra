package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/postelyra/src/logger"
	"gopkg.in/yaml.v3"
)

const operatorTokenAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func loadOperatorToken(configDirectory string, cfg *Config) error {
	secretsPath := filepath.Join(configDirectory, "secrets.yml")
	secrets, _, existed, err := readConfigDocument(secretsPath)
	usingCachedCopy := false
	if err != nil {
		previous, ok := cachedSecrets(secretsPath)
		if !ok {
			return fmt.Errorf("read operator token secret: %w", err)
		}
		if decodeErr := yaml.Unmarshal(previous, &secrets); decodeErr != nil || len(secrets.Content) != 1 || secrets.Content[0].Kind != yaml.MappingNode {
			return fmt.Errorf("read operator token secret: %w", err)
		}
		existed = true
		usingCachedCopy = true
		cfg.SecretsStale = true
	}
	secretsServer := ensureMapping(secrets.Content[0], "server")
	secretTokenNode := mappingValue(secretsServer, "token")
	secretToken := ""
	if secretTokenNode != nil {
		if err := secretTokenNode.Decode(&secretToken); err != nil {
			return errors.New("server.token in secrets.yml must be a string")
		}
	}

	inlineToken := ""
	for _, path := range configYAMLFiles(configDirectory) {
		data, readErr := os.ReadFile(path)
		if os.IsNotExist(readErr) {
			continue
		}
		if readErr != nil {
			return fmt.Errorf("read configuration while migrating server.token: %w", readErr)
		}
		var document struct {
			Server struct {
				Token string `yaml:"token"`
			} `yaml:"server"`
		}
		if err := yaml.Unmarshal(data, &document); err != nil {
			continue
		}
		if strings.TrimSpace(document.Server.Token) != "" {
			inlineToken = strings.TrimSpace(document.Server.Token)
		}
	}

	token := strings.TrimSpace(secretToken)
	if token == "" {
		token = inlineToken
	}
	generated := false
	if token == "" {
		if usingCachedCopy {
			cfg.SecretsUnreadable = true
			return nil
		}
		var err error
		token, err = newOperatorToken()
		if err != nil {
			return fmt.Errorf("generate server.token: %w", err)
		}
		generated = true
	}
	if !validOperatorToken(token) {
		slog.Error("invalid operator token configuration; operator authentication is disabled", "setting", "server.token")
		cfg.OperatorTokenInvalid = true
		cfg.Server.Token = ""
		return nil
	}

	setMappingScalar(secretsServer, "token", token, "!!str")
	secretBytes, err := yaml.Marshal(&secrets)
	if err != nil {
		return fmt.Errorf("encode operator token secret: %w", err)
	}
	if !existed || secretToken != token {
		if err := writePrivateConfig(secretsPath, secretBytes); err != nil {
			return fmt.Errorf("persist operator token secret: %w", err)
		}
		rememberGoodSecrets(secretsPath, secretBytes)
	}
	if !usingCachedCopy {
		for _, path := range configYAMLFiles(configDirectory) {
			if err := removeInlineOperatorToken(path); err != nil {
				return err
			}
		}
	}
	cfg.Server.Token = token
	cfg.Server.TokenGenerated = generated
	if generated {
		logger.Audit("config.secret_generated", "system", map[string]any{"key": "server.token"})
	}
	return nil
}

func newOperatorToken() (string, error) {
	value := make([]byte, 64)
	result := make([]byte, 0, 32)
	for len(result) < 32 {
		if _, err := rand.Read(value); err != nil {
			return "", err
		}
		for _, character := range value {
			if character >= 248 {
				continue
			}
			result = append(result, operatorTokenAlphabet[int(character)%len(operatorTokenAlphabet)])
			if len(result) == 32 {
				break
			}
		}
	}
	return "adm_" + string(result), nil
}

// GenerateOperatorToken returns a new value using the configured operator-token format.
func GenerateOperatorToken() (string, error) {
	return newOperatorToken()
}

// WriteOperatorToken atomically replaces server.token in secrets.yml.
func WriteOperatorToken(configPath, token string) error {
	if strings.TrimSpace(configPath) == "" || !validOperatorToken(token) {
		return errors.New("a configuration path and valid operator token are required")
	}
	configDirectory := filepath.Dir(configPath)
	secretPath := filepath.Join(configDirectory, "secrets.yml")
	secrets, _, existed, err := readConfigDocument(secretPath)
	if err != nil {
		return fmt.Errorf("read secrets while rotating operator token: %w", err)
	}
	if !existed || len(secrets.Content) == 0 {
		secrets = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if secrets.Content[0].Kind != yaml.MappingNode {
		return errors.New("secrets file must contain a mapping")
	}
	server := ensureMapping(secrets.Content[0], "server")
	setMappingScalar(server, "token", token, "!!str")
	encoded, err := yaml.Marshal(&secrets)
	if err != nil {
		return fmt.Errorf("encode rotated operator token: %w", err)
	}
	if err := writePrivateConfig(secretPath, encoded); err != nil {
		return fmt.Errorf("persist rotated operator token: %w", err)
	}
	rememberGoodSecrets(secretPath, encoded)
	for _, path := range configYAMLFiles(configDirectory) {
		if err := removeInlineOperatorToken(path); err != nil {
			return fmt.Errorf("remove inline operator token: %w", err)
		}
	}
	return nil
}

func validOperatorToken(value string) bool {
	if len(value) != 36 || !strings.HasPrefix(value, "adm_") {
		return false
	}
	for _, character := range value[4:] {
		if !strings.ContainsRune(operatorTokenAlphabet, character) {
			return false
		}
	}
	return true
}

// ValidOperatorToken reports whether value uses the persisted operator-token format.
func ValidOperatorToken(value string) bool {
	return validOperatorToken(value)
}

func removeInlineOperatorToken(path string) error {
	document, _, existed, err := readConfigDocument(path)
	if os.IsNotExist(err) || !existed {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read configuration while removing inline server.token: %w", err)
	}
	server := mappingValue(document.Content[0], "server")
	if server == nil || mappingValue(server, "token") == nil {
		return nil
	}
	removeMappingKey(server, "token")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode configuration without inline server.token: %w", err)
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return fmt.Errorf("remove inline server.token from configuration: %w", err)
	}
	return nil
}
