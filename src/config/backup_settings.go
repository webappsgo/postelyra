package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// UpdateBackupEncryptionPassword stores the backup key material in secrets.yml
// and keeps the public encryption-enabled setting synchronized in server.yml.
func UpdateBackupEncryptionPassword(encryptionKey, password string, complianceMode bool) error {
	return UpdateBackupEncryptionPasswordAt(GetConfigPath(), encryptionKey, password, complianceMode)
}

// UpdateBackupEncryptionPasswordAt stores the backup password beside a given server configuration.
func UpdateBackupEncryptionPasswordAt(configPath, encryptionKey, password string, complianceMode bool) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	if len(password) > 1024 || strings.ContainsAny(password, "\r\n\x00") {
		return fmt.Errorf("backup encryption password is invalid")
	}
	if password == "" && complianceMode {
		return fmt.Errorf("compliance mode requires encrypted backups")
	}
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	serverDocument, _, serverExisted, err := readConfigDocument(configPath)
	if err != nil {
		return fmt.Errorf("read server configuration: %w", err)
	}
	if !serverExisted {
		return fmt.Errorf("server configuration does not exist")
	}
	serverRoot := serverDocument.Content[0]
	serverNode := ensureMapping(serverRoot, "server")
	backupNode := ensureMapping(serverNode, "backup")
	encryptionNode := ensureMapping(backupNode, "encryption")
	setMappingScalar(encryptionNode, "enabled", fmt.Sprint(password != ""), "!!bool")
	serverData, err := yaml.Marshal(&serverDocument)
	if err != nil {
		return fmt.Errorf("encode server configuration: %w", err)
	}

	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	secretsDocument, secretsBefore, secretsExisted, err := readConfigDocument(secretsPath)
	if err != nil {
		return fmt.Errorf("read secrets configuration: %w", err)
	}
	secretsRoot := secretsDocument.Content[0]
	secretServer := ensureMapping(secretsRoot, "server")
	secretBackup := ensureMapping(secretServer, "backup")
	if password == "" {
		removeMappingKey(secretBackup, "encryption_password")
	} else {
		encrypted, err := EncryptSecret(encryptionKey, password)
		if err != nil {
			return fmt.Errorf("encrypt backup password: %w", err)
		}
		setMappingScalar(secretBackup, "encryption_password", encrypted, "!!str")
	}
	secretsData, err := yaml.Marshal(&secretsDocument)
	if err != nil {
		return fmt.Errorf("encode secrets configuration: %w", err)
	}
	if err := writePrivateConfig(secretsPath, secretsData); err != nil {
		return fmt.Errorf("save secrets configuration: %w", err)
	}
	if err := writePrivateConfig(configPath, serverData); err != nil {
		rollbackErr := restoreConfigDocument(secretsPath, secretsBefore, secretsExisted)
		return fmt.Errorf("save server configuration: %w", errors.Join(err, rollbackErr))
	}
	return nil
}
