package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func migrateDatabaseURLSecret(configPath string, cfg *Config) error {
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	secrets, secretsBefore, secretsExist, err := readConfigDocument(secretsPath)
	if err != nil {
		return fmt.Errorf("read database URL secret: %w", err)
	}
	root := secrets.Content[0]
	databaseSecrets := mappingValue(root, "db")
	legacySecrets := mappingValue(mappingValue(root, "server"), "database")
	secretURL := decodeDatabaseSecretURL(mappingValue(databaseSecrets, "url"), secretsPath)
	if secretURL == "" {
		secretURL = decodeDatabaseSecretURL(mappingValue(legacySecrets, "url"), secretsPath)
	}
	changedSecrets := false
	if databaseSecrets == nil {
		databaseSecrets = ensureMapping(root, "db")
	}
	hasPasswordSecret := mappingValue(databaseSecrets, "password") != nil && mappingValue(databaseSecrets, "password").Value != ""
	hasTokenSecret := mappingValue(databaseSecrets, "token") != nil && mappingValue(databaseSecrets, "token").Value != ""
	for key, runtimeValue := range map[string]string{"password": cfg.Server.Database.Password, "token": cfg.Server.Database.Token} {
		canonical := mappingValue(databaseSecrets, key)
		legacy := mappingValue(legacySecrets, key)
		if (canonical == nil || canonical.Value == "") && runtimeValue != "" {
			setMappingScalar(databaseSecrets, key, runtimeValue, "!!str")
			changedSecrets = true
			if key == "password" {
				hasPasswordSecret = true
			} else {
				hasTokenSecret = true
			}
		}
		if legacy != nil {
			if (canonical == nil || canonical.Value == "") && runtimeValue == "" && legacy.Value != "" {
				setMappingScalar(databaseSecrets, key, legacy.Value, "!!str")
				changedSecrets = true
				if key == "password" {
					hasPasswordSecret = true
				} else {
					hasTokenSecret = true
				}
			}
			removeMappingKey(legacySecrets, key)
			changedSecrets = true
		}
	}
	configuredURL := strings.TrimSpace(cfg.Server.Database.URL)
	if secretURL != "" {
		if configuredURL != "" && configuredURL != secretURL && databaseURLHasCredentials(configuredURL) {
			slog.Warn("database URL from secrets.yml overrides a credential-bearing configuration URL", "setting", "db.url")
		}
		configuredURL = strings.TrimSpace(secretURL)
	}

	type sourceChange struct {
		path    string
		before  []byte
		encoded []byte
	}
	changes := make([]sourceChange, 0)
	for _, path := range libSQLConfigFiles(configPath) {
		document, _, exists, readErr := readConfigDocument(path)
		if os.IsNotExist(readErr) || !exists && readErr == nil {
			continue
		}
		if readErr != nil {
			slog.Warn("cannot inspect malformed database configuration source; preserving it", "file", filepath.Base(path), "setting", "db.url", "error", readErr)
			continue
		}
		root := document.Content[0]
		dbNode := mappingValue(root, "db")
		if dbNode == nil {
			dbNode = mappingValue(mappingValue(root, "server"), "database")
		}
		changedDocument := false
		for _, key := range []string{"password", "token"} {
			if sourceSecret := mappingValue(dbNode, key); sourceSecret != nil {
				var sourceValue string
				if err := sourceSecret.Decode(&sourceValue); err != nil {
					return fmt.Errorf("db.%s in %s must be a string", key, filepath.Base(path))
				}
				if sourceValue != "" && (key == "password" && !hasPasswordSecret || key == "token" && !hasTokenSecret) {
					setMappingScalar(databaseSecrets, key, sourceValue, "!!str")
					changedSecrets = true
				}
				removeMappingKey(dbNode, key)
				changedDocument = true
			}
		}
		urlNode := mappingValue(dbNode, "url")
		if urlNode != nil {
			var sourceURL string
			if err := urlNode.Decode(&sourceURL); err != nil {
				return fmt.Errorf("db.url in %s must be a string", filepath.Base(path))
			}
			if databaseURLHasCredentials(sourceURL) {
				info, statErr := os.Lstat(path)
				if statErr != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("db.url credential is supplied by read-only configuration source %s", path)
				}
				if secretURL == "" || !strings.EqualFold(filepath.Base(path), "cluster.yml") {
					secretURL = strings.TrimSpace(sourceURL)
				}
				if configuredURL == "" || databaseURLHasCredentials(configuredURL) {
					configuredURL = strings.TrimSpace(sourceURL)
				}
				setMappingScalar(databaseSecrets, "url", secretURL, "!!str")
				changedSecrets = true
				removeMappingKey(dbNode, "url")
				changedDocument = true
			}
		}
		if !changedDocument {
			continue
		}
		info, statErr := os.Lstat(path)
		if statErr != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("database credentials are supplied by read-only configuration source %s", path)
		}
		encoded, err := yaml.Marshal(&document)
		if err != nil {
			return fmt.Errorf("encode database configuration source %s", filepath.Base(path))
		}
		original, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read database configuration source %s: %w", filepath.Base(path), err)
		}
		changes = append(changes, sourceChange{path: path, before: original, encoded: encoded})
	}
	if legacySecrets != nil && mappingValue(legacySecrets, "url") != nil && secretURL != "" {
		if mappingValue(databaseSecrets, "url") == nil {
			setMappingScalar(databaseSecrets, "url", secretURL, "!!str")
		}
		removeMappingKey(legacySecrets, "url")
		changedSecrets = true
	}
	if changedSecrets {
		encoded, err := yaml.Marshal(&secrets)
		if err != nil {
			return fmt.Errorf("encode database URL secret")
		}
		if err := writePrivateConfig(secretsPath, encoded); err != nil {
			return fmt.Errorf("save database URL secret: %w", err)
		}
	}
	written := make([]sourceChange, 0, len(changes))
	for _, change := range changes {
		if err := writePrivateConfig(change.path, change.encoded); err != nil {
			var rollbackErr error
			for i := len(written) - 1; i >= 0; i-- {
				rollbackErr = errors.Join(rollbackErr, writePrivateConfig(written[i].path, written[i].before))
			}
			if changedSecrets {
				rollbackErr = errors.Join(rollbackErr, restoreConfigDocument(secretsPath, secretsBefore, secretsExist))
			}
			return fmt.Errorf("save database configuration source %s: %w", filepath.Base(change.path), errors.Join(err, rollbackErr))
		}
		written = append(written, change)
	}
	if secretURL != "" {
		cfg.Server.Database.URL = strings.TrimSpace(secretURL)
	}
	return nil
}

func decodeDatabaseSecretURL(node *yaml.Node, path string) string {
	if node == nil {
		return ""
	}
	var secretURL string
	if err := node.Decode(&secretURL); err != nil {
		slog.Warn("invalid database URL secret; ignoring it", "file", filepath.Base(path), "setting", "db.url", "line", node.Line)
		return ""
	}
	return strings.TrimSpace(secretURL)
}

func databaseURLHasCredentials(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	if parsed.User != nil {
		return true
	}
	query := parsed.Query()
	for key, values := range query {
		switch strings.ToLower(key) {
		case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
			for _, value := range values {
				if value != "" {
					return true
				}
			}
		}
	}
	return false
}
