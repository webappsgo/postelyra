package config

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// loadRemoteLogSecrets migrates remote sink credentials into secrets.yml and
// removes any inline copies from the base file and configuration drop-ins.
func loadRemoteLogSecrets(configDirectory string, cfg *Config) error {
	secretsPath := filepath.Join(configDirectory, "secrets.yml")
	document, _, existed, err := readConfigDocument(secretsPath)
	if err != nil {
		return fmt.Errorf("read remote logging secrets: %w", err)
	}
	root := document.Content[0]
	server := ensureMapping(root, "server")
	logs := ensureMapping(server, "logs")
	remote := ensureMapping(logs, "remote")
	loki := ensureMapping(remote, "loki")
	auth := ensureMapping(loki, "auth")
	changed := false
	for _, entry := range []struct {
		name   string
		config *string
	}{
		{"bearer_token", &cfg.Server.Logs.Remote.Loki.Auth.BearerToken},
		{"username", &cfg.Server.Logs.Remote.Loki.Auth.Username},
		{"password", &cfg.Server.Logs.Remote.Loki.Auth.Password},
	} {
		secretNode := mappingValue(auth, entry.name)
		var secret string
		if secretNode != nil {
			if err := secretNode.Decode(&secret); err != nil {
				slog.Warn("invalid remote logging secret; using configured default", "file", filepath.Base(secretsPath), "setting", "server.logs.remote.loki.auth."+entry.name, "line", secretNode.Line)
				deleteMappingNode(auth, entry.name)
				secretNode = nil
			}
		}
		if secret == "" && *entry.config != "" {
			secret = *entry.config
			changed = true
		}
		if secret != "" {
			*entry.config = secret
			encoded, err := yamlValueNode(secret)
			if err != nil {
				return fmt.Errorf("encode Loki %s secret: %w", entry.name, err)
			}
			if secretNode == nil || nodeString(secretNode) != secret {
				changed = true
			}
			setMappingNode(auth, entry.name, encoded)
		}
	}
	for _, path := range configYAMLFiles(configDirectory) {
		removed, err := removeInlineRemoteLogSecrets(path)
		if err != nil {
			return err
		}
		changed = changed || removed
	}
	if changed || !existed {
		encoded, err := yaml.Marshal(&document)
		if err != nil {
			return fmt.Errorf("encode remote logging secrets: %w", err)
		}
		if err := writePrivateConfig(secretsPath, encoded); err != nil {
			return fmt.Errorf("save remote logging secrets: %w", err)
		}
	}
	return nil
}

func nodeString(node *yaml.Node) string {
	var value string
	if node == nil || node.Decode(&value) != nil {
		return ""
	}
	return value
}

func deleteMappingNode(mapping *yaml.Node, key string) {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
			return
		}
	}
}

func removeInlineRemoteLogSecrets(path string) (bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
		return false, fmt.Errorf("logging configuration source %s must be a supported regular file", filepath.Base(path))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		slog.Warn("invalid configuration file; skipping remote-logging secret migration", "file", filepath.Base(path), "error", err)
		return false, nil
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		slog.Warn("invalid configuration file; skipping remote-logging secret migration", "file", filepath.Base(path), "setting", "root", "line", 1)
		return false, nil
	}
	server := mappingValue(document.Content[0], "server")
	if server == nil || server.Kind != yaml.MappingNode {
		return false, nil
	}
	logs := mappingValue(server, "logs")
	if logs == nil || logs.Kind != yaml.MappingNode {
		return false, nil
	}
	remote := mappingValue(logs, "remote")
	if remote == nil || remote.Kind != yaml.MappingNode {
		return false, nil
	}
	loki := mappingValue(remote, "loki")
	if loki == nil || loki.Kind != yaml.MappingNode {
		return false, nil
	}
	auth := mappingValue(loki, "auth")
	if auth == nil || auth.Kind != yaml.MappingNode {
		return false, nil
	}
	removed := false
	for _, name := range []string{"bearer_token", "username", "password"} {
		if mappingValue(auth, name) != nil {
			deleteMappingNode(auth, name)
			removed = true
		}
	}
	if !removed {
		return false, nil
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return false, err
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return false, fmt.Errorf("remove inline remote logging credentials from %s: %w", filepath.Base(path), err)
	}
	return true, nil
}
