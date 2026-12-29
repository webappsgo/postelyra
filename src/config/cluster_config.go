package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var clusterConfigKeyPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*$`)

// IsSharedClusterConfigKey reports whether a dotted setting may be stored in
// the shared configuration table rather than in node-local files or secrets.
func IsSharedClusterConfigKey(key string) bool {
	return clusterConfigKeyPattern.MatchString(key) && !isNodeLocalClusterKey(key) && !isClusterSecretKey(key)
}

// ClusterSharedSettings returns the effective shared settings as JSON values.
// Node-local configuration and credentials are excluded from srv_config.
func ClusterSharedSettings(cfg *Config) (map[string]string, error) {
	if cfg == nil {
		return nil, errors.New("cluster configuration source is unavailable")
	}
	encoded, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("encode effective configuration: %w", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(encoded, &root); err != nil {
		return nil, fmt.Errorf("decode effective configuration: %w", err)
	}
	removeNodeLocalClusterConfig(root)
	removeClusterSecrets(root)
	result := make(map[string]string)
	if err := flattenClusterConfig(root, "", result); err != nil {
		return nil, err
	}
	return result, nil
}

// WriteClusterConfig writes a validated database snapshot as the final config
// drop-in, preserving node-local files while making shared values authoritative.
func WriteClusterConfig(configPath string, entries map[string]string) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("configuration path is required")
	}
	root := make(map[string]any)
	for key, encoded := range entries {
		if !IsSharedClusterConfigKey(key) {
			return fmt.Errorf("shared configuration key %q is not permitted", key)
		}
		var value any
		if err := yaml.Unmarshal([]byte(encoded), &value); err != nil {
			return fmt.Errorf("decode shared configuration key %q: %w", key, err)
		}
		if err := setClusterConfigPath(root, strings.Split(key, "."), value); err != nil {
			return err
		}
	}
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode shared configuration: %w", err)
	}
	area := configAreaDirectory(filepath.Dir(configPath))
	if err := os.MkdirAll(area, 0700); err != nil {
		return fmt.Errorf("create shared configuration directory: %w", err)
	}
	info, err := os.Lstat(area)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("shared configuration directory must be a real directory")
	}
	if err := os.Chmod(area, 0700); err != nil {
		return fmt.Errorf("secure shared configuration directory: %w", err)
	}
	path := filepath.Join(area, "cluster.yml")
	data := append([]byte("# Generated from the cluster database. Do not edit: change shared settings in the admin panel, the CLI or the API.\n"), encoded...)
	if existing, err := os.ReadFile(path); err == nil {
		if string(existing) == string(data) {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read existing shared configuration: %w", err)
	}
	if err := writePrivateConfig(path, data); err != nil {
		return fmt.Errorf("write shared configuration: %w", err)
	}
	return nil
}

func removeNodeLocalClusterConfig(root map[string]any) {
	server, ok := root["server"].(map[string]any)
	if !ok {
		return
	}
	for _, key := range []string{"port", "address", "fqdn", "mode", "api_version", "baseurl", "pid", "daemonize", "database", "cache", "ssl", "trusted_proxies"} {
		delete(server, key)
	}
	if cluster, ok := server["cluster"].(map[string]any); ok {
		pruneAfter, exists := cluster["prune_after"]
		delete(server, "cluster")
		if exists {
			server["cluster"] = map[string]any{"prune_after": pruneAfter}
		}
	}
	delete(server, "debug")
	delete(root, "debug")
}

func removeClusterSecrets(value any) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if isClusterSecretKey(key) {
				delete(typed, key)
				continue
			}
			removeClusterSecrets(child)
		}
	case []any:
		for _, child := range typed {
			removeClusterSecrets(child)
		}
	}
}

func isNodeLocalClusterKey(key string) bool {
	if key == "db" || strings.HasPrefix(key, "db.") {
		return true
	}
	if key == "debug" || strings.HasPrefix(key, "debug.") {
		return true
	}
	if !strings.HasPrefix(key, "server.") {
		return false
	}
	field := strings.TrimPrefix(key, "server.")
	for _, prefix := range []string{"database", "cache", "ssl", "trusted_proxies"} {
		if field == prefix || strings.HasPrefix(field, prefix+".") {
			return true
		}
	}
	for _, name := range []string{"port", "address", "fqdn", "mode", "api_version", "baseurl", "pid", "daemonize"} {
		if field == name {
			return true
		}
	}
	if field == "cluster" || strings.HasPrefix(field, "cluster.") {
		return field != "cluster.prune_after"
	}
	return false
}

func isClusterSecretKey(key string) bool {
	key = strings.ToLower(key)
	if key == "db.url" {
		return true
	}
	if dot := strings.LastIndexByte(key, '.'); dot >= 0 {
		key = key[dot+1:]
	}
	if key == "db.url" || key == "password" || key == "token" || key == "api_key" || key == "client_secret" || key == "bind_password" || key == "encryption_key" || key == "encryption_key_version" || key == "dns_credentials" || key == "credentials" || key == "secret" {
		return true
	}
	for _, suffix := range []string{"_password", "_token", "_secret", "_api_key"} {
		if strings.HasSuffix(key, suffix) {
			return true
		}
	}
	return strings.Contains(key, "private_key")
}

func flattenClusterConfig(value any, prefix string, result map[string]string) error {
	switch typed := value.(type) {
	case map[string]any:
		if len(typed) == 0 && prefix != "" {
			return storeClusterConfigValue(prefix, typed, result)
		}
		for key, child := range typed {
			path := key
			if prefix != "" {
				path = prefix + "." + key
			}
			if err := flattenClusterConfig(child, path, result); err != nil {
				return err
			}
		}
	default:
		if prefix == "" {
			return errors.New("shared configuration contains a root value")
		}
		return storeClusterConfigValue(prefix, typed, result)
	}
	return nil
}

func storeClusterConfigValue(key string, value any, result map[string]string) error {
	if !IsSharedClusterConfigKey(key) {
		return nil
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode shared configuration key %q: %w", key, err)
	}
	result[key] = string(encoded)
	return nil
}

func setClusterConfigPath(root map[string]any, path []string, value any) error {
	current := root
	for _, key := range path[:len(path)-1] {
		next, ok := current[key].(map[string]any)
		if !ok {
			if current[key] != nil {
				return fmt.Errorf("shared configuration path conflicts at %q", key)
			}
			next = make(map[string]any)
			current[key] = next
		}
		current = next
	}
	current[path[len(path)-1]] = value
	return nil
}
