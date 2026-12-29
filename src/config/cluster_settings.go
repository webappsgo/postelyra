package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var clusterNodeIDPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// UpdateClusterIdentity validates and atomically persists node-local identity.
func UpdateClusterIdentity(identity ClusterIdentityConfig) error {
	if err := validateClusterIdentity(identity); err != nil {
		return err
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := GetConfigPath()
	if path == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
		return fmt.Errorf("configuration path must be a supported regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("configuration root must be a YAML mapping")
	}
	root := document.Content[0]
	serverNode := mappingValue(root, "server")
	if serverNode == nil {
		serverNode = ensureMapping(root, "server")
	}
	if serverNode.Kind != yaml.MappingNode {
		return fmt.Errorf("server configuration must be a YAML mapping")
	}
	clusterNode := ensureMapping(serverNode, "cluster")
	if clusterNode.Kind != yaml.MappingNode {
		return fmt.Errorf("server.cluster must be a YAML mapping")
	}
	if identity.PruneAfter == "" {
		if current := mappingValue(clusterNode, "prune_after"); current != nil {
			identity.PruneAfter = current.Value
		}
	}
	encodedIdentity, err := yamlValueNode(identity)
	if err != nil {
		return err
	}
	*clusterNode = *encodedIdentity
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return err
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Cluster = identity
	}
	configStateMu.Unlock()
	return nil
}

// ClearClusterIdentity removes the local node identity after cluster departure.
func ClearClusterIdentity() error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := GetConfigPath()
	if path == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	document, _, exists, err := readConfigDocument(path)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("configuration file does not exist")
	}
	root := document.Content[0]
	serverNode := mappingValue(root, "server")
	if serverNode != nil {
		removeMappingKey(serverNode, "cluster")
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return err
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Cluster = ClusterIdentityConfig{}
	}
	configStateMu.Unlock()
	return nil
}

// ClearClusterSecrets removes shared keys and connection credentials from secrets.yml.
func ClearClusterSecrets() error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	document, _, exists, err := readConfigDocument(path)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	serverNode := mappingValue(document.Content[0], "server")
	if serverNode != nil {
		for _, section := range []string{"cache"} {
			item := mappingValue(serverNode, section)
			if item == nil || item.Kind != yaml.MappingNode {
				continue
			}
			keys := []string{"password", "url"}
			if section == "security" {
				keys = []string{"encryption_key", "encryption_key_version"}
			}
			for _, key := range keys {
				removeMappingKey(item, key)
			}
		}
	}
	for _, key := range []string{"password", "token", "url"} {
		removeMappingKey(mappingValue(document.Content[0], "db"), key)
	}
	removeClusterEncryptionSecrets(mappingValue(document.Content[0], "security"))
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	return writePrivateConfig(path, encoded)
}

// ClearClusterPrivateKey removes the node's local cluster signing key safely.
func ClearClusterPrivateKey() error {
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	path := filepath.Join(filepath.Dir(configPath), "security", "pgp.priv.asc.enc")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("cluster private key is not a regular file")
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	return errors.Join(syncErr, closeErr)
}

// ResetClusterToStandalone switches persistent configuration to local SQLite and memory cache.
func ResetClusterToStandalone(databasePath string) error {
	if !filepath.IsAbs(databasePath) || filepath.Base(databasePath) != "server.db" {
		return fmt.Errorf("standalone database path must be an absolute server.db path")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	serverDoc, _, serverExists, err := readConfigDocument(configPath)
	if err != nil {
		return fmt.Errorf("read server configuration: %w", err)
	}
	if !serverExists {
		return fmt.Errorf("server configuration is unavailable")
	}
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	secretsDoc, secretsBefore, secretsExists, err := readConfigDocument(secretsPath)
	if err != nil {
		return err
	}
	serverNode := ensureMapping(serverDoc.Content[0], "server")
	removeMappingKey(serverNode, "cluster")
	setMappingScalar(serverNode, "standalone_after_cluster_removal", "true", "!!bool")
	databaseNode, err := yamlMapNode(map[string]any{"driver": "sqlite", "url": databasePath})
	if err != nil {
		return err
	}
	removeMappingKey(serverNode, "database")
	setMappingNode(serverDoc.Content[0], "db", databaseNode)
	cacheNode, err := yamlMapNode(map[string]any{"type": "memory"})
	if err != nil {
		return err
	}
	setMappingNode(serverNode, "cache", cacheNode)
	secretsServer := ensureMapping(secretsDoc.Content[0], "server")
	for _, section := range []string{"database", "cache"} {
		removeMappingKey(secretsServer, section)
	}
	dbSecrets := mappingValue(secretsDoc.Content[0], "db")
	for _, key := range []string{"password", "token", "url"} {
		removeMappingKey(dbSecrets, key)
	}
	if metrics := mappingValue(secretsServer, "metrics"); metrics != nil && metrics.Kind == yaml.MappingNode {
		if auth := mappingValue(metrics, "auth"); auth != nil && auth.Kind == yaml.MappingNode {
			removeMappingKey(auth, "tokens")
		}
	}
	for _, section := range []string{"webhook", "webhooks"} {
		removeSecretLeaves(mappingValue(secretsServer, section))
	}
	serverData, err := yaml.Marshal(&serverDoc)
	if err != nil {
		return err
	}
	secretsData, err := yaml.Marshal(&secretsDoc)
	if err != nil {
		return err
	}
	if secretsExists {
		if err := writePrivateConfig(secretsPath, secretsData); err != nil {
			return fmt.Errorf("clear cluster secrets: %w", err)
		}
	}
	if err := writePrivateConfig(configPath, serverData); err != nil {
		if secretsExists {
			err = errors.Join(err, restoreConfigDocument(secretsPath, secretsBefore, true))
		}
		return fmt.Errorf("save standalone configuration: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Cluster = ClusterIdentityConfig{}
		globalConfig.Server.StandaloneAfterClusterRemoval = true
		globalConfig.Server.Database = DatabaseConfig{Driver: "sqlite", URL: databasePath, Name: databasePath}
		globalConfig.Server.Cache = CacheConfig{Type: "memory"}
		globalConfig.Server.Security.EncryptionKey = ""
		globalConfig.Server.Security.EncryptionKeyVersion = 0
	}
	configStateMu.Unlock()
	return nil
}

func removeClusterEncryptionSecrets(security *yaml.Node) {
	if security == nil || security.Kind != yaml.MappingNode {
		return
	}
	removeMappingKey(security, "encryption_key")
	removeMappingKey(security, "encryption_key_version")
}

func removeSecretLeaves(mapping *yaml.Node) {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return
	}
	filtered := make([]*yaml.Node, 0, len(mapping.Content))
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		key, value := mapping.Content[index], mapping.Content[index+1]
		if strings.HasSuffix(strings.ToLower(key.Value), "_secret") {
			continue
		}
		removeSecretLeaves(value)
		filtered = append(filtered, key, value)
	}
	mapping.Content = filtered
}

// ClusterBootstrap contains the connection and identity material applied to a joining node.
type ClusterBootstrap struct {
	Identity             ClusterIdentityConfig
	Database             map[string]any
	Cache                map[string]any
	Secrets              map[string]string
	TLSFiles             map[string]string
	DatabaseURL          bool
	CacheURL             bool
	CachePasswordPresent bool
}

// ApplyClusterBootstrap persists cluster connections, shared secrets, and TLS files.
func ApplyClusterBootstrap(bootstrap ClusterBootstrap) error {
	if err := validateClusterIdentity(bootstrap.Identity); err != nil {
		return err
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	serverDoc, _, serverExists, err := readConfigDocument(configPath)
	if err != nil || !serverExists {
		return fmt.Errorf("server configuration is unavailable")
	}
	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	secretsDoc, secretsBefore, secretsExists, err := readConfigDocument(secretsPath)
	if err != nil {
		return err
	}
	serverRoot := serverDoc.Content[0]
	serverNode := ensureMapping(serverRoot, "server")
	removeMappingKey(serverNode, "standalone_after_cluster_removal")
	clusterNode := ensureMapping(serverNode, "cluster")
	if clusterNode.Kind != yaml.MappingNode {
		return fmt.Errorf("server.cluster must be a YAML mapping")
	}
	identityNode, err := yamlValueNode(bootstrap.Identity)
	if err != nil {
		return err
	}
	*clusterNode = *identityNode
	databaseNode, err := yamlMapNode(bootstrap.Database)
	if err != nil {
		return err
	}
	removeMappingKey(serverNode, "database")
	setMappingNode(serverDoc.Content[0], "db", databaseNode)
	cacheNode, err := yamlMapNode(bootstrap.Cache)
	if err != nil {
		return err
	}
	setMappingNode(serverNode, "cache", cacheNode)
	secretsServer := ensureMapping(secretsDoc.Content[0], "server")
	databaseSecrets := ensureMapping(secretsDoc.Content[0], "db")
	removeMappingKey(secretsServer, "database")
	if bootstrap.DatabaseURL {
		removeMappingKey(databaseSecrets, "password")
		removeMappingKey(databaseSecrets, "token")
	} else {
		removeMappingKey(databaseSecrets, "url")
		removeMappingKey(databaseSecrets, "token")
	}
	cacheSecrets := ensureMapping(secretsServer, "cache")
	if bootstrap.CacheURL {
		removeMappingKey(cacheSecrets, "password")
	} else {
		removeMappingKey(cacheSecrets, "url")
		if !bootstrap.CachePasswordPresent {
			removeMappingKey(cacheSecrets, "password")
		}
	}
	for name, value := range bootstrap.Secrets {
		parts := strings.Split(name, ".")
		if len(parts) < 2 || (parts[0] != "server" && parts[0] != "db" && !isEncryptionKeySecret(name)) {
			continue
		}
		tag := "!!str"
		if name == "security.encryption_key" && validateEncryptionKey(value) != nil {
			return fmt.Errorf("cluster bootstrap encryption key is invalid")
		}
		if name == "security.encryption_key_version" {
			version, err := strconv.Atoi(value)
			if err != nil || version < 1 {
				return fmt.Errorf("cluster bootstrap encryption-key version is invalid")
			}
			tag = "!!int"
		}
		parent := secretsDoc.Content[0]
		for _, part := range parts[:len(parts)-1] {
			parent = ensureMapping(parent, part)
			if parent.Kind != yaml.MappingNode {
				return fmt.Errorf("invalid secret mapping")
			}
		}
		setMappingScalar(parent, parts[len(parts)-1], value, tag)
	}
	serverData, err := yaml.Marshal(&serverDoc)
	if err != nil {
		return err
	}
	secretsData, err := yaml.Marshal(&secretsDoc)
	if err != nil {
		return err
	}
	sslDir := filepath.Join(filepath.Dir(configPath), "ssl")
	if len(bootstrap.TLSFiles) > 0 {
		if err := os.MkdirAll(sslDir, 0700); err != nil {
			return err
		}
	}
	oldTLS := map[string][]byte{}
	tlsExisted := map[string]bool{}
	written := []string{}
	rollbackTLS := func() error {
		var rollbackErr error
		for _, path := range written {
			if tlsExisted[path] {
				rollbackErr = errors.Join(rollbackErr, writePrivateConfig(path, oldTLS[path]))
			} else if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				rollbackErr = errors.Join(rollbackErr, err)
			}
		}
		return rollbackErr
	}
	for name, content := range bootstrap.TLSFiles {
		if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, "/\\") {
			return errors.Join(fmt.Errorf("invalid TLS file name"), rollbackTLS())
		}
		path := filepath.Join(sslDir, name)
		info, statErr := os.Lstat(path)
		if statErr == nil {
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return errors.Join(fmt.Errorf("TLS destination is not a regular file"), rollbackTLS())
			}
			oldTLS[path], statErr = os.ReadFile(path)
			if statErr != nil {
				return errors.Join(statErr, rollbackTLS())
			}
			tlsExisted[path] = true
		} else if !os.IsNotExist(statErr) {
			return errors.Join(statErr, rollbackTLS())
		}
		if err := writePrivateConfig(path, []byte(content)); err != nil {
			return errors.Join(err, rollbackTLS())
		}
		written = append(written, path)
	}
	if err := writePrivateConfig(secretsPath, secretsData); err != nil {
		return errors.Join(err, rollbackTLS())
	}
	if err := writePrivateConfig(configPath, serverData); err != nil {
		restoreErr := restoreConfigDocument(secretsPath, secretsBefore, secretsExists)
		tlsErr := rollbackTLS()
		return fmt.Errorf("save bootstrap configuration: %w", errors.Join(err, restoreErr, tlsErr))
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Cluster = bootstrap.Identity
	}
	configStateMu.Unlock()
	return nil
}

func yamlMapNode(values map[string]any) (*yaml.Node, error) {
	encoded, err := yaml.Marshal(values)
	if err != nil {
		return nil, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(encoded, &document); err != nil {
		return nil, err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("bootstrap configuration must be a mapping")
	}
	return document.Content[0], nil
}

func validateClusterIdentity(identity ClusterIdentityConfig) error {
	if !clusterNodeIDPattern.MatchString(identity.ID) {
		return fmt.Errorf("node ID must be a lowercase ASCII slug")
	}
	if n := len([]rune(identity.DisplayName)); n < 1 || n > 80 {
		return fmt.Errorf("display name must be 1 to 80 characters")
	}
	return nil
}
