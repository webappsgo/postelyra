package config

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/paths"
	"gopkg.in/yaml.v3"
)

const encryptionKeyRotationStageSuffix = ".new"

// EncryptionKeyRotationStage contains the staged key needed to resume a
// rotation. Callers must keep Key in memory only and must never log it.
type EncryptionKeyRotationStage struct {
	Key       string
	Version   int
	RotatedAt string
}

// ReencryptSecretForCurrentKey is idempotent: it leaves ciphertext readable by
// the current key alone, or migrates ciphertext readable only by the previous
// key. It never returns plaintext or the underlying decryption errors.
func ReencryptSecretForCurrentKey(encrypted, currentKey, previousKey string) (string, bool, error) {
	if _, err := DecryptSecret(currentKey, encrypted); err == nil {
		return encrypted, false, nil
	}
	plaintext, err := DecryptSecret(previousKey, encrypted)
	if err != nil {
		return "", false, errors.New("encrypted secret is unreadable with the current and previous keys")
	}
	reencrypted, err := EncryptSecret(currentKey, plaintext)
	if err != nil {
		return "", false, errors.New("encrypted secret could not be migrated to the current key")
	}
	return reencrypted, true, nil
}

// StageEncryptionKeyRotation writes a fully migrated secrets.yml.new without
// changing the active secrets.yml file.
func StageEncryptionKeyRotation(configPath, currentKey, newKey string) (EncryptionKeyRotationStage, error) {
	return StageEncryptionKeyRotationAt(configPath, currentKey, newKey, time.Now().UTC().Format(time.RFC3339Nano))
}

// StageEncryptionKeyRotationAt stages a key with the timestamp chosen by the
// primary rotator so every cluster node installs identical rotation metadata.
func StageEncryptionKeyRotationAt(configPath, currentKey, newKey, rotatedAt string) (EncryptionKeyRotationStage, error) {
	if _, err := time.Parse(time.RFC3339Nano, rotatedAt); err != nil {
		return EncryptionKeyRotationStage{}, errors.New("rotation timestamp is invalid")
	}
	activePath, stagePath, err := encryptionRotationPaths(configPath)
	if err != nil {
		return EncryptionKeyRotationStage{}, err
	}
	if err := requireRegularFile(activePath); err != nil {
		return EncryptionKeyRotationStage{}, fmt.Errorf("active secrets file is unavailable: %w", err)
	}
	if err := requireAbsent(stagePath); err != nil {
		return EncryptionKeyRotationStage{}, fmt.Errorf("rotation stage already exists or is unsafe: %w", err)
	}
	if err := validateEncryptionKey(currentKey); err != nil {
		return EncryptionKeyRotationStage{}, errors.New("current encryption key is invalid")
	}
	if err := validateEncryptionKey(newKey); err != nil {
		return EncryptionKeyRotationStage{}, errors.New("new encryption key is invalid")
	}
	if subtle.ConstantTimeCompare([]byte(currentKey), []byte(newKey)) == 1 {
		return EncryptionKeyRotationStage{}, errors.New("new encryption key must differ from the current key")
	}

	document, _, existed, err := readConfigDocument(activePath)
	if err != nil || !existed {
		return EncryptionKeyRotationStage{}, errors.New("active secrets file could not be read")
	}
	root := document.Content[0]
	securityNode := mappingValue(root, "security")
	if securityNode == nil || securityNode.Kind != yaml.MappingNode {
		return EncryptionKeyRotationStage{}, errors.New("active secrets file has no security mapping")
	}
	storedKey, err := requiredScalar(securityNode, "encryption_key")
	if err != nil || subtle.ConstantTimeCompare([]byte(storedKey), []byte(currentKey)) != 1 {
		return EncryptionKeyRotationStage{}, errors.New("active secrets file encryption key does not match the loaded key")
	}
	version, err := encryptionKeyVersion(securityNode)
	if err != nil || version == int(^uint(0)>>1) {
		return EncryptionKeyRotationStage{}, errors.New("active secrets file encryption key version is invalid")
	}
	if err := reencryptEncryptedValues(document.Content[0], currentKey, newKey, make(map[*yaml.Node]struct{})); err != nil {
		return EncryptionKeyRotationStage{}, err
	}
	setMappingScalar(securityNode, "encryption_key", newKey, "!!str")
	setMappingScalar(securityNode, "encryption_key_version", strconv.Itoa(version+1), "!!int")
	setMappingScalar(securityNode, "encryption_key_rotated_at", rotatedAt, "!!str")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return EncryptionKeyRotationStage{}, fmt.Errorf("encode staged secrets file: %w", err)
	}
	if err := writePrivateConfig(stagePath, encoded); err != nil {
		return EncryptionKeyRotationStage{}, fmt.Errorf("write staged secrets file: %w", err)
	}
	return EncryptionKeyRotationStage{Key: newKey, Version: version + 1, RotatedAt: rotatedAt}, nil
}

// InspectEncryptionKeyRotationStage returns the staged key and version when a
// complete, decryptable stage exists. The key must never be logged or persisted
// outside the protected secrets file and rotation database protocol.
func InspectEncryptionKeyRotationStage(configPath string) (EncryptionKeyRotationStage, bool, error) {
	_, stagePath, err := encryptionRotationPaths(configPath)
	if err != nil {
		return EncryptionKeyRotationStage{}, false, err
	}
	if err := requireRegularFile(stagePath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return EncryptionKeyRotationStage{}, false, nil
		}
		return EncryptionKeyRotationStage{}, false, fmt.Errorf("rotation stage is unsafe: %w", err)
	}
	document, _, existed, err := readConfigDocument(stagePath)
	if err != nil || !existed {
		return EncryptionKeyRotationStage{}, false, errors.New("rotation stage is not a valid secrets file")
	}
	stage, err := stageFromDocument(&document)
	if err != nil {
		return EncryptionKeyRotationStage{}, false, err
	}
	if err := validateEncryptedValues(document.Content[0], stage.Key, make(map[*yaml.Node]struct{})); err != nil {
		return EncryptionKeyRotationStage{}, false, errors.New("rotation stage contains an unreadable encrypted value")
	}
	return stage, true, nil
}

// PromoteEncryptionKeyRotationStage atomically installs a validated staged
// secrets file and synchronizes its containing directory.
func PromoteEncryptionKeyRotationStage(configPath string) error {
	activePath, stagePath, err := encryptionRotationPaths(configPath)
	if err != nil {
		return err
	}
	if _, exists, err := InspectEncryptionKeyRotationStage(configPath); err != nil {
		return err
	} else if !exists {
		return os.ErrNotExist
	}
	if err := requireRegularFile(activePath); err != nil {
		return fmt.Errorf("active secrets file is unavailable: %w", err)
	}
	if err := os.Rename(stagePath, activePath); err != nil {
		return fmt.Errorf("promote staged secrets file: %w", err)
	}
	if err := os.Chmod(activePath, 0600); err != nil {
		return fmt.Errorf("secure promoted secrets file: %w", err)
	}
	if err := syncDirectory(filepath.Dir(activePath)); err != nil {
		return fmt.Errorf("sync promoted secrets directory: %w", err)
	}
	return nil
}

// RemoveEncryptionKeyRotationStage removes only the exact staged secrets file.
// It is idempotent when no stage exists and synchronizes the containing folder.
func RemoveEncryptionKeyRotationStage(configPath string) error {
	_, stagePath, err := encryptionRotationPaths(configPath)
	if err != nil {
		return err
	}
	info, err := os.Lstat(stagePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect rotation stage: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("rotation stage must be a regular file")
	}
	if err := os.Remove(stagePath); err != nil {
		return fmt.Errorf("remove rotation stage: %w", err)
	}
	if err := syncDirectory(filepath.Dir(stagePath)); err != nil {
		return fmt.Errorf("sync rotation stage directory: %w", err)
	}
	return nil
}

func encryptionRotationPaths(configPath string) (string, string, error) {
	if strings.TrimSpace(configPath) == "" {
		return "", "", errors.New("configuration path is required")
	}
	absoluteConfig, err := filepath.Abs(configPath)
	if err != nil {
		return "", "", fmt.Errorf("resolve configuration path: %w", err)
	}
	configDir, err := paths.ResolveManagedPath(filepath.Dir(absoluteConfig))
	if err != nil {
		return "", "", fmt.Errorf("resolve secrets directory: %w", err)
	}
	directoryInfo, err := os.Stat(configDir)
	if err != nil {
		return "", "", fmt.Errorf("inspect secrets directory: %w", err)
	}
	if !directoryInfo.IsDir() {
		return "", "", errors.New("secrets path parent is not a directory")
	}
	activePath := filepath.Join(configDir, "secrets.yml")
	stagePath := activePath + encryptionKeyRotationStageSuffix
	if filepath.Dir(activePath) != filepath.Dir(stagePath) {
		return "", "", errors.New("active secrets and rotation stage paths must share a directory")
	}
	return activePath, stagePath, nil
}

func requireRegularFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("path must be a regular file")
	}
	return nil
}

func requireAbsent(path string) error {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("file already exists")
}

func validateEncryptionKey(key string) error {
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decoded) != 32 {
		return errors.New("invalid AES-256 key")
	}
	return nil
}

func requiredScalar(mapping *yaml.Node, key string) (string, error) {
	node := mappingValue(mapping, key)
	if node == nil || node.Kind != yaml.ScalarNode || node.Tag != "!!str" || strings.TrimSpace(node.Value) == "" {
		return "", fmt.Errorf("secrets file value %q is missing or invalid", key)
	}
	return node.Value, nil
}

func encryptionKeyVersion(security *yaml.Node) (int, error) {
	node := mappingValue(security, "encryption_key_version")
	if node == nil {
		return 1, nil
	}
	if node.Kind != yaml.ScalarNode || node.Tag != "!!int" {
		return 0, errors.New("invalid encryption-key version")
	}
	version, err := strconv.Atoi(node.Value)
	if err != nil || version < 1 {
		return 0, errors.New("invalid encryption-key version")
	}
	return version, nil
}

func stageFromDocument(document *yaml.Node) (EncryptionKeyRotationStage, error) {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return EncryptionKeyRotationStage{}, errors.New("rotation stage root is invalid")
	}
	security := mappingValue(document.Content[0], "security")
	if security == nil || security.Kind != yaml.MappingNode {
		return EncryptionKeyRotationStage{}, errors.New("rotation stage has no security mapping")
	}
	key, err := requiredScalar(security, "encryption_key")
	if err != nil || validateEncryptionKey(key) != nil {
		return EncryptionKeyRotationStage{}, errors.New("rotation stage encryption key is invalid")
	}
	version, err := encryptionKeyVersion(security)
	if err != nil {
		return EncryptionKeyRotationStage{}, errors.New("rotation stage encryption-key version is invalid")
	}
	rotatedAt, err := requiredScalar(security, "encryption_key_rotated_at")
	if err != nil {
		return EncryptionKeyRotationStage{}, errors.New("rotation stage timestamp is invalid")
	}
	if _, err := time.Parse(time.RFC3339Nano, rotatedAt); err != nil {
		return EncryptionKeyRotationStage{}, errors.New("rotation stage timestamp is invalid")
	}
	return EncryptionKeyRotationStage{Key: key, Version: version, RotatedAt: rotatedAt}, nil
}

func reencryptEncryptedValues(node *yaml.Node, currentKey, newKey string, visited map[*yaml.Node]struct{}) error {
	if node == nil {
		return nil
	}
	if _, exists := visited[node]; exists {
		return nil
	}
	visited[node] = struct{}{}
	if node.Kind == yaml.ScalarNode && strings.HasPrefix(node.Value, "enc:v1:") {
		plaintext, err := DecryptSecret(currentKey, node.Value)
		if err != nil {
			return fmt.Errorf("encrypted secrets value at line %d cannot be decrypted", node.Line)
		}
		reencrypted, err := EncryptSecret(newKey, plaintext)
		if err != nil {
			return errors.New("encrypted secrets value could not be rotated")
		}
		node.Value = reencrypted
	}
	if node.Alias != nil {
		if err := reencryptEncryptedValues(node.Alias, currentKey, newKey, visited); err != nil {
			return err
		}
	}
	if node.Kind == yaml.MappingNode {
		for index := 1; index < len(node.Content); index += 2 {
			if err := reencryptEncryptedValues(node.Content[index], currentKey, newKey, visited); err != nil {
				return err
			}
		}
		return nil
	}
	for _, child := range node.Content {
		if err := reencryptEncryptedValues(child, currentKey, newKey, visited); err != nil {
			return err
		}
	}
	return nil
}

func validateEncryptedValues(node *yaml.Node, key string, visited map[*yaml.Node]struct{}) error {
	if node == nil {
		return nil
	}
	if _, exists := visited[node]; exists {
		return nil
	}
	visited[node] = struct{}{}
	if node.Kind == yaml.ScalarNode && strings.HasPrefix(node.Value, "enc:v1:") {
		if _, err := DecryptSecret(key, node.Value); err != nil {
			return err
		}
	}
	if node.Alias != nil {
		if err := validateEncryptedValues(node.Alias, key, visited); err != nil {
			return err
		}
	}
	if node.Kind == yaml.MappingNode {
		for index := 1; index < len(node.Content); index += 2 {
			if err := validateEncryptedValues(node.Content[index], key, visited); err != nil {
				return err
			}
		}
		return nil
	}
	for _, child := range node.Content {
		if err := validateEncryptedValues(child, key, visited); err != nil {
			return err
		}
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}
