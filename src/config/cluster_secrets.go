package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/paths"
	"gopkg.in/yaml.v3"
)

// ClusterSecretValues reads secret leaves from secrets.yml as JSON values.
// The encryption key is node bootstrap material and is never stored in srv_secrets.
func ClusterSecretValues(configPath string) (map[string]string, error) {
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read secrets file: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("parse secrets file: %w", err)
	}
	result := make(map[string]string)
	if len(document.Content) == 0 {
		return result, nil
	}
	if err := flattenClusterSecretNode(document.Content[0], nil, result); err != nil {
		return nil, err
	}
	return result, nil
}

func flattenClusterSecretNode(node *yaml.Node, path []string, values map[string]string) error {
	switch node.Kind {
	case yaml.DocumentNode:
		for _, child := range node.Content {
			if err := flattenClusterSecretNode(child, path, values); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return errors.New("secrets file contains a non-string mapping key")
			}
			if err := flattenClusterSecretNode(node.Content[index+1], appendSecretPath(path, key.Value), values); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for index, child := range node.Content {
			if err := flattenClusterSecretNode(child, appendSecretPath(path, strconv.Itoa(index)), values); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		key := strings.Join(path, ".")
		if isEncryptionKeySecret(key) {
			return nil
		}
		if !clusterConfigKeyPattern.MatchString(key) {
			return fmt.Errorf("secrets file key %q cannot be synchronized", key)
		}
		var value any
		if err := node.Decode(&value); err != nil {
			return fmt.Errorf("decode secret %q: %w", key, err)
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("encode secret %q: %w", key, err)
		}
		values[key] = string(encoded)
	default:
		return fmt.Errorf("secrets file contains unsupported YAML node kind %d", node.Kind)
	}
	return nil
}

// WriteClusterSecrets applies the database snapshot to the node's private
// secrets.yml while retaining the local encryption key and existing comments.
func WriteClusterSecrets(configPath string, values map[string]string) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("configuration path is required")
	}
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read secrets file: %w", err)
	}
	document := yaml.Node{Kind: yaml.DocumentNode}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("refuse to replace unparseable secrets file: %w", err)
		}
		if len(document.Content) > 0 {
			root = document.Content[0]
			if root.Kind != yaml.MappingNode {
				return errors.New("secrets file must contain a mapping")
			}
		}
	} else {
		document.Content = []*yaml.Node{root}
	}
	pruneClusterSecretNode(root, nil, values)
	for key, encoded := range values {
		if !clusterConfigKeyPattern.MatchString(key) || isEncryptionKeySecret(key) {
			return fmt.Errorf("invalid cluster secret key %q", key)
		}
		if encoded == "null" {
			removeClusterSecretNode(root, strings.Split(key, "."))
			continue
		}
		var value any
		if err := json.Unmarshal([]byte(encoded), &value); err != nil {
			return fmt.Errorf("decode cluster secret %q: %w", key, err)
		}
		valueNode := &yaml.Node{}
		if err := valueNode.Encode(value); err != nil {
			return fmt.Errorf("encode cluster secret %q: %w", key, err)
		}
		if err := setClusterSecretNode(root, strings.Split(key, "."), valueNode); err != nil {
			return err
		}
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode secrets file: %w", err)
	}
	if string(data) == string(encoded) {
		return nil
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return fmt.Errorf("write secrets file: %w", err)
	}
	return nil
}

// RestoreClusterSecrets restores the file snapshot taken before a failed
// cluster-secret reload. A newly created file is removed when no file existed.
func RestoreClusterSecrets(configPath string, data []byte, existed bool) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("configuration path is required")
	}
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if existed {
		return writePrivateConfig(path, data)
	}
	target, err := paths.ResolveManagedPath(path)
	if err != nil {
		return fmt.Errorf("resolve configuration path %s: %w", path, err)
	}
	info, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect secrets file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("refuse to remove non-regular secrets file during rollback")
	}
	if err := os.Remove(target); err != nil {
		return fmt.Errorf("remove newly created secrets file: %w", err)
	}
	directory, err := os.Open(filepath.Dir(target))
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(directory, "close secrets directory after rollback")
	return directory.Sync()
}

func removeClusterSecretNode(parent *yaml.Node, path []string) {
	if parent == nil || len(path) == 0 {
		return
	}
	segment := path[0]
	if parent.Kind == yaml.SequenceNode {
		index, err := strconv.Atoi(segment)
		if err != nil || index < 0 || index >= len(parent.Content) {
			return
		}
		if len(path) == 1 {
			parent.Content[index] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: ""}
			return
		}
		removeClusterSecretNode(parent.Content[index], path[1:])
		return
	}
	if parent.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(parent.Content); index += 2 {
		if parent.Content[index].Value != segment {
			continue
		}
		if len(path) == 1 {
			parent.Content = append(parent.Content[:index], parent.Content[index+2:]...)
			return
		}
		removeClusterSecretNode(parent.Content[index+1], path[1:])
		return
	}
}

func pruneClusterSecretNode(node *yaml.Node, path []string, values map[string]string) bool {
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); {
			key := node.Content[index]
			child := node.Content[index+1]
			childPath := appendSecretPath(path, key.Value)
			name := strings.Join(childPath, ".")
			if isEncryptionKeySecret(name) || hasExactClusterSecretValue(values, name) {
				index += 2
				continue
			}
			if child.Kind == yaml.MappingNode || child.Kind == yaml.SequenceNode {
				if pruneClusterSecretNode(child, childPath, values) {
					index += 2
					continue
				}
			}
			node.Content = append(node.Content[:index], node.Content[index+2:]...)
		}
		return len(node.Content) > 0
	}
	if node.Kind == yaml.SequenceNode {
		for index, child := range node.Content {
			childPath := appendSecretPath(path, strconv.Itoa(index))
			name := strings.Join(childPath, ".")
			if isEncryptionKeySecret(name) || hasExactClusterSecretValue(values, name) {
				continue
			}
			if child.Kind == yaml.MappingNode || child.Kind == yaml.SequenceNode {
				if pruneClusterSecretNode(child, childPath, values) {
					continue
				}
			}
			node.Content[index] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: ""}
		}
		return len(node.Content) > 0
	}
	return hasClusterSecretPath(values, strings.Join(path, "."))
}

func isEncryptionKeySecret(name string) bool {
	switch name {
	case "security.encryption_key", "security.encryption_key_version", "server.security.encryption_key", "server.security.encryption_key_version":
		return true
	default:
		return false
	}
}

func hasClusterSecretPath(values map[string]string, key string) bool {
	if hasExactClusterSecretValue(values, key) {
		return true
	}
	prefix := key + "."
	for candidate, value := range values {
		if value != "null" && strings.HasPrefix(candidate, prefix) {
			return true
		}
	}
	return false
}

func hasExactClusterSecretValue(values map[string]string, key string) bool {
	value, exists := values[key]
	return exists && value != "null"
}

func appendSecretPath(path []string, key string) []string {
	result := make([]string, 0, len(path)+1)
	result = append(result, path...)
	return append(result, key)
}

func setClusterSecretNode(parent *yaml.Node, path []string, value *yaml.Node) error {
	if len(path) == 0 {
		return errors.New("cluster secret path is empty")
	}
	segment := path[0]
	if parent.Kind == yaml.SequenceNode {
		index, err := strconv.Atoi(segment)
		if err != nil || index < 0 || index > 10000 {
			return fmt.Errorf("invalid cluster secret sequence index %q", segment)
		}
		for len(parent.Content) <= index {
			parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
		}
		if len(path) == 1 {
			parent.Content[index] = value
			return nil
		}
		child := parent.Content[index]
		if child.Kind != yaml.MappingNode && child.Kind != yaml.SequenceNode {
			child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			parent.Content[index] = child
		}
		return setClusterSecretNode(child, path[1:], value)
	}
	if parent.Kind != yaml.MappingNode {
		return errors.New("cluster secret paths conflict with existing values")
	}
	for index := 0; index+1 < len(parent.Content); index += 2 {
		if parent.Content[index].Value != segment {
			continue
		}
		child := parent.Content[index+1]
		if len(path) == 1 {
			value.HeadComment = child.HeadComment
			value.LineComment = child.LineComment
			value.FootComment = child.FootComment
			parent.Content[index+1] = value
			return nil
		}
		if child.Kind != yaml.MappingNode && child.Kind != yaml.SequenceNode {
			return fmt.Errorf("cluster secret path conflicts at %q", segment)
		}
		return setClusterSecretNode(child, path[1:], value)
	}
	keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: segment}
	if len(path) == 1 {
		parent.Content = append(parent.Content, keyNode, value)
		return nil
	}
	childKind, childTag := yaml.MappingNode, "!!map"
	if _, err := strconv.Atoi(path[1]); err == nil {
		childKind, childTag = yaml.SequenceNode, "!!seq"
	}
	child := &yaml.Node{Kind: childKind, Tag: childTag}
	parent.Content = append(parent.Content, keyNode, child)
	return setClusterSecretNode(child, path[1:], value)
}
