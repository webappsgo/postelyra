package server

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/webappsgo/postelyra/src/common"
	"gopkg.in/yaml.v3"
)

var adminHelpConfigMu sync.Mutex

func readAdminHelpConfig(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("content configuration must be a regular file")
	}
	return os.ReadFile(path)
}

func writeAdminHelpConfig(path string, data []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".content-*.tmp")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer common.RemoveOnReturn(temporary, "remove temporary content configuration")
	if err := file.Chmod(0600); err != nil {
		common.CloseOnReturn(file, "close temporary content configuration")
		return err
	}
	if _, err := file.Write(data); err != nil {
		common.CloseOnReturn(file, "close temporary content configuration")
		return err
	}
	if err := file.Sync(); err != nil {
		common.CloseOnReturn(file, "close temporary content configuration")
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	return os.Chmod(path, 0600)
}

func adminHelpRoot(document *yaml.Node) *yaml.Node {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) != 1 {
		return nil
	}
	return document.Content[0]
}

func adminHelpMappingValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1]
		}
	}
	return nil
}

func adminHelpEnsureMapping(mapping *yaml.Node, key string) *yaml.Node {
	if value := adminHelpMappingValue(mapping, key); value != nil {
		return value
	}
	value := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	mapping.Content = append(mapping.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
	return value
}
