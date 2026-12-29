package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// UpdateMCPHelp writes the operator-maintained MCP project section to the
// merged configuration file that currently supplies page.help.mcp.
func UpdateMCPHelp(content string) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	return updateHelpConfigValue("mcp", content)
}

// UpdateHelpPageContent writes the public general-help Markdown to the merged
// configuration file that currently supplies page.help.content.
func UpdateHelpPageContent(content string) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	return updateHelpConfigValue("content", content)
}

// UpdateHelpPageConfig writes the supplied Help fields. A nil MCP pointer
// leaves page.help.mcp unchanged.
func UpdateHelpPageConfig(content string, mcp *string) error {
	if err := validateHelpConfigValue("content", content); err != nil {
		return err
	}
	if mcp != nil {
		if err := validateHelpConfigValue("mcp", *mcp); err != nil {
			return err
		}
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	values := map[string]string{"content": content}
	if mcp != nil {
		values["mcp"] = *mcp
	}
	return updateHelpConfigValues(values)
}

func validateHelpConfigValue(field, content string) error {
	if !utf8.ValidString(content) || strings.ContainsRune(content, '\x00') || len(content) > 65536 {
		return fmt.Errorf("help %s must be valid UTF-8 and at most 65536 bytes", field)
	}
	return nil
}

func updateHelpConfigValue(field, content string) error {
	if field != "content" && field != "mcp" {
		return errors.New("unsupported Help configuration field")
	}
	if err := validateHelpConfigValue(field, content); err != nil {
		return err
	}
	return updateHelpConfigValues(map[string]string{field: content})
}

func updateHelpConfigValues(values map[string]string) error {
	basePath := GetConfigPath()
	if strings.TrimSpace(basePath) == "" {
		return errors.New("configuration path is not initialized")
	}
	documents := make(map[string]*yaml.Node)
	originals := make(map[string][]byte)
	for field, content := range values {
		if err := validateHelpConfigValue(field, content); err != nil {
			return err
		}
		path, err := helpConfigSource(basePath, field)
		if err != nil {
			return err
		}
		document, exists := documents[path]
		if !exists {
			document, err = readMCPHelpConfigDocument(path)
			if err != nil {
				return err
			}
			documents[path] = document
			originals[path], err = os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read Help configuration source: %w", err)
			}
		}
		if err := setHelpConfigNode(document, field, content); err != nil {
			return err
		}
	}
	paths := make([]string, 0, len(documents))
	encoded := make(map[string][]byte, len(documents))
	for path, document := range documents {
		data, err := yaml.Marshal(document)
		if err != nil {
			return fmt.Errorf("encode Help configuration: %w", err)
		}
		paths = append(paths, path)
		encoded[path] = data
	}
	sort.Strings(paths)
	written := make([]string, 0, len(paths))
	for _, path := range paths {
		if err := writePrivateConfig(path, encoded[path]); err != nil {
			rollbackErr := rollbackHelpConfigSources(written, originals)
			if rollbackErr != nil {
				return fmt.Errorf("save Help configuration: %v; restore previous configuration: %w", err, rollbackErr)
			}
			return fmt.Errorf("save Help configuration: %w", err)
		}
		written = append(written, path)
	}
	return nil
}

func setHelpConfigNode(document *yaml.Node, field, content string) error {
	root := document.Content[0]
	page := mappingValue(root, "page")
	if page != nil && page.Kind != yaml.MappingNode {
		return errors.New("page configuration must be a YAML mapping")
	}
	page = ensureMapping(root, "page")
	help := mappingValue(page, "help")
	if help != nil && help.Kind != yaml.MappingNode {
		return errors.New("page.help configuration must be a YAML mapping")
	}
	help = ensureMapping(page, "help")
	setMappingScalar(help, field, content, "!!str")
	return nil
}

func rollbackHelpConfigSources(paths []string, originals map[string][]byte) error {
	var failures []string
	for index := len(paths) - 1; index >= 0; index-- {
		path := paths[index]
		if err := writePrivateConfig(path, originals[path]); err != nil {
			failures = append(failures, filepath.Base(path)+": "+err.Error())
		}
	}
	if len(failures) != 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

func helpConfigSource(basePath, field string) (string, error) {
	baseInfo, err := os.Lstat(basePath)
	if err != nil || !baseInfo.Mode().IsRegular() || baseInfo.Mode()&os.ModeSymlink != 0 || baseInfo.Size() > 2<<20 {
		return "", errors.New("configuration path must be a supported regular file")
	}
	data, err := os.ReadFile(basePath)
	if err != nil {
		return "", fmt.Errorf("read base configuration: %w", err)
	}
	if _, _, err := readHelpConfigDocument(data, field); err != nil {
		return "", fmt.Errorf("inspect base configuration: %w", err)
	}
	area := configAreaDirectory(filepath.Dir(basePath))
	entries, err := os.ReadDir(area)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read configuration drop-ins: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") {
			continue
		}
		if strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml") {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(left, right int) bool {
		if names[left] == "cluster.yml" {
			return false
		}
		if names[right] == "cluster.yml" {
			return true
		}
		return names[left] < names[right]
	})
	source := basePath
	for _, name := range names {
		path := filepath.Join(area, name)
		info, statErr := os.Lstat(path)
		if statErr != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
			continue
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			continue
		}
		_, hasValue, parseErr := readHelpConfigDocument(data, field)
		if parseErr == nil && hasValue {
			source = path
		}
	}
	return source, nil
}

func readMCPHelpConfigDocument(path string) (*yaml.Node, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}, nil
	}
	if err != nil {
		return nil, err
	}
	document, _, err := readHelpConfigDocument(data, "mcp")
	return document, err
}

func readHelpConfigDocument(data []byte, field string) (*yaml.Node, bool, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, false, err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, false, errors.New("configuration root must be a YAML mapping")
	}
	root := document.Content[0]
	page := mappingValue(root, "page")
	if page == nil {
		return &document, false, nil
	}
	if page.Kind != yaml.MappingNode {
		return nil, false, errors.New("page configuration must be a YAML mapping")
	}
	help := mappingValue(page, "help")
	if help == nil {
		return &document, false, nil
	}
	if help.Kind != yaml.MappingNode {
		return nil, false, errors.New("page.help configuration must be a YAML mapping")
	}
	return &document, mappingValue(help, field) != nil, nil
}
