package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

type BlocklistConfig struct {
	Enabled       bool                    `yaml:"enabled" json:"enabled"`
	AutoUpdate    bool                    `yaml:"auto_update" json:"auto_update"`
	Action        string                  `yaml:"action" json:"action"`
	RejectMessage string                  `yaml:"reject_message,omitempty" json:"reject_message,omitempty"`
	LogBlocked    bool                    `yaml:"log_blocked" json:"log_blocked"`
	ExtraSources  []BlocklistSourceConfig `yaml:"extra_sources" json:"extra_sources"`
}

type BlocklistSourceConfig struct {
	ID      string `yaml:"id" json:"id"`
	Type    string `yaml:"type" json:"type"`
	URL     string `yaml:"url" json:"url"`
	Format  string `yaml:"format" json:"format"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
}

func (source *BlocklistSourceConfig) UnmarshalYAML(node *yaml.Node) error {
	var decoded struct {
		ID      string `yaml:"id"`
		Type    string `yaml:"type"`
		URL     string `yaml:"url"`
		Format  string `yaml:"format"`
		Enabled *bool  `yaml:"enabled"`
	}
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	source.ID, source.Type, source.URL, source.Format = decoded.ID, decoded.Type, decoded.URL, decoded.Format
	if source.Format == "" {
		source.Format = "auto"
	}
	source.Enabled = decoded.Enabled == nil || *decoded.Enabled
	return nil
}

var blocklistIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func DefaultBlocklistConfig() BlocklistConfig {
	return BlocklistConfig{Enabled: true, AutoUpdate: true, Action: "reject", LogBlocked: true}
}

func ValidateBlocklistConfig(settings BlocklistConfig) error {
	if settings.Action != "reject" && settings.Action != "drop" {
		return errors.New("action must be reject or drop")
	}
	if !utf8.ValidString(settings.RejectMessage) || len([]byte(settings.RejectMessage)) > 512 || strings.ContainsRune(settings.RejectMessage, '\x00') {
		return errors.New("reject_message must be valid UTF-8 and at most 512 bytes")
	}
	seen := make(map[string]struct{}, len(settings.ExtraSources))
	for _, source := range settings.ExtraSources {
		if err := ValidateBlocklistSource(source); err != nil {
			return fmt.Errorf("source %q: %w", source.ID, err)
		}
		if _, ok := seen[source.ID]; ok {
			return fmt.Errorf("duplicate source %q", source.ID)
		}
		seen[source.ID] = struct{}{}
	}
	return nil
}

func ValidateBlocklistSource(source BlocklistSourceConfig) error {
	if !blocklistIDPattern.MatchString(source.ID) || source.ID == "firehol_level1" {
		return errors.New("name must be lowercase [a-z0-9][a-z0-9_-]{0,63} and not firehol_level1")
	}
	if source.Type != "ip" && source.Type != "domain" {
		return errors.New("type must be ip or domain")
	}
	if source.Format == "" {
		source.Format = "auto"
	}
	if source.Format != "auto" && source.Format != "plain" && source.Format != "cidr" && source.Format != "hosts" {
		return errors.New("format must be auto, plain, cidr, or hosts")
	}
	if source.Type != "ip" && (source.Format == "cidr" || source.Format == "hosts") {
		return errors.New("cidr and hosts formats require type ip")
	}
	parsed, err := url.ParseRequestURI(source.URL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("url must be an HTTPS URL without credentials or fragment")
	}
	return nil
}

func UpdateBlocklistConfig(settings BlocklistConfig) error {
	if err := ValidateBlocklistConfig(settings); err != nil {
		return err
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := GetConfigPath()
	if path == "" {
		return errors.New("configuration path is not initialized")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
		return errors.New("configuration path must be a supported regular file")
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
		return errors.New("configuration root must be a YAML mapping")
	}
	root := document.Content[0]
	securityNode := mappingValue(root, "security")
	if securityNode == nil {
		securityNode = ensureMapping(root, "security")
	}
	if securityNode.Kind != yaml.MappingNode {
		return errors.New("security must be a YAML mapping")
	}
	settingsNode := ensureMapping(securityNode, "blocklists")
	encodedSettings, err := yamlValueNode(settings)
	if err != nil {
		return err
	}
	*settingsNode = *encodedSettings
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return err
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Security.Blocklists = settings
		globalConfig.Security.Blocklists = settings
	}
	configStateMu.Unlock()
	return nil
}
