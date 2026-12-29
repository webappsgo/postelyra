package config

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// UpdateSettings contains the server update policy exposed to Server Admins.
type UpdateSettings struct {
	Branch          string `json:"branch"`
	AutoInstall     bool   `json:"auto_install"`
	DeferDays       int    `json:"defer_days"`
	CLIMinVersion   string `json:"cli_min_version"`
	AgentMinVersion string `json:"agent_min_version"`
}

var stableUpdateVersionPattern = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)
var betaUpdateVersionPattern = regexp.MustCompile(`^[0-9]{14}-beta$`)

// UpdateUpdateSettings validates and atomically persists the server update policy.
func UpdateUpdateSettings(settings UpdateSettings) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	branch, err := NormalizeUpdateBranch(settings.Branch)
	if err != nil {
		return err
	}
	if settings.DeferDays < 0 || settings.DeferDays > 365 {
		return fmt.Errorf("update defer days must be between 0 and 365")
	}
	settings.CLIMinVersion = strings.TrimSpace(settings.CLIMinVersion)
	settings.AgentMinVersion = strings.TrimSpace(settings.AgentMinVersion)
	if !validUpdateMinimumVersion(branch, settings.CLIMinVersion) || !validUpdateMinimumVersion(branch, settings.AgentMinVersion) {
		return fmt.Errorf("minimum versions must match the configured release channel")
	}
	path := GetConfigPath()
	if path == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("read configuration metadata: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("configuration path must be a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read configuration: %w", err)
	}
	if len(data) > 2<<20 {
		return fmt.Errorf("configuration file exceeds the supported size")
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse configuration: %w", err)
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("configuration root must be a YAML mapping")
	}
	root := document.Content[0]
	serverNode := mappingValue(root, "server")
	if serverNode == nil {
		serverNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"}, serverNode)
	}
	if serverNode.Kind != yaml.MappingNode {
		return fmt.Errorf("server configuration must be a YAML mapping")
	}
	updateNode := mappingValue(serverNode, "update")
	if updateNode == nil {
		updateNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		serverNode.Content = append(serverNode.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "update"}, updateNode)
	}
	if updateNode.Kind != yaml.MappingNode {
		return fmt.Errorf("server update configuration must be a YAML mapping")
	}
	setMappingScalar(updateNode, "branch", branch, "!!str")
	setMappingScalar(updateNode, "auto_install", fmt.Sprint(settings.AutoInstall), "!!bool")
	setMappingScalar(updateNode, "defer_days", fmt.Sprint(settings.DeferDays), "!!int")
	setMappingScalar(updateNode, "cli_min_version", settings.CLIMinVersion, "!!str")
	setMappingScalar(updateNode, "agent_min_version", settings.AgentMinVersion, "!!str")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode configuration: %w", err)
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return fmt.Errorf("save configuration: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Update.Branch = branch
		globalConfig.Server.Update.AutoInstall = Boolean(settings.AutoInstall)
		globalConfig.Server.Update.DeferDays = settings.DeferDays
		globalConfig.Server.Update.CLIMinVersion = settings.CLIMinVersion
		globalConfig.Server.Update.AgentMinVersion = settings.AgentMinVersion
	}
	configStateMu.Unlock()
	return nil
}

func validUpdateMinimumVersion(branch, version string) bool {
	if version == "" {
		return true
	}
	if stableUpdateVersionPattern.MatchString(version) {
		return true
	}
	if branch != "stable" && betaUpdateVersionPattern.MatchString(version) {
		return true
	}
	return branch == "devel" && version == "devel"
}
