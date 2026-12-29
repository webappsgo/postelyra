package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type TrackingSettings struct {
	Type string `yaml:"type" json:"type"`
	ID   string `yaml:"id" json:"id"`
	URL  string `yaml:"url" json:"url"`
}

var (
	googleTrackingID = regexp.MustCompile(`^(UA-\d+-\d+|G-[A-Z0-9]+)$`)
	trackingUUID     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)
	trackingDomain   = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$`)
)

func ValidateTrackingSettings(settings TrackingSettings) error {
	settings.Type = strings.ToLower(strings.TrimSpace(settings.Type))
	if settings.Type == "" || settings.Type == "none" {
		return nil
	}
	if len(settings.ID) > 2048 || len(settings.URL) > 2048 {
		return fmt.Errorf("tracking values exceed the supported length")
	}
	var requireURL bool
	var allowURL bool
	switch settings.Type {
	case "google":
		if !googleTrackingID.MatchString(settings.ID) {
			return fmt.Errorf("invalid Google Analytics ID format")
		}
	case "matomo", "piwik":
		if _, err := strconv.Atoi(settings.ID); err != nil || settings.ID == "" {
			return fmt.Errorf("matomo/piwik ID must be an integer")
		}
		requireURL = true
		allowURL = true
	case "owa":
		if strings.TrimSpace(settings.ID) == "" {
			return fmt.Errorf("owa requires a site ID")
		}
		requireURL = true
		allowURL = true
	case "fathom":
		if strings.TrimSpace(settings.ID) == "" {
			return fmt.Errorf("fathom requires a site ID")
		}
		allowURL = true
	case "plausible":
		if len(settings.ID) > 253 || !trackingDomain.MatchString(settings.ID) {
			return fmt.Errorf("plausible requires a valid domain")
		}
		allowURL = true
	case "umami":
		if !trackingUUID.MatchString(settings.ID) {
			return fmt.Errorf("umami requires a valid website UUID")
		}
		requireURL = true
		allowURL = true
	case "simple":
		if settings.ID != "" || settings.URL != "" {
			return fmt.Errorf("simple analytics does not accept an ID or URL")
		}
	case "cloudflare":
		if strings.TrimSpace(settings.ID) == "" {
			return fmt.Errorf("cloudflare requires a beacon token")
		}
	default:
		return fmt.Errorf("unsupported analytics type")
	}
	if requireURL && strings.TrimSpace(settings.URL) == "" {
		return fmt.Errorf("this analytics type requires a URL")
	}
	if settings.URL != "" && !allowURL {
		return fmt.Errorf("this analytics type does not use a URL")
	}
	if settings.URL != "" {
		parsed, err := url.ParseRequestURI(settings.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("analytics URL must be an HTTPS base URL without credentials, query, or fragment")
		}
	}
	return nil
}

func UpdateTrackingSettings(settings TrackingSettings) error {
	settings.Type = strings.ToLower(strings.TrimSpace(settings.Type))
	settings.ID = strings.TrimSpace(settings.ID)
	settings.URL = strings.TrimSuffix(strings.TrimSpace(settings.URL), "/")
	if err := ValidateTrackingSettings(settings); err != nil {
		return err
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	directory := configAreaDirectory(filepath.Dir(configPath))
	if err := ensureConfigAreaDirectory(directory); err != nil {
		return err
	}
	path := filepath.Join(directory, "tracking.yml")
	document, _, _, err := readConfigDocument(path)
	if err != nil {
		return fmt.Errorf("read tracking configuration: %w", err)
	}
	root := document.Content[0]
	if node := mappingValue(root, "server"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("server configuration must be a YAML mapping")
	}
	serverNode := ensureMapping(root, "server")
	if node := mappingValue(serverNode, "tracking"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("tracking configuration must be a YAML mapping")
	}
	trackingNode := ensureMapping(serverNode, "tracking")
	encodedSettings, err := yamlValueNode(settings)
	if err != nil {
		return fmt.Errorf("encode tracking settings: %w", err)
	}
	for index := 0; index+1 < len(encodedSettings.Content); index += 2 {
		setMappingNode(trackingNode, encodedSettings.Content[index].Value, encodedSettings.Content[index+1])
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode tracking configuration: %w", err)
	}
	return writePrivateConfig(path, encoded)
}

func ensureConfigAreaDirectory(directory string) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create tracking configuration directory: %w", err)
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("tracking configuration directory must be a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure tracking configuration directory: %w", err)
	}
	return nil
}
