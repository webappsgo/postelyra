package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var geoIPPresetNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$`)
var geoIPContentIDPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}:[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// GeoIPSettings contains operator-owned country rules and reusable presets.
type GeoIPSettings struct {
	DenyCountries       []string            `yaml:"deny_countries" json:"deny_countries"`
	AllowCountries      []string            `yaml:"allow_countries" json:"allow_countries"`
	UnknownBehavior     string              `yaml:"unknown_behavior" json:"unknown_behavior"`
	TorBehavior         string              `yaml:"tor_behavior" json:"tor_behavior"`
	ContentRestrictions map[string][]string `yaml:"content_restrictions" json:"content_restrictions"`
	Presets             map[string][]string `yaml:"presets" json:"presets"`
}

// UpdateGeoIPSettings validates and atomically writes the GeoIP drop-in.
func UpdateGeoIPSettings(settings GeoIPSettings) error {
	settings, err := NormalizeGeoIPSettings(settings)
	if err != nil {
		return err
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	directory := configAreaDirectory(filepath.Dir(configPath))
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create GeoIP configuration directory: %w", err)
	}
	if info, err := os.Lstat(directory); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("GeoIP configuration directory must be a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure GeoIP configuration directory: %w", err)
	}
	path := filepath.Join(directory, "geoip.yml")
	document := yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
			return fmt.Errorf("GeoIP configuration must be a supported regular file")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read GeoIP configuration: %w", err)
		}
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse GeoIP configuration: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect GeoIP configuration: %w", err)
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("GeoIP configuration root must be a YAML mapping")
	}
	root := ensureMapping(document.Content[0], "server")
	if node := mappingValue(root, "geoip"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("GeoIP configuration must be a YAML mapping")
	}
	geoIPNode := ensureMapping(root, "geoip")
	encodedSettings := struct {
		DenyCountries       []string            `yaml:"deny_countries"`
		AllowCountries      []string            `yaml:"allow_countries"`
		UnknownBehavior     string              `yaml:"unknown_behavior"`
		TorBehavior         string              `yaml:"tor_behavior"`
		ContentRestrictions map[string][]string `yaml:"content_restrictions"`
		Presets             map[string][]string `yaml:"presets"`
	}{settings.DenyCountries, settings.AllowCountries, settings.UnknownBehavior, settings.TorBehavior, settings.ContentRestrictions, settings.Presets}
	value, err := yamlValueNode(encodedSettings)
	if err != nil {
		return fmt.Errorf("encode GeoIP settings: %w", err)
	}
	for index := 0; index+1 < len(value.Content); index += 2 {
		setMappingNode(geoIPNode, value.Content[index].Value, value.Content[index+1])
	}
	data, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("marshal GeoIP configuration: %w", err)
	}
	if err := writePrivateConfig(path, data); err != nil {
		return fmt.Errorf("save GeoIP configuration: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.GeoIP.DenyCountries = append([]string(nil), settings.DenyCountries...)
		globalConfig.Server.GeoIP.AllowCountries = append([]string(nil), settings.AllowCountries...)
		globalConfig.Server.GeoIP.UnknownBehavior = settings.UnknownBehavior
		globalConfig.Server.GeoIP.TorBehavior = settings.TorBehavior
		globalConfig.Server.GeoIP.ContentRestrictions = cloneGeoIPRestrictions(settings.ContentRestrictions)
		globalConfig.Server.GeoIP.Presets = cloneGeoIPRestrictions(settings.Presets)
	}
	configStateMu.Unlock()
	return nil
}

// NormalizeGeoIPSettings validates and canonicalizes operator-owned GeoIP rules.
func NormalizeGeoIPSettings(settings GeoIPSettings) (GeoIPSettings, error) {
	var invalid []string
	settings.DenyCountries, invalid = normalizeGeoIPCountryList(settings.DenyCountries)
	if len(invalid) > 0 {
		return settings, fmt.Errorf("deny_countries contains an invalid country code")
	}
	settings.AllowCountries, invalid = normalizeGeoIPCountryList(settings.AllowCountries)
	if len(invalid) > 0 {
		return settings, fmt.Errorf("allow_countries contains an invalid country code")
	}
	if settings.UnknownBehavior == "" {
		settings.UnknownBehavior = "allow"
	}
	if settings.TorBehavior == "" {
		settings.TorBehavior = "allow"
	}
	if settings.UnknownBehavior != "allow" && settings.UnknownBehavior != "block" {
		return settings, fmt.Errorf("unknown_behavior must be allow or block")
	}
	if settings.TorBehavior != "allow" && settings.TorBehavior != "block" {
		return settings, fmt.Errorf("tor_behavior must be allow or block")
	}
	if len(settings.Presets) > 100 {
		return settings, fmt.Errorf("at most 100 GeoIP presets are allowed")
	}
	presets := make(map[string][]string, len(settings.Presets))
	for name, countries := range settings.Presets {
		name = strings.TrimSpace(name)
		if !geoIPPresetNamePattern.MatchString(name) {
			return settings, fmt.Errorf("GeoIP preset names must be 1 to 64 safe characters")
		}
		list, invalid := normalizeGeoIPCountryList(countries)
		if len(invalid) > 0 {
			return settings, fmt.Errorf("GeoIP preset %q contains an invalid country code", name)
		}
		presets[name] = list
	}
	settings.Presets = presets
	if settings.ContentRestrictions == nil {
		settings.ContentRestrictions = map[string][]string{}
	} else {
		settings.ContentRestrictions = cloneGeoIPRestrictions(settings.ContentRestrictions)
	}
	if len(settings.ContentRestrictions) > 1000 {
		return settings, fmt.Errorf("at most 1000 GeoIP content restrictions are allowed")
	}
	for key, ids := range settings.ContentRestrictions {
		country := strings.ToUpper(strings.TrimSpace(key))
		if country != "UNKNOWN" && country != "TOR" && (len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z') {
			return settings, fmt.Errorf("GeoIP content restriction %q has an invalid country key", key)
		}
		if len(ids) > 500 {
			return settings, fmt.Errorf("GeoIP content restriction %q has too many IDs", key)
		}
		seen := make(map[string]struct{}, len(ids))
		for _, id := range ids {
			if !geoIPContentIDPattern.MatchString(id) {
				return settings, fmt.Errorf("GeoIP content restriction %q has an invalid content ID", key)
			}
			if _, exists := seen[id]; exists {
				return settings, fmt.Errorf("GeoIP content restriction %q repeats a content ID", key)
			}
			seen[id] = struct{}{}
		}
		if country != key {
			delete(settings.ContentRestrictions, key)
			settings.ContentRestrictions[country] = ids
		}
	}
	if settings.Presets == nil {
		settings.Presets = map[string][]string{}
	}
	return settings, nil
}

func normalizeGeoIPCountryList(countries []string) ([]string, []string) {
	valid := make([]string, 0, len(countries))
	invalid := make([]string, 0)
	seen := make(map[string]struct{}, len(countries))
	for _, country := range countries {
		country = strings.ToUpper(strings.TrimSpace(country))
		if len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' {
			invalid = append(invalid, country)
			continue
		}
		if _, exists := seen[country]; exists {
			continue
		}
		seen[country] = struct{}{}
		valid = append(valid, country)
	}
	sort.Strings(valid)
	return valid, invalid
}

func cloneGeoIPRestrictions(values map[string][]string) map[string][]string {
	cloned := make(map[string][]string, len(values))
	for name, entries := range values {
		cloned[name] = append([]string(nil), entries...)
	}
	return cloned
}
