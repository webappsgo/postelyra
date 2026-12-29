package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
	"gopkg.in/yaml.v3"
)

// URLDetectionSettings is the operator-editable URL detection policy.
type URLDetectionSettings struct {
	Learning     bool   `json:"learning" yaml:"learning"`
	MinSamples   int    `json:"min_samples" yaml:"min_samples"`
	SampleWindow string `json:"sample_window" yaml:"sample_window"`
	LogChanges   bool   `json:"log_changes" yaml:"log_changes"`
	LiveReload   bool   `json:"live_reload" yaml:"live_reload"`
	PublicOrigin string `json:"public_origin" yaml:"public_origin"`
}

var urlDomainPattern = regexp.MustCompile(`^(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.?$`)
var devOnlyTLDs = map[string]bool{"localhost": true, "test": true, "example": true, "invalid": true, "local": true, "lan": true, "internal": true, "home": true, "localdomain": true, "home.arpa": true, "intranet": true, "corp": true, "private": true}

// IsValidHost validates a hostname for the selected runtime mode.
func IsValidHost(host string, devMode bool, projectName string) bool {
	lower := strings.ToLower(strings.TrimSpace(host))
	if lower == "" || net.ParseIP(lower) != nil {
		return false
	}
	if lower == "localhost" {
		return devMode
	}
	if devMode && projectName != "" && lower == strings.ToLower(projectName) {
		return true
	}
	if !strings.Contains(lower, ".") || !urlDomainPattern.MatchString(lower) {
		return false
	}
	if strings.HasSuffix(lower, ".onion") || strings.HasSuffix(lower, ".i2p") || strings.HasSuffix(lower, ".exit") {
		return true
	}
	if projectName != "" && strings.HasSuffix(lower, "."+strings.ToLower(projectName)) {
		return devMode
	}
	suffix, icann := publicsuffix.PublicSuffix(lower)
	if devOnlyTLDs[suffix] {
		return devMode
	}
	if !devMode && !icann {
		return false
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(lower)
	return err == nil
}

func isDevelopmentMode(mode string) bool {
	mode = strings.TrimSpace(mode)
	return mode == "" || strings.EqualFold(mode, "development") || strings.EqualFold(mode, "debug")
}

func effectiveModeForValidation(mode string) string {
	if environmentMode, exists := os.LookupEnv("MODE"); exists {
		mode = environmentMode
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "production" && mode != "development" && mode != "debug" {
		return "production"
	}
	return mode
}

// NormalizeDomainEntry removes URL decorations and returns a validated host.
func NormalizeDomainEntry(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "@\\") {
		return "", false
	}
	input := value
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil || parsed.User != nil || parsed.Scheme != "http" && parsed.Scheme != "https" {
			return "", false
		}
		input = parsed.Host
	}
	parsed, err := url.Parse("//" + input)
	if err != nil || parsed.User != nil || parsed.Hostname() == "" {
		return "", false
	}
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(parsed.Hostname())), ".")
	if value == "" || net.ParseIP(value) != nil || !urlDomainPattern.MatchString(value) {
		return "", false
	}
	return value, true
}

// NormalizeDomainEntryForMode cleans an environment entry and validates its hostname.
func NormalizeDomainEntryForMode(value, mode string) (string, bool) {
	host, ok := NormalizeDomainEntry(value)
	if !ok || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") || strings.HasSuffix(host, ".exit") {
		return "", false
	}
	return host, IsValidHost(host, isDevelopmentMode(mode), "postelyra")
}

// ValidatePublicOrigin accepts only an absolute origin safe for generated links.
func ValidatePublicOrigin(value string) error {
	mode := ""
	if current := Get(); current != nil {
		mode = current.Server.Mode
	}
	return ValidatePublicOriginForMode(value, mode)
}

// ValidatePublicOriginForMode validates a fixed origin with the active host mode.
func ValidatePublicOriginForMode(value, mode string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	origin, err := url.Parse(value)
	if err != nil || !origin.IsAbs() || origin.Opaque != "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || origin.Path != "" && origin.Path != "/" {
		return fmt.Errorf("server.public_origin must be an absolute origin without a path, query, fragment, or userinfo")
	}
	if origin.Scheme != "https" && origin.Scheme != "http" {
		return fmt.Errorf("server.public_origin scheme must be http or https")
	}
	host := strings.TrimSuffix(strings.ToLower(origin.Hostname()), ".")
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		return fmt.Errorf("server.public_origin host is invalid")
	}
	ip := net.ParseIP(host)
	if ip == nil && !IsValidHost(host, isDevelopmentMode(mode), "postelyra") {
		return fmt.Errorf("server.public_origin host is invalid")
	}
	if ip != nil && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !isOwnInterfaceIP(ip) {
		return fmt.Errorf("server.public_origin IP address must belong to this node")
	}
	if port := origin.Port(); port != "" {
		if _, err := net.LookupPort("tcp", port); err != nil {
			return fmt.Errorf("server.public_origin port is invalid")
		}
	}
	privateHost := ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
	if origin.Scheme != "https" && !privateHost {
		return fmt.Errorf("server.public_origin must use HTTPS for clearnet hosts")
	}
	return nil
}

func isOwnInterfaceIP(candidate net.IP) bool {
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err == nil && ip.Equal(candidate) {
				return true
			}
		}
	}
	return false
}

// UpdateURLDetectionSettings validates and atomically persists URL settings.
func UpdateURLDetectionSettings(settings URLDetectionSettings) error {
	settings.SampleWindow = strings.TrimSpace(settings.SampleWindow)
	window, err := time.ParseDuration(settings.SampleWindow)
	if settings.MinSamples < 1 || settings.MinSamples > 1000 || err != nil || window < time.Second || window > 30*24*time.Hour {
		return fmt.Errorf("url_detection.min_samples or url_detection.sample_window is invalid")
	}
	mode := "production"
	if current := Get(); current != nil {
		mode = current.Server.Mode
	}
	if err := ValidatePublicOriginForMode(settings.PublicOrigin, mode); err != nil {
		return err
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := GetConfigPath()
	if path == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	directory := configAreaDirectory(filepath.Dir(path))
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create URL configuration directory: %w", err)
	}
	if info, err := os.Lstat(directory); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("URL configuration directory must be a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure URL configuration directory: %w", err)
	}
	dropIn := filepath.Join(directory, "url.yml")
	document := yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if info, err := os.Lstat(dropIn); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
			return fmt.Errorf("URL configuration must be a supported regular file")
		}
		data, err := os.ReadFile(dropIn)
		if err != nil {
			return fmt.Errorf("read URL configuration: %w", err)
		}
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse URL configuration: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect URL configuration: %w", err)
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("URL configuration root must be a YAML mapping")
	}
	serverNode := ensureMapping(document.Content[0], "server")
	if serverNode.Kind != yaml.MappingNode {
		return fmt.Errorf("server configuration must be a YAML mapping")
	}
	urlNode := ensureMapping(serverNode, "url_detection")
	if urlNode.Kind != yaml.MappingNode {
		return fmt.Errorf("server.url_detection must be a YAML mapping")
	}
	encoded, err := yamlValueNode(settings)
	if err != nil {
		return fmt.Errorf("encode URL settings: %w", err)
	}
	for index := 0; index+1 < len(encoded.Content); index += 2 {
		key := encoded.Content[index].Value
		value := encoded.Content[index+1]
		if key == "public_origin" {
			setMappingNode(serverNode, key, value)
		} else {
			setMappingNode(urlNode, key, value)
		}
	}
	data, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("marshal URL configuration: %w", err)
	}
	if err := writePrivateConfig(dropIn, data); err != nil {
		return fmt.Errorf("save URL configuration: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.URLDetection = URLDetectionConfig{Learning: Boolean(settings.Learning), MinSamples: settings.MinSamples, SampleWindow: settings.SampleWindow, LogChanges: Boolean(settings.LogChanges), LiveReload: Boolean(settings.LiveReload)}
		globalConfig.Server.PublicOrigin = settings.PublicOrigin
	}
	configStateMu.Unlock()
	return nil
}
