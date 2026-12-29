package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// I2PConfig contains the operator-managed I2P eepsite settings.
type I2PConfig struct {
	Enabled          *Boolean `yaml:"enabled" json:"enabled"`
	Expose           bool     `yaml:"expose" json:"expose"`
	Binary           string   `yaml:"binary" json:"binary"`
	SAMAddress       string   `yaml:"sam_address" json:"sam_address"`
	VirtualPort      int      `yaml:"virtual_port" json:"virtual_port"`
	InboundLength    int      `yaml:"inbound_length" json:"inbound_length"`
	OutboundLength   int      `yaml:"outbound_length" json:"outbound_length"`
	InboundQuantity  int      `yaml:"inbound_quantity" json:"inbound_quantity"`
	OutboundQuantity int      `yaml:"outbound_quantity" json:"outbound_quantity"`
	SignatureType    int      `yaml:"signature_type" json:"signature_type"`
	BootstrapTimeout int      `yaml:"bootstrap_timeout" json:"bootstrap_timeout"`
}

// I2PValidationError identifies an invalid I2P setting.
type I2PValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// DefaultI2PConfig returns I2P's fixed settings defaults. Enabled is computed
// from application-container detection when the YAML value is absent.
func DefaultI2PConfig() I2PConfig {
	return defaultI2PConfig(false)
}

func defaultI2PConfig(inApplicationContainer bool) I2PConfig {
	enabled := Boolean(inApplicationContainer)
	return I2PConfig{
		Enabled: &enabled, SAMAddress: "127.0.0.1:7656", VirtualPort: 80,
		InboundLength: 3, OutboundLength: 3, InboundQuantity: 5,
		OutboundQuantity: 5, SignatureType: 7, BootstrapTimeout: 300,
	}
}

func applyI2PDefaults(settings *I2PConfig, inApplicationContainer bool) error {
	defaults := DefaultI2PConfig()
	if settings.Enabled == nil {
		enabled := Boolean(inApplicationContainer)
		settings.Enabled = &enabled
	}
	if settings.SAMAddress == "" {
		settings.SAMAddress = defaults.SAMAddress
	}
	return nil
}

// ValidateI2PConfig validates configuration before persistence or startup.
func ValidateI2PConfig(settings I2PConfig) []I2PValidationError {
	var failures []I2PValidationError
	if settings.Enabled == nil {
		failures = append(failures, I2PValidationError{Field: "enabled", Message: "Must be set"})
	}
	if settings.Binary != "" && !filepath.IsAbs(settings.Binary) {
		failures = append(failures, I2PValidationError{Field: "binary", Message: "Must be an absolute path or empty for automatic detection"})
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(settings.SAMAddress))
	if err != nil || strings.TrimSpace(host) == "" {
		failures = append(failures, I2PValidationError{Field: "sam_address", Message: "Must be a host:port address"})
	} else if number, parseErr := strconv.Atoi(port); parseErr != nil || number < 1 || number > 65535 {
		failures = append(failures, I2PValidationError{Field: "sam_address", Message: "Port must be between 1 and 65535"})
	}
	for _, item := range []struct {
		field string
		value int
		min   int
		max   int
	}{{"virtual_port", settings.VirtualPort, 1, 65535}, {"inbound_length", settings.InboundLength, 0, 7}, {"outbound_length", settings.OutboundLength, 0, 7}, {"inbound_quantity", settings.InboundQuantity, 1, 16}, {"outbound_quantity", settings.OutboundQuantity, 1, 16}, {"bootstrap_timeout", settings.BootstrapTimeout, 30, 600}} {
		if item.value < item.min || item.value > item.max {
			failures = append(failures, I2PValidationError{Field: item.field, Message: fmt.Sprintf("Must be between %d and %d", item.min, item.max)})
		}
	}
	if settings.SignatureType != 0 && settings.SignatureType != 7 {
		failures = append(failures, I2PValidationError{Field: "signature_type", Message: "Must be 0 or 7"})
	}
	return failures
}

// UpdateI2PConfig validates and atomically stores the I2P settings in server.yml.
func UpdateI2PConfig(settings I2PConfig) error {
	if failures := ValidateI2PConfig(settings); len(failures) != 0 {
		return fmt.Errorf("invalid I2P setting %s: %s", failures[0].Field, failures[0].Message)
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
	if node := mappingValue(root, "i2p"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("i2p must be a YAML mapping")
	}
	i2pNode := ensureMapping(root, "i2p")
	encodedSettings, err := yamlValueNode(settings)
	if err != nil {
		return err
	}
	*i2pNode = *encodedSettings
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return err
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.I2P = settings
		globalConfig.I2P = settings
	}
	configStateMu.Unlock()
	return nil
}
