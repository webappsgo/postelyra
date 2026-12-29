package config

import (
	"fmt"
	"log/slog"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// TorConfig contains the operator-managed Tor hidden service settings.
type TorConfig struct {
	Binary                    string   `yaml:"binary" json:"binary"`
	Expose                    bool     `yaml:"expose" json:"expose"`
	ContactEmail              string   `yaml:"contact_email" json:"contact_email"`
	UseNetwork                bool     `yaml:"use_network" json:"use_network"`
	AllowUserPreference       *Boolean `yaml:"allow_user_preference" json:"allow_user_preference"`
	MaxCircuits               int      `yaml:"max_circuits" json:"max_circuits"`
	StartupTimeout            int      `yaml:"startup_timeout" json:"startup_timeout"`
	CircuitTimeout            int      `yaml:"circuit_timeout" json:"circuit_timeout"`
	BootstrapTimeout          int      `yaml:"bootstrap_timeout" json:"bootstrap_timeout"`
	SafeLogging               *Boolean `yaml:"safe_logging" json:"safe_logging"`
	MaxStreamsPerCircuit      int      `yaml:"max_streams_per_circuit" json:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit *Boolean `yaml:"close_circuit_on_stream_limit" json:"close_circuit_on_stream_limit"`
	BandwidthRate             string   `yaml:"bandwidth_rate" json:"bandwidth_rate"`
	BandwidthBurst            string   `yaml:"bandwidth_burst" json:"bandwidth_burst"`
	MaxMonthlyBandwidth       string   `yaml:"max_monthly_bandwidth" json:"max_monthly_bandwidth"`
	NumIntroPoints            int      `yaml:"num_intro_points" json:"num_intro_points"`
	VirtualPort               int      `yaml:"virtual_port" json:"virtual_port"`
}

// TorValidationError identifies one invalid Tor setting.
type TorValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// DefaultTorConfig returns the defaults specified for the Tor integration.
func DefaultTorConfig() TorConfig {
	trueValue := func() *Boolean { value := Boolean(true); return &value }
	return TorConfig{
		AllowUserPreference:       trueValue(),
		MaxCircuits:               32,
		StartupTimeout:            60,
		CircuitTimeout:            60,
		BootstrapTimeout:          180,
		SafeLogging:               trueValue(),
		MaxStreamsPerCircuit:      100,
		CloseCircuitOnStreamLimit: trueValue(),
		BandwidthRate:             "1 MB",
		BandwidthBurst:            "2 MB",
		MaxMonthlyBandwidth:       "100 GB",
		NumIntroPoints:            3,
		VirtualPort:               80,
	}
}

func applyTorDefaults(settings *TorConfig) error {
	defaults := DefaultTorConfig()
	if settings.AllowUserPreference == nil {
		settings.AllowUserPreference = defaults.AllowUserPreference
	}
	if settings.SafeLogging == nil {
		settings.SafeLogging = defaults.SafeLogging
	}
	if settings.CloseCircuitOnStreamLimit == nil {
		settings.CloseCircuitOnStreamLimit = defaults.CloseCircuitOnStreamLimit
	}
	for _, item := range []struct {
		name  string
		value *int
		def   int
	}{
		{"max_circuits", &settings.MaxCircuits, defaults.MaxCircuits},
		{"startup_timeout", &settings.StartupTimeout, defaults.StartupTimeout},
		{"circuit_timeout", &settings.CircuitTimeout, defaults.CircuitTimeout},
		{"bootstrap_timeout", &settings.BootstrapTimeout, defaults.BootstrapTimeout},
		{"max_streams_per_circuit", &settings.MaxStreamsPerCircuit, defaults.MaxStreamsPerCircuit},
		{"num_intro_points", &settings.NumIntroPoints, defaults.NumIntroPoints},
		{"virtual_port", &settings.VirtualPort, defaults.VirtualPort},
	} {
		if *item.value == 0 {
			*item.value = item.def
		}
	}
	if settings.BandwidthRate == "" {
		settings.BandwidthRate = defaults.BandwidthRate
	}
	if settings.BandwidthBurst == "" {
		settings.BandwidthBurst = defaults.BandwidthBurst
	}
	if settings.MaxMonthlyBandwidth == "" {
		settings.MaxMonthlyBandwidth = defaults.MaxMonthlyBandwidth
	}
	if failures := ValidateTorConfig(*settings); len(failures) > 0 {
		for _, failure := range failures {
			slog.Warn("invalid Tor configuration; using default", "setting", "tor."+failure.Field)
			switch failure.Field {
			case "binary":
				settings.Binary = ""
			case "contact_email":
				settings.ContactEmail = ""
			case "bandwidth_rate":
				settings.BandwidthRate = defaults.BandwidthRate
			case "bandwidth_burst":
				settings.BandwidthBurst = defaults.BandwidthBurst
			case "max_monthly_bandwidth":
				settings.MaxMonthlyBandwidth = defaults.MaxMonthlyBandwidth
			case "max_circuits":
				settings.MaxCircuits = defaults.MaxCircuits
			case "startup_timeout":
				settings.StartupTimeout = defaults.StartupTimeout
			case "circuit_timeout":
				settings.CircuitTimeout = defaults.CircuitTimeout
			case "bootstrap_timeout":
				settings.BootstrapTimeout = defaults.BootstrapTimeout
			case "max_streams_per_circuit":
				settings.MaxStreamsPerCircuit = defaults.MaxStreamsPerCircuit
			case "num_intro_points":
				settings.NumIntroPoints = defaults.NumIntroPoints
			case "virtual_port":
				settings.VirtualPort = defaults.VirtualPort
			}
		}
	}
	return nil
}

// ValidateTorConfig validates the saved settings before runtime or persistence.
func ValidateTorConfig(settings TorConfig) []TorValidationError {
	var failures []TorValidationError
	for _, item := range []struct {
		field string
		value int
		min   int
		max   int
		unit  string
	}{
		{"max_circuits", settings.MaxCircuits, 1, 128, ""},
		{"startup_timeout", settings.StartupTimeout, 10, 300, " seconds"},
		{"circuit_timeout", settings.CircuitTimeout, 10, 300, " seconds"},
		{"bootstrap_timeout", settings.BootstrapTimeout, 30, 600, " seconds"},
		{"max_streams_per_circuit", settings.MaxStreamsPerCircuit, 10, 500, ""},
		{"num_intro_points", settings.NumIntroPoints, 3, 10, ""},
		{"virtual_port", settings.VirtualPort, 1, 65535, ""},
	} {
		if item.value < item.min || item.value > item.max {
			failures = append(failures, TorValidationError{Field: item.field, Message: fmt.Sprintf("Must be between %d and %d%s", item.min, item.max, item.unit)})
		}
	}
	bandwidthPattern := regexp.MustCompile(`^\d+\s*(KB|MB)$`)
	monthlyPattern := regexp.MustCompile(`^(\d+\s*(GB|TB)|unlimited)$`)
	rate, rateErr := parseOverlayBandwidth(settings.BandwidthRate)
	burst, burstErr := parseOverlayBandwidth(settings.BandwidthBurst)
	if !bandwidthPattern.MatchString(strings.TrimSpace(settings.BandwidthRate)) || rateErr != nil {
		failures = append(failures, TorValidationError{Field: "bandwidth_rate", Message: "Format: number + KB or MB (e.g., '1 MB')"})
	}
	if !bandwidthPattern.MatchString(strings.TrimSpace(settings.BandwidthBurst)) || burstErr != nil {
		failures = append(failures, TorValidationError{Field: "bandwidth_burst", Message: "Format: number + KB or MB (e.g., '2 MB')"})
	} else if rateErr == nil && burst < rate {
		failures = append(failures, TorValidationError{Field: "bandwidth_burst", Message: "Must be greater than or equal to bandwidth_rate"})
	}
	if !monthlyPattern.MatchString(strings.TrimSpace(settings.MaxMonthlyBandwidth)) {
		failures = append(failures, TorValidationError{Field: "max_monthly_bandwidth", Message: "Format: number + GB/TB or 'unlimited'"})
	}
	if settings.ContactEmail != "" {
		if _, err := mail.ParseAddress(settings.ContactEmail); err != nil {
			failures = append(failures, TorValidationError{Field: "contact_email", Message: "Must be a valid email address"})
		}
	}
	if settings.Binary != "" && !filepath.IsAbs(settings.Binary) {
		failures = append(failures, TorValidationError{Field: "binary", Message: "Must be an absolute path or empty for automatic detection"})
	}
	return failures
}

func parseOverlayBandwidth(value string) (uint64, error) {
	parts := strings.Fields(strings.ToUpper(strings.TrimSpace(value)))
	if len(parts) != 2 {
		return 0, fmt.Errorf("invalid bandwidth")
	}
	amount, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil || amount == 0 {
		return 0, fmt.Errorf("invalid bandwidth")
	}
	switch parts[1] {
	case "KB":
		return amount * 1024, nil
	case "MB":
		return amount * 1024 * 1024, nil
	default:
		return 0, fmt.Errorf("invalid bandwidth unit")
	}
}

// UpdateTorConfig validates and atomically writes the Tor settings to server.yml.
func UpdateTorConfig(settings TorConfig) error {
	if failures := ValidateTorConfig(settings); len(failures) != 0 {
		return fmt.Errorf("invalid Tor setting %s: %s", failures[0].Field, failures[0].Message)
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
	if node := mappingValue(root, "tor"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("tor must be a YAML mapping")
	}
	torNode := ensureMapping(root, "tor")
	encodedSettings, err := yamlValueNode(settings)
	if err != nil {
		return err
	}
	*torNode = *encodedSettings
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return err
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Tor = settings
		globalConfig.Tor = settings
	}
	configStateMu.Unlock()
	return nil
}
