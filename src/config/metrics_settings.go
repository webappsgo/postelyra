package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/webappsgo/postelyra/src/logger"
	"gopkg.in/yaml.v3"
)

// MetricsConfig contains monitoring service behavior and credentials.
type MetricsConfig struct {
	Enabled         bool              `yaml:"enabled" json:"enabled"`
	Root            MetricsRootConfig `yaml:"root" json:"root"`
	Auth            MetricsAuthConfig `yaml:"auth" json:"auth"`
	IncludeSystem   bool              `yaml:"include_system" json:"include_system"`
	IncludeRuntime  bool              `yaml:"include_runtime" json:"include_runtime"`
	DurationBuckets []float64         `yaml:"duration_buckets" json:"duration_buckets"`
	SizeBuckets     []float64         `yaml:"size_buckets" json:"size_buckets"`
}

// UnmarshalYAML preserves documented metric defaults when an operator
// configures only a subset of monitoring settings.
func (c *MetricsConfig) UnmarshalYAML(node *yaml.Node) error {
	type metricsConfigAlias MetricsConfig
	value := metricsConfigAlias(DefaultMetricsConfig())
	if err := node.Decode(&value); err != nil {
		return err
	}
	*c = MetricsConfig(value)
	return nil
}

// MetricsRootConfig controls the root-level metrics aliases.
type MetricsRootConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
}

// MetricsAuthConfig contains bearer authorization for monitoring services.
type MetricsAuthConfig struct {
	AllowUnauthenticated bool              `yaml:"allow_unauthenticated" json:"allow_unauthenticated"`
	Tokens               map[string]string `yaml:"tokens" json:"-"`
}

type metricsFileConfig struct {
	Enabled         bool              `yaml:"enabled"`
	Root            MetricsRootConfig `yaml:"root"`
	Auth            metricsFileAuth   `yaml:"auth"`
	IncludeSystem   bool              `yaml:"include_system"`
	IncludeRuntime  bool              `yaml:"include_runtime"`
	DurationBuckets []float64         `yaml:"duration_buckets"`
	SizeBuckets     []float64         `yaml:"size_buckets"`
}

type metricsFileAuth struct {
	AllowUnauthenticated bool `yaml:"allow_unauthenticated"`
}

// DefaultMetricsConfig returns the required monitoring defaults.
func DefaultMetricsConfig() MetricsConfig {
	return MetricsConfig{
		Enabled:         true,
		Root:            MetricsRootConfig{Enabled: true},
		Auth:            MetricsAuthConfig{Tokens: make(map[string]string)},
		IncludeSystem:   true,
		IncludeRuntime:  true,
		DurationBuckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		SizeBuckets:     []float64{100, 1000, 10000, 100000, 1000000, 10000000},
	}
}

// loadMetricsTokens moves credentials from configuration into secrets.yml,
// generates missing per-service tokens, and removes any inline copies.
func loadMetricsTokens(configDirectory string, cfg *Config) error {
	secretsPath := filepath.Join(configDirectory, "secrets.yml")
	document, _, existed, err := readConfigDocument(secretsPath)
	if err != nil {
		return fmt.Errorf("read secrets.yml: %w", err)
	}
	root := document.Content[0]
	server := ensureMapping(root, "server")
	metrics := ensureMapping(server, "metrics")
	auth := ensureMapping(metrics, "auth")
	secretTokens := mappingValue(auth, "tokens")
	if secretTokens != nil && secretTokens.Kind != yaml.MappingNode {
		slog.Warn("invalid configuration value; generating default metrics tokens", "file", filepath.Base(secretsPath), "setting", "server.metrics.auth.tokens", "line", secretTokens.Line)
		removeMappingKey(auth, "tokens")
		secretTokens = nil
	}
	tokens := make(map[string]string, 3)
	for _, name := range []string{"prometheus", "grafana", "loki"} {
		value := cfg.Server.Metrics.Auth.Tokens[name]
		if secretTokens != nil {
			if secret := mappingValue(secretTokens, name); secret != nil {
				if err := secret.Decode(&value); err != nil {
					slog.Warn("invalid configuration value; generating default metrics token", "file", filepath.Base(secretsPath), "setting", "server.metrics.auth.tokens."+name, "line", secret.Line)
					value = ""
				}
			}
		}
		if value != "" && !validMetricsToken(value) {
			slog.Warn("invalid configuration value; generating default metrics token", "file", filepath.Base(secretsPath), "setting", "server.metrics.auth.tokens."+name)
			value = ""
		}
		if strings.TrimSpace(value) == "" {
			value, err = newMetricsToken()
			if err != nil {
				return fmt.Errorf("generate %s metrics token: %w", name, err)
			}
			logger.Audit("config.secret_generated", "system", map[string]any{"key": "server.metrics.auth.tokens." + name})
		}
		tokens[name] = value
	}
	encoded, err := yamlValueNode(tokens)
	if err != nil {
		return err
	}
	setMappingNode(auth, "tokens", encoded)
	secretBytes, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode metrics tokens: %w", err)
	}
	if !existed || !metricsTokensEqual(secretTokens, tokens) {
		if err := writePrivateConfig(secretsPath, secretBytes); err != nil {
			return fmt.Errorf("save metrics tokens: %w", err)
		}
	}
	for _, path := range configYAMLFiles(configDirectory) {
		if err := removeMetricsTokens(path); err != nil {
			return err
		}
	}
	cfg.Server.Metrics.Auth.Tokens = tokens
	return nil
}

func configYAMLFiles(configDirectory string) []string {
	files := []string{filepath.Join(configDirectory, "server.yml")}
	for _, pattern := range []string{"*.yml", "*.yaml"} {
		dropIns, _ := filepath.Glob(filepath.Join(configAreaDirectory(configDirectory), pattern))
		files = append(files, dropIns...)
	}
	sort.Strings(files[1:])
	return files
}

func metricsTokensEqual(node *yaml.Node, tokens map[string]string) bool {
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	for name, expected := range tokens {
		value := mappingValue(node, name)
		var actual string
		if value == nil || value.Decode(&actual) != nil || actual != expected {
			return false
		}
	}
	return true
}

func removeMetricsTokens(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
		return fmt.Errorf("metrics configuration source %s must be a supported regular file", filepath.Base(path))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		slog.Warn("invalid configuration file; skipping metrics-token migration", "file", filepath.Base(path), "error", err)
		return nil
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		slog.Warn("invalid configuration file; skipping metrics-token migration", "file", filepath.Base(path), "setting", "root", "line", 1)
		return nil
	}
	server := mappingValue(document.Content[0], "server")
	if server == nil {
		return nil
	}
	metrics := mappingValue(server, "metrics")
	if metrics == nil {
		return nil
	}
	auth := mappingValue(metrics, "auth")
	if auth == nil || mappingValue(auth, "tokens") == nil {
		return nil
	}
	removeMappingKey(auth, "tokens")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	return writePrivateConfig(path, encoded)
}

func newMetricsToken() (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	value := make([]byte, 64)
	result := make([]byte, 0, 32)
	for len(result) < 32 {
		if _, err := rand.Read(value); err != nil {
			return "", err
		}
		for _, character := range value {
			if character >= 248 {
				continue
			}
			result = append(result, alphabet[int(character)%len(alphabet)])
			if len(result) == 32 {
				break
			}
		}
	}
	return "mtr_" + string(result), nil
}

func validMetricsToken(value string) bool {
	if len(value) != 36 || !strings.HasPrefix(value, "mtr_") {
		return false
	}
	for _, character := range value[4:] {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", character) {
			return false
		}
	}
	return true
}

// UpdateMetricsConfig atomically saves public settings and private tokens.
func UpdateMetricsConfig(settings MetricsConfig) error {
	if err := validateMetricsBuckets(settings.DurationBuckets, settings.SizeBuckets); err != nil {
		return err
	}
	configPath := GetConfigPath()
	if configPath == "" {
		return errors.New("configuration path is not initialized")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()

	tokens := make(map[string]string, 3)
	for _, name := range []string{"prometheus", "grafana", "loki"} {
		token := strings.TrimSpace(settings.Auth.Tokens[name])
		if token == "" {
			var err error
			token, err = newMetricsToken()
			if err != nil {
				return fmt.Errorf("generate %s metrics token: %w", name, err)
			}
		}
		if !validMetricsToken(token) {
			return fmt.Errorf("%s metrics token must use the mtr_ prefix followed by 32 base62 characters", name)
		}
		tokens[name] = token
	}
	fileSettings := metricsFileConfig{
		Enabled: settings.Enabled, Root: settings.Root,
		Auth:          metricsFileAuth{AllowUnauthenticated: settings.Auth.AllowUnauthenticated},
		IncludeSystem: settings.IncludeSystem, IncludeRuntime: settings.IncludeRuntime,
		DurationBuckets: append([]float64(nil), settings.DurationBuckets...),
		SizeBuckets:     append([]float64(nil), settings.SizeBuckets...),
	}
	settingsNode, err := yamlValueNode(fileSettings)
	if err != nil {
		return err
	}

	configDir := filepath.Dir(configPath)
	areaDir := configAreaDirectory(configDir)
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		return err
	}
	if info, err := os.Lstat(areaDir); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("server.d must be a real directory")
	}
	if err := os.Chmod(areaDir, 0700); err != nil {
		return err
	}
	areaPath := filepath.Join(areaDir, "metrics.yml")
	areaDocument, areaBefore, areaExisted, err := readConfigDocument(areaPath)
	if err != nil {
		return err
	}
	areaRoot := ensureMapping(areaDocument.Content[0], "server")
	if value := mappingValue(areaRoot, "metrics"); value != nil && value.Kind != yaml.MappingNode {
		return errors.New("server.metrics must be a YAML mapping")
	}
	setMappingNode(areaRoot, "metrics", settingsNode)
	areaBytes, err := yaml.Marshal(&areaDocument)
	if err != nil {
		return err
	}

	secretsPath := filepath.Join(configDir, "secrets.yml")
	secretsDocument, secretsBefore, secretsExisted, err := readConfigDocument(secretsPath)
	if err != nil {
		return err
	}
	secretRoot := ensureMapping(secretsDocument.Content[0], "server")
	secretMetrics := ensureMapping(secretRoot, "metrics")
	secretAuth := ensureMapping(secretMetrics, "auth")
	tokenNode, err := yamlValueNode(tokens)
	if err != nil {
		return err
	}
	setMappingNode(secretAuth, "tokens", tokenNode)
	secretsBytes, err := yaml.Marshal(&secretsDocument)
	if err != nil {
		return err
	}
	if err := writePrivateConfig(secretsPath, secretsBytes); err != nil {
		return err
	}
	if err := writePrivateConfig(areaPath, areaBytes); err != nil {
		if secretsExisted {
			err = errors.Join(err, restoreConfigDocument(secretsPath, secretsBefore, true))
		} else {
			err = errors.Join(err, os.Remove(secretsPath))
		}
		return err
	}
	if !areaExisted && len(areaBefore) != 0 {
		return errors.New("unexpected preexisting metrics configuration state")
	}

	settings.Auth.Tokens = tokens
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Metrics = settings
	}
	configStateMu.Unlock()
	return nil
}

func validateMetricsBuckets(duration, size []float64) error {
	for name, values := range map[string][]float64{"duration_buckets": duration, "size_buckets": size} {
		if len(values) == 0 || len(values) > 100 {
			return fmt.Errorf("%s must contain between 1 and 100 values", name)
		}
		ordered := append([]float64(nil), values...)
		sort.Float64s(ordered)
		for index, value := range ordered {
			if value <= 0 || value != values[index] {
				return fmt.Errorf("%s must contain strictly increasing positive values", name)
			}
		}
	}
	return nil
}
