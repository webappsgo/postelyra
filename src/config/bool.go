package config

import (
	"fmt"
	"log/slog"
	"strings"

	"gopkg.in/yaml.v3"
)

// Boolean decodes YAML and other configuration booleans through ParseBool.
type Boolean bool

// OutputColor stores the three-state terminal color preference.
type OutputColor string

// UnmarshalYAML accepts auto or any configured truthy/falsey boolean value.
func (value *OutputColor) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		slog.Warn("invalid color preference, using automatic detection", "setting", "server.output.color")
		*value = "auto"
		return nil
	}
	text := strings.ToLower(strings.TrimSpace(node.Value))
	if text == "" || text == "auto" {
		*value = "auto"
		return nil
	}
	parsed, err := ParseBool(text, false)
	if err != nil {
		slog.Warn("invalid color preference, using automatic detection", "setting", "server.output.color")
		*value = "auto"
		return nil
	}
	if parsed {
		*value = "on"
	} else {
		*value = "off"
	}
	return nil
}

// MarshalYAML writes a canonical auto, on or off color preference.
func (value OutputColor) MarshalYAML() (any, error) {
	text := strings.ToLower(strings.TrimSpace(string(value)))
	if text == "" {
		return "auto", nil
	}
	if text == "auto" {
		return text, nil
	}
	parsed, err := ParseBool(text, false)
	if err != nil {
		return nil, err
	}
	if parsed {
		return "on", nil
	}
	return "off", nil
}

// UnmarshalYAML applies the project's truthy and falsy value rules.
func (value *Boolean) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		slog.Warn("invalid boolean, using default", "setting", "configuration value", "default", bool(*value))
		return nil
	}
	parsed, err := ParseBool(node.Value, bool(*value))
	if err != nil {
		slog.Warn("invalid boolean, using default", "setting", "configuration value", "value", node.Value, "default", bool(*value))
		return nil
	}
	*value = Boolean(parsed)
	return nil
}

// MarshalYAML writes a canonical YAML boolean.
func (value Boolean) MarshalYAML() (any, error) {
	return bool(value), nil
}

// ParseBool parses boolean values with extensive truthy/falsy support.
// CRITICAL: NEVER use strconv.ParseBool - it only supports true/false/1/0.
// This function supports 40+ boolean representations per AI.md PART 5.
func ParseBool(value string, defaultValue bool) (bool, error) {
	// Normalize: lowercase, trim whitespace
	v := strings.ToLower(strings.TrimSpace(value))

	// Truthy values
	switch v {
	case "true", "t", "yes", "y", "on", "enabled", "enable", "1":
		return true, nil
	case "ok", "yep", "yup", "yeah", "aye", "hai", "affirmative", "accept", "allow", "grant", "sure", "totally":
		return true, nil
	case "false", "f", "no", "n", "off", "disabled", "disable", "0", "non", "nein", "nee", "não", "nope", "nah", "nay", "niet", "iie", "lie", "negative", "reject", "block", "revoke", "deny", "never", "noway":
		return false, nil
	case "oui", "si", "ja", "da", "sim":
		return true, nil
	case "":
		return defaultValue, nil
	default:
		return defaultValue, fmt.Errorf("invalid boolean value: %q", value)
	}
}

// ParseBoolOrDefault warns once and returns the configured default on invalid input.
func ParseBoolOrDefault(name, value string, defaultValue bool) bool {
	parsed, err := ParseBool(value, defaultValue)
	if err != nil {
		slog.Warn("invalid boolean, using default", "setting", name, "value", value, "default", defaultValue)
	}
	return parsed
}

// ParseBoolString returns "true" or "false" string
func ParseBoolString(value string) string {
	if ParseBoolOrDefault("boolean", value, false) {
		return "true"
	}
	return "false"
}

// ParseBoolInt returns 1 for true, 0 for false
func ParseBoolInt(value string) int {
	if ParseBoolOrDefault("boolean", value, false) {
		return 1
	}
	return 0
}

// IsTruthy checks if value is explicitly truthy (not just non-falsy)
func IsTruthy(value string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	switch v {
	case "true", "t", "yes", "y", "on", "enabled", "enable", "1",
		"oui", "si", "ja", "da", "sim":
		return true
	}
	return false
}

// IsFalsy checks if value is explicitly falsy
func IsFalsy(value string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	switch v {
	case "false", "f", "no", "n", "off", "disabled", "disable", "0",
		"non", "nein", "nee", "não":
		return true
	}
	return false
}
