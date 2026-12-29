package config

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// SMTPListenerProfileConfig defines one raw SMTP listener profile.
type SMTPListenerProfileConfig struct {
	Enabled *Boolean `yaml:"enabled" json:"enabled"`
	Address string   `yaml:"address" json:"address"`
	Port    int      `yaml:"port" json:"port"`
}

// SMTPListenersConfig keeps inbound protocol listeners separate from notification SMTP.
type SMTPListenersConfig struct {
	MX         SMTPListenerProfileConfig `yaml:"mx" json:"mx"`
	Submission SMTPListenerProfileConfig `yaml:"submission" json:"submission"`
	SMTPS      SMTPListenerProfileConfig `yaml:"smtps" json:"smtps"`
}

func normalizeSMTPListeners(settings *SMTPListenersConfig, serverAddress string) error {
	profiles := []struct {
		name     string
		portEnv  string
		profile  *SMTPListenerProfileConfig
		standard int
	}{
		{name: "mx", portEnv: "SMTP_MX_PORT", profile: &settings.MX, standard: 25},
		{name: "submission", portEnv: "SMTP_SUBMISSION_PORT", profile: &settings.Submission, standard: 587},
		{name: "smtps", portEnv: "SMTP_SMTPS_PORT", profile: &settings.SMTPS, standard: 465},
	}
	for _, item := range profiles {
		if item.profile.Enabled == nil {
			enabled := Boolean(true)
			item.profile.Enabled = &enabled
		}
		if item.profile.Address == "" {
			item.profile.Address = serverAddress
		}
		if item.profile.Port == 0 {
			item.profile.Port = item.standard
		}
		if value := strings.TrimSpace(os.Getenv(item.portEnv)); value != "" {
			port, err := strconv.Atoi(value)
			if err != nil || port < 1 || port > 65535 {
				return fmt.Errorf("%s must be an integer from 1 to 65535", item.portEnv)
			}
			item.profile.Port = port
		}
	}
	return ValidateSMTPListeners(settings)
}

// ValidateSMTPListeners validates inbound SMTP addresses and ports without applying environment overrides.
func ValidateSMTPListeners(settings *SMTPListenersConfig) error {
	profiles := []struct {
		name    string
		profile *SMTPListenerProfileConfig
	}{
		{name: "mx", profile: &settings.MX},
		{name: "submission", profile: &settings.Submission},
		{name: "smtps", profile: &settings.SMTPS},
	}
	for _, item := range profiles {
		address := strings.TrimSpace(item.profile.Address)
		if address == "" || strings.ContainsAny(address, " \t\r\n") {
			return fmt.Errorf("server.smtp.%s.address must be an IP address", item.name)
		}
		if strings.HasPrefix(address, "[") || strings.HasSuffix(address, "]") {
			if !strings.HasPrefix(address, "[") || !strings.HasSuffix(address, "]") {
				return fmt.Errorf("server.smtp.%s.address must be an IP address", item.name)
			}
			address = address[1 : len(address)-1]
		}
		if net.ParseIP(address) == nil {
			return fmt.Errorf("server.smtp.%s.address must be an IP address", item.name)
		}
		if item.profile.Port < 1 || item.profile.Port > 65535 {
			return fmt.Errorf("server.smtp.%s.port must be between 1 and 65535", item.name)
		}
	}
	return nil
}
