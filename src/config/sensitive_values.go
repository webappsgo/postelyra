package config

import "strings"

// SensitiveValues returns configured credential material for log redaction.
func (c *Config) SensitiveValues() []string {
	if c == nil {
		return nil
	}
	values := make([]string, 0, 24)
	seen := make(map[string]struct{})
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" || value == "xxxxx" || value == "[REDACTED]" {
			return
		}
		if _, exists := seen[value]; exists {
			return
		}
		seen[value] = struct{}{}
		values = append(values, value)
	}
	add(c.Server.Security.EncryptionKey)
	add(c.Server.Token)
	add(c.Server.Database.Password)
	add(c.Server.Database.Token)
	add(c.Server.Database.URL)
	add(c.Server.Cache.Password)
	add(c.Server.Cache.URL)
	add(c.Server.Email.Password)
	add(c.Server.Notifications.Email.SMTP.Password)
	add(c.Server.Pages.Contact.CaptchaSecretKey)
	add(c.Server.Logs.Remote.Loki.Auth.BearerToken)
	add(c.Server.Logs.Remote.Loki.Auth.Username)
	add(c.Server.Logs.Remote.Loki.Auth.Password)
	for _, token := range c.Server.Metrics.Auth.Tokens {
		add(token)
	}
	if c.Server.SSL.LetsEncryptSettings != nil {
		for _, credential := range c.Server.SSL.LetsEncryptSettings.DNSCredentials {
			add(credential)
		}
	}
	return values
}
