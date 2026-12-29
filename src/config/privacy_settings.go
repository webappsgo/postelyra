package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

type PrivacySettings struct {
	Data struct {
		Sold           bool             `yaml:"sold" json:"sold"`
		StoredOnServer bool             `yaml:"stored_on_server" json:"stored_on_server"`
		Sharing        []PrivacySharing `yaml:"sharing" json:"sharing"`
	} `yaml:"data" json:"data"`
	Retention struct {
		Period            string `yaml:"period" json:"period"`
		ExportAvailable   bool   `yaml:"export_available" json:"export_available"`
		DeletionAvailable bool   `yaml:"deletion_available" json:"deletion_available"`
	} `yaml:"retention" json:"retention"`
	Consent struct {
		ShowUntilAcknowledged bool   `yaml:"show_until_acknowledged" json:"show_until_acknowledged"`
		Message               string `yaml:"message" json:"message"`
		MessageIfSold         string `yaml:"message_if_sold" json:"message_if_sold"`
		Policy                struct {
			Text    string `yaml:"text" json:"text"`
			URL     string `yaml:"url" json:"url"`
			Version string `yaml:"version" json:"version"`
		} `yaml:"policy" json:"policy"`
		Buttons struct {
			Decline string `yaml:"decline" json:"decline"`
			Accept  string `yaml:"accept" json:"accept"`
		} `yaml:"buttons" json:"buttons"`
		ShowPreferences bool   `yaml:"show_preferences" json:"show_preferences"`
		PreferencesText string `yaml:"preferences_text" json:"preferences_text"`
	} `yaml:"consent" json:"consent"`
	Cookies struct {
		Essential   PrivacyCookieCategory    `yaml:"essential" json:"essential"`
		Preferences PrivacyCookieCategory    `yaml:"preferences" json:"preferences"`
		Analytics   PrivacyAnalyticsCategory `yaml:"analytics" json:"analytics"`
	} `yaml:"cookies" json:"cookies"`
	ThirdParty struct {
		Services []PrivacyThirdParty `yaml:"services" json:"services"`
	} `yaml:"third_party" json:"third_party"`
}

type PrivacySharing struct {
	Condition string `yaml:"condition" json:"condition"`
	When      string `yaml:"when" json:"when"`
	Data      string `yaml:"data" json:"data"`
}

type PrivacyCookieCategory struct {
	Enabled     bool   `yaml:"enabled" json:"enabled"`
	Description string `yaml:"description" json:"description"`
}

type PrivacyAnalyticsCategory struct {
	Enabled                  bool   `yaml:"enabled" json:"enabled"`
	Description              string `yaml:"description" json:"description"`
	DescriptionSuffixSold    string `yaml:"description_suffix_sold" json:"description_suffix_sold"`
	DescriptionSuffixNotSold string `yaml:"description_suffix_not_sold" json:"description_suffix_not_sold"`
}

type PrivacyThirdParty struct {
	Name      string `yaml:"name" json:"name"`
	Purpose   string `yaml:"purpose" json:"purpose"`
	DataSent  string `yaml:"data_sent" json:"data_sent"`
	PolicyURL string `yaml:"policy_url" json:"policy_url"`
}

var privacyPolicyVersionPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

func DefaultPrivacySettings() PrivacySettings {
	var value PrivacySettings
	value.Data.StoredOnServer = true
	value.Data.Sharing = []PrivacySharing{
		{Condition: "analytics", When: "Tracking configured (server.tracking.type set) AND user consents", Data: "Anonymized: page views, browser type, country"},
		{Condition: "email", When: "SMTP configured for sending emails", Data: "Email address, message content"},
		{Condition: "user_initiated", When: "User explicitly shares content (social buttons, exports)", Data: "Whatever user chooses to share"},
	}
	value.Retention.Period = "Account data is retained while your account is active. Upon account deletion, all personal data is permanently deleted within 30 days. Anonymized analytics data may be retained for up to 12 months."
	value.Retention.ExportAvailable, value.Retention.DeletionAvailable = true, true
	value.Consent.ShowUntilAcknowledged = true
	value.Consent.Message = "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold."
	value.Consent.MessageIfSold = "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy."
	value.Consent.Policy.Text, value.Consent.Policy.URL, value.Consent.Policy.Version = "Privacy Policy", "/server/privacy", "1"
	value.Consent.Buttons.Decline, value.Consent.Buttons.Accept = "Decline", "I Agree"
	value.Consent.ShowPreferences, value.Consent.PreferencesText = true, "Manage Preferences"
	value.Cookies.Essential = PrivacyCookieCategory{Enabled: true, Description: "Required for the site to function. Includes session management, security tokens (CSRF), and authentication. These cookies are strictly necessary and cannot be disabled."}
	value.Cookies.Preferences = PrivacyCookieCategory{Enabled: true, Description: "Remember your settings such as theme (dark/light), language, and UI preferences. Without it nothing is saved and the defaults apply on each visit."}
	value.Cookies.Analytics = PrivacyAnalyticsCategory{Enabled: true, Description: "Help us understand how visitors use our site to improve the experience.", DescriptionSuffixNotSold: "Analytics data is anonymized and never sold.", DescriptionSuffixSold: "Analytics data may be shared with third parties."}
	value.ThirdParty.Services = []PrivacyThirdParty{}
	return value
}

func privacySettingsEmpty(value PrivacySettings) bool {
	return !value.Data.Sold && !value.Data.StoredOnServer && len(value.Data.Sharing) == 0 &&
		value.Retention.Period == "" && !value.Retention.ExportAvailable && !value.Retention.DeletionAvailable &&
		!value.Consent.ShowUntilAcknowledged && value.Consent.Message == "" && value.Consent.MessageIfSold == "" &&
		value.Consent.Policy.Text == "" && value.Consent.Policy.URL == "" && value.Consent.Policy.Version == "" &&
		value.Consent.Buttons.Accept == "" && value.Consent.Buttons.Decline == "" && !value.Consent.ShowPreferences &&
		value.Consent.PreferencesText == "" && !value.Cookies.Essential.Enabled && value.Cookies.Essential.Description == "" &&
		!value.Cookies.Preferences.Enabled && value.Cookies.Preferences.Description == "" && !value.Cookies.Analytics.Enabled &&
		value.Cookies.Analytics.Description == "" && value.Cookies.Analytics.DescriptionSuffixSold == "" &&
		value.Cookies.Analytics.DescriptionSuffixNotSold == "" && len(value.ThirdParty.Services) == 0
}

func ValidatePrivacySettings(value PrivacySettings) error {
	check := func(key, text string, max int) error {
		if len([]rune(text)) > max {
			return fmt.Errorf("%s exceeds %d characters", key, max)
		}
		return nil
	}
	for key, text := range map[string]string{"server.privacy.consent.message": value.Consent.Message, "server.privacy.consent.message_if_sold": value.Consent.MessageIfSold, "server.privacy.retention.period": value.Retention.Period} {
		if err := check(key, text, 2000); err != nil {
			return err
		}
	}
	for key, text := range map[string]string{
		"server.privacy.consent.buttons.decline":  value.Consent.Buttons.Decline,
		"server.privacy.consent.buttons.accept":   value.Consent.Buttons.Accept,
		"server.privacy.consent.preferences_text": value.Consent.PreferencesText,
	} {
		if err := check(key, text, 40); err != nil {
			return err
		}
	}
	if err := check("server.privacy.consent.policy.text", value.Consent.Policy.Text, 80); err != nil {
		return err
	}
	if !privacyPolicyVersionPattern.MatchString(value.Consent.Policy.Version) {
		return fmt.Errorf("server.privacy.consent.policy.version is invalid")
	}
	policyURL, err := url.Parse(value.Consent.Policy.URL)
	validPolicyURL := err == nil && ((strings.HasPrefix(value.Consent.Policy.URL, "/") && !strings.HasPrefix(value.Consent.Policy.URL, "//") && policyURL.Host == "") || (policyURL.Scheme == "https" && policyURL.Host != "" && policyURL.User == nil))
	if !validPolicyURL {
		return fmt.Errorf("server.privacy.consent.policy.url must be a local path or HTTPS URL")
	}
	if !value.Cookies.Essential.Enabled {
		return fmt.Errorf("server.privacy.cookies.essential.enabled must always be true")
	}
	for key, text := range map[string]string{
		"server.privacy.cookies.essential.description":                 value.Cookies.Essential.Description,
		"server.privacy.cookies.preferences.description":               value.Cookies.Preferences.Description,
		"server.privacy.cookies.analytics.description":                 value.Cookies.Analytics.Description,
		"server.privacy.cookies.analytics.description_suffix_not_sold": value.Cookies.Analytics.DescriptionSuffixNotSold,
		"server.privacy.cookies.analytics.description_suffix_sold":     value.Cookies.Analytics.DescriptionSuffixSold,
	} {
		if err := check(key, text, 500); err != nil {
			return err
		}
	}
	if len(value.Data.Sharing) > 20 {
		return fmt.Errorf("server.privacy.data.sharing accepts at most 20 entries")
	}
	for index, sharing := range value.Data.Sharing {
		for field, text := range map[string]string{"condition": sharing.Condition, "when": sharing.When, "data": sharing.Data} {
			if err := check(fmt.Sprintf("server.privacy.data.sharing[%d].%s", index, field), text, 500); err != nil {
				return err
			}
		}
	}
	if len(value.ThirdParty.Services) > 50 {
		return fmt.Errorf("server.privacy.third_party.services accepts at most 50 entries")
	}
	for index, service := range value.ThirdParty.Services {
		for field, text := range map[string]string{"name": service.Name, "purpose": service.Purpose, "data_sent": service.DataSent} {
			if err := check(fmt.Sprintf("server.privacy.third_party.services[%d].%s", index, field), text, 200); err != nil {
				return err
			}
		}
		parsed, err := url.Parse(service.PolicyURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			return fmt.Errorf("server.privacy.third_party.services[%d].policy_url must be HTTPS", index)
		}
	}
	return nil
}

func UpdatePrivacySettings(value PrivacySettings) error {
	if err := ValidatePrivacySettings(value); err != nil {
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
		return fmt.Errorf("create privacy configuration directory: %w", err)
	}
	if info, err := os.Lstat(directory); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("privacy configuration directory must be a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure privacy configuration directory: %w", err)
	}
	path := filepath.Join(directory, "privacy.yml")
	document, _, _, err := readConfigDocument(path)
	if err != nil {
		return fmt.Errorf("read privacy configuration: %w", err)
	}
	root := document.Content[0]
	if node := mappingValue(root, "server"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("server configuration must be a YAML mapping")
	}
	serverNode := ensureMapping(root, "server")
	if node := mappingValue(serverNode, "privacy"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("privacy configuration must be a YAML mapping")
	}
	valueNode, err := yamlValueNode(value)
	if err != nil {
		return fmt.Errorf("encode privacy configuration: %w", err)
	}
	setMappingNode(serverNode, "privacy", valueNode)
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode privacy configuration: %w", err)
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return fmt.Errorf("save privacy configuration: %w", err)
	}
	return nil
}

func UpdatePrivacyPageContent(content string) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	directory := configAreaDirectory(filepath.Dir(configPath))
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create branding configuration directory: %w", err)
	}
	if info, err := os.Lstat(directory); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("branding configuration directory must be a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure branding configuration directory: %w", err)
	}
	path := filepath.Join(directory, "branding.yml")
	document, _, _, err := readConfigDocument(path)
	if err != nil {
		return fmt.Errorf("read branding configuration: %w", err)
	}
	root := document.Content[0]
	if node := mappingValue(root, "server"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("server configuration must be a YAML mapping")
	}
	serverNode := ensureMapping(root, "server")
	if node := mappingValue(serverNode, "branding"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("branding configuration must be a YAML mapping")
	}
	brandingNode := ensureMapping(serverNode, "branding")
	contentNode := ensureMapping(brandingNode, "content")
	setMappingScalar(contentNode, "privacy", content, "!!str")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode branding configuration: %w", err)
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return fmt.Errorf("save branding configuration: %w", err)
	}
	return nil
}
