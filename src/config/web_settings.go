package config

import (
	"fmt"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

type WebSettings struct {
	AdminPath            string            `json:"admin_path"`
	CORS                 string            `json:"cors"`
	CSPEnabled           bool              `json:"csp_enabled"`
	HSTSEnabled          bool              `json:"hsts_enabled"`
	HSTSMaxAgeSeconds    int               `json:"hsts_max_age_seconds"`
	Robots               RobotsConfig      `json:"robots"`
	Security             WebSecurityConfig `json:"security"`
	SecurityContactEmail string            `json:"security_contact_email"`
	RootHealthz          bool              `json:"root_healthz_enabled"`
}

func ValidateCORS(value string) error {
	value = strings.TrimSpace(value)
	if value == "" || value == "*" {
		return nil
	}
	for _, raw := range strings.Split(value, ",") {
		origin := strings.TrimSpace(raw)
		parsed, err := url.Parse(origin)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
			return fmt.Errorf("web.cors contains an invalid origin")
		}
	}
	return nil
}

func ValidateRobots(settings RobotsConfig) error {
	if len(settings.Allow) > 100 || len(settings.Deny) > 100 {
		return fmt.Errorf("web.robots accepts at most 100 allow and deny paths")
	}
	for _, path := range append(append([]string{}, settings.Allow...), settings.Deny...) {
		if path == "" || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\r\n\x00") || strings.Contains(path, "..") || len(path) > 512 {
			return fmt.Errorf("web.robots paths must be safe absolute paths")
		}
	}
	return nil
}

func UpdateWebSettings(settings WebSettings) error {
	settings.AdminPath = strings.Trim(strings.TrimSpace(settings.AdminPath), "/")
	if err := ValidateAdminPath(settings.AdminPath); err != nil {
		return err
	}
	if settings.HSTSMaxAgeSeconds < 0 {
		return fmt.Errorf("web.hsts.max_age_seconds must not be negative")
	}
	if err := ValidateCORS(settings.CORS); err != nil {
		return err
	}
	if err := ValidateRobots(settings.Robots); err != nil {
		return err
	}
	if settings.Security.Expires != "" && settings.Security.Expires != "{1year}" {
		if _, err := time.Parse(time.RFC3339, settings.Security.Expires); err != nil {
			if _, dateErr := time.Parse("2006-01-02", settings.Security.Expires); dateErr != nil {
				return fmt.Errorf("web.security.expires must be a date or RFC3339 timestamp")
			}
		}
	}
	if settings.Security.ReportURL != "" {
		parsed, err := url.Parse(settings.Security.ReportURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			return fmt.Errorf("web.security.report_url must be an HTTPS URL")
		}
	}
	if settings.SecurityContactEmail != "" {
		address, err := mail.ParseAddress(settings.SecurityContactEmail)
		if err != nil || address.Address != settings.SecurityContactEmail {
			return fmt.Errorf("server.contact.security.email must be a valid email address")
		}
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	return updateWebDocument(func(root *yaml.Node) error {
		for key, node := range map[string]*yaml.Node{"web": mappingValue(root, "web"), "server": mappingValue(root, "server")} {
			if node != nil && node.Kind != yaml.MappingNode {
				return fmt.Errorf("%s configuration must be a YAML mapping", key)
			}
		}
		web := ensureMapping(root, "web")
		cors, _ := yamlValueNode(settings.CORS)
		robots, err := yamlValueNode(settings.Robots)
		if err != nil {
			return err
		}
		security, err := yamlValueNode(settings.Security)
		if err != nil {
			return err
		}
		setMappingNode(web, "cors", cors)
		csp := ensureMapping(web, "csp")
		setMappingScalar(csp, "enabled", fmt.Sprint(settings.CSPEnabled), "!!bool")
		hsts := ensureMapping(web, "hsts")
		setMappingScalar(hsts, "enabled", fmt.Sprint(settings.HSTSEnabled), "!!bool")
		setMappingScalar(hsts, "max_age_seconds", fmt.Sprint(settings.HSTSMaxAgeSeconds), "!!int")
		setMappingNode(web, "robots", robots)
		setMappingNode(web, "security", security)
		server := ensureMapping(root, "server")
		setMappingScalar(server, "admin_path", settings.AdminPath, "!!str")
		for key, node := range map[string]*yaml.Node{"contact": mappingValue(server, "contact"), "healthz": mappingValue(server, "healthz")} {
			if node != nil && node.Kind != yaml.MappingNode {
				return fmt.Errorf("server.%s configuration must be a YAML mapping", key)
			}
		}
		contact := ensureMapping(server, "contact")
		if node := mappingValue(contact, "security"); node != nil && node.Kind != yaml.MappingNode {
			return fmt.Errorf("server.contact.security configuration must be a YAML mapping")
		}
		securityContact := ensureMapping(contact, "security")
		setMappingScalar(securityContact, "email", settings.SecurityContactEmail, "!!str")
		healthz := ensureMapping(server, "healthz")
		if node := mappingValue(healthz, "root"); node != nil && node.Kind != yaml.MappingNode {
			return fmt.Errorf("server.healthz.root configuration must be a YAML mapping")
		}
		rootAlias := ensureMapping(healthz, "root")
		setMappingScalar(rootAlias, "enabled", fmt.Sprint(settings.RootHealthz), "!!bool")
		return nil
	})
}

// UpdateDisclosurePolicy atomically stores the operator's disclosure policy in server.yml.
func UpdateDisclosurePolicy(policy string) error {
	if len([]byte(policy)) > 65536 || !utf8.ValidString(policy) {
		return fmt.Errorf("web.security.policy must be valid UTF-8 and no larger than 65536 bytes")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := GetConfigPath()
	if path == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	document, _, _, err := readConfigDocument(path)
	if err != nil {
		return fmt.Errorf("read server configuration: %w", err)
	}
	root := document.Content[0]
	if existing := mappingValue(root, "web"); existing != nil && existing.Kind != yaml.MappingNode {
		return fmt.Errorf("web configuration must be a YAML mapping")
	}
	web := ensureMapping(root, "web")
	if existing := mappingValue(web, "security"); existing != nil && existing.Kind != yaml.MappingNode {
		return fmt.Errorf("web.security configuration must be a YAML mapping")
	}
	security := ensureMapping(web, "security")
	if strings.TrimSpace(policy) == "" {
		removeMappingKey(security, "policy")
	} else {
		setMappingScalar(security, "policy", policy, "!!str")
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode server configuration: %w", err)
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return fmt.Errorf("save server configuration: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Web.Security.Policy = policy
	}
	configStateMu.Unlock()
	return nil
}

func updateWebDocument(change func(*yaml.Node) error) error {
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	directory := configAreaDirectory(filepath.Dir(configPath))
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create web configuration directory: %w", err)
	}
	if info, err := os.Lstat(directory); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("web configuration directory must be a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure web configuration directory: %w", err)
	}
	path := filepath.Join(directory, "web.yml")
	document, _, _, err := readConfigDocument(path)
	if err != nil {
		return fmt.Errorf("read web configuration: %w", err)
	}
	if err := change(document.Content[0]); err != nil {
		return err
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode web configuration: %w", err)
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return fmt.Errorf("save web configuration: %w", err)
	}
	return nil
}
