package server

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/postelyra/src/config"
)

type emailTemplate struct {
	Name    string `yaml:"name" json:"name"`
	Subject string `yaml:"subject" json:"subject"`
	Body    string `yaml:"body" json:"body"`
	Custom  bool   `yaml:"-" json:"custom"`
}

var emailTemplateMu sync.Mutex

//go:embed template/email/*.yml
var embeddedEmailTemplates embed.FS

var defaultEmailTemplates map[string]emailTemplate

func init() {
	entries, err := embeddedEmailTemplates.ReadDir("template/email")
	if err != nil {
		panic(fmt.Errorf("read embedded email templates: %w", err))
	}
	defaultEmailTemplates = make(map[string]emailTemplate, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yml" {
			continue
		}
		data, err := embeddedEmailTemplates.ReadFile("template/email/" + entry.Name())
		if err != nil {
			panic(fmt.Errorf("read embedded email template %s: %w", entry.Name(), err))
		}
		var item emailTemplate
		if err := yaml.Unmarshal(data, &item); err != nil {
			panic(fmt.Errorf("decode embedded email template %s: %w", entry.Name(), err))
		}
		name := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		if item.Name != name {
			panic(fmt.Errorf("embedded email template %s declares mismatched name %q", entry.Name(), item.Name))
		}
		if err := validateEmailTemplate(item); err != nil {
			panic(fmt.Errorf("validate embedded email template %s: %w", entry.Name(), err))
		}
		defaultEmailTemplates[name] = item
	}
	if len(defaultEmailTemplates) == 0 {
		panic("no embedded email templates are available")
	}
}

var emailTemplateNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,63}$`)
var emailTemplateVariablePattern = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)

var emailTemplateVariables = map[string]string{
	"app_name": "postelyra", "app_url": "https://mail.example.net", "fqdn": "mail.example.net",
	"onion_url": "", "onion_address": "", "i2p_url": "", "i2p_address": "", "admin_email": "admin@example.net",
	"recipient_email": "user@example.net", "recipient_username": "sampleuser", "timestamp": "2026-11-27 12:00 UTC", "time": "2026-11-27 12:00 UTC", "year": "2026",
	"login_url": "https://mail.example.net/server/auth/login", "profile_url": "https://mail.example.net/server/administration/profile", "admin_url": "https://mail.example.net/server/administration", "mfa_setup_url": "https://mail.example.net/server/administration/security/auth",
	"invite_link": "https://mail.example.net/orgs/invite/accept/sampletoken", "organization_name": "Example Organization",
	"event_title": "Organization activity", "audit_url": "https://mail.example.net/orgs/example/security/audit",
	"reset_link": "https://mail.example.net/server/auth/reset/sample123", "verify_link": "https://mail.example.net/server/auth/verify/sample123", "activation_url": "https://mail.example.net/server/auth/activate/sample123", "expires": "24 hours", "ip": "192.0.2.1",
	"location": "Unknown", "device": "Unknown", "event": "account security event", "method": "direct", "days_until_expiry": "7", "error": "review the server log", "keys_remaining": "3",
	"regeneration_link": "https://mail.example.net/users/security/2fa",
	"domain":            "mail.example.net", "next_retry": "in one hour", "task_name": "scheduled task", "path": "/var", "used_percent": "90", "free": "1 GiB", "threshold_percent": "85",
	"current_version": "1.0.0", "new_version": "1.1.0", "previous_version": "0.9.0", "channel": "stable", "incident_details": "security event details", "recommended_actions": "Review account security settings", "severity": "high",
	"manual_command": "postelyra update --channel stable",
	"report_date":    "2026-11-26", "mail_sent": "0", "mail_received": "0", "mail_delivered": "0", "mail_rejected": "0", "mail_bounced": "0", "mail_deferred": "0", "mail_spam": "0", "mail_malware": "0", "mail_bytes": "0",
	"mail_queue_samples": "0", "mail_queue_depth_average": "0", "mail_queue_depth_peak": "0", "mail_queued_bytes_average": "0", "mail_queued_bytes_peak": "0", "mail_oldest_queue_age_peak_seconds": "0",
	"mail_health_samples": "0", "mail_database_error_samples": "0", "mail_cache_error_samples": "0", "mail_disk_error_samples": "0", "mail_scheduler_error_samples": "0",
	"failure_stage": "verification", "cause": "database connection failure", "duration": "5 minutes", "since": "2026-11-27 11:55 UTC", "replayed": "0", "conflicts": "0",
	"version": "1.0.0", "mode": "production", "shutdown_reason": "graceful shutdown requested", "uptime": "1 hour",
}

var accountEmailTemplates = map[string]struct{}{
	"welcome": {}, "user_welcome": {}, "user_activation": {}, "password_reset": {}, "password_reset_admin": {}, "username_reminder": {}, "email_verify": {}, "org_invite": {}, "login_alert": {}, "security_alert": {}, "mfa_reminder": {},
	"2fa_enabled": {}, "2fa_disabled": {}, "password_changed": {}, "token_regenerated": {}, "breach_notification": {},
}

var accountEmailVisibleLinks = map[string][]string{
	"welcome": {"login_url"}, "user_welcome": {"login_url"}, "user_activation": {"activation_url"}, "password_reset": {"reset_link"}, "password_reset_admin": {"reset_link"}, "username_reminder": {"login_url"}, "email_verify": {"verify_link"}, "org_invite": {"invite_link"},
	"login_alert": {"profile_url"}, "security_alert": {"profile_url"}, "mfa_reminder": {"mfa_setup_url"},
	"2fa_enabled": {"profile_url"}, "2fa_disabled": {"profile_url"}, "password_changed": {"profile_url"},
	"token_regenerated": {"profile_url"}, "breach_notification": {"app_url"},
}

func listEmailTemplates() ([]emailTemplate, error) {
	names := make([]string, 0, len(defaultEmailTemplates))
	for name := range defaultEmailTemplates {
		names = append(names, name)
	}
	sort.Strings(names)
	result := make([]emailTemplate, 0, len(names))
	for _, name := range names {
		item, err := loadEmailTemplate(name)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, nil
}

func loadEmailTemplate(name string) (emailTemplate, error) {
	defaultTemplate, ok := defaultEmailTemplates[name]
	if !ok {
		return emailTemplate{}, fmt.Errorf("email template not found")
	}
	path, err := emailTemplatePath(name)
	if err != nil {
		return emailTemplate{}, err
	}
	emailTemplateMu.Lock()
	defer emailTemplateMu.Unlock()
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return defaultTemplate, nil
	}
	if err != nil {
		return emailTemplate{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return emailTemplate{}, fmt.Errorf("custom email template must be a regular file")
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return defaultTemplate, nil
	}
	if err != nil {
		return emailTemplate{}, err
	}
	if len(data) > 64<<10 {
		return emailTemplate{}, fmt.Errorf("custom email template exceeds 64 KiB")
	}
	var custom emailTemplate
	if err := yaml.Unmarshal(data, &custom); err != nil {
		return emailTemplate{}, err
	}
	custom.Name = name
	custom.Custom = true
	if err := validateEmailTemplate(custom); err != nil {
		return defaultTemplate, fmt.Errorf("custom email template is invalid: %w", err)
	}
	return custom, nil
}

func saveEmailTemplate(item emailTemplate) error {
	if _, ok := defaultEmailTemplates[item.Name]; !ok {
		return fmt.Errorf("email template not found")
	}
	if err := validateEmailTemplate(item); err != nil {
		return err
	}
	path, err := emailTemplatePath(item.Name)
	if err != nil {
		return err
	}
	emailTemplateMu.Lock()
	defer emailTemplateMu.Unlock()
	data, err := yaml.Marshal(item)
	if err != nil {
		return err
	}
	return writeEmailTemplateFile(path, data)
}

func resetEmailTemplate(name string) error {
	if _, ok := defaultEmailTemplates[name]; !ok {
		return fmt.Errorf("email template not found")
	}
	path, err := emailTemplatePath(name)
	if err != nil {
		return err
	}
	emailTemplateMu.Lock()
	defer emailTemplateMu.Unlock()
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func validateEmailTemplate(item emailTemplate) error {
	if !emailTemplateNamePattern.MatchString(item.Name) {
		return fmt.Errorf("template name is invalid")
	}
	item.Subject = strings.TrimSpace(item.Subject)
	if item.Subject == "" {
		return fmt.Errorf("subject cannot be empty")
	}
	if len(item.Subject) > 256 {
		return fmt.Errorf("subject exceeds 256 characters")
	}
	if strings.TrimSpace(item.Body) == "" {
		return fmt.Errorf("body cannot be empty")
	}
	if len(item.Body) > 48<<10 {
		return fmt.Errorf("body exceeds 48 KiB")
	}
	content := item.Subject + "\n" + item.Body
	for _, match := range emailTemplateVariablePattern.FindAllStringSubmatch(content, -1) {
		if _, ok := emailTemplateVariables[match[1]]; !ok {
			return fmt.Errorf("unknown variable: {%s}", match[1])
		}
	}
	for _, match := range regexp.MustCompile(`\{[^{}]*\}`).FindAllString(content, -1) {
		if !emailTemplateVariablePattern.MatchString(match) {
			return fmt.Errorf("invalid template variable syntax")
		}
	}
	if _, isAccountEmail := accountEmailTemplates[item.Name]; isAccountEmail {
		for _, required := range []string{"recipient_email", "app_name", "fqdn"} {
			if !strings.Contains(item.Body, "{"+required+"}") {
				return fmt.Errorf("account emails must include {%s}", required)
			}
		}
		hasVisibleLink := false
		for _, variable := range accountEmailVisibleLinks[item.Name] {
			if strings.Contains(item.Body, "{"+variable+"}") {
				hasVisibleLink = true
				break
			}
		}
		if !hasVisibleLink {
			return fmt.Errorf("account emails must include a visible plaintext link")
		}
		if item.Name != "welcome" && item.Name != "user_welcome" && item.Name != "user_activation" && item.Name != "mfa_reminder" && !strings.Contains(strings.ToLower(item.Body), "if you did not") {
			return fmt.Errorf("account emails must explain what to do when the message was unsolicited")
		}
	}
	return nil
}

func previewEmailTemplate(item emailTemplate, supplied map[string]string) (emailTemplate, error) {
	if err := validateEmailTemplate(item); err != nil {
		return emailTemplate{}, err
	}
	values := make(map[string]string, len(emailTemplateVariables))
	for key, value := range emailTemplateVariables {
		values[key] = value
	}
	for key, value := range supplied {
		if _, ok := values[key]; !ok {
			return emailTemplate{}, fmt.Errorf("unknown variable: {%s}", key)
		}
		if len(value) > 2048 {
			return emailTemplate{}, fmt.Errorf("preview value for {%s} is too long", key)
		}
		values[key] = value
	}
	item.Subject = renderEmailVariables(item.Subject, values)
	item.Body = renderEmailVariables(item.Body, values)
	return item, nil
}

func renderEmailVariables(source string, values map[string]string) string {
	return emailTemplateVariablePattern.ReplaceAllStringFunc(source, func(variable string) string {
		return values[strings.Trim(variable, "{}")]
	})
}

func emailTemplatePath(name string) (string, error) {
	if !emailTemplateNamePattern.MatchString(name) {
		return "", fmt.Errorf("template name is invalid")
	}
	configPath := config.GetConfigPath()
	if configPath == "" {
		return "", fmt.Errorf("configuration path is not initialized")
	}
	root := filepath.Join(filepath.Dir(configPath), "template")
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("email template root must be a real directory")
	}
	directory := filepath.Join(root, "email")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", err
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("email template directory must be a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return "", err
	}
	return filepath.Join(directory, name+".yaml"), nil
}

func writeEmailTemplateFile(path string, data []byte) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".email-template-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer func() { _ = os.Remove(name) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
