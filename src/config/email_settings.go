package config

import (
	"fmt"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// UpdateNotificationEmail validates and stores SMTP settings in their owner files.
func UpdateNotificationEmail(settings NotificationEmailConfig, password *string) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	settings.SMTP.Host = strings.TrimSpace(settings.SMTP.Host)
	settings.SMTP.Username = strings.TrimSpace(settings.SMTP.Username)
	settings.SMTP.TLS = strings.ToLower(strings.TrimSpace(settings.SMTP.TLS))
	settings.From.Name = strings.TrimSpace(settings.From.Name)
	settings.From.Email = strings.TrimSpace(settings.From.Email)
	if settings.SMTP.Port < 1 || settings.SMTP.Port > 65535 {
		return fmt.Errorf("SMTP port must be between 1 and 65535")
	}
	if settings.SMTP.TLS != "auto" && settings.SMTP.TLS != "starttls" && settings.SMTP.TLS != "tls" && settings.SMTP.TLS != "none" {
		return fmt.Errorf("SMTP TLS mode must be auto, starttls, tls, or none")
	}
	if !validSMTPHost(settings.SMTP.Host) || strings.ContainsAny(settings.SMTP.Username, "\r\n\x00") {
		return fmt.Errorf("SMTP host or username is invalid")
	}
	if len(settings.SMTP.Username) > 320 || len(settings.From.Name) > 128 || strings.ContainsAny(settings.From.Name, "\r\n\x00") {
		return fmt.Errorf("SMTP sender settings exceed their size limit")
	}
	if settings.From.Email != "" {
		address, err := mail.ParseAddress(settings.From.Email)
		if err != nil || address.Address != settings.From.Email {
			return fmt.Errorf("sender email address is invalid")
		}
	}
	if password != nil && (len(*password) > 1024 || strings.ContainsAny(*password, "\r\n\x00")) {
		return fmt.Errorf("SMTP password is invalid")
	}
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	areaDirectory := configAreaDirectory(filepath.Dir(configPath))
	if err := os.MkdirAll(areaDirectory, 0700); err != nil {
		return fmt.Errorf("create server.d: %w", err)
	}
	if info, err := os.Lstat(areaDirectory); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("server.d must be a real directory")
	}
	if err := os.Chmod(areaDirectory, 0700); err != nil {
		return fmt.Errorf("secure server.d: %w", err)
	}
	areaPath := filepath.Join(areaDirectory, "notifications.yml")
	areaDocument, areaBefore, areaExisted, err := readConfigDocument(areaPath)
	if err != nil {
		return fmt.Errorf("read notifications.yml: %w", err)
	}
	areaRoot := areaDocument.Content[0]
	legacyPassword := ""
	if passwordNode := configPathNode(areaRoot, []string{"server", "notifications", "email", "smtp", "password"}); passwordNode != nil && passwordNode.Kind == yaml.ScalarNode && passwordNode.Tag != "!!null" {
		legacyPassword = passwordNode.Value
	}
	if passwordNode := configPathNode(areaRoot, []string{"server", "notify", "email", "smtp_password"}); passwordNode != nil && passwordNode.Kind == yaml.ScalarNode && passwordNode.Tag != "!!null" {
		legacyPassword = passwordNode.Value
	}
	server := ensureMapping(areaRoot, "server")
	notify := ensureMapping(server, "notify")
	email := ensureMapping(notify, "email")
	for key, value := range map[string]string{"smtp_host": settings.SMTP.Host, "smtp_username": settings.SMTP.Username, "smtp_tls": settings.SMTP.TLS, "from_name": settings.From.Name, "from_email": settings.From.Email} {
		setMappingScalar(email, key, value, "!!str")
	}
	setMappingScalar(email, "smtp_port", fmt.Sprint(settings.SMTP.Port), "!!int")
	removeEmailMappingKey(email, "smtp_password")
	if len(settings.Events) != 0 {
		for name, enabled := range settings.Events {
			setMappingScalar(email, "events_"+name, fmt.Sprint(bool(enabled)), "!!bool")
		}
	}
	legacyNotifications := mappingValue(server, "notifications")
	if legacyEmail := mappingValue(legacyNotifications, "email"); legacyEmail != nil {
		if smtp := mappingValue(legacyEmail, "smtp"); smtp != nil {
			removeEmailMappingKey(smtp, "password")
		}
	}
	areaBytes, err := yaml.Marshal(&areaDocument)
	if err != nil {
		return fmt.Errorf("encode notifications.yml: %w", err)
	}
	if err := writePrivateConfig(areaPath, areaBytes); err != nil {
		return fmt.Errorf("save notifications.yml: %w", err)
	}
	if password != nil || legacyPassword != "" {
		secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
		secretsDocument, _, _, err := readConfigDocument(secretsPath)
		if err != nil {
			_ = restoreConfigDocument(areaPath, areaBefore, areaExisted)
			return fmt.Errorf("read secrets.yml: %w", err)
		}
		secretRoot := secretsDocument.Content[0]
		secretServer := ensureMapping(secretRoot, "server")
		secretNotify := ensureMapping(secretServer, "notify")
		secretEmail := ensureMapping(secretNotify, "email")
		writeSecrets := true
		if password != nil {
			if *password == "" {
				removeEmailMappingKey(secretEmail, "smtp_password")
			} else {
				setMappingScalar(secretEmail, "smtp_password", *password, "!!str")
			}
		} else if configPathNode(secretRoot, []string{"server", "notify", "email", "smtp_password"}) == nil {
			setMappingScalar(secretEmail, "smtp_password", legacyPassword, "!!str")
		} else {
			writeSecrets = false
		}
		if secretLegacyEmail := mappingValue(mappingValue(secretServer, "notifications"), "email"); secretLegacyEmail != nil {
			if secretLegacySMTP := mappingValue(secretLegacyEmail, "smtp"); secretLegacySMTP != nil {
				removeEmailMappingKey(secretLegacySMTP, "password")
			}
		}
		if writeSecrets {
			secretBytes, err := yaml.Marshal(&secretsDocument)
			if err == nil {
				err = writePrivateConfig(secretsPath, secretBytes)
			}
			if err != nil {
				_ = restoreConfigDocument(areaPath, areaBefore, areaExisted)
				return fmt.Errorf("save secrets.yml: %w", err)
			}
		}
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Notifications.Email = settings
		globalConfig.Server.Notify.Email.SMTPHost = settings.SMTP.Host
		globalConfig.Server.Notify.Email.SMTPPort = settings.SMTP.Port
		globalConfig.Server.Notify.Email.SMTPUsername = settings.SMTP.Username
		globalConfig.Server.Notify.Email.SMTPTLS = settings.SMTP.TLS
		globalConfig.Server.Notify.Email.FromName = settings.From.Name
		globalConfig.Server.Notify.Email.FromEmail = settings.From.Email
		globalConfig.Server.Notify.Email.Events = make(map[string]Boolean, len(settings.Events))
		for event, enabled := range settings.Events {
			globalConfig.Server.Notify.Email.Events[event] = enabled
		}
		if password != nil {
			globalConfig.Server.Notifications.Email.SMTP.Password = *password
		}
	}
	configStateMu.Unlock()
	return nil
}

func validSMTPHost(host string) bool {
	if host == "" {
		return true
	}
	if len(host) > 253 || strings.ContainsAny(host, "\r\n\x00 /\\") {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func readConfigDocument(path string) (yaml.Node, []byte, bool, error) {
	document := yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return document, nil, false, nil
	}
	if err != nil {
		return yaml.Node{}, nil, false, err
	}
	if len(data) > 1<<20 {
		return yaml.Node{}, nil, false, fmt.Errorf("configuration file exceeds the supported size")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return yaml.Node{}, nil, false, fmt.Errorf("configuration file must be a regular file")
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		return yaml.Node{}, nil, false, err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return yaml.Node{}, nil, false, fmt.Errorf("configuration root must be a mapping")
	}
	return document, data, true, nil
}

func restoreConfigDocument(path string, data []byte, existed bool) error {
	if !existed {
		return os.Remove(path)
	}
	return writePrivateConfig(path, data)
}

func removeEmailMappingKey(node *yaml.Node, key string) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	filtered := make([]*yaml.Node, 0, len(node.Content))
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value != key {
			filtered = append(filtered, node.Content[index], node.Content[index+1])
		}
	}
	node.Content = filtered
}
