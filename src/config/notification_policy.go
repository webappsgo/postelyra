package config

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

func UpdateNotificationEmailEvents(events map[string]Boolean) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	areaDirectory := configAreaDirectory(filepath.Dir(configPath))
	if err := os.MkdirAll(areaDirectory, 0700); err != nil {
		return fmt.Errorf("create notifications configuration directory: %w", err)
	}
	if info, err := os.Lstat(areaDirectory); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("notifications configuration directory must be a real directory")
	}
	if err := os.Chmod(areaDirectory, 0700); err != nil {
		return fmt.Errorf("secure notifications configuration directory: %w", err)
	}
	areaPath := filepath.Join(areaDirectory, "notifications.yml")
	document, _, _, err := readConfigDocument(areaPath)
	if err != nil {
		return fmt.Errorf("read notifications.yml: %w", err)
	}
	root := document.Content[0]
	if node := mappingValue(root, "server"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("server notification configuration must be a mapping")
	}
	server := ensureMapping(root, "server")
	if node := mappingValue(server, "notify"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("notification configuration must be a mapping")
	}
	notify := ensureMapping(server, "notify")
	if node := mappingValue(notify, "email"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("email notification configuration must be a mapping")
	}
	email := ensureMapping(notify, "email")
	for name, enabled := range events {
		setMappingScalar(email, "events_"+name, fmt.Sprint(bool(enabled)), "!!bool")
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode notification configuration: %w", err)
	}
	if err := writePrivateConfig(areaPath, encoded); err != nil {
		return fmt.Errorf("save notification configuration: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		if globalConfig.Server.Notify.Email.Events == nil {
			globalConfig.Server.Notify.Email.Events = make(map[string]Boolean)
		}
		if globalConfig.Server.Notifications.Email.Events == nil {
			globalConfig.Server.Notifications.Email.Events = make(map[string]Boolean)
		}
		for name, enabled := range events {
			globalConfig.Server.Notify.Email.Events[name] = enabled
			globalConfig.Server.Notifications.Email.Events[name] = enabled
		}
	}
	configStateMu.Unlock()
	return nil
}

// UpdateNotificationPolicy persists server-wide notification event defaults.
func UpdateNotificationPolicy(settings NotificationPolicyConfig) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	if settings.SSLExpiringDays != 7 && settings.SSLExpiringDays != 3 && settings.SSLExpiringDays != 1 {
		return fmt.Errorf("SSL expiration notification days must be 7, 3, or 1")
	}
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	areaPath := filepath.Join(configAreaDirectory(filepath.Dir(configPath)), "notifications.yml")
	if err := os.MkdirAll(filepath.Dir(areaPath), 0700); err != nil {
		return fmt.Errorf("create notifications configuration directory: %w", err)
	}
	info, err := os.Lstat(filepath.Dir(areaPath))
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("notifications configuration directory must be a real directory")
	}
	if err := os.Chmod(filepath.Dir(areaPath), 0700); err != nil {
		return fmt.Errorf("secure notifications configuration directory: %w", err)
	}
	document, _, _, err := readConfigDocument(areaPath)
	if err != nil {
		return fmt.Errorf("read notifications.yml: %w", err)
	}
	root := document.Content[0]
	if node := mappingValue(root, "server"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("server notification configuration must be a mapping")
	}
	server := ensureMapping(root, "server")
	if node := mappingValue(server, "notifications"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("notification configuration must be a mapping")
	}
	notifications := ensureMapping(server, "notifications")
	values := []struct {
		name  string
		value bool
	}{
		{"backup_success", bool(settings.BackupSuccess)},
		{"backup_failure", bool(settings.BackupFailure)},
		{"ssl_expiring", bool(settings.SSLExpiring)},
		{"ssl_renewal_failure", bool(settings.SSLRenewalFailure)},
		{"security_alerts", bool(settings.SecurityAlerts)},
		{"update_available", bool(settings.UpdateAvailable)},
	}
	for _, item := range values {
		setMappingScalar(notifications, item.name, fmt.Sprint(item.value), "!!bool")
	}
	setMappingScalar(notifications, "ssl_expiring_days", fmt.Sprint(settings.SSLExpiringDays), "!!int")
	notify := ensureMapping(server, "notify")
	canonicalEmail := ensureMapping(notify, "email")
	setMappingScalar(canonicalEmail, "ssl_expiring_days", fmt.Sprint(settings.SSLExpiringDays), "!!int")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode notification configuration: %w", err)
	}
	if err := writePrivateConfig(areaPath, encoded); err != nil {
		return fmt.Errorf("save notification configuration: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Notifications.Policy = settings
		globalConfig.Server.Notify.Email.SSLExpiringDays = settings.SSLExpiringDays
	}
	configStateMu.Unlock()
	return nil
}

func UpdateNotificationRetention(days int) error {
	if days < 1 || days > 3650 {
		return fmt.Errorf("notification retention days must be between 1 and 3650")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	areaPath := filepath.Join(configAreaDirectory(filepath.Dir(configPath)), "notifications.yml")
	if err := os.MkdirAll(filepath.Dir(areaPath), 0700); err != nil {
		return fmt.Errorf("create notifications configuration directory: %w", err)
	}
	info, err := os.Lstat(filepath.Dir(areaPath))
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("notifications configuration directory must be a real directory")
	}
	if err := os.Chmod(filepath.Dir(areaPath), 0700); err != nil {
		return fmt.Errorf("secure notifications configuration directory: %w", err)
	}
	document, _, _, err := readConfigDocument(areaPath)
	if err != nil {
		return fmt.Errorf("read notifications.yml: %w", err)
	}
	root := document.Content[0]
	if node := mappingValue(root, "server"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("server notification configuration must be a mapping")
	}
	server := ensureMapping(root, "server")
	if node := mappingValue(server, "notify"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("notification retention configuration must be a mapping")
	}
	notify := ensureMapping(server, "notify")
	setMappingScalar(notify, "retention_days", fmt.Sprint(days), "!!int")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode notification configuration: %w", err)
	}
	if err := writePrivateConfig(areaPath, encoded); err != nil {
		return fmt.Errorf("save notification configuration: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Notify.RetentionDays = days
	}
	configStateMu.Unlock()
	return nil
}

func UpdateNotificationWebUI(settings NotificationWebUIConfig) error {
	if settings.Position != "top-right" && settings.Position != "top-left" && settings.Position != "bottom-right" && settings.Position != "bottom-left" {
		return fmt.Errorf("notification position is invalid")
	}
	if settings.Duration < 0 || settings.Duration > 3600 || settings.WarningDuration < 0 || settings.WarningDuration > 3600 {
		return fmt.Errorf("notification durations must be between 0 and 3600 seconds")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	areaPath := filepath.Join(configAreaDirectory(filepath.Dir(configPath)), "notifications.yml")
	if err := os.MkdirAll(filepath.Dir(areaPath), 0700); err != nil {
		return fmt.Errorf("create notifications configuration directory: %w", err)
	}
	info, err := os.Lstat(filepath.Dir(areaPath))
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("notifications configuration directory must be a real directory")
	}
	if err := os.Chmod(filepath.Dir(areaPath), 0700); err != nil {
		return fmt.Errorf("secure notifications configuration directory: %w", err)
	}
	document, _, _, err := readConfigDocument(areaPath)
	if err != nil {
		return fmt.Errorf("read notifications.yml: %w", err)
	}
	root := document.Content[0]
	if node := mappingValue(root, "server"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("server notification configuration must be a mapping")
	}
	server := ensureMapping(root, "server")
	if node := mappingValue(server, "notifications"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("notification configuration must be a mapping")
	}
	notifications := ensureMapping(server, "notifications")
	if node := mappingValue(notifications, "webui"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("WebUI notification configuration must be a mapping")
	}
	webui := ensureMapping(notifications, "webui")
	setMappingScalar(webui, "position", settings.Position, "!!str")
	setMappingScalar(webui, "duration", fmt.Sprint(settings.Duration), "!!int")
	setMappingScalar(webui, "warning_duration", fmt.Sprint(settings.WarningDuration), "!!int")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode notification configuration: %w", err)
	}
	if err := writePrivateConfig(areaPath, encoded); err != nil {
		return fmt.Errorf("save notification configuration: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Notifications.WebUI = settings
	}
	configStateMu.Unlock()
	return nil
}

func UpdateOperationalNotifications(settings NotifyConfig) error {
	if settings.DatabaseError.Enabled == nil || settings.DiskLow.Enabled == nil || settings.DatabaseError.Failures < 1 || settings.DatabaseError.Failures > 1000 || settings.DiskLow.ThresholdPercent < 1 || settings.DiskLow.ThresholdPercent > 100 {
		return fmt.Errorf("operational notification settings are invalid")
	}
	for _, repeat := range []string{settings.DatabaseError.Repeat, settings.DiskLow.Repeat} {
		duration, err := time.ParseDuration(repeat)
		if err != nil || duration < time.Minute || duration > 365*24*time.Hour {
			return fmt.Errorf("notification repeat intervals must be between 1 minute and 365 days")
		}
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return fmt.Errorf("configuration path is not initialized")
	}
	areaPath := filepath.Join(configAreaDirectory(filepath.Dir(configPath)), "notifications.yml")
	if err := os.MkdirAll(filepath.Dir(areaPath), 0700); err != nil {
		return fmt.Errorf("create notifications configuration directory: %w", err)
	}
	info, err := os.Lstat(filepath.Dir(areaPath))
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("notifications configuration directory must be a real directory")
	}
	if err := os.Chmod(filepath.Dir(areaPath), 0700); err != nil {
		return fmt.Errorf("secure notifications configuration directory: %w", err)
	}
	document, _, _, err := readConfigDocument(areaPath)
	if err != nil {
		return fmt.Errorf("read notifications.yml: %w", err)
	}
	root := document.Content[0]
	if node := mappingValue(root, "server"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("server notification configuration must be a mapping")
	}
	server := ensureMapping(root, "server")
	if node := mappingValue(server, "notify"); node != nil && node.Kind != yaml.MappingNode {
		return fmt.Errorf("operational notification configuration must be a mapping")
	}
	notify := ensureMapping(server, "notify")
	databaseError := ensureMapping(notify, "database_error")
	setMappingScalar(databaseError, "enabled", fmt.Sprint(bool(*settings.DatabaseError.Enabled)), "!!bool")
	setMappingScalar(databaseError, "failures", fmt.Sprint(settings.DatabaseError.Failures), "!!int")
	setMappingScalar(databaseError, "repeat", settings.DatabaseError.Repeat, "!!str")
	diskLow := ensureMapping(notify, "disk_low")
	setMappingScalar(diskLow, "enabled", fmt.Sprint(bool(*settings.DiskLow.Enabled)), "!!bool")
	setMappingScalar(diskLow, "threshold_percent", fmt.Sprint(settings.DiskLow.ThresholdPercent), "!!int")
	setMappingScalar(diskLow, "repeat", settings.DiskLow.Repeat, "!!str")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode operational notification configuration: %w", err)
	}
	if err := writePrivateConfig(areaPath, encoded); err != nil {
		return fmt.Errorf("save operational notification configuration: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		globalConfig.Server.Notify.DatabaseError = settings.DatabaseError
		globalConfig.Server.Notify.DiskLow = settings.DiskLow
	}
	configStateMu.Unlock()
	return nil
}
