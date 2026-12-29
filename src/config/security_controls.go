package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"
)

type SecurityControls struct {
	IPBlockEnabled        bool   `json:"ip_block_enabled"`
	IPEscalation          bool   `json:"ip_block_escalation"`
	IPBlockFirstDuration  string `json:"ip_block_first_duration"`
	IPBlockMaxDuration    string `json:"ip_block_max_duration"`
	SoftLockAttempts      int    `json:"soft_lock_attempts"`
	SoftLockWindow        string `json:"soft_lock_window"`
	SoftLockDuration      string `json:"soft_lock_duration"`
	HardLockAttempts      int    `json:"hard_lock_attempts"`
	HardLockWindow        string `json:"hard_lock_window"`
	HardLockDuration      string `json:"hard_lock_duration"`
	PermanentLockAttempts int    `json:"permanent_lock_attempts"`
	PermanentLockWindow   string `json:"permanent_lock_window"`
	ReportsRetentionDays  int    `json:"reports_retention_days"`
}

func SecurityControlsFromConfig(cfg *Config) SecurityControls {
	if cfg == nil {
		return SecurityControls{}
	}
	enabled, escalation := true, true
	if cfg.Server.Security.IPBlock.Enabled != nil {
		enabled = bool(*cfg.Server.Security.IPBlock.Enabled)
	}
	if cfg.Server.Security.IPBlock.Escalation != nil {
		escalation = bool(*cfg.Server.Security.IPBlock.Escalation)
	}
	lockout := cfg.Server.Security.AccountLockout
	settings := SecurityControls{
		IPBlockEnabled: enabled, IPEscalation: escalation,
		IPBlockFirstDuration: cfg.Server.Security.IPBlock.FirstDuration, IPBlockMaxDuration: cfg.Server.Security.IPBlock.MaxDuration,
		SoftLockAttempts: lockout.SoftLockAttempts, SoftLockWindow: lockout.SoftLockWindow, SoftLockDuration: lockout.SoftLockDuration,
		HardLockAttempts: lockout.HardLockAttempts, HardLockWindow: lockout.HardLockWindow, HardLockDuration: lockout.HardLockDuration,
		PermanentLockAttempts: lockout.PermanentLockAttempts, PermanentLockWindow: lockout.PermanentLockWindow,
		ReportsRetentionDays: cfg.Server.Security.Reports.RetentionDays,
	}
	if settings.IPBlockFirstDuration == "" {
		settings.IPBlockFirstDuration = "1h"
	}
	if settings.IPBlockMaxDuration == "" {
		settings.IPBlockMaxDuration = "168h"
	}
	if settings.SoftLockAttempts < 1 {
		settings.SoftLockAttempts = 5
	}
	if settings.SoftLockWindow == "" {
		settings.SoftLockWindow = "15m"
	}
	if settings.SoftLockDuration == "" {
		settings.SoftLockDuration = "15m"
	}
	if settings.HardLockAttempts < 1 {
		settings.HardLockAttempts = 10
	}
	if settings.HardLockWindow == "" {
		settings.HardLockWindow = "1h"
	}
	if settings.HardLockDuration == "" {
		settings.HardLockDuration = "1h"
	}
	if settings.PermanentLockAttempts < 1 {
		settings.PermanentLockAttempts = 15
	}
	if settings.PermanentLockWindow == "" {
		settings.PermanentLockWindow = "24h"
	}
	if settings.ReportsRetentionDays < 1 {
		settings.ReportsRetentionDays = 365
	}
	return settings
}

func (settings SecurityControls) Validate() error {
	if settings.SoftLockAttempts < 1 || settings.HardLockAttempts <= settings.SoftLockAttempts || settings.PermanentLockAttempts <= settings.HardLockAttempts {
		return fmt.Errorf("account lockout thresholds must increase from soft to hard to permanent")
	}
	for _, value := range []string{settings.IPBlockFirstDuration, settings.IPBlockMaxDuration, settings.SoftLockWindow, settings.SoftLockDuration, settings.HardLockWindow, settings.HardLockDuration, settings.PermanentLockWindow} {
		duration, err := time.ParseDuration(value)
		if err != nil || duration <= 0 || duration > 365*24*time.Hour {
			return fmt.Errorf("security durations must be positive and at most 365 days")
		}
	}
	if settings.ReportsRetentionDays < 1 || settings.ReportsRetentionDays > 3650 {
		return fmt.Errorf("security report retention must be between 1 and 3650 days")
	}
	return nil
}

func UpdateSecurityControls(settings SecurityControls) (SecurityControls, error) {
	if err := settings.Validate(); err != nil {
		return SecurityControls{}, err
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := GetConfigPath()
	if configPath == "" {
		return SecurityControls{}, fmt.Errorf("configuration path is not initialized")
	}
	directory := configAreaDirectory(filepath.Dir(configPath))
	if err := os.MkdirAll(directory, 0700); err != nil {
		return SecurityControls{}, fmt.Errorf("create security configuration directory: %w", err)
	}
	if info, err := os.Lstat(directory); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return SecurityControls{}, fmt.Errorf("security configuration directory must be a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return SecurityControls{}, fmt.Errorf("secure security configuration directory: %w", err)
	}
	path := filepath.Join(directory, "security.yml")
	document := yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
			return SecurityControls{}, fmt.Errorf("security configuration file is not a supported regular file")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return SecurityControls{}, fmt.Errorf("read security configuration: %w", err)
		}
		if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
			return SecurityControls{}, fmt.Errorf("security configuration must be a YAML mapping")
		}
	} else if !os.IsNotExist(err) {
		return SecurityControls{}, fmt.Errorf("inspect security configuration: %w", err)
	}
	root := document.Content[0]
	if node := mappingValue(root, "security"); node != nil && node.Kind != yaml.MappingNode {
		return SecurityControls{}, fmt.Errorf("security configuration must be a YAML mapping")
	}
	security := ensureMapping(root, "security")
	for _, key := range []string{"account_lockout", "ip_block", "reports"} {
		if node := mappingValue(security, key); node != nil && node.Kind != yaml.MappingNode {
			return SecurityControls{}, fmt.Errorf("security %s configuration must be a YAML mapping", key)
		}
	}
	lockout := ensureMapping(security, "account_lockout")
	setInt := func(node *yaml.Node, key string, value int) {
		setMappingScalar(node, key, strconv.Itoa(value), "!!int")
	}
	setString := func(node *yaml.Node, key, value string) { setMappingScalar(node, key, value, "!!str") }
	setBool := func(node *yaml.Node, key string, value bool) {
		setMappingScalar(node, key, strconv.FormatBool(value), "!!bool")
	}
	for key, value := range map[string]int{"soft_lock_attempts": settings.SoftLockAttempts, "hard_lock_attempts": settings.HardLockAttempts, "permanent_lock_attempts": settings.PermanentLockAttempts} {
		setInt(lockout, key, value)
	}
	for key, value := range map[string]string{"soft_lock_window": settings.SoftLockWindow, "soft_lock_duration": settings.SoftLockDuration, "hard_lock_window": settings.HardLockWindow, "hard_lock_duration": settings.HardLockDuration, "permanent_lock_window": settings.PermanentLockWindow} {
		setString(lockout, key, value)
	}
	ipBlock := ensureMapping(security, "ip_block")
	setBool(ipBlock, "enabled", settings.IPBlockEnabled)
	setBool(ipBlock, "escalation", settings.IPEscalation)
	setString(ipBlock, "first_duration", settings.IPBlockFirstDuration)
	setString(ipBlock, "max_duration", settings.IPBlockMaxDuration)
	reports := ensureMapping(security, "reports")
	setInt(reports, "retention_days", settings.ReportsRetentionDays)
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return SecurityControls{}, fmt.Errorf("encode security configuration: %w", err)
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return SecurityControls{}, fmt.Errorf("save security configuration: %w", err)
	}
	configStateMu.Lock()
	if globalConfig != nil {
		securityConfig := &globalConfig.Server.Security
		ipBlockEnabled, escalation := Boolean(settings.IPBlockEnabled), Boolean(settings.IPEscalation)
		securityConfig.IPBlock.Enabled, securityConfig.IPBlock.Escalation = &ipBlockEnabled, &escalation
		securityConfig.IPBlock.FirstDuration, securityConfig.IPBlock.MaxDuration = settings.IPBlockFirstDuration, settings.IPBlockMaxDuration
		securityConfig.AccountLockout.SoftLockAttempts, securityConfig.AccountLockout.SoftLockWindow, securityConfig.AccountLockout.SoftLockDuration = settings.SoftLockAttempts, settings.SoftLockWindow, settings.SoftLockDuration
		securityConfig.AccountLockout.HardLockAttempts, securityConfig.AccountLockout.HardLockWindow, securityConfig.AccountLockout.HardLockDuration = settings.HardLockAttempts, settings.HardLockWindow, settings.HardLockDuration
		securityConfig.AccountLockout.PermanentLockAttempts, securityConfig.AccountLockout.PermanentLockWindow = settings.PermanentLockAttempts, settings.PermanentLockWindow
		securityConfig.Reports.RetentionDays = settings.ReportsRetentionDays
		globalConfig.Security = *securityConfig
	}
	configStateMu.Unlock()
	return settings, nil
}
