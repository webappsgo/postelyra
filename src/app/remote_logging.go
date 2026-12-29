package app

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

func configureRemoteLogging(settings config.LogsConfig) error {
	interval, err := time.ParseDuration(settings.Remote.Loki.FlushInterval)
	if err != nil && bool(settings.Remote.Loki.Enabled) {
		return fmt.Errorf("parse Loki flush interval: %w", err)
	}
	verifyPeer := true
	if settings.Remote.Syslog.TLS.VerifyPeer != nil {
		verifyPeer = bool(*settings.Remote.Syslog.TLS.VerifyPeer)
	}
	if err := logger.ConfigureSyslog(logger.SyslogConfig{
		Enabled:        bool(settings.Remote.Syslog.Enabled),
		Address:        settings.Remote.Syslog.Address,
		Transport:      settings.Remote.Syslog.Transport,
		AppName:        settings.Remote.Syslog.AppName,
		Facility:       settings.Remote.Syslog.Facility,
		VerifyPeer:     verifyPeer,
		CAFile:         settings.Remote.Syslog.TLS.CAFile,
		ClientCertFile: settings.Remote.Syslog.TLS.ClientCertFile,
		ClientKeyFile:  settings.Remote.Syslog.TLS.ClientKeyFile,
		SSLDirectory:   filepath.Join(filepath.Dir(config.GetConfigPath()), "ssl"),
		QueueCapacity:  10000,
		IncludeDebug:   bool(settings.Debug.Enabled),
	}); err != nil {
		return err
	}
	return logger.ConfigureLoki(logger.LokiConfig{
		Enabled:       bool(settings.Remote.Loki.Enabled),
		PushURL:       settings.Remote.Loki.PushURL,
		TenantID:      settings.Remote.Loki.TenantID,
		AuthType:      settings.Remote.Loki.Auth.Type,
		BearerToken:   settings.Remote.Loki.Auth.BearerToken,
		Username:      settings.Remote.Loki.Auth.Username,
		Password:      settings.Remote.Loki.Auth.Password,
		Labels:        settings.Remote.Loki.Labels,
		BatchSize:     settings.Remote.Loki.BatchSize,
		FlushInterval: interval,
		QueueCapacity: settings.Remote.Loki.QueueCapacity,
		IncludeDebug:  bool(settings.Debug.Enabled),
	})
}

func configureRemoteLogRedaction(cfg *config.Config) {
	logger.SetRemoteLogSecrets(cfg.SensitiveValues())
}
