package server

import (
	"context"
	"errors"
	"strings"

	"github.com/webappsgo/postelyra/src/config"
)

func loadMetricsSettings(ctx context.Context) (metricsAdminPageSettings, error) {
	if err := ctx.Err(); err != nil {
		return metricsAdminPageSettings{}, err
	}
	cfg := config.Get()
	if cfg == nil {
		return metricsAdminPageSettings{}, errors.New("configuration is unavailable")
	}
	settings := cfg.Server.Metrics
	return metricsAdminPageSettings{
		Enabled:                settings.Enabled,
		RootAliasesEnabled:     settings.Root.Enabled,
		IncludeSystem:          settings.IncludeSystem,
		IncludeRuntime:         settings.IncludeRuntime,
		AllowUnauthenticated:   settings.Auth.AllowUnauthenticated,
		PrometheusTokenPresent: strings.TrimSpace(settings.Auth.Tokens["prometheus"]) != "",
		GrafanaTokenPresent:    strings.TrimSpace(settings.Auth.Tokens["grafana"]) != "",
	}, nil
}

func saveMetricsSettings(ctx context.Context, update metricsAdminPageUpdate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg := config.Get()
	if cfg == nil {
		return errors.New("configuration is unavailable")
	}
	settings := cfg.Server.Metrics
	settings.Enabled = update.Enabled
	settings.Root.Enabled = update.RootAliasesEnabled
	settings.IncludeSystem = update.IncludeSystem
	settings.IncludeRuntime = update.IncludeRuntime
	settings.Auth.AllowUnauthenticated = update.AllowUnauthenticated
	if settings.Auth.Tokens == nil {
		settings.Auth.Tokens = make(map[string]string)
	}
	if update.RotatePrometheus {
		settings.Auth.Tokens["prometheus"] = ""
	} else if token := strings.TrimSpace(update.PrometheusToken); token != "" {
		settings.Auth.Tokens["prometheus"] = token
	}
	if update.RotateGrafana {
		settings.Auth.Tokens["grafana"] = ""
	} else if token := strings.TrimSpace(update.GrafanaToken); token != "" {
		settings.Auth.Tokens["grafana"] = token
	}
	return config.UpdateMetricsConfig(settings)
}
