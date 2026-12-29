package main

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

func cliTranslate(language, key string) string {
	return i18n.Translate(language, "cli."+key)
}

func cliTranslateFormat(language, key string, values map[string]string) string {
	return i18n.TranslateFormat(language, "cli."+key, values)
}

func testWizardConnection(server, token string, current *cliConfig, language string) error {
	effective := *current
	effective.Server.Primary = strings.TrimRight(strings.TrimSpace(server), "/")
	client := apiClient{cfg: &effective, token: token, timeout: configuredTimeout(&effective), language: language}
	path := "server/healthz"
	if token != "" {
		path = "server/auth/check"
	}
	_, _, err := client.request(context.Background(), http.MethodGet, apiPath(&effective, path), nil)
	return err
}

func applyWizardSettings(configPath string, cfg *cliConfig, server, token string, save, setDefault, namedProfile bool) error {
	cfg.Server.Primary = strings.TrimRight(strings.TrimSpace(server), "/")
	cfg.Auth.Token = token
	if !save {
		return nil
	}
	if err := saveConfig(configPath, cfg); err != nil {
		return err
	}
	if !setDefault || !namedProfile {
		return nil
	}
	defaultPath, err := defaultConfigPath()
	if err != nil {
		return fmt.Errorf("resolve default CLI config path: %w", err)
	}
	profilePath, err := filepath.Abs(configPath)
	if err != nil {
		return fmt.Errorf("resolve selected CLI config path: %w", err)
	}
	defaultPath, err = filepath.Abs(defaultPath)
	if err != nil {
		return fmt.Errorf("resolve default CLI config path: %w", err)
	}
	if profilePath == defaultPath {
		return nil
	}
	defaultConfig, err := loadConfig(defaultPath)
	if err != nil {
		return fmt.Errorf("load default CLI config: %w", err)
	}
	defaultConfig.Server.Primary = cfg.Server.Primary
	defaultConfig.Auth.Token = cfg.Auth.Token
	if err := saveConfig(defaultPath, defaultConfig); err != nil {
		return fmt.Errorf("save default CLI config: %w", err)
	}
	return nil
}
