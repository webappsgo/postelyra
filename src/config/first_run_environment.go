package config

import (
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// SeedFirstRunEnvironment applies initialization variables once and stores
// credential values in secrets.yml before the base configuration is written.
func SeedFirstRunEnvironment(cfg *Config, configPath string) error {
	if cfg == nil {
		return fmt.Errorf("configuration is required")
	}
	if cfg.I2P.Enabled == nil && cfg.Server.I2P.Enabled != nil {
		cfg.I2P = cfg.Server.I2P
	}

	if value := strings.TrimSpace(os.Getenv("APPLICATION_NAME")); value != "" {
		cfg.Server.Branding.Title = value
	}
	if value := strings.TrimSpace(os.Getenv("APPLICATION_TAGLINE")); value != "" {
		cfg.Server.Branding.Tagline = value
	}
	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if databaseURL == "" && strings.TrimSpace(cfg.Server.Database.URL) == "" {
		driverValue := strings.TrimSpace(os.Getenv("DB_TYPE"))
		if driverValue == "" {
			driverValue = strings.TrimSpace(os.Getenv("DATABASE_DRIVER"))
		}
		if driverValue != "" {
			driver := normalizeDriver(driverValue)
			switch driver {
			case "sqlite", "libsql", "pgx", "mysql", "mssql", "sqlserver":
				cfg.Server.Database.Driver = driver
			}
		}
		rawHost := strings.TrimSpace(os.Getenv("DB_HOST"))
		if rawHost != "" {
			host := rawHost
			isUnixSocket := strings.HasPrefix(host, "unix://")
			if isUnixSocket {
				host = strings.TrimPrefix(host, "unix://")
			}
			cfg.Server.Database.Host = host
			if driverValue == "" {
				if strings.HasPrefix(strings.ToLower(rawHost), "file:") {
					cfg.Server.Database.Driver = "sqlite"
					cfg.Server.Database.URL = rawHost
				} else if !isUnixSocket && filepath.IsAbs(host) {
					cfg.Server.Database.Driver = "sqlite"
					cfg.Server.Database.URL = (&url.URL{Scheme: "file", Path: host}).String()
				} else {
					cfg.Server.Database.URL = "invalid://DB_TYPE-required"
					cfg.Server.Database.URLInvalid = true
					slog.Error("database host requires a driver; startup will enter maintenance mode", "setting", "DB_TYPE")
				}
			} else if strings.HasPrefix(strings.ToLower(rawHost), "file:") {
				cfg.Server.Database.Driver = "sqlite"
				cfg.Server.Database.URL = rawHost
			} else if cfg.Server.Database.Driver == "sqlite" && filepath.IsAbs(host) {
				cfg.Server.Database.URL = (&url.URL{Scheme: "file", Path: host}).String()
			}
		}
		if value := strings.TrimSpace(os.Getenv("DB_PORT")); value != "" {
			if port, err := strconv.Atoi(value); err == nil && port > 0 && port <= 65535 {
				cfg.Server.Database.Port = port
			}
		}
		if value := strings.TrimSpace(os.Getenv("DB_NAME")); value != "" {
			cfg.Server.Database.Name = value
		}
		if value := strings.TrimSpace(os.Getenv("DB_USER")); value != "" {
			cfg.Server.Database.Username = value
		}
		if value := os.Getenv("DB_PASSWORD"); value != "" {
			cfg.Server.Database.Password = value
		}
		if value := os.Getenv("DB_TOKEN"); value != "" {
			cfg.Server.Database.Token = value
		}
	}
	cacheURL := strings.TrimSpace(os.Getenv("CACHE_URL"))
	if cacheURL != "" {
		cfg.Server.Cache.URL = cacheURL
	} else if strings.TrimSpace(cfg.Server.Cache.URL) == "" {
		seedCacheEnvironment(&cfg.Server.Cache)
	}
	if value, exists := os.LookupEnv("I2P_ENABLED"); exists {
		parsed, err := ParseBool(value, cfg.I2P.Enabled != nil && bool(*cfg.I2P.Enabled))
		if err != nil {
			slog.Warn("invalid initialization variable; using default", "setting", "I2P_ENABLED")
		} else {
			enabled := Boolean(parsed)
			cfg.I2P.Enabled = &enabled
			cfg.Server.I2P.Enabled = &enabled
		}
	}
	applySMTPEnvironment(cfg)

	secretsPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	secretDocument, _, _, err := readConfigDocument(secretsPath)
	if err != nil {
		return fmt.Errorf("read initialization secrets: %w", err)
	}
	secretRoot := secretDocument.Content[0]
	secretServer := ensureMapping(secretRoot, "server")
	secretDatabase := ensureMapping(secretRoot, "db")
	changed := false
	if password := cfg.Server.Database.Password; password != "" {
		database := secretDatabase
		setMappingScalar(database, "password", password, "!!str")
		cfg.Server.Database.Password = ""
		changed = true
	}
	if token := cfg.Server.Database.Token; token != "" {
		database := secretDatabase
		setMappingScalar(database, "token", token, "!!str")
		cfg.Server.Database.Token = ""
		changed = true
	}
	if password := cfg.Server.Cache.Password; password != "" {
		cache := ensureMapping(secretServer, "cache")
		setMappingScalar(cache, "password", password, "!!str")
		cfg.Server.Cache.Password = ""
		changed = true
	}
	if databaseURLHasCredentials(cfg.Server.Database.URL) {
		database := secretDatabase
		setMappingScalar(database, "url", cfg.Server.Database.URL, "!!str")
		cfg.Server.Database.URL = ""
		changed = true
	}
	if cacheURLHasCredentials(cfg.Server.Cache.URL) {
		cache := ensureMapping(secretServer, "cache")
		setMappingScalar(cache, "url", cfg.Server.Cache.URL, "!!str")
		cfg.Server.Cache.URL = ""
		changed = true
	}
	if password := cfg.Server.Notifications.Email.SMTP.Password; password != "" {
		notifications := ensureMapping(secretServer, "notifications")
		email := ensureMapping(notifications, "email")
		smtp := ensureMapping(email, "smtp")
		setMappingScalar(smtp, "password", password, "!!str")
		cfg.Server.Notifications.Email.SMTP.Password = ""
		changed = true
	}
	if changed {
		encoded, err := yaml.Marshal(&secretDocument)
		if err != nil {
			return fmt.Errorf("encode initialization secrets: %w", err)
		}
		if err := writePrivateConfig(secretsPath, encoded); err != nil {
			return fmt.Errorf("save initialization secrets: %w", err)
		}
	}
	return nil
}

func presentEnvironmentVariables(names ...string) []string {
	present := []string{}
	for _, name := range names {
		if value, exists := os.LookupEnv(name); exists && value != "" {
			present = append(present, name)
		}
	}
	return present
}

func warnIgnoredInitializationEnvironment(cfg *Config) {
	if cfg == nil {
		return
	}
	warnIfDifferent("APPLICATION_NAME", strings.TrimSpace(os.Getenv("APPLICATION_NAME")), cfg.Server.Branding.Title)
	warnIfDifferent("APPLICATION_TAGLINE", strings.TrimSpace(os.Getenv("APPLICATION_TAGLINE")), cfg.Server.Branding.Tagline)
	if value, exists := os.LookupEnv("I2P_ENABLED"); exists {
		parsed, err := ParseBool(value, cfg.I2P.Enabled != nil && bool(*cfg.I2P.Enabled))
		if err != nil || cfg.I2P.Enabled == nil || parsed != bool(*cfg.I2P.Enabled) {
			slog.Warn("initialization variable differs from saved configuration and is ignored", "setting", "I2P_ENABLED")
		}
	}
	email := cfg.Server.Notifications.Email
	warnIfDifferent("SMTP_HOST", strings.TrimSpace(os.Getenv("SMTP_HOST")), email.SMTP.Host)
	warnIntegerIfDifferent("SMTP_PORT", email.SMTP.Port)
	warnIfDifferent("SMTP_USERNAME", os.Getenv("SMTP_USERNAME"), email.SMTP.Username)
	warnIfDifferent("SMTP_PASSWORD", os.Getenv("SMTP_PASSWORD"), email.SMTP.Password)
	warnIfDifferent("SMTP_TLS", strings.ToLower(strings.TrimSpace(os.Getenv("SMTP_TLS"))), strings.ToLower(strings.TrimSpace(email.SMTP.TLS)))
	warnIfDifferent("SMTP_FROM_NAME", os.Getenv("SMTP_FROM_NAME"), email.From.Name)
	warnIfDifferent("SMTP_FROM_EMAIL", os.Getenv("SMTP_FROM_EMAIL"), email.From.Email)
	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	cacheURL := strings.TrimSpace(os.Getenv("CACHE_URL"))
	if databaseURL != "" && databaseURL != strings.TrimSpace(cfg.Server.Database.URL) {
		slog.Warn("initialization variable differs from saved configuration and is ignored", "setting", "DATABASE_URL")
	}
	if cacheURL != "" && cacheURL != strings.TrimSpace(cfg.Server.Cache.URL) {
		slog.Warn("initialization variable differs from saved configuration and is ignored", "setting", "CACHE_URL")
	}
	if databaseURL != "" {
		if variables := presentEnvironmentVariables("DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN", "DATABASE_DRIVER"); len(variables) > 0 {
			slog.Warn("database URL overrides separate initialization settings", "setting", "DATABASE_URL", "ignored", strings.Join(variables, ","))
		}
	} else {
		warnIfDifferent("DB_TYPE", os.Getenv("DB_TYPE"), cfg.Server.Database.Driver)
		warnIfDifferent("DATABASE_DRIVER", os.Getenv("DATABASE_DRIVER"), cfg.Server.Database.Driver)
		warnIfDifferent("DB_HOST", strings.TrimPrefix(strings.TrimSpace(os.Getenv("DB_HOST")), "unix://"), strings.TrimPrefix(cfg.Server.Database.Host, "unix://"))
		warnIntegerIfDifferent("DB_PORT", cfg.Server.Database.Port)
		warnIfDifferent("DB_NAME", strings.TrimSpace(os.Getenv("DB_NAME")), cfg.Server.Database.Name)
		warnIfDifferent("DB_USER", strings.TrimSpace(os.Getenv("DB_USER")), cfg.Server.Database.Username)
		warnIfDifferent("DB_PASSWORD", os.Getenv("DB_PASSWORD"), cfg.Server.Database.Password)
		warnIfDifferent("DB_TOKEN", os.Getenv("DB_TOKEN"), cfg.Server.Database.Token)
	}
	if cacheURL != "" {
		if variables := presentEnvironmentVariables("CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"); len(variables) > 0 {
			slog.Warn("cache URL overrides separate initialization settings", "setting", "CACHE_URL", "ignored", strings.Join(variables, ","))
		}
	} else {
		warnIfDifferent("CACHE_TYPE", os.Getenv("CACHE_TYPE"), cfg.Server.Cache.Type)
		cacheHost := strings.TrimSpace(os.Getenv("CACHE_HOST"))
		savedCacheHost := cfg.Server.Cache.Host
		warnIfDifferent("CACHE_HOST", cacheHost, savedCacheHost)
		if !strings.HasPrefix(cacheHost, "unix://") && !strings.HasPrefix(savedCacheHost, "unix://") {
			warnIntegerIfDifferent("CACHE_PORT", cfg.Server.Cache.Port)
		}
		warnIntegerIfDifferent("CACHE_DB", cfg.Server.Cache.DB)
		warnIfDifferent("CACHE_USER", os.Getenv("CACHE_USER"), cfg.Server.Cache.Username)
		warnIfDifferent("CACHE_PASSWORD", os.Getenv("CACHE_PASSWORD"), cfg.Server.Cache.Password)
	}
}

func warnIfDifferent(setting, provided, saved string) {
	if provided == "" {
		return
	}
	if setting == "DB_TYPE" || setting == "DATABASE_DRIVER" {
		provided = normalizeDriver(provided)
		saved = normalizeDriver(saved)
	}
	if provided != saved {
		slog.Warn("initialization variable differs from saved configuration and is ignored", "setting", setting)
	}
}

func warnIntegerIfDifferent(setting string, saved int) {
	provided := strings.TrimSpace(os.Getenv(setting))
	if provided == "" {
		return
	}
	value, err := strconv.Atoi(provided)
	if err != nil || value != saved {
		slog.Warn("initialization variable differs from saved configuration and is ignored", "setting", setting)
	}
}

func seedCacheEnvironment(cache *CacheConfig) {
	typeValue := strings.TrimSpace(os.Getenv("CACHE_TYPE"))
	host := strings.TrimSpace(os.Getenv("CACHE_HOST"))
	portValue := strings.TrimSpace(os.Getenv("CACHE_PORT"))
	dbValue := strings.TrimSpace(os.Getenv("CACHE_DB"))
	username := strings.TrimSpace(os.Getenv("CACHE_USER"))
	password := os.Getenv("CACHE_PASSWORD")
	if typeValue == "" && host == "" && portValue == "" && dbValue == "" && username == "" && password == "" {
		return
	}
	if typeValue != "" {
		switch strings.ToLower(typeValue) {
		case "valkey", "redis", "memory", "none":
			cache.Type = strings.ToLower(typeValue)
		default:
			cache.Type = "memory"
		}
	} else if host != "" {
		cache.Type = "valkey"
	}
	if host != "" {
		cache.Host = host
	}
	isUnixSocket := strings.HasPrefix(host, "unix://") || strings.HasPrefix(cache.Host, "unix://")
	if isUnixSocket {
		cache.Port = 0
	} else if portValue != "" {
		if port, err := strconv.Atoi(portValue); err == nil && port > 0 && port <= 65535 {
			cache.Port = port
		} else {
			cache.Port = 0
		}
	} else if host != "" && cache.Port == 0 {
		cache.Port = 6379
	}
	if dbValue != "" {
		if db, err := strconv.Atoi(dbValue); err == nil && db >= 0 {
			cache.DB = db
		} else {
			cache.DB = 0
		}
	}
	cache.Username = username
	cache.Password = password
}
