package config

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var libSQLTokenQueryKeys = map[string]struct{}{
	"authtoken":  {},
	"auth_token": {},
	"jwt":        {},
}

func loadLibSQLSettings(configPath string, cfg *Config, persistURL bool) error {
	if cfg.Server.Database.Driver != "libsql" {
		return nil
	}

	configDirectory := filepath.Dir(configPath)
	secretsPath := filepath.Join(configDirectory, "secrets.yml")
	secrets, _, _, err := readConfigDocument(secretsPath)
	if err != nil {
		return fmt.Errorf("read libSQL credentials: %w", err)
	}
	root := secrets.Content[0]
	server := mappingValue(root, "server")
	databaseSecrets := mappingValue(root, "db")
	legacyDatabaseSecrets := mappingValue(server, "database")
	secretToken := ""
	if tokenNode := mappingValue(databaseSecrets, "token"); tokenNode != nil {
		if err := tokenNode.Decode(&secretToken); err != nil {
			slog.Warn("invalid secret configuration value; using default", "file", filepath.Base(secretsPath), "setting", "db.token", "line", tokenNode.Line)
			removeMappingKey(databaseSecrets, "token")
		}
	}
	if secretToken == "" {
		if tokenNode := mappingValue(legacyDatabaseSecrets, "token"); tokenNode != nil {
			_ = tokenNode.Decode(&secretToken)
		}
	}

	secretURL := ""
	if urlNode := mappingValue(databaseSecrets, "url"); urlNode != nil {
		if err := urlNode.Decode(&secretURL); err != nil {
			return errors.New("db.url in secrets.yml must be a string")
		}
	}
	if secretURL == "" {
		if urlNode := mappingValue(legacyDatabaseSecrets, "url"); urlNode != nil {
			_ = urlNode.Decode(&secretURL)
		}
	}

	configuredURL := strings.TrimSpace(cfg.Server.Database.URL)
	if configuredURL == "" && secretURL != "" {
		configuredURL = strings.TrimSpace(secretURL)
	}
	normalizedURL, urlTokenKey, urlToken, err := normalizeLibSQLURL(configuredURL)
	if err != nil {
		cfg.Server.Database.URLInvalid = true
		slog.Warn("invalid database URL; startup will enter maintenance mode", "setting", "db.url", "reason", err.Error())
		return nil
	}

	token := strings.TrimSpace(secretToken)
	if token == "" {
		token = strings.TrimSpace(cfg.Server.Database.Token)
	}
	if urlToken != "" {
		if token == "" {
			token = urlToken
		} else if token != urlToken {
			slog.Warn("legacy libSQL URL credential ignored because a separate token is configured", "setting", "db.token", "source_key", urlTokenKey)
		}
	}
	cfg.Server.Database.URL = normalizedURL
	cfg.Server.Database.Token = token
	if strings.TrimSpace(cfg.Server.Database.SSLCA) != "" {
		slog.Warn("tls_ca is ignored for libSQL; use the system trust store", "setting", "db.ssl_ca")
	}

	changedSecrets := false
	if databaseSecrets == nil && (token != "" || secretURL != "") {
		databaseSecrets = ensureMapping(root, "db")
	}
	if databaseSecrets != nil {
		if token != "" {
			tokenNode := mappingValue(databaseSecrets, "token")
			if tokenNode == nil || nodeString(tokenNode) != token {
				setMappingScalar(databaseSecrets, "token", token, "!!str")
				changedSecrets = true
			}
		}
		if secretURL != "" && !databaseURLHasCredentials(normalizedURL) {
			removeMappingKey(databaseSecrets, "url")
			changedSecrets = true
		} else if secretURL != "" && normalizedURL != secretURL {
			setMappingScalar(databaseSecrets, "url", normalizedURL, "!!str")
			changedSecrets = true
		}
	}
	if legacyDatabaseSecrets != nil {
		if mappingValue(legacyDatabaseSecrets, "token") != nil {
			removeMappingKey(legacyDatabaseSecrets, "token")
			changedSecrets = true
		}
		if mappingValue(legacyDatabaseSecrets, "url") != nil {
			removeMappingKey(legacyDatabaseSecrets, "url")
			changedSecrets = true
		}
	}
	if changedSecrets {
		encoded, err := yaml.Marshal(&secrets)
		if err != nil {
			return errors.New("encode libSQL credentials")
		}
		if err := writePrivateConfig(secretsPath, encoded); err != nil {
			return fmt.Errorf("save libSQL credentials: %w", err)
		}
	}

	if err := normalizeLibSQLConfigSources(configPath); err != nil {
		return err
	}
	if secretURL != "" || urlToken != "" || persistURL {
		if err := setLibSQLURLInConfigSources(configPath, normalizedURL); err != nil {
			return err
		}
	}
	return nil
}

func normalizeLibSQLURL(raw string) (string, string, string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", "", "", nil
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", "", "", errors.New("invalid libSQL database URL")
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return "", "", "", errors.New("invalid libSQL database URL query")
	}
	keys := make([]string, 0, len(query))
	for key := range query {
		if _, ok := libSQLTokenQueryKeys[strings.ToLower(key)]; ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	tokenKey, token := "", ""
	for _, key := range keys {
		for _, value := range query[key] {
			if value == "" {
				continue
			}
			if token != "" && token != value {
				return "", "", "", errors.New("libSQL URL contains conflicting authentication parameters; configure db.token")
			}
			if token == "" {
				tokenKey = key
				token = value
			}
		}
		delete(query, key)
	}
	parsed.RawQuery = query.Encode()
	parsed.ForceQuery = parsed.RawQuery == "" && strings.HasSuffix(raw, "?")
	return parsed.String(), tokenKey, token, nil
}

func libSQLConfigFiles(configPath string) []string {
	paths := []string{configPath}
	for _, pattern := range []string{"*.yml", "*.yaml"} {
		dropIns, _ := filepath.Glob(filepath.Join(configAreaDirectory(filepath.Dir(configPath)), pattern))
		paths = append(paths, dropIns...)
	}
	sort.Strings(paths[1:])
	return paths
}

func normalizeLibSQLConfigSources(configPath string) error {
	for _, path := range libSQLConfigFiles(configPath) {
		document, _, existed, err := readConfigDocument(path)
		if os.IsNotExist(err) || !existed && err == nil {
			continue
		}
		if err != nil {
			slog.Warn("cannot inspect malformed libSQL configuration source; preserving it", "file", filepath.Base(path), "setting", "db.url", "error", err)
			continue
		}
		root := document.Content[0]
		server := mappingValue(root, "server")
		databaseNode := mappingValue(root, "db")
		if databaseNode == nil {
			databaseNode = mappingValue(server, "database")
		}
		if databaseNode == nil || databaseNode.Kind != yaml.MappingNode {
			continue
		}
		changed := false
		if urlNode := mappingValue(databaseNode, "url"); urlNode != nil {
			var raw string
			if err := urlNode.Decode(&raw); err != nil {
				return fmt.Errorf("db.url in %s must be a string", filepath.Base(path))
			}
			normalized, _, _, err := normalizeLibSQLURL(raw)
			if err != nil {
				return err
			}
			if normalized != raw {
				setMappingScalar(databaseNode, "url", normalized, "!!str")
				changed = true
			}
		}
		if mappingValue(databaseNode, "token") != nil {
			removeMappingKey(databaseNode, "token")
			changed = true
		}
		if !changed {
			continue
		}
		info, statErr := os.Lstat(path)
		if statErr != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("db.url is supplied by read-only configuration source %s", path)
		}
		encoded, err := yaml.Marshal(&document)
		if err != nil {
			return fmt.Errorf("encode database configuration source %s", filepath.Base(path))
		}
		if err := writePrivateConfig(path, encoded); err != nil {
			return fmt.Errorf("save normalized database configuration source %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

func setLibSQLURLInConfigSources(configPath, databaseURL string) error {
	path, err := databaseConfigSource(configPath, "url")
	if err != nil {
		return fmt.Errorf("locate db.url configuration source: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("db.url is supplied by read-only configuration source %s", path)
	}
	document, _, _, err := readConfigDocument(path)
	if err != nil {
		return fmt.Errorf("read database configuration source %s: %w", filepath.Base(path), err)
	}
	dbNode := ensureMapping(document.Content[0], "db")
	setMappingScalar(dbNode, "url", databaseURL, "!!str")
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode database configuration source %s", filepath.Base(path))
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return fmt.Errorf("save database configuration source %s: %w", filepath.Base(path), err)
	}
	return nil
}

func validateLibSQLURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Hostname() == "" || parsed.User != nil {
		return errors.New("libSQL driver requires a valid URL with a host and no URL credentials")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "libsql", "https":
	case "http":
		lookup := func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		}
		if err := validatePrivateHTTPHost(parsed.Hostname(), lookup); err != nil {
			return err
		}
	default:
		return errors.New("libSQL driver requires libsql://, https://, or private-network http:// URL")
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return errors.New("libSQL database URL has an invalid query")
	}
	for key := range query {
		lower := strings.ToLower(key)
		if _, ok := libSQLTokenQueryKeys[lower]; ok {
			return errors.New("libSQL URL authentication must use db.token")
		}
		if lower == "tls" {
			return errors.New("libSQL URL must not include the tls query parameter")
		}
	}
	return nil
}

func validatePrivateHTTPHost(host string, lookup func(context.Context, string) ([]net.IP, error)) error {
	if ip := net.ParseIP(host); ip != nil {
		if privateLibSQLAddress(ip) {
			return nil
		}
		return errors.New("plain HTTP libSQL URLs are allowed only for loopback or private-network hosts")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addresses, err := lookup(ctx, host)
	if err != nil || len(addresses) == 0 {
		return errors.New("plain HTTP libSQL host must resolve only to loopback or private-network addresses")
	}
	for _, address := range addresses {
		if !privateLibSQLAddress(address) {
			return errors.New("plain HTTP libSQL host must resolve only to loopback or private-network addresses")
		}
	}
	return nil
}

func privateLibSQLAddress(address net.IP) bool {
	return address != nil && (address.IsLoopback() || address.IsPrivate())
}
