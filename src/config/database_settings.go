package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// DatabaseSettings contains the replaceable connection settings shown to administrators.
type DatabaseSettings struct {
	Driver   string `json:"driver"`
	URL      string `json:"url"`
	Token    string `json:"-"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Name     string `json:"name"`
	Username string `json:"username"`
	Password string `json:"-"`
	SSLMode  string `json:"ssl_mode"`
}

// ValidateDatabaseSettings validates a complete replacement connection configuration.
func ValidateDatabaseSettings(settings DatabaseSettings) error {
	driver := normalizeDriver(settings.Driver)
	if driver != "sqlite" && driver != "libsql" && driver != "pgx" && driver != "mysql" && driver != "sqlserver" {
		return errors.New("driver is unsupported")
	}
	if settings.Port < 0 || settings.Port > 65535 {
		return errors.New("port is invalid")
	}
	for _, value := range []string{settings.URL, settings.Host, settings.Name, settings.Username, settings.Password, settings.Token} {
		if len(value) > 4096 || strings.ContainsAny(value, "\x00\r\n") {
			return errors.New("database setting is invalid")
		}
	}
	if settings.URL != "" {
		if err := ValidateDatabaseURL(driver, settings.URL); err != nil {
			return errors.New("url is invalid")
		}
	}
	if driver == "libsql" && settings.URL == "" {
		return errors.New("url is required for libsql")
	}
	if driver != "sqlite" && driver != "libsql" && settings.URL == "" && settings.Host == "" {
		return errors.New("host or url is required")
	}
	sslMode := strings.ToLower(strings.TrimSpace(settings.SSLMode))
	if sslMode != "" && sslMode != "disable" && sslMode != "prefer" && sslMode != "require" && sslMode != "verify-ca" && sslMode != "verify-full" {
		return errors.New("sslmode is invalid")
	}
	return nil
}

// SaveDatabaseSettings persists each setting to its effective file source and
// writes connection credentials only to the top-level db mapping in secrets.yml.
// A nil secret preserves its stored value; an empty string clears it.
func SaveDatabaseSettings(settings DatabaseSettings, password, token *string) error {
	if err := ValidateDatabaseSettings(settings); err != nil {
		return err
	}
	settings.Driver = canonicalDatabaseDriver(settings.Driver)
	basePath := GetConfigPath()
	if basePath == "" {
		return errors.New("configuration path is not initialized")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()

	values := map[string]yamlScalar{
		"driver":   {value: settings.Driver, tag: "!!str"},
		"host":     {value: strings.TrimSpace(settings.Host), tag: "!!str"},
		"port":     {value: strconv.Itoa(settings.Port), tag: "!!int"},
		"name":     {value: strings.TrimSpace(settings.Name), tag: "!!str"},
		"username": {value: strings.TrimSpace(settings.Username), tag: "!!str"},
		"sslmode":  {value: strings.ToLower(strings.TrimSpace(settings.SSLMode)), tag: "!!str"},
	}
	currentURL := strings.TrimSpace(settings.URL)
	urlForConfig := currentURL
	urlIsSecret := databaseURLHasCredentials(currentURL)
	if urlIsSecret {
		urlForConfig = redactedDatabaseURL(currentURL)
	}

	configDocuments := make(map[string]*yaml.Node)
	originals := make(map[string][]byte)
	urlSource, err := databaseConfigSource(basePath, "url")
	if err != nil {
		return fmt.Errorf("locate db.url configuration source: %w", err)
	}
	for key, scalar := range values {
		path, err := databaseConfigSource(basePath, key)
		if err != nil {
			return fmt.Errorf("locate db.%s configuration source: %w", key, err)
		}
		document, exists := configDocuments[path]
		if !exists {
			loaded, _, _, readErr := readConfigDocument(path)
			err = readErr
			if err != nil {
				return fmt.Errorf("read database configuration source %s: %w", filepath.Base(path), err)
			}
			document = &loaded
			originals[path], err = os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read database configuration source %s: %w", filepath.Base(path), err)
			}
			configDocuments[path] = document
		}
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("db.%s is supplied by read-only configuration source %s", key, path)
		}
		root := ensureMapping(document.Content[0], "db")
		setMappingScalar(root, key, scalar.value, scalar.tag)
	}

	urlDocument, exists := configDocuments[urlSource]
	if !exists {
		loaded, _, _, readErr := readConfigDocument(urlSource)
		err = readErr
		if err != nil {
			return fmt.Errorf("read database configuration source %s: %w", filepath.Base(urlSource), err)
		}
		urlDocument = &loaded
		originals[urlSource], err = os.ReadFile(urlSource)
		if err != nil {
			return fmt.Errorf("read database configuration source %s: %w", filepath.Base(urlSource), err)
		}
		configDocuments[urlSource] = urlDocument
	}
	urlInfo, err := os.Lstat(urlSource)
	if err != nil || !urlInfo.Mode().IsRegular() || urlInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("db.url is supplied by read-only configuration source %s", urlSource)
	}
	urlNode := ensureMapping(urlDocument.Content[0], "db")
	if urlIsSecret {
		removeMappingKey(urlNode, "url")
	} else {
		setMappingScalar(urlNode, "url", urlForConfig, "!!str")
	}

	encodedConfig := make(map[string][]byte, len(configDocuments))
	paths := make([]string, 0, len(configDocuments))
	for path, document := range configDocuments {
		encoded, err := yaml.Marshal(document)
		if err != nil {
			return fmt.Errorf("encode database configuration source %s", filepath.Base(path))
		}
		encodedConfig[path] = encoded
		paths = append(paths, path)
	}
	sort.Strings(paths)

	secretsPath := filepath.Join(filepath.Dir(basePath), "secrets.yml")
	secrets, secretsBefore, secretsExisted, err := readConfigDocument(secretsPath)
	if err != nil {
		return fmt.Errorf("read database secrets: %w", err)
	}
	secretDB := ensureMapping(secrets.Content[0], "db")
	if password != nil {
		if *password == "" {
			removeMappingKey(secretDB, "password")
		} else {
			setMappingScalar(secretDB, "password", *password, "!!str")
		}
	}
	if token != nil {
		if *token == "" {
			removeMappingKey(secretDB, "token")
		} else {
			setMappingScalar(secretDB, "token", *token, "!!str")
		}
	}
	if urlIsSecret {
		setMappingScalar(secretDB, "url", currentURL, "!!str")
	} else {
		removeMappingKey(secretDB, "url")
	}
	encodedSecrets, err := yaml.Marshal(&secrets)
	if err != nil {
		return errors.New("encode database secrets")
	}

	written := make([]string, 0, len(paths))
	for _, path := range paths {
		if err := writePrivateConfig(path, encodedConfig[path]); err != nil {
			if rollbackErr := rollbackDatabaseConfigSources(written, originals); rollbackErr != nil {
				return fmt.Errorf("save database configuration source %s: %v; restore previous sources: %w", filepath.Base(path), err, rollbackErr)
			}
			return fmt.Errorf("save database configuration source %s: %w", filepath.Base(path), err)
		}
		written = append(written, path)
	}
	if err := writePrivateConfig(secretsPath, encodedSecrets); err != nil {
		rollbackErr := rollbackDatabaseConfigSources(written, originals)
		if secretsExisted {
			rollbackErr = errors.Join(rollbackErr, restoreConfigDocument(secretsPath, secretsBefore, true))
		}
		return fmt.Errorf("save database secrets: %w", errors.Join(err, rollbackErr))
	}

	configStateMu.Lock()
	if globalConfig != nil {
		db := &globalConfig.Server.Database
		db.Driver = normalizeDriver(settings.Driver)
		db.URL = currentURL
		db.Host = strings.TrimSpace(settings.Host)
		db.Port = settings.Port
		db.Name = strings.TrimSpace(settings.Name)
		db.Username = strings.TrimSpace(settings.Username)
		db.SSLMode = strings.ToLower(strings.TrimSpace(settings.SSLMode))
		if password != nil {
			db.Password = *password
		}
		if token != nil {
			db.Token = *token
		}
	}
	configStateMu.Unlock()
	return nil
}

type yamlScalar struct {
	value string
	tag   string
}

func databaseConfigSource(basePath, key string) (string, error) {
	baseInfo, err := os.Lstat(basePath)
	if err != nil || !baseInfo.Mode().IsRegular() || baseInfo.Size() > 2<<20 {
		return "", errors.New("base configuration is unavailable")
	}
	if _, _, _, err := readConfigDocument(basePath); err != nil {
		return "", err
	}
	area := configAreaDirectory(filepath.Dir(basePath))
	entries, err := os.ReadDir(area)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read configuration drop-ins: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") {
			continue
		}
		if strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml") {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		if names[i] == "cluster.yml" {
			return false
		}
		if names[j] == "cluster.yml" {
			return true
		}
		return names[i] < names[j]
	})
	source := basePath
	paths := append([]string{basePath}, make([]string, 0, len(names))...)
	for _, name := range names {
		paths = append(paths, filepath.Join(area, name))
	}
	for _, path := range paths {
		if filepath.Base(path) == "cluster.yml" {
			continue
		}
		info, statErr := os.Lstat(path)
		if statErr != nil || info.Size() > 2<<20 {
			continue
		}
		if info.Mode()&os.ModeSymlink == 0 && !info.Mode().IsRegular() {
			continue
		}
		document, _, exists, readErr := readConfigDocument(path)
		if readErr != nil || !exists || len(document.Content) == 0 {
			continue
		}
		if scalar := mappingValue(mappingValue(document.Content[0], "db"), key); scalar != nil && scalar.Kind == yaml.ScalarNode && scalar.Tag != "!!null" && scalar.Value != "" {
			source = path
		}
	}
	return source, nil
}

func rollbackDatabaseConfigSources(paths []string, originals map[string][]byte) error {
	var rollbackErr error
	for index := len(paths) - 1; index >= 0; index-- {
		path := paths[index]
		rollbackErr = errors.Join(rollbackErr, writePrivateConfig(path, originals[path]))
	}
	return rollbackErr
}

func redactedDatabaseURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if parsed.User != nil {
		username := parsed.User.Username()
		parsed.User = url.UserPassword(username, "********")
	}
	query := parsed.Query()
	for key := range query {
		switch strings.ToLower(key) {
		case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
			query.Set(key, "********")
		}
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func canonicalDatabaseDriver(driver string) string {
	switch normalizeDriver(driver) {
	case "pgx":
		return "postgres"
	case "sqlserver":
		return "mssql"
	default:
		return normalizeDriver(driver)
	}
}
