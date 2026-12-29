package config

import (
	"errors"
	"net/url"
	"path/filepath"
	"strings"
)

// ResolveSQLitePath returns an absolute file path without driver options.
func ResolveSQLitePath(raw, dbDir string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("db.url is empty")
	}
	if strings.Contains(value, "?") {
		return "", errors.New("db.url must not contain a query; SQLite options are managed by the database helper")
	}
	if strings.HasPrefix(value, "file:") || strings.HasPrefix(value, "sqlite:") || strings.HasPrefix(value, "sqlite3:") {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Opaque != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Host != "" && parsed.Host != "localhost" {
			return "", errors.New("db.url must be a local SQLite file URL without a query")
		}
		value = parsed.Path
		if value == "" {
			return "", errors.New("db.url must identify a SQLite file")
		}
	}
	if !filepath.IsAbs(value) {
		if !filepath.IsAbs(dbDir) {
			return "", errors.New("db.url relative path requires an absolute database directory")
		}
		value = filepath.Join(dbDir, value)
	}
	return filepath.Clean(value), nil
}

// DatabaseURLDriver returns the database driver selected by a connection URL scheme.
func DatabaseURLDriver(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" {
		return "", errors.New("database URL must use a supported URL scheme")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "postgres", "postgresql":
		return "pgx", nil
	case "mysql", "mariadb":
		return "mysql", nil
	case "sqlserver", "mssql":
		return "mssql", nil
	case "libsql", "http", "https":
		return "libsql", nil
	case "sqlite", "sqlite3", "file":
		return "sqlite", nil
	default:
		return "", errors.New("database URL must use a supported URL scheme")
	}
}

// ValidateDatabaseURL rejects URLs that cannot be handled by the selected driver.
func ValidateDatabaseURL(driver, raw string) error {
	inferred, err := DatabaseURLDriver(raw)
	if err != nil {
		return err
	}
	driver = normalizeDriver(driver)
	if driver == "" {
		driver = inferred
	}
	if driver != inferred {
		return errors.New("database URL scheme does not match db.driver")
	}
	if inferred == "libsql" {
		return validateLibSQLURL(raw)
	}
	return nil
}
