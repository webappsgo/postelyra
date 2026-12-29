package config

import (
	"fmt"
	"strings"
)

// NormalizeBaseURL validates and normalizes the configured application path prefix.
func NormalizeBaseURL(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || value == "/" {
		return "/", nil
	}
	if !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "?#\\%") || strings.Contains(value, "//") {
		return "", fmt.Errorf("server.baseurl must be an absolute URL path without query, fragment, escape, or empty segments")
	}
	for _, segment := range strings.Split(strings.Trim(value, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("server.baseurl cannot contain empty or traversal path segments")
		}
	}
	return strings.TrimRight(value, "/"), nil
}
