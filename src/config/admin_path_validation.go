package config

import (
	"fmt"
	"strings"
)

func ValidateAdminPath(value string) error {
	value = strings.Trim(strings.TrimSpace(value), "/")
	if value == "" || len(value) > 2048 || strings.Contains(value, "..") || !adminPathPattern.MatchString(value) || strings.EqualFold(value, "preferences") {
		return fmt.Errorf("server.admin_path is invalid")
	}
	return nil
}
