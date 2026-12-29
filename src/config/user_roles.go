package config

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var configuredRoleNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

var configuredRolePermissions = map[string]bool{"read": true, "write": true, "delete": true, "moderate": true}

var builtInUserRoles = map[string]bool{"admin": true, "moderator": true, "user": true}

func validateUserRolesConfig(roles *UserRolesConfig) error {
	if len(roles.Available) == 0 {
		roles.Available = []string{"admin", "moderator", "user"}
	}
	if roles.Permissions == nil {
		roles.Permissions = map[string][]string{}
	}
	available := make(map[string]bool, len(roles.Available))
	for _, name := range roles.Available {
		if !configuredRoleNamePattern.MatchString(name) {
			return fmt.Errorf("invalid role name %q", name)
		}
		if available[name] {
			return fmt.Errorf("duplicate role %q", name)
		}
		available[name] = true
	}
	for name, permissions := range roles.Permissions {
		if !configuredRoleNamePattern.MatchString(name) {
			return fmt.Errorf("invalid custom role name %q", name)
		}
		if builtInUserRoles[name] {
			return fmt.Errorf("built-in role %q permissions are immutable", name)
		}
		if !available[name] {
			return fmt.Errorf("custom role %q is missing from available", name)
		}
		seen := map[string]bool{}
		for _, permission := range permissions {
			if !configuredRolePermissions[permission] {
				return fmt.Errorf("unknown permission %q for role %q", permission, name)
			}
			if seen[permission] {
				return fmt.Errorf("duplicate permission %q for role %q", permission, name)
			}
			seen[permission] = true
		}
		sort.Strings(permissions)
		roles.Permissions[name] = permissions
	}
	for name := range available {
		if !builtInUserRoles[name] {
			if _, exists := roles.Permissions[name]; !exists {
				return fmt.Errorf("custom role %q has no permissions mapping", name)
			}
		}
	}
	if roles.Default == "" {
		roles.Default = "user"
	}
	roles.Default = strings.TrimSpace(roles.Default)
	if !available[roles.Default] {
		return fmt.Errorf("default role %q is not available", roles.Default)
	}
	return nil
}
