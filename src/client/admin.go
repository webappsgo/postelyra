package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

func runAdminCommand(args []string, cfg *cliConfig, client apiClient, output io.Writer, colors ...bool) error {
	if len(args) == 0 {
		return usageError{errors.New("usage: --admin CMD; run --admin --help for commands")}
	}
	if cfg.Server.AdminPath == "" {
		cfg.Server.AdminPath = "administration"
	}
	if !validAdminPath(cfg.Server.AdminPath) {
		return usageError{errors.New("admin path must be one URL path segment; set --admin-path or server.admin_path in cli.yml")}
	}
	if args[0] == "server" {
		return runAdminServerCommand(args[1:], cfg, client, output, colors...)
	}
	if args[0] == "users" {
		return runAdminUsersCommand(args[1:], cfg, client, output, colors...)
	}
	if args[0] == "backup" {
		return runAdminBackupCommand(args[1:], cfg, client, output, colors...)
	}
	if args[0] == "request" {
		return runAdminRequestCommand(args[1:], cfg, client, output, colors...)
	}
	return runAdminResourceCommand(args, cfg, client, output, colors...)
}

func runAdminRequestCommand(args []string, cfg *cliConfig, client apiClient, output io.Writer, colors ...bool) error {
	if len(args) < 2 || len(args) > 3 {
		return usageError{errors.New("usage: --admin request METHOD API_RESOURCE [JSON_FILE]")}
	}
	method := strings.ToUpper(args[0])
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return usageError{errors.New("admin request method must be GET, POST, PUT, PATCH, or DELETE")}
	}
	resource := strings.Trim(args[1], "/")
	if resource == "" || strings.ContainsAny(resource, "?#\\") {
		return usageError{errors.New("API resource path is invalid")}
	}
	for _, segment := range strings.Split(resource, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return usageError{errors.New("API resource path contains an invalid segment")}
		}
		for _, character := range segment {
			switch {
			case character >= 'a' && character <= 'z', character >= 'A' && character <= 'Z', character >= '0' && character <= '9', character == '-', character == '_':
			default:
				return usageError{errors.New("API resource path contains an invalid character")}
			}
		}
	}
	var body []byte
	if len(args) == 3 {
		var err error
		body, err = readAdminJSONFile(args[2])
		if err != nil {
			return err
		}
	}
	return writeAdminResponse(output, &client, cfg, method, resource, body, colors...)
}

func runAdminServerCommand(args []string, cfg *cliConfig, client apiClient, output io.Writer, colors ...bool) error {
	if len(args) == 0 {
		return usageError{errors.New("usage: --admin server {status|config|logs}")}
	}
	adminRoot := "server/" + url.PathEscape(cfg.Server.AdminPath)
	switch args[0] {
	case "status", "health":
		return writeAdminResponse(output, &client, cfg, http.MethodGet, "server/healthz", nil, colors...)
	case "about":
		return writeAdminResponse(output, &client, cfg, http.MethodGet, "server/about", nil, colors...)
	case "version":
		return writeAdminResponse(output, &client, cfg, http.MethodGet, "server/version", nil, colors...)
	case "config", "settings":
		if len(args) == 1 || args[1] == "get" {
			return writeAdminResponse(output, &client, cfg, http.MethodGet, adminRoot+"/settings", nil, colors...)
		}
		if args[1] != "set" && args[1] != "update" {
			return usageError{errors.New("usage: --admin server config [get|set JSON_FILE]")}
		}
		if len(args) != 3 {
			return usageError{errors.New("usage: --admin server config set JSON_FILE")}
		}
		body, err := readAdminJSONFile(args[2])
		if err != nil {
			return err
		}
		return writeAdminResponse(output, &client, cfg, http.MethodPatch, adminRoot+"/settings", body, colors...)
	case "logs":
		if len(args) > 2 {
			return usageError{errors.New("usage: --admin server logs [JSON_QUERY_FILE]")}
		}
		path := adminRoot + "/logs"
		if len(args) == 2 {
			query, err := readAdminQueryFile(args[1])
			if err != nil {
				return err
			}
			path += "?" + query
		}
		return writeAdminResponse(output, &client, cfg, http.MethodGet, path, nil, colors...)
	default:
		return usageError{fmt.Errorf("unknown server administration command %q", args[0])}
	}
}

func runAdminUsersCommand(args []string, cfg *cliConfig, client apiClient, output io.Writer, colors ...bool) error {
	if len(args) == 0 {
		return usageError{errors.New("usage: --admin users {list|get|create|delete|enable|disable|invites}")}
	}
	root := "server/" + url.PathEscape(cfg.Server.AdminPath)
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return usageError{errors.New("usage: --admin users list")}
		}
		return writeAdminResponse(output, &client, cfg, http.MethodGet, root+"/moderation/users", nil, colors...)
	case "get":
		if len(args) != 2 {
			return usageError{errors.New("usage: --admin users get ID")}
		}
		return writeAdminResponse(output, &client, cfg, http.MethodGet, root+"/moderation/users/"+url.PathEscape(args[1]), nil, colors...)
	case "create":
		if len(args) != 2 {
			return usageError{errors.New("usage: --admin users create JSON_FILE")}
		}
		body, err := readAdminJSONFile(args[1])
		if err != nil {
			return err
		}
		return writeAdminResponse(output, &client, cfg, http.MethodPost, root+"/users/invites", body, colors...)
	case "delete":
		if len(args) != 3 {
			return usageError{errors.New("usage: --admin users delete ID CONFIRMATION_JSON_FILE")}
		}
		body, err := readAdminJSONFile(args[2])
		if err != nil {
			return err
		}
		return writeAdminResponse(output, &client, cfg, http.MethodDelete, root+"/moderation/users/"+url.PathEscape(args[1]), body, colors...)
	case "enable", "disable":
		if len(args) != 2 {
			return usageError{fmt.Errorf("usage: --admin users %s ID", args[0])}
		}
		return writeAdminResponse(output, &client, cfg, http.MethodPost, root+"/moderation/users/"+url.PathEscape(args[1])+"/"+args[0], []byte("{}"), colors...)
	case "invites":
		return runAdminInvitesCommand(args[1:], root, cfg, client, output, colors...)
	default:
		return usageError{fmt.Errorf("unknown users administration command %q", args[0])}
	}
}

func runAdminInvitesCommand(args []string, root string, cfg *cliConfig, client apiClient, output io.Writer, colors ...bool) error {
	if len(args) == 0 {
		return usageError{errors.New("usage: --admin users invites {list|create|get|revoke}")}
	}
	path := root + "/users/invites"
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return usageError{errors.New("usage: --admin users invites list")}
		}
		return writeAdminResponse(output, &client, cfg, http.MethodGet, path, nil, colors...)
	case "create":
		if len(args) != 2 {
			return usageError{errors.New("usage: --admin users invites create JSON_FILE")}
		}
		body, err := readAdminJSONFile(args[1])
		if err != nil {
			return err
		}
		return writeAdminResponse(output, &client, cfg, http.MethodPost, path, body, colors...)
	case "get", "revoke":
		if len(args) != 2 {
			return usageError{fmt.Errorf("usage: --admin users invites %s ID", args[0])}
		}
		method := http.MethodGet
		if args[0] == "revoke" {
			method = http.MethodDelete
		}
		return writeAdminResponse(output, &client, cfg, method, path+"/"+url.PathEscape(args[1]), nil, colors...)
	default:
		return usageError{fmt.Errorf("unknown invite administration command %q", args[0])}
	}
}

func runAdminBackupCommand(args []string, cfg *cliConfig, client apiClient, output io.Writer, colors ...bool) error {
	if len(args) == 0 {
		return usageError{errors.New("usage: --admin backup {list|create|get|delete|restore|test|settings}")}
	}
	root := "server/" + url.PathEscape(cfg.Server.AdminPath) + "/backup"
	var method, path string
	var body []byte
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return usageError{errors.New("usage: --admin backup list")}
		}
		method, path = http.MethodGet, root
	case "create":
		if len(args) > 2 {
			return usageError{errors.New("usage: --admin backup create [JSON_FILE]")}
		}
		method, path, body = http.MethodPost, root, []byte("{}")
		if len(args) == 2 {
			var err error
			body, err = readAdminJSONFile(args[1])
			if err != nil {
				return err
			}
		}
	case "get", "delete":
		if len(args) != 2 {
			return usageError{fmt.Errorf("usage: --admin backup %s ID", args[0])}
		}
		method, path = http.MethodGet, root+"/"+url.PathEscape(args[1])
		if args[0] == "delete" {
			method = http.MethodDelete
		}
	case "restore", "test":
		if len(args) != 2 {
			return usageError{fmt.Errorf("usage: --admin backup %s JSON_FILE", args[0])}
		}
		var err error
		body, err = readAdminJSONFile(args[1])
		if err != nil {
			return err
		}
		method, path = http.MethodPost, root+"/"+args[0]
	case "settings":
		if len(args) == 1 || args[1] == "get" {
			method, path = http.MethodGet, root+"/settings"
		} else {
			if len(args) != 3 || args[1] != "set" {
				return usageError{errors.New("usage: --admin backup settings [get|set JSON_FILE]")}
			}
			var err error
			body, err = readAdminJSONFile(args[2])
			if err != nil {
				return err
			}
			method, path = http.MethodPatch, root+"/settings"
		}
	default:
		return usageError{fmt.Errorf("unknown backup administration command %q", args[0])}
	}
	return writeAdminResponse(output, &client, cfg, method, path, body, colors...)
}

func runAdminResourceCommand(args []string, cfg *cliConfig, client apiClient, output io.Writer, colors ...bool) error {
	if len(args) < 2 {
		return usageError{errors.New("usage: --admin RESOURCE {list|get|create|update|delete} [ID] [JSON_FILE]")}
	}
	resource, ok := adminResourcePath(args[0])
	if !ok {
		return usageError{fmt.Errorf("unknown administration resource %q", args[0])}
	}
	method, target := "", "server/"+url.PathEscape(cfg.Server.AdminPath)+"/"+resource
	var body []byte
	switch args[1] {
	case "list":
		if len(args) != 2 {
			return usageError{errors.New("usage: --admin RESOURCE list")}
		}
		method = http.MethodGet
	case "get", "delete":
		if len(args) != 3 {
			return usageError{fmt.Errorf("usage: --admin %s %s ID", args[0], args[1])}
		}
		target += "/" + url.PathEscape(args[2])
		method = http.MethodGet
		if args[1] == "delete" {
			method = http.MethodDelete
		}
	case "create":
		if len(args) != 3 {
			return usageError{fmt.Errorf("usage: --admin %s create JSON_FILE", args[0])}
		}
		var err error
		body, err = readAdminJSONFile(args[2])
		if err != nil {
			return err
		}
		method = http.MethodPost
	case "update":
		if len(args) != 4 {
			return usageError{fmt.Errorf("usage: --admin %s update ID JSON_FILE", args[0])}
		}
		target += "/" + url.PathEscape(args[2])
		var err error
		body, err = readAdminJSONFile(args[3])
		if err != nil {
			return err
		}
		method = http.MethodPatch
	default:
		return usageError{fmt.Errorf("unknown administration operation %q", args[1])}
	}
	return writeAdminResponse(output, &client, cfg, method, target, body, colors...)
}

func writeAdminResponse(output io.Writer, client *apiClient, cfg *cliConfig, method, resource string, body []byte, colors ...bool) error {
	data, _, err := client.request(context.Background(), method, apiPath(cfg, resource), body)
	if err != nil {
		return err
	}
	return writeResponse(output, data, "json", colors...)
}

func readAdminJSONFile(filename string) ([]byte, error) {
	if filename == "" {
		return nil, errors.New("a JSON file path is required")
	}
	path, err := filepath.Abs(filename)
	if err != nil {
		return nil, fmt.Errorf("resolve JSON file: %w", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read JSON file: %w", err)
	}
	if !json.Valid(body) {
		return nil, errors.New("request file is not valid JSON")
	}
	return body, nil
}

func readAdminQueryFile(filename string) (string, error) {
	if filename == "" {
		return "", errors.New("a JSON query file path is required")
	}
	path, err := filepath.Abs(filename)
	if err != nil {
		return "", fmt.Errorf("resolve query file: %w", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read query file: %w", err)
	}
	var values map[string]string
	if err := json.Unmarshal(body, &values); err != nil {
		return "", fmt.Errorf("parse query JSON: %w", err)
	}
	query := make(url.Values, len(values))
	for key, value := range values {
		query.Set(key, value)
	}
	return query.Encode(), nil
}

func validAdminPath(value string) bool {
	if value == "" || value == "." || value == ".." || strings.ContainsAny(value, "/\\?#%") {
		return false
	}
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z', character >= 'A' && character <= 'Z', character >= '0' && character <= '9', character == '-', character == '_':
		default:
			return false
		}
	}
	return true
}

func adminResourcePath(resource string) (string, bool) {
	resources := map[string]string{
		"domains": "mail/domains", "mailboxes": "mail/users", "aliases": "mail/domains/aliases",
		"forwards": "mail/forwards", "mail": "mail/services", "logs": "logs", "ssl": "ssl",
		"nodes": "nodes", "orgs": "orgs", "metrics": "metrics", "security": "security/tokens",
		"network": "network/geoip", "invites": "users/invites",
	}
	value, ok := resources[resource]
	return value, ok
}

func printAdminHelp(output io.Writer, topic string, languages ...string) error {
	language := "en"
	if len(languages) > 0 {
		language = languages[0]
	}
	if topic == "server" {
		_, err := fmt.Fprint(output, cliTranslateFormat(language, "admin_server_help", map[string]string{"name": name}))
		if err != nil {
			return fmt.Errorf("write server admin help: %w", err)
		}
		return nil
	}
	_, err := fmt.Fprint(output, cliTranslateFormat(language, "admin_help", map[string]string{"name": name}))
	if err != nil {
		return fmt.Errorf("write admin help: %w", err)
	}
	return nil
}
