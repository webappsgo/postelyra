package main

import (
	"errors"
	"strings"
)

func localizeClientError(err error, language string) error {
	if err == nil {
		return nil
	}
	var usage usageError
	isUsage := errors.As(err, &usage)
	var api apiError
	isAPI := errors.As(err, &api)
	message := err.Error()
	switch {
	case strings.HasPrefix(message, "usage:"):
		message = cliTranslateFormat(language, "error_command_usage", map[string]string{"usage": strings.TrimSpace(strings.TrimPrefix(message, "usage:"))})
	case message == "resource path is invalid":
		message = cliTranslate(language, "error_resource_invalid")
	case message == "request file is not valid JSON":
		message = cliTranslate(language, "error_json_invalid")
	case message == "token file is empty":
		message = cliTranslate(language, "error_token_empty")
	case message == "a JSON query file path is required":
		message = cliTranslate(language, "error_query_file_required")
	case message == "answer with y or n":
		message = cliTranslate(language, "error_prompt_yes_no")
	case message == "admin path must be one URL path segment; set --admin-path or server.admin_path in cli.yml":
		message = cliTranslate(language, "error_admin_path")
	case message == "admin request method must be GET, POST, PUT, PATCH, or DELETE":
		message = cliTranslate(language, "error_admin_method")
	case message == "API resource path is invalid", message == "API resource path contains an invalid segment", message == "API resource path contains an invalid character":
		message = cliTranslate(language, "error_admin_resource")
	case message == "a JSON file path is required", message == "a JSON query file path is required":
		message = cliTranslate(language, "error_admin_json")
	case message == "your API token has been revoked, expired, or is no longer valid. Run 'postelyra-cli login' to re-authenticate.":
		message = cliTranslate(language, "error_token_revoked")
	case strings.HasPrefix(message, "unknown command "):
		message = cliTranslateFormat(language, "error_unknown_command", map[string]string{"command": strings.Trim(strings.TrimPrefix(message, "unknown command "), "\"")})
	case strings.HasPrefix(message, "unknown shell command "):
		command := quotedValue(message)
		message = cliTranslateFormat(language, "error_shell_unknown_command", map[string]string{"command": command})
	case strings.HasPrefix(message, "unsupported shell "):
		shell := quotedValue(message)
		message = cliTranslateFormat(language, "error_shell_unsupported", map[string]string{"shell": shell})
	case strings.HasPrefix(message, "shell ") && strings.Contains(message, "does not support programmable completions"):
		shell := quotedValue(message)
		message = cliTranslateFormat(language, "error_shell_no_completions", map[string]string{"shell": shell})
	case strings.HasPrefix(message, "unsupported client update command "):
		command := quotedValue(message)
		message = cliTranslateFormat(language, "error_update_command", map[string]string{"command": command})
	case strings.HasPrefix(message, "invalid output.color "):
		message = cliTranslateFormat(language, "error_output_color_config", map[string]string{"mode": quotedValue(message)})
	case strings.HasPrefix(message, "invalid output.emoji preference:"):
		message = cliTranslateFormat(language, "error_output_emoji_config", map[string]string{"reason": strings.TrimSpace(strings.TrimPrefix(message, "invalid output.emoji preference:"))})
	case strings.HasPrefix(message, "cannot discover server "):
		parts := strings.SplitN(strings.TrimPrefix(message, "cannot discover server "), ": ", 2)
		server, reason := parts[0], ""
		if len(parts) > 1 {
			reason = parts[1]
		}
		message = cliTranslateFormat(language, "error_address_discovery", map[string]string{"server": server, "reason": reason})
	case strings.HasPrefix(message, "no usable postelyra server address:"):
		message = cliTranslateFormat(language, "error_no_usable_server", map[string]string{"reason": strings.TrimSpace(strings.TrimPrefix(message, "no usable postelyra server address:"))})
	case strings.HasPrefix(message, "unknown server administration command "), strings.HasPrefix(message, "unknown users administration command "), strings.HasPrefix(message, "unknown invite administration command "), strings.HasPrefix(message, "unknown backup administration command "), strings.HasPrefix(message, "unknown administration resource "), strings.HasPrefix(message, "unknown administration operation "):
		message = cliTranslateFormat(language, "error_unknown_admin_command", map[string]string{"command": strings.Trim(message[strings.LastIndex(message, " ")+1:], "\";")})
	case strings.HasPrefix(message, "cannot reach postelyra server at any of "):
		fields := strings.Fields(message)
		count := "0"
		if len(fields) > 7 {
			count = fields[7]
		}
		lastError := ""
		if index := strings.Index(message, "(last error: "); index >= 0 {
			lastError = strings.TrimSuffix(strings.TrimPrefix(message[index:], "(last error: "), ")")
		}
		message = cliTranslateFormat(language, "error_server_unreachable", map[string]string{"count": count, "error": lastError})
	case strings.HasPrefix(message, "discover CLI update:"), strings.HasPrefix(message, "CLI update discovery returned HTTP "), strings.HasPrefix(message, "decode CLI update discovery:"), message == "CLI update discovery returned a different project", strings.HasPrefix(message, "download CLI update:"), strings.HasPrefix(message, "CLI update download returned HTTP "), strings.HasPrefix(message, "create private update directory:"):
		message = cliTranslateFormat(language, "error_update_failed", map[string]string{"error": message})
	}
	if isUsage {
		return usageError{errors.New(message)}
	}
	if isAPI {
		api.Message = message
		return api
	}
	return errors.New(message)
}

func quotedValue(message string) string {
	start := strings.IndexByte(message, '"')
	if start < 0 {
		return message
	}
	end := strings.IndexByte(message[start+1:], '"')
	if end < 0 {
		return message[start+1:]
	}
	return message[start+1 : start+1+end]
}
