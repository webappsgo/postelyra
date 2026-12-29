package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"time"

	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

type logFormatTestRequest struct {
	Kind   string `json:"kind"`
	Type   string `json:"type"`
	Custom string `json:"custom"`
}

// RegisterLogSettingsRoutes registers administrator-only log settings APIs.
func RegisterLogSettingsRoutes(registry *api.Registry, s *Server) {
	base := "/api/{api_version}/server/{admin_path}/logs"
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: base + "/settings", OperationID: "getLogFormatSettings", Summary: "Read server log format settings", Auth: "operator", Handler: guardedAPIHandler(s.requireAdminAPI, s.handleLogFormatSettingsAPI)},
		{Method: http.MethodPatch, Path: base + "/settings", OperationID: "updateLogFormatSettings", Summary: "Update server log format settings", Auth: "operator", Handler: guardedAPIHandler(s.requireAdminAPI, s.handleLogFormatSettingsAPI)},
		{Method: http.MethodPost, Path: base + "/test-format", OperationID: "testLogFormat", Summary: "Render a sample log line without writing it", Auth: "operator", Handler: guardedAPIHandler(s.requireAdminAPI, s.handleLogFormatTestAPI)},
		{Method: http.MethodGet, Path: base + "/security/fail2ban", OperationID: "getFail2banRules", Summary: "Generate Fail2ban filter and jail configuration", Auth: "operator", Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminFail2banAPI)},
	} {
		addAPIRoute(registry, route)
	}
}

func (s *Server) handleLogFormatSettingsAPI(w http.ResponseWriter, r *http.Request) {
	lang := i18n.Language(r)
	settings := config.LogFormatSettingsFromConfig(s.cfg)
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"log": logFormatNestedValues(settings), "allowed_types": allowedLogFormatTypes()}})
		return
	}
	var body map[string]json.RawMessage
	if !decodeProfileJSON(w, r, &body) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Translate(lang, "server_admin.log_settings.invalid_request"), "")
		return
	}
	if len(body) != 1 || body["log"] == nil {
		writeLogSettingsValidationError(w, lang, "log")
		return
	}
	var patch map[string]json.RawMessage
	if err := json.Unmarshal(body["log"], &patch); err != nil {
		writeLogSettingsValidationError(w, lang, "log")
		return
	}
	keys, err := applyLogSettingsPatch(&settings, patch)
	if err != nil {
		writeLogSettingsValidationError(w, lang, err.Error())
		return
	}
	if err = settings.Validate(); err != nil {
		writeLogSettingsValidationError(w, lang, err.Error())
		return
	}
	if err = s.applyLogFormatSettings(settings); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", i18n.Translate(lang, "server_admin.log_settings.apply_failed"), "")
		return
	}
	sort.Strings(keys)
	principal, _ := s.apiPrincipalForRequest(r)
	s.auditRequest(r, "config.updated", principal.Username, map[string]any{"keys": keys})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"log": logFormatNestedValues(settings), "allowed_types": allowedLogFormatTypes()}})
}

func allowedLogFormatTypes() map[string][]string {
	return map[string][]string{"access": {"apache", "nginx", "json", "custom"}, "server": {"text", "json"}, "error": {"text", "json"}, "audit": {"json"}, "security": {"fail2ban", "syslog", "cef", "json", "text"}, "debug": {"text", "json"}}
}

func logFormatNestedValues(s config.LogFormatSettings) map[string]any {
	return map[string]any{
		"access": map[string]any{"type": s.AccessType, "custom": s.AccessCustom}, "custom": s.Custom,
		"server": map[string]any{"type": s.ServerType}, "error": map[string]any{"type": s.ErrorType},
		"audit": map[string]any{"type": s.AuditType}, "security": map[string]any{"type": s.SecurityType},
		"debug": map[string]any{"type": s.DebugType}, "compress": s.Compress,
		"syslog": map[string]any{"enabled": s.SyslogEnabled, "forward_debug": s.SyslogForwardDebug,
			"address": s.SyslogAddress, "transport": s.SyslogTransport, "app_name": s.SyslogAppName,
			"facility": s.SyslogFacility, "tls_verify_peer": s.SyslogVerifyPeer, "tls_ca_file": s.SyslogCAFile,
			"tls_client_cert_file": s.SyslogClientCertFile, "tls_client_key_file": s.SyslogClientKeyFile},
	}
}

func applyLogSettingsPatch(settings *config.LogFormatSettings, patch map[string]json.RawMessage) ([]string, error) {
	keys := make([]string, 0)
	for kind, raw := range patch {
		if kind == "custom" || kind == "compress" {
			var value string
			if kind == "compress" {
				if err := json.Unmarshal(raw, &settings.Compress); err != nil {
					return nil, fmt.Errorf("log.compress")
				}
			} else if err := json.Unmarshal(raw, &value); err != nil {
				return nil, fmt.Errorf("log.custom")
			} else {
				settings.Custom = value
			}
			keys = append(keys, "log."+kind)
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, fmt.Errorf("log.%s", kind)
		}
		for field, value := range fields {
			key := "log." + kind + "." + field
			switch kind + "." + field {
			case "access.type":
				if err := json.Unmarshal(value, &settings.AccessType); err != nil {
					return nil, errors.New(key)
				}
			case "access.custom":
				if err := json.Unmarshal(value, &settings.AccessCustom); err != nil {
					return nil, errors.New(key)
				}
			case "server.type":
				if err := json.Unmarshal(value, &settings.ServerType); err != nil {
					return nil, errors.New(key)
				}
			case "error.type":
				if err := json.Unmarshal(value, &settings.ErrorType); err != nil {
					return nil, errors.New(key)
				}
			case "audit.type":
				if err := json.Unmarshal(value, &settings.AuditType); err != nil {
					return nil, errors.New(key)
				}
			case "security.type":
				if err := json.Unmarshal(value, &settings.SecurityType); err != nil {
					return nil, errors.New(key)
				}
			case "debug.type":
				if err := json.Unmarshal(value, &settings.DebugType); err != nil {
					return nil, errors.New(key)
				}
			case "syslog.enabled":
				if err := json.Unmarshal(value, &settings.SyslogEnabled); err != nil {
					return nil, errors.New(key)
				}
			case "syslog.forward_debug":
				if err := json.Unmarshal(value, &settings.SyslogForwardDebug); err != nil {
					return nil, errors.New(key)
				}
			case "syslog.address":
				if err := json.Unmarshal(value, &settings.SyslogAddress); err != nil {
					return nil, errors.New(key)
				}
			case "syslog.transport":
				if err := json.Unmarshal(value, &settings.SyslogTransport); err != nil {
					return nil, errors.New(key)
				}
			case "syslog.app_name":
				if err := json.Unmarshal(value, &settings.SyslogAppName); err != nil {
					return nil, errors.New(key)
				}
			case "syslog.facility":
				if err := json.Unmarshal(value, &settings.SyslogFacility); err != nil {
					return nil, errors.New(key)
				}
			case "syslog.tls_verify_peer":
				if err := json.Unmarshal(value, &settings.SyslogVerifyPeer); err != nil {
					return nil, errors.New(key)
				}
			case "syslog.tls_ca_file":
				if err := json.Unmarshal(value, &settings.SyslogCAFile); err != nil {
					return nil, errors.New(key)
				}
			case "syslog.tls_client_cert_file":
				if err := json.Unmarshal(value, &settings.SyslogClientCertFile); err != nil {
					return nil, errors.New(key)
				}
			case "syslog.tls_client_key_file":
				if err := json.Unmarshal(value, &settings.SyslogClientKeyFile); err != nil {
					return nil, errors.New(key)
				}
			default:
				return nil, errors.New(key)
			}
			keys = append(keys, key)
		}
	}
	return keys, nil
}

func writeLogSettingsValidationError(w http.ResponseWriter, lang, key string) {
	writeBearerError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", i18n.TranslateFormat(lang, "server_admin.log_settings.invalid", map[string]string{"key": key}), "")
}

func (s *Server) applyLogFormatSettings(settings config.LogFormatSettings) error {
	syslogCfg := logger.SyslogConfig{Enabled: settings.SyslogEnabled, Address: settings.SyslogAddress, Transport: settings.SyslogTransport, AppName: settings.SyslogAppName, Facility: settings.SyslogFacility, VerifyPeer: settings.SyslogVerifyPeer, CAFile: settings.SyslogCAFile, ClientCertFile: settings.SyslogClientCertFile, ClientKeyFile: settings.SyslogClientKeyFile, SSLDirectory: filepath.Join(s.cfg.Paths.Config, "ssl"), QueueCapacity: 10000, IncludeDebug: settings.SyslogForwardDebug}
	custom := settings.AccessCustom
	if custom == "" {
		custom = settings.Custom
	}
	apply := func() (func(), error) {
		return logger.ApplyLogFormatConfig(logger.LogFormatConfig{Access: settings.AccessType, AccessCustom: custom, Server: settings.ServerType, Error: settings.ErrorType, Security: settings.SecurityType, Debug: settings.DebugType, Syslog: syslogCfg, Compress: settings.Compress, AuditCompressOverride: settings.AuditCompressSet, AuditCompressValue: settings.AuditCompress})
	}
	if err := config.UpdateLogFormatSettingsWithApply(settings, apply); err != nil {
		return err
	}
	verifyPeer := config.Boolean(settings.SyslogVerifyPeer)
	s.cfg.Log.Access.Type = settings.AccessType
	s.cfg.Log.Access.Custom = settings.AccessCustom
	s.cfg.Log.Custom = settings.Custom
	s.cfg.Log.Compress = settings.Compress
	s.cfg.Log.Server.Type = settings.ServerType
	s.cfg.Log.Error.Type = settings.ErrorType
	s.cfg.Log.Audit.Type = settings.AuditType
	if !s.cfg.Log.Audit.CompressSet {
		s.cfg.Log.Audit.Compress = settings.Compress
	}
	s.cfg.Log.Security.Type = settings.SecurityType
	s.cfg.Log.Debug.Type = settings.DebugType
	s.cfg.Log.Syslog = config.LogSyslogConfig{Enabled: settings.SyslogEnabled, ForwardDebug: settings.SyslogForwardDebug, Address: settings.SyslogAddress, Transport: settings.SyslogTransport, AppName: settings.SyslogAppName, Facility: settings.SyslogFacility, TLSVerifyPeer: &verifyPeer, TLSCAFile: settings.SyslogCAFile, TLSClientCertFile: settings.SyslogClientCertFile, TLSClientKeyFile: settings.SyslogClientKeyFile}
	return nil
}

func (s *Server) handleLogFormatTestAPI(w http.ResponseWriter, r *http.Request) {
	lang := i18n.Language(r)
	var input logFormatTestRequest
	if !decodeProfileJSON(w, r, &input) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", i18n.Translate(lang, "server_admin.log_settings.invalid_request"), "")
		return
	}
	line, err := renderLogSample(input.Kind, input.Type, input.Custom)
	if err != nil {
		writeLogSettingsValidationError(w, lang, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]string{"kind": input.Kind, "type": input.Type, "line": line}})
}

func renderLogSample(kind, format, custom string) (string, error) {
	sampleTime := time.Date(2024, 10, 10, 13, 55, 36, 0, time.UTC)
	if !containsLogSampleType(kind, format) {
		return "", fmt.Errorf("log.%s.type", kind)
	}
	if kind != "access" && custom != "" {
		return "", fmt.Errorf("log.%s.custom", kind)
	}
	if kind == "access" {
		return logger.RenderAccess(format, custom, logger.AccessEvent{Time: sampleTime, RemoteIP: "192.0.2.1", Method: "GET", Path: "/sample", Protocol: "HTTP/1.1", Status: 200, Bytes: 123, Latency: 25 * time.Millisecond, UserAgent: "Postelyra format preview", Referer: "https://example.test/", RequestID: "sample-request-id", FQDN: "example.test", TLSVersion: "TLS 1.3", Country: "ZZ", ASN: "AS64496"})
	}
	if kind == "security" {
		return logger.RenderSecurity(format, logger.SecurityEvent{Time: sampleTime, RemoteIP: "192.0.2.1", Message: "Failed login attempt from 192.0.2.1 for user sample", Event: "auth.failure", User: "sample", RequestID: "sample-request-id", AppName: "postelyra", Facility: 1, Severity: 4})
	}
	level, message, fields := "INFO", "Server started", map[string]any{}
	if kind == "error" {
		level, message, fields = "ERROR", "Database connection failed", map[string]any{"error": "timeout"}
	}
	if kind == "audit" {
		level, message, fields = "INFO", "admin.login", map[string]any{"event": "admin.login", "actor": "sample"}
	}
	if kind == "debug" {
		level, message = "DEBUG", "sample diagnostic event"
	}
	return logger.RenderApplication(format, kind, sampleTime, level, message, fields)
}

func containsLogSampleType(kind, format string) bool {
	allowed := allowedLogFormatTypes()[kind]
	for _, value := range allowed {
		if value == format {
			return true
		}
	}
	return false
}

// HandleAdminLogSettingsPage serves the CSRF-protected log settings form.
func (s *Server) HandleAdminLogSettingsPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.Language(r)
	principal, _ := s.auth.Authenticate(r)
	if principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "server_admin.log_settings.forbidden"))
		return
	}
	settings := config.LogFormatSettingsFromConfig(s.cfg)
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "server_admin.log_settings.csrf"))
			return
		}
		if r.FormValue("action") == "test" {
			line, err := renderLogSample("access", r.FormValue("type"), r.FormValue("custom"))
			if err != nil {
				message = i18n.TranslateFormat(lang, "server_admin.log_settings.invalid", map[string]string{"key": err.Error()})
			} else {
				message = i18n.TranslateFormat(lang, "server_admin.log_settings.preview", map[string]string{"line": line})
			}
		} else {
			updated, err := logSettingsFromForm(r, settings)
			if err == nil {
				err = s.applyLogFormatSettings(updated)
			}
			if err != nil {
				message = i18n.TranslateFormat(lang, "server_admin.log_settings.invalid", map[string]string{"key": err.Error()})
			} else {
				settings = updated
				s.auditRequest(r, "config.updated", principal.Username, map[string]any{"keys": []string{"log.access.type", "log.access.custom", "log.server.type", "log.error.type", "log.security.type", "log.syslog"}})
				http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
				return
			}
		}
	}
	if r.URL.Query().Get("saved") == "1" {
		message = i18n.Translate(lang, "server_admin.log_settings.saved")
	}
	page := adminPageData{Title: i18n.Translate(lang, "server_admin.log_settings.title"), Lead: i18n.Translate(lang, "server_admin.log_settings.lead"), SectionTitle: i18n.Translate(lang, "server_admin.log_settings.section"), AdminRoot: "/server/" + s.cfg.Server.AdminPath, Message: message, Form: &adminForm{Action: r.URL.Path, Submit: i18n.Translate(lang, "server_admin.log_settings.save"), Fields: logFormatFormFields(settings, lang)}, SecondaryForm: &adminForm{Action: r.URL.Path, Submit: i18n.Translate(lang, "server_admin.log_settings.preview_action"), SubmitName: "action", SubmitValue: "test", Fields: []adminFormField{{Name: "type", Label: i18n.Translate(lang, "server_admin.log_settings.access_type"), Value: settings.AccessType}, {Name: "custom", Label: i18n.Translate(lang, "server_admin.log_settings.custom"), Value: settings.AccessCustom}}}}
	s.renderAdminPage(w, r, page)
}

func logSettingsFromForm(r *http.Request, s config.LogFormatSettings) (config.LogFormatSettings, error) {
	s.AccessType = r.FormValue("access_type")
	s.AccessCustom = r.FormValue("access_custom")
	s.Custom = r.FormValue("log_custom")
	s.ServerType = r.FormValue("server_type")
	s.ErrorType = r.FormValue("error_type")
	s.SecurityType = r.FormValue("security_type")
	s.DebugType = r.FormValue("debug_type")
	s.Compress = r.FormValue("compress") == "on"
	s.SyslogEnabled = r.FormValue("syslog_enabled") == "on"
	s.SyslogForwardDebug = r.FormValue("syslog_forward_debug") == "on"
	s.SyslogAddress = r.FormValue("syslog_address")
	s.SyslogTransport = r.FormValue("syslog_transport")
	s.SyslogAppName = r.FormValue("syslog_app_name")
	s.SyslogFacility = r.FormValue("syslog_facility")
	s.SyslogVerifyPeer = r.FormValue("syslog_tls_verify_peer") == "on"
	s.SyslogCAFile = r.FormValue("syslog_tls_ca_file")
	s.SyslogClientCertFile = r.FormValue("syslog_tls_client_cert_file")
	s.SyslogClientKeyFile = r.FormValue("syslog_tls_client_key_file")
	return s, s.Validate()
}

func logFormatFormFields(s config.LogFormatSettings, lang string) []adminFormField {
	selectOptions := func(current string, values ...string) []formOption {
		options := make([]formOption, 0, len(values))
		for _, value := range values {
			options = append(options, formOption{Value: value, Label: value, Selected: current == value})
		}
		return options
	}
	return []adminFormField{{Name: "access_type", Label: i18n.Translate(lang, "server_admin.log_settings.access_type"), Value: s.AccessType, Options: selectOptions(s.AccessType, "apache", "nginx", "json", "custom")}, {Name: "log_custom", Label: i18n.Translate(lang, "server_admin.log_settings.fallback_custom"), Value: s.Custom}, {Name: "access_custom", Label: i18n.Translate(lang, "server_admin.log_settings.custom"), Value: s.AccessCustom}, {Name: "server_type", Label: i18n.Translate(lang, "server_admin.log_settings.server_type"), Value: s.ServerType, Options: selectOptions(s.ServerType, "text", "json")}, {Name: "error_type", Label: i18n.Translate(lang, "server_admin.log_settings.error_type"), Value: s.ErrorType, Options: selectOptions(s.ErrorType, "text", "json")}, {Name: "security_type", Label: i18n.Translate(lang, "server_admin.log_settings.security_type"), Value: s.SecurityType, Options: selectOptions(s.SecurityType, "fail2ban", "syslog", "cef", "json", "text")}, {Name: "debug_type", Label: i18n.Translate(lang, "server_admin.log_settings.debug_type"), Value: s.DebugType, Options: selectOptions(s.DebugType, "text", "json")}, {Name: "compress", Label: i18n.Translate(lang, "server_admin.log_settings.compress"), Type: "checkbox", Checked: s.Compress}, {Name: "syslog_enabled", Label: i18n.Translate(lang, "server_admin.log_settings.syslog_enabled"), Type: "checkbox", Checked: s.SyslogEnabled}, {Name: "syslog_forward_debug", Label: i18n.Translate(lang, "server_admin.log_settings.syslog_forward_debug"), Type: "checkbox", Checked: s.SyslogForwardDebug}, {Name: "syslog_address", Label: i18n.Translate(lang, "server_admin.log_settings.syslog_address"), Value: s.SyslogAddress}, {Name: "syslog_transport", Label: i18n.Translate(lang, "server_admin.log_settings.syslog_transport"), Value: s.SyslogTransport, Options: selectOptions(s.SyslogTransport, "udp", "tcp", "tls")}, {Name: "syslog_app_name", Label: i18n.Translate(lang, "server_admin.log_settings.syslog_app_name"), Value: s.SyslogAppName}, {Name: "syslog_facility", Label: i18n.Translate(lang, "server_admin.log_settings.syslog_facility"), Value: s.SyslogFacility}, {Name: "syslog_tls_verify_peer", Label: i18n.Translate(lang, "server_admin.log_settings.syslog_verify_peer"), Type: "checkbox", Checked: s.SyslogVerifyPeer}, {Name: "syslog_tls_ca_file", Label: i18n.Translate(lang, "server_admin.log_settings.syslog_ca_file"), Value: s.SyslogCAFile}, {Name: "syslog_tls_client_cert_file", Label: i18n.Translate(lang, "server_admin.log_settings.syslog_cert_file"), Value: s.SyslogClientCertFile}, {Name: "syslog_tls_client_key_file", Label: i18n.Translate(lang, "server_admin.log_settings.syslog_key_file"), Value: s.SyslogClientKeyFile}}
}
