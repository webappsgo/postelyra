package config

import (
	"fmt"
	"gopkg.in/yaml.v3"
	"path/filepath"
	"strings"
)

// LogFormatSettings contains the runtime-selectable log formats and syslog sink.
type LogFormatSettings struct {
	AccessType           string `json:"access_type"`
	AccessCustom         string `json:"access_custom"`
	Custom               string `json:"custom"`
	ServerType           string `json:"server_type"`
	ErrorType            string `json:"error_type"`
	AuditType            string `json:"audit_type"`
	SecurityType         string `json:"security_type"`
	DebugType            string `json:"debug_type"`
	SyslogEnabled        bool   `json:"syslog_enabled"`
	SyslogForwardDebug   bool   `json:"syslog_forward_debug"`
	SyslogAddress        string `json:"syslog_address"`
	SyslogTransport      string `json:"syslog_transport"`
	SyslogAppName        string `json:"syslog_app_name"`
	SyslogFacility       string `json:"syslog_facility"`
	SyslogVerifyPeer     bool   `json:"syslog_tls_verify_peer"`
	SyslogCAFile         string `json:"syslog_tls_ca_file"`
	SyslogClientCertFile string `json:"syslog_tls_client_cert_file"`
	SyslogClientKeyFile  string `json:"syslog_tls_client_key_file"`
	Compress             bool   `json:"compress"`
	AuditCompress        bool   `json:"-"`
	AuditCompressSet     bool   `json:"-"`
}

func DefaultLogFormatSettings() LogFormatSettings {
	return LogFormatSettings{AccessType: "apache", ServerType: "text", ErrorType: "text", AuditType: "json", SecurityType: "fail2ban", DebugType: "text", SyslogTransport: "udp", SyslogAppName: "postelyra", SyslogFacility: "user", SyslogVerifyPeer: true}
}

// LogFormatSettingsFromConfig converts the merged application configuration to runtime settings.
func LogFormatSettingsFromConfig(cfg *Config) LogFormatSettings {
	s := DefaultLogFormatSettings()
	if cfg == nil {
		return s
	}
	l := cfg.Log
	if l.Access.Type != "" {
		s.AccessType = l.Access.Type
	}
	s.Custom = l.Custom
	s.AccessCustom = l.Access.Custom
	if l.Server.Type != "" {
		s.ServerType = l.Server.Type
	}
	if l.Error.Type != "" {
		s.ErrorType = l.Error.Type
	}
	if l.Audit.Type != "" {
		s.AuditType = l.Audit.Type
	}
	s.AuditCompress = l.Audit.Compress
	s.AuditCompressSet = l.Audit.CompressSet
	if l.Security.Type != "" {
		s.SecurityType = l.Security.Type
	}
	if l.Debug.Type != "" {
		s.DebugType = l.Debug.Type
	}
	s.Compress = l.Compress
	s.SyslogEnabled = l.Syslog.Enabled
	s.SyslogForwardDebug = l.Syslog.ForwardDebug
	s.SyslogAddress = l.Syslog.Address
	if l.Syslog.Transport != "" {
		s.SyslogTransport = l.Syslog.Transport
	}
	if l.Syslog.AppName != "" {
		s.SyslogAppName = l.Syslog.AppName
	}
	if l.Syslog.Facility != "" {
		s.SyslogFacility = l.Syslog.Facility
	}
	if l.Syslog.TLSVerifyPeer != nil {
		s.SyslogVerifyPeer = bool(*l.Syslog.TLSVerifyPeer)
	}
	s.SyslogCAFile = filepath.Base(l.Syslog.TLSCAFile)
	if l.Syslog.TLSCAFile == "" {
		s.SyslogCAFile = ""
	}
	s.SyslogClientCertFile = filepath.Base(l.Syslog.TLSClientCertFile)
	if l.Syslog.TLSClientCertFile == "" {
		s.SyslogClientCertFile = ""
	}
	s.SyslogClientKeyFile = filepath.Base(l.Syslog.TLSClientKeyFile)
	if l.Syslog.TLSClientKeyFile == "" {
		s.SyslogClientKeyFile = ""
	}
	return s
}

// Validate validates each type and the access custom format and syslog settings.
func (s LogFormatSettings) Validate() error {
	for key, entry := range map[string]struct {
		value   string
		choices []string
	}{
		"access_type": {s.AccessType, []string{"apache", "nginx", "json", "custom"}}, "server_type": {s.ServerType, []string{"text", "json"}}, "error_type": {s.ErrorType, []string{"text", "json"}}, "audit_type": {s.AuditType, []string{"json"}}, "security_type": {s.SecurityType, []string{"fail2ban", "syslog", "cef", "json", "text"}}, "debug_type": {s.DebugType, []string{"text", "json"}},
	} {
		found := false
		for _, v := range entry.choices {
			found = found || v == entry.value
		}
		if !found {
			return fmt.Errorf("log.%s is invalid", key)
		}
	}
	for key, value := range map[string]string{"log.custom": s.Custom, "log.access.custom": s.AccessCustom} {
		if len(value) > 4096 || strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("%s is invalid", key)
		}
	}
	known := map[string]bool{"time": true, "date": true, "datetime": true, "remote_ip": true, "method": true, "path": true, "query": true, "status": true, "bytes": true, "latency": true, "latency_ms": true, "user_agent": true, "referer": true, "request_id": true, "fqdn": true, "protocol": true, "tls_version": true, "country": true, "asn": true}
	custom := s.AccessCustom
	if custom == "" {
		custom = s.Custom
	}
	for i := 0; i < len(custom); i++ {
		switch custom[i] {
		case '{':
			n := strings.IndexByte(custom[i+1:], '}')
			if n < 0 {
				return fmt.Errorf("log.access.custom has an unterminated variable")
			}
			name := custom[i+1 : i+1+n]
			if !known[name] {
				return fmt.Errorf("log.access.custom contains unknown variable {%s}", name)
			}
			i += n + 1
		case '}':
			return fmt.Errorf("log.access.custom has an unmatched brace")
		}
	}
	if s.SyslogEnabled {
		verify := Boolean(s.SyslogVerifyPeer)
		remote := RemoteLogsConfig{Syslog: RemoteSyslogConfig{Enabled: Boolean(true), Address: s.SyslogAddress, Transport: s.SyslogTransport, AppName: s.SyslogAppName, Facility: s.SyslogFacility, TLS: RemoteSyslogTLS{VerifyPeer: &verify, CAFile: s.SyslogCAFile, ClientCertFile: s.SyslogClientCertFile, ClientKeyFile: s.SyslogClientKeyFile}}}
		if err := remote.Validate(); err != nil {
			return fmt.Errorf("log.syslog: %w", err)
		}
	}
	for _, file := range []string{s.SyslogCAFile, s.SyslogClientCertFile, s.SyslogClientKeyFile} {
		if file != "" && (!filepath.IsLocal(file) || strings.ContainsAny(file, "\\\x00")) {
			return fmt.Errorf("log.syslog TLS files must be relative paths inside config_dir/ssl")
		}
	}
	if (s.SyslogClientCertFile == "") != (s.SyslogClientKeyFile == "") {
		return fmt.Errorf("log.syslog client certificate and key must be set together")
	}
	if s.SyslogTransport != "tls" && (s.SyslogCAFile != "" || s.SyslogClientCertFile != "" || s.SyslogClientKeyFile != "") {
		return fmt.Errorf("log.syslog TLS files require tls transport")
	}
	return nil
}

// ValidateCustomLogFormat validates only the custom access format string.
func ValidateCustomLogFormat(value string) error {
	s := DefaultLogFormatSettings()
	s.AccessCustom = value
	return s.Validate()
}

// UpdateLogFormatSettings validates and persists the complete format settings.
func UpdateLogFormatSettings(s LogFormatSettings) error {
	return UpdateLogFormatSettingsWithApply(s, nil)
}

// LoadLogFormatSettings reads the active node-local format settings and fills documented defaults.
func LoadLogFormatSettings() (LogFormatSettings, error) {
	settings := DefaultLogFormatSettings()
	path := GetConfigPath()
	if path == "" {
		return settings, fmt.Errorf("configuration path is unavailable")
	}
	doc, _, _, err := readConfigDocument(path)
	if err != nil {
		return settings, err
	}
	var file struct {
		Log struct {
			Custom   string `yaml:"custom"`
			Compress bool   `yaml:"compress"`
			Access   struct {
				Type   string `yaml:"type"`
				Custom string `yaml:"custom"`
			} `yaml:"access"`
			Server struct {
				Type string `yaml:"type"`
			} `yaml:"server"`
			Error struct {
				Type string `yaml:"type"`
			} `yaml:"error"`
			Audit struct {
				Type     string `yaml:"type"`
				Compress bool   `yaml:"compress"`
			} `yaml:"audit"`
			Security struct {
				Type string `yaml:"type"`
			} `yaml:"security"`
			Debug struct {
				Type string `yaml:"type"`
			} `yaml:"debug"`
			Syslog struct {
				Enabled      *bool  `yaml:"enabled"`
				ForwardDebug *bool  `yaml:"forward_debug"`
				Address      string `yaml:"address"`
				Transport    string `yaml:"transport"`
				AppName      string `yaml:"app_name"`
				Facility     string `yaml:"facility"`
				VerifyPeer   *bool  `yaml:"tls_verify_peer"`
				CA           string `yaml:"tls_ca_file"`
				Cert         string `yaml:"tls_client_cert_file"`
				Key          string `yaml:"tls_client_key_file"`
			} `yaml:"syslog"`
		} `yaml:"log"`
	}
	if err := doc.Decode(&file); err != nil {
		return settings, err
	}
	l := file.Log
	if l.Access.Type != "" {
		settings.AccessType = l.Access.Type
	}
	settings.Custom = l.Custom
	settings.AccessCustom = l.Access.Custom
	settings.Compress = l.Compress
	settings.AuditCompress = l.Audit.Compress
	if l.Server.Type != "" {
		settings.ServerType = l.Server.Type
	}
	if l.Error.Type != "" {
		settings.ErrorType = l.Error.Type
	}
	if l.Audit.Type != "" {
		settings.AuditType = l.Audit.Type
	}
	if l.Security.Type != "" {
		settings.SecurityType = l.Security.Type
	}
	if l.Debug.Type != "" {
		settings.DebugType = l.Debug.Type
	}
	if l.Syslog.Enabled != nil {
		settings.SyslogEnabled = *l.Syslog.Enabled
	}
	if l.Syslog.ForwardDebug != nil {
		settings.SyslogForwardDebug = *l.Syslog.ForwardDebug
	}
	settings.SyslogAddress = l.Syslog.Address
	if l.Syslog.Transport != "" {
		settings.SyslogTransport = l.Syslog.Transport
	}
	if l.Syslog.AppName != "" {
		settings.SyslogAppName = l.Syslog.AppName
	}
	if l.Syslog.Facility != "" {
		settings.SyslogFacility = l.Syslog.Facility
	}
	if l.Syslog.VerifyPeer != nil {
		settings.SyslogVerifyPeer = *l.Syslog.VerifyPeer
	}
	settings.SyslogCAFile = filepath.Base(l.Syslog.CA)
	if l.Syslog.CA == "" {
		settings.SyslogCAFile = ""
	}
	settings.SyslogClientCertFile = filepath.Base(l.Syslog.Cert)
	if l.Syslog.Cert == "" {
		settings.SyslogClientCertFile = ""
	}
	settings.SyslogClientKeyFile = filepath.Base(l.Syslog.Key)
	if l.Syslog.Key == "" {
		settings.SyslogClientKeyFile = ""
	}
	return settings, nil
}

// UpdateLogFormatSettingsWithApply applies runtime settings and persists them atomically from the caller's perspective.
func UpdateLogFormatSettingsWithApply(s LogFormatSettings, apply func() (func(), error)) error {
	if err := s.Validate(); err != nil {
		return err
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := GetConfigPath()
	if path == "" {
		return fmt.Errorf("configuration path is unavailable")
	}
	doc, original, existed, err := readConfigDocument(path)
	if err != nil {
		return err
	}
	root := doc.Content[0]
	logNode := ensureMapping(root, "log")
	values := map[string]any{"custom": s.Custom, "compress": s.Compress, "access.type": s.AccessType, "access.custom": s.AccessCustom, "server.type": s.ServerType, "error.type": s.ErrorType, "audit.type": s.AuditType, "security.type": s.SecurityType, "debug.type": s.DebugType, "syslog.enabled": s.SyslogEnabled, "syslog.forward_debug": s.SyslogForwardDebug, "syslog.address": s.SyslogAddress, "syslog.transport": s.SyslogTransport, "syslog.app_name": s.SyslogAppName, "syslog.facility": s.SyslogFacility, "syslog.tls_verify_peer": s.SyslogVerifyPeer, "syslog.tls_ca_file": s.SyslogCAFile, "syslog.tls_client_cert_file": s.SyslogClientCertFile, "syslog.tls_client_key_file": s.SyslogClientKeyFile}
	for dotted, value := range values {
		parts := strings.Split(dotted, ".")
		parent := logNode
		for _, part := range parts[:len(parts)-1] {
			parent = ensureMapping(parent, part)
		}
		node, err := yamlValueNode(value)
		if err != nil {
			return err
		}
		setMappingNode(parent, parts[len(parts)-1], node)
	}
	var rollback func()
	if apply != nil {
		rollback, err = apply()
		if err != nil {
			return err
		}
	}
	data, err := yaml.Marshal(&doc)
	if err != nil {
		if rollback != nil {
			rollback()
		}
		return err
	}
	if err := writePrivateConfig(path, data); err != nil {
		if rollback != nil {
			rollback()
		}
		_ = restoreConfigDocument(path, original, existed)
		return err
	}
	verifyPeer := Boolean(s.SyslogVerifyPeer)
	configStateMu.Lock()
	if globalConfig != nil {
		l := &globalConfig.Log
		l.Access.Type = s.AccessType
		l.Access.Custom = s.AccessCustom
		l.Custom = s.Custom
		l.Compress = s.Compress
		if !l.Audit.CompressSet {
			l.Audit.Compress = s.Compress
		}
		l.Server.Type = s.ServerType
		l.Error.Type = s.ErrorType
		l.Audit.Type = s.AuditType
		l.Security.Type = s.SecurityType
		l.Debug.Type = s.DebugType
		l.Syslog = LogSyslogConfig{Enabled: s.SyslogEnabled, ForwardDebug: s.SyslogForwardDebug, Address: s.SyslogAddress, Transport: s.SyslogTransport, AppName: s.SyslogAppName, Facility: s.SyslogFacility, TLSVerifyPeer: &verifyPeer, TLSCAFile: s.SyslogCAFile, TLSClientCertFile: s.SyslogClientCertFile, TLSClientKeyFile: s.SyslogClientKeyFile}
	}
	configStateMu.Unlock()
	return nil
}
