package config

import (
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// LogsConfig controls local log behavior and optional remote delivery.
type LogsConfig struct {
	Level  string           `yaml:"level"`
	Debug  LogDebugConfig   `yaml:"debug"`
	Remote RemoteLogsConfig `yaml:"remote"`
}

// NormalizeLogConfig applies documented defaults, inheritance and safe-file validation.
func NormalizeLogConfig(cfg *Config) {
	if cfg == nil {
		return
	}
	l := &cfg.Log
	if l.Rotate == "" {
		l.Rotate = "weekly,50MB"
	} else if !ValidLogRotation(l.Rotate) {
		slog.Warn("invalid log rotation policy; using default", "setting", "log.rotate")
		l.Rotate = "weekly,50MB"
	}
	if l.Keep == "" {
		l.Keep = "none"
	} else if !ValidLogKeep(l.Keep) {
		slog.Warn("invalid log retention policy; using default", "setting", "log.keep")
		l.Keep = "none"
	}
	defaults := []struct {
		name         string
		file         *string
		rotate, keep *string
	}{
		{"access", &l.Access.File, &l.Access.Rotate, &l.Access.Keep},
		{"server", &l.Server.File, &l.Server.Rotate, &l.Server.Keep},
		{"error", &l.Error.File, &l.Error.Rotate, &l.Error.Keep},
		{"security", &l.Security.File, &l.Security.Rotate, &l.Security.Keep},
		{"debug", &l.Debug.File, &l.Debug.Rotate, &l.Debug.Keep},
	}
	for _, item := range defaults {
		if *item.file == "" {
			*item.file = item.name + ".log"
		}
		if !ValidLogFileName(*item.file) {
			*item.file = item.name + ".log"
		}
		if *item.rotate == "" {
			*item.rotate = l.Rotate
		} else if !ValidLogRotation(*item.rotate) {
			slog.Warn("invalid log rotation policy; inheriting global setting", "setting", "log."+item.name+".rotate")
			*item.rotate = l.Rotate
		}
		if *item.keep == "" {
			*item.keep = l.Keep
		} else if !ValidLogKeep(*item.keep) {
			slog.Warn("invalid log retention policy; inheriting global setting", "setting", "log."+item.name+".keep")
			*item.keep = l.Keep
		}
	}
	if l.Audit.File == "" {
		l.Audit.File = "audit.log"
	}
	if !ValidLogFileName(l.Audit.File) {
		l.Audit.File = "audit.log"
	}
	if !IsValidAuditFileName(l.Audit.File) {
		slog.Warn("invalid audit log filename; using default", "setting", "log.audit.file")
		l.Audit.File = "audit.log"
	}
	if l.Audit.Rotate == "" {
		l.Audit.Rotate = "daily"
	} else if !ValidLogRotation(l.Audit.Rotate) {
		slog.Warn("invalid log rotation policy; inheriting global setting", "setting", "log.audit.rotate")
		l.Audit.Rotate = l.Rotate
	}
	if !l.Audit.KeepSet {
		l.Audit.Keep = l.Keep
	} else if !ValidLogKeep(l.Audit.Keep) {
		slog.Warn("invalid log retention policy; inheriting global setting", "setting", "log.audit.keep")
		l.Audit.Keep = l.Keep
	}
	if !l.Audit.CompressSet {
		l.Audit.Compress = l.Compress
	}
	seen := map[string]bool{}
	files := []struct {
		name string
		file *string
	}{{"audit", &l.Audit.File}}
	for _, item := range defaults {
		files = append(files, struct {
			name string
			file *string
		}{item.name, item.file})
	}
	for _, item := range files {
		if seen[*item.file] {
			candidate := item.name + ".log"
			for suffix := 2; seen[candidate]; suffix++ {
				candidate = fmt.Sprintf("%s-%d.log", item.name, suffix)
			}
			*item.file = candidate
		}
		seen[*item.file] = true
	}
}

// ValidLogFileName accepts a bare file name below log.dir.
func ValidLogFileName(value string) bool {
	if value == "" || len(value) > 128 || filepath.Base(value) != value {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		valid := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || i > 0 && (c == '.' || c == '_' || c == '-')
		if !valid {
			return false
		}
	}
	return value != "." && value != ".."
}

// ValidLogRotation validates the documented time and optional size policy.
func ValidLogRotation(value string) bool {
	parts := strings.Split(value, ",")
	if len(parts) > 2 {
		return false
	}
	timePart := strings.ToLower(strings.TrimSpace(parts[0]))
	if timePart == "never" && len(parts) != 1 {
		return false
	}
	if timePart != "never" && timePart != "daily" && timePart != "weekly" && timePart != "monthly" && timePart != "yearly" {
		if len(parts) != 1 || !validLogSize(timePart) {
			return false
		}
	}
	return len(parts) == 1 || validLogSize(strings.TrimSpace(parts[1]))
}

func validLogSize(value string) bool {
	value = strings.ToUpper(strings.TrimSpace(value))
	multiplier := int64(0)
	switch {
	case strings.HasSuffix(value, "MB"):
		multiplier = 1024 * 1024
		value = strings.TrimSuffix(value, "MB")
	case strings.HasSuffix(value, "GB"):
		multiplier = 1024 * 1024 * 1024
		value = strings.TrimSuffix(value, "GB")
	default:
		return false
	}
	n, err := strconv.ParseInt(value, 10, 64)
	return err == nil && n > 0 && n <= int64(^uint64(0)>>1)/multiplier
}

// ValidLogKeep validates file-count and age retention policies.
func ValidLogKeep(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "none" || value == "forever" {
		return true
	}
	if value == "" {
		return false
	}
	suffix := value[len(value)-1:]
	if suffix == "d" || suffix == "w" || suffix == "m" {
		value = strings.TrimSuffix(value, suffix)
	}
	n, err := strconv.Atoi(value)
	return err == nil && n > 0
}

// LogDebugConfig controls creation and remote forwarding of debug.log events.
type LogDebugConfig struct {
	Enabled Boolean `yaml:"enabled"`
}

// RemoteLogsConfig controls optional asynchronous log delivery.
type RemoteLogsConfig struct {
	Loki   RemoteLokiConfig   `yaml:"loki"`
	Syslog RemoteSyslogConfig `yaml:"syslog"`
}

// RemoteLokiConfig configures a bounded asynchronous Loki push queue.
type RemoteLokiConfig struct {
	Enabled       Boolean           `yaml:"enabled"`
	PushURL       string            `yaml:"push_url"`
	TenantID      string            `yaml:"tenant_id"`
	Auth          RemoteLokiAuth    `yaml:"auth"`
	Labels        map[string]string `yaml:"labels"`
	BatchSize     int               `yaml:"batch_size"`
	FlushInterval string            `yaml:"flush_interval"`
	QueueCapacity int               `yaml:"queue_capacity"`
}

func (c *RemoteLokiConfig) UnmarshalYAML(node *yaml.Node) error {
	type alias RemoteLokiConfig
	value := alias(DefaultRemoteLogsConfig().Loki)
	if err := node.Decode(&value); err != nil {
		return err
	}
	*c = RemoteLokiConfig(value)
	return nil
}

// RemoteLokiAuth contains credentials loaded from the private secrets file.
type RemoteLokiAuth struct {
	Type        string `yaml:"type"`
	BearerToken string `yaml:"bearer_token" json:"-"`
	Username    string `yaml:"username" json:"-"`
	Password    string `yaml:"password" json:"-"`
}

// RemoteSyslogConfig configures RFC 5424 delivery over UDP, TCP, or TLS.
type RemoteSyslogConfig struct {
	Enabled   Boolean         `yaml:"enabled"`
	Address   string          `yaml:"address"`
	Transport string          `yaml:"transport"`
	AppName   string          `yaml:"app_name"`
	Facility  string          `yaml:"facility"`
	TLS       RemoteSyslogTLS `yaml:"tls"`
}

func (c *RemoteSyslogConfig) UnmarshalYAML(node *yaml.Node) error {
	type alias RemoteSyslogConfig
	value := alias(DefaultRemoteLogsConfig().Syslog)
	if err := node.Decode(&value); err != nil {
		return err
	}
	*c = RemoteSyslogConfig(value)
	return nil
}

// RemoteSyslogTLS contains peer verification and optional client identity.
type RemoteSyslogTLS struct {
	VerifyPeer     *Boolean `yaml:"verify_peer"`
	CAFile         string   `yaml:"ca_file"`
	ClientCertFile string   `yaml:"client_cert_file"`
	ClientKeyFile  string   `yaml:"client_key_file"`
}

// DefaultRemoteLogsConfig applies the documented remote delivery defaults.
func DefaultRemoteLogsConfig() RemoteLogsConfig {
	verifyPeer := Boolean(true)
	return RemoteLogsConfig{Loki: RemoteLokiConfig{
		Auth:          RemoteLokiAuth{Type: "none"},
		Labels:        map[string]string{"service": "postelyra", "environment": ""},
		BatchSize:     1000,
		FlushInterval: "1s",
		QueueCapacity: 10000,
	}, Syslog: RemoteSyslogConfig{
		Transport: "udp",
		AppName:   "postelyra",
		Facility:  "user",
		TLS:       RemoteSyslogTLS{VerifyPeer: &verifyPeer},
	}}
}

// Validate checks enabled remote sinks before they can be used at runtime.
func (c RemoteLogsConfig) Validate() error {
	loki := c.Loki
	if bool(loki.Enabled) {
		if loki.PushURL != strings.TrimSpace(loki.PushURL) {
			return fmt.Errorf("server.logs.remote.loki.push_url cannot contain surrounding whitespace")
		}
		parsed, err := url.ParseRequestURI(loki.PushURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !strings.HasSuffix(strings.TrimRight(parsed.Path, "/"), "/loki/api/v1/push") {
			return fmt.Errorf("server.logs.remote.loki.push_url must be an HTTP(S) URL ending in /loki/api/v1/push without credentials or query parameters")
		}
		if _, err := time.ParseDuration(loki.FlushInterval); loki.BatchSize < 1 || loki.BatchSize > 10000 || loki.QueueCapacity < loki.BatchSize || loki.QueueCapacity > 1000000 || err != nil {
			return fmt.Errorf("server.logs.remote.loki batch_size, queue_capacity, and flush_interval are invalid")
		}
		if strings.ContainsAny(loki.TenantID, "\r\n\x00") || strings.ContainsAny(loki.Auth.BearerToken, "\r\n\x00") || strings.ContainsAny(loki.Auth.Username+loki.Auth.Password, "\r\n\x00") {
			return fmt.Errorf("server.logs.remote.loki tenant and credentials cannot contain control characters")
		}
		for key := range loki.Labels {
			key = strings.ToLower(key)
			for _, cardinalityTerm := range []string{"user", "request", "path", "ip", "trace", "session"} {
				if strings.Contains(key, cardinalityTerm) {
					return fmt.Errorf("server.logs.remote.loki.labels cannot contain high-cardinality key %q", key)
				}
			}
		}
		switch loki.Auth.Type {
		case "none":
		case "bearer":
			if strings.TrimSpace(loki.Auth.BearerToken) == "" {
				return fmt.Errorf("server.logs.remote.loki bearer token is required")
			}
		case "basic":
			if strings.TrimSpace(loki.Auth.Username) == "" || loki.Auth.Password == "" {
				return fmt.Errorf("server.logs.remote.loki basic username and password are required")
			}
		default:
			return fmt.Errorf("server.logs.remote.loki.auth.type must be none, bearer, or basic")
		}
	}
	syslog := c.Syslog
	if bool(syslog.Enabled) {
		address := strings.TrimSpace(syslog.Address)
		if address == "" {
			return fmt.Errorf("server.logs.remote.syslog.address is required when enabled")
		}
		if filepath.IsAbs(address) {
			if strings.ContainsAny(address, " \t\r\n\x00") || filepath.Clean(address) != address || syslog.Transport == "tls" {
				return fmt.Errorf("server.logs.remote.syslog Unix socket requires a clean absolute path and udp or tcp transport")
			}
		} else {
			if strings.ContainsAny(address, " \t\r\n/\\\x00") {
				return fmt.Errorf("server.logs.remote.syslog.address must be a host, host:port, or absolute Unix socket path")
			}
			if host, port, err := net.SplitHostPort(address); err == nil {
				if !validSMTPHost(host) || port == "" {
					return fmt.Errorf("server.logs.remote.syslog.address must contain a valid host and port")
				}
				if value, err := strconv.Atoi(port); err != nil || value < 1 || value > 65535 {
					return fmt.Errorf("server.logs.remote.syslog.address port must be between 1 and 65535")
				}
			} else {
				host := address
				if strings.HasPrefix(address, "[") || strings.HasSuffix(address, "]") {
					if !strings.HasPrefix(address, "[") || !strings.HasSuffix(address, "]") {
						return fmt.Errorf("server.logs.remote.syslog.address has mismatched IPv6 brackets")
					}
					host = address[1 : len(address)-1]
				}
				if !validSMTPHost(host) {
					return fmt.Errorf("server.logs.remote.syslog.address must be a valid host or host:port")
				}
			}
		}
		switch syslog.Transport {
		case "udp", "tcp", "tls":
		default:
			return fmt.Errorf("server.logs.remote.syslog.transport must be udp, tcp, or tls")
		}
		facilities := map[string]bool{"kern": true, "user": true, "mail": true, "daemon": true, "auth": true, "syslog": true, "lpr": true, "news": true, "uucp": true, "cron": true, "authpriv": true, "ftp": true, "local0": true, "local1": true, "local2": true, "local3": true, "local4": true, "local5": true, "local6": true, "local7": true}
		if !facilities[syslog.Facility] {
			return fmt.Errorf("server.logs.remote.syslog.facility is invalid")
		}
		if syslog.AppName == "" || len(syslog.AppName) > 48 || strings.ContainsAny(syslog.AppName, " \t\r\n\"[]") {
			return fmt.Errorf("server.logs.remote.syslog.app_name must be 1 to 48 printable header characters")
		}
		for _, name := range []string{syslog.TLS.CAFile, syslog.TLS.ClientCertFile, syslog.TLS.ClientKeyFile} {
			if name != "" && (!filepath.IsLocal(name) || strings.ContainsAny(name, "\\\x00")) {
				return fmt.Errorf("server.logs.remote.syslog TLS files must be relative paths inside config_dir/ssl")
			}
		}
		if (syslog.TLS.ClientCertFile == "") != (syslog.TLS.ClientKeyFile == "") {
			return fmt.Errorf("server.logs.remote.syslog client certificate and key must be set together")
		}
		if syslog.Transport != "tls" && (syslog.TLS.CAFile != "" || syslog.TLS.ClientCertFile != "" || syslog.TLS.ClientKeyFile != "") {
			return fmt.Errorf("server.logs.remote.syslog TLS files require transport: tls")
		}
	}
	return nil
}
