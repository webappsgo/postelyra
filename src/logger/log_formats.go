package logger

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// AccessEvent is the stable event shape rendered by access log formatters.
type AccessEvent struct {
	Time                                                          time.Time
	RemoteIP, Method, Path, Query, Protocol                       string
	Status, Bytes                                                 int
	Latency                                                       time.Duration
	UserAgent, Referer, RequestID, FQDN, TLSVersion, Country, ASN string
}

// SecurityEvent is a security record for the supported machine-readable formats.
type SecurityEvent struct {
	Time                                               time.Time
	RemoteIP, Message, Event, User, RequestID, AppName string
	Facility                                           int
	Severity                                           int
}

// LogFormatConfig contains the live, validated output format selections.
type LogFormatConfig struct {
	Access, AccessCustom, Server, Error, Security, Debug string
	Compress, AuditCompressOverride, AuditCompressValue  bool
	Syslog                                               SyslogConfig
}

// AccessNeedsGeoIP reports whether live custom access output consumes GeoIP fields.
func AccessNeedsGeoIP() bool {
	if global == nil {
		return false
	}
	global.mu.Lock()
	defer global.mu.Unlock()
	return global.accessFormat == "custom" && (strings.Contains(global.accessCustom, "{country}") || strings.Contains(global.accessCustom, "{asn}"))
}

// ApplyLogFormatConfig replaces all live formatters and syslog sink together.
// The returned rollback restores the prior configuration if persistence fails.
func ApplyLogFormatConfig(cfg LogFormatConfig) (func(), error) {
	if global == nil {
		return nil, fmt.Errorf("logger is not initialized")
	}
	if cfg.Access == "" {
		cfg.Access = "apache"
	}
	if cfg.Server == "" {
		cfg.Server = "text"
	}
	if cfg.Error == "" {
		cfg.Error = "text"
	}
	if cfg.Security == "" {
		cfg.Security = "fail2ban"
	}
	if cfg.Debug == "" {
		cfg.Debug = "text"
	}
	if cfg.Access == "custom" && (cfg.AccessCustom == "" || validateCustomFormat(cfg.AccessCustom) != nil) {
		slog.Warn("invalid or empty custom access format; using Apache format", "setting", "log.access.custom")
		cfg.Access = "apache"
		cfg.AccessCustom = ""
	}
	var next *remoteSyslog
	if cfg.Syslog.Enabled {
		created, err := newRemoteSyslog(cfg.Syslog)
		if err != nil {
			return nil, err
		}
		next = created
	}
	global.mu.Lock()
	old := LogFormatConfig{Access: global.accessFormat, AccessCustom: global.accessCustom, Server: global.serverFormat, Error: global.errorFormat, Security: global.securityFormat, Debug: global.debugFormat, Compress: global.compress, AuditCompressOverride: global.auditCompressOverride, AuditCompressValue: global.auditCompress, Syslog: global.syslogSettings}
	previous := global.remoteSyslog
	auditCompress := cfg.Compress
	if cfg.AuditCompressOverride {
		auditCompress = cfg.AuditCompressValue
	}
	global.accessFormat = cfg.Access
	global.accessCustom = cfg.AccessCustom
	global.serverFormat = cfg.Server
	global.errorFormat = cfg.Error
	global.securityFormat = cfg.Security
	global.debugFormat = cfg.Debug
	global.compress = cfg.Compress
	global.auditCompressOverride = cfg.AuditCompressOverride
	global.auditCompress = auditCompress
	global.remoteSyslog = next
	global.mu.Unlock()
	if previous != nil {
		previous.close()
	}
	return func() { _, _ = ApplyLogFormatConfig(old) }, nil
}

// RenderAccess formats one access event and always includes its request ID.
func RenderAccess(format, custom string, e AccessEvent) (string, error) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	p := e.Path
	if e.Query != "" {
		p += "?" + e.Query
	}
	id := e.RequestID
	switch format {
	case "apache":
		return fmt.Sprintf("%s - - [%s] %q %d %d %q %q %q", safeField(e.RemoteIP), e.Time.Format("02/Jan/2006:15:04:05 -0700"), e.Method+" "+p+" "+e.Protocol, e.Status, e.Bytes, accessField(e.Referer), accessField(e.UserAgent), accessField(id)), nil
	case "nginx":
		return fmt.Sprintf("%s - - [%s] %q %d %d %q", safeField(e.RemoteIP), e.Time.Format("02/Jan/2006:15:04:05 -0700"), e.Method+" "+p+" "+e.Protocol, e.Status, e.Bytes, safeField(id)), nil
	case "json":
		b, err := json.Marshal(map[string]any{"ip": e.RemoteIP, "time": e.Time.UTC().Format(time.RFC3339Nano), "method": e.Method, "path": p, "status": e.Status, "size": e.Bytes, "ua": e.UserAgent, "request_id": id})
		return string(b), err
	case "custom":
		if custom == "" {
			return RenderAccess("apache", "", e)
		}
		if err := validateCustomFormat(custom); err != nil {
			return "", err
		}
		clean := func(v string) string { return safeField(v) }
		values := map[string]string{"time": e.Time.Format("15:04:05"), "date": e.Time.Format("2006-01-02"), "datetime": e.Time.Format(time.RFC3339Nano), "remote_ip": clean(e.RemoteIP), "method": clean(e.Method), "path": clean(e.Path), "query": clean(e.Query), "status": fmt.Sprint(e.Status), "bytes": fmt.Sprint(e.Bytes), "latency": e.Latency.String(), "latency_ms": fmt.Sprint(float64(e.Latency) / float64(time.Millisecond)), "user_agent": clean(e.UserAgent), "referer": clean(e.Referer), "request_id": clean(id), "fqdn": clean(e.FQDN), "protocol": clean(e.Protocol), "tls_version": clean(e.TLSVersion), "country": clean(e.Country), "asn": clean(e.ASN)}
		rendered := replaceFormatVariables(custom, values)
		if !strings.Contains(custom, "{request_id}") {
			rendered += " request_id=" + clean(id)
		}
		return rendered, nil
	default:
		return "", fmt.Errorf("unsupported access format %q", format)
	}
}

func accessField(value string) string {
	value = safeField(value)
	if value == "" {
		return "-"
	}
	return value
}

// RenderSecurity formats one security event. The output is deterministic for a fixed event.
func RenderSecurity(format string, e SecurityEvent) (string, error) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	switch format {
	case "fail2ban":
		return fmt.Sprintf("%s [security] %s", e.Time.Format(time.RFC3339), safeField(e.Message)), nil
	case "syslog":
		app := e.AppName
		if app == "" {
			app = "postelyra"
		}
		msgID := e.Event
		if msgID == "" {
			msgID = "SECURITY"
		}
		return fmt.Sprintf("<%d>1 %s %s %s - %s - %s", e.Facility*8+e.Severity, e.Time.UTC().Format("2006-01-02T15:04:05.000Z"), safeField(e.RemoteIP), app, safeField(msgID), safeField(e.Message)), nil
	case "cef":
		return fmt.Sprintf("CEF:0|Postelyra|Server|1|%s|%s|%d|rt=%d src=%s requestId=%s", cefEscape(e.Event), cefEscape(e.Message), e.Severity, e.Time.UnixMilli(), cefEscape(e.RemoteIP), cefEscape(e.RequestID)), nil
	case "json":
		b, err := json.Marshal(map[string]any{"time": e.Time.UTC().Format(time.RFC3339Nano), "event": e.Event, "message": e.Message, "remote_ip": e.RemoteIP, "request_id": e.RequestID})
		return string(b), err
	case "text":
		return fmt.Sprintf("%s [SECURITY] %s", e.Time.Format(time.RFC3339), safeField(e.Message)), nil
	default:
		return "", fmt.Errorf("unsupported security format %q", format)
	}
}

// RenderApplication renders the sample schema used by server, error, audit,
// and debug log previews.
func RenderApplication(format, kind string, timestamp time.Time, level, message string, fields map[string]any) (string, error) {
	if format != "text" && format != "json" {
		return "", fmt.Errorf("unsupported %s format %q", kind, format)
	}
	if timestamp.IsZero() {
		timestamp = time.Now().UTC()
	}
	if format == "json" {
		entry := map[string]any{"time": timestamp.UTC().Format(time.RFC3339Nano), "level": strings.ToUpper(level), "msg": message}
		for key, value := range fields {
			entry[key] = value
		}
		encoded, err := json.Marshal(entry)
		return string(encoded), err
	}
	return fmt.Sprintf("%s [%s] %s", timestamp.Format(time.RFC3339), strings.ToUpper(level), safeField(message)), nil
}

func validateCustomFormat(v string) error {
	known := map[string]bool{"time": true, "date": true, "datetime": true, "remote_ip": true, "method": true, "path": true, "query": true, "status": true, "bytes": true, "latency": true, "latency_ms": true, "user_agent": true, "referer": true, "request_id": true, "fqdn": true, "protocol": true, "tls_version": true, "country": true, "asn": true}
	if len(v) > 4096 || strings.ContainsAny(v, "\r\n\x00") {
		return fmt.Errorf("invalid custom format")
	}
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '{':
			n := strings.IndexByte(v[i+1:], '}')
			if n < 0 || !known[v[i+1:i+1+n]] {
				return fmt.Errorf("invalid custom format variable")
			}
			i += n + 1
		case '}':
			return fmt.Errorf("invalid custom format brace")
		}
	}
	return nil
}
func replaceFormatVariables(v string, values map[string]string) string {
	var b strings.Builder
	for i := 0; i < len(v); {
		if v[i] == '{' {
			n := strings.IndexByte(v[i+1:], '}')
			if n >= 0 {
				b.WriteString(values[v[i+1:i+1+n]])
				i += n + 2
				continue
			}
		}
		b.WriteByte(v[i])
		i++
	}
	return b.String()
}
func safeField(v string) string {
	return strings.NewReplacer("\r", " ", "\n", " ", "\x00", " ").Replace(v)
}
func cefEscape(v string) string {
	return strings.NewReplacer("\\", "\\\\", "|", "\\|", "=", "\\=", "\r", " ", "\n", " ").Replace(v)
}
