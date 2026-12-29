package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemoteLogsDefaultsAndValidation(t *testing.T) {
	defaults := DefaultRemoteLogsConfig()
	if bool(defaults.Loki.Enabled) || defaults.Loki.FlushInterval != "1s" || defaults.Loki.QueueCapacity != 10000 {
		t.Fatalf("unexpected Loki defaults: %#v", defaults.Loki)
	}
	if bool(defaults.Syslog.Enabled) || defaults.Syslog.Transport != "udp" {
		t.Fatalf("unexpected syslog defaults: %#v", defaults.Syslog)
	}
	if err := defaults.Validate(); err != nil {
		t.Fatalf("disabled sinks should validate: %v", err)
	}
	defaults.Loki.Enabled = Boolean(true)
	defaults.Loki.PushURL = "https://logs.example/loki/api/v1/push"
	if err := defaults.Validate(); err != nil {
		t.Fatalf("valid Loki configuration rejected: %v", err)
	}
	defaults.Loki.PushURL = "https://user:password@logs.example/loki/api/v1/push"
	if err := defaults.Validate(); err == nil {
		t.Fatal("Loki URL credentials must be rejected")
	}
}

func TestLogRotationPolicyValidationAndInheritance(t *testing.T) {
	for _, value := range []string{"never", "daily", "weekly,50MB", "monthly,1GB", "50MB"} { if !ValidLogRotation(value) { t.Errorf("valid rotation rejected: %q", value) } }
	for _, value := range []string{"", "daily,50MB,1GB", "weekly,0MB", "hourly", "../50MB"} { if ValidLogRotation(value) { t.Errorf("invalid rotation accepted: %q", value) } }
	for _, value := range []string{"none", "forever", "3", "7d", "2w", "1m"} { if !ValidLogKeep(value) { t.Errorf("valid retention rejected: %q", value) } }
	for _, value := range []string{"", "0", "-2d", "3y"} { if ValidLogKeep(value) { t.Errorf("invalid retention accepted: %q", value) } }

	cfg := defaultConfig()
	decodeConfigWithDefaults([]byte("log:\n  rotate: daily,10MB\n  keep: 4\n  compress: true\n  audit:\n    compress: false\n  access:\n    file: custom-access.log\n"), cfg, "server.yml")
	NormalizeLogConfig(cfg)
	if cfg.Log.Access.File != "custom-access.log" || cfg.Log.Access.Rotate != "monthly" || cfg.Log.Access.Keep != "4" { t.Fatalf("access policy failed to inherit/override: %#v", cfg.Log.Access) }
	if cfg.Log.Audit.Compress || !cfg.Log.Audit.CompressSet { t.Fatalf("explicit audit false did not override global true: %#v", cfg.Log.Audit) }
	if cfg.Log.Server.Rotate != "daily,10MB" || cfg.Log.Server.Keep != "4" || !cfg.Log.Compress { t.Fatalf("server defaults failed to inherit: %#v", cfg.Log.Server) }

	cfg = defaultConfig()
	decodeConfigWithDefaults([]byte("log:\n  compress: true\n  audit:\n    rotate: yearly\n"), cfg, "server.yml")
	NormalizeLogConfig(cfg)
	if !cfg.Log.Audit.Compress || cfg.Log.Audit.CompressSet { t.Fatalf("omitted audit compress did not inherit: %#v", cfg.Log.Audit) }
}

func TestLogFileNameMustBeBare(t *testing.T) {
	for _, value := range []string{"access.log", "custom-1.log"} { if !ValidLogFileName(value) { t.Errorf("valid file name rejected: %q", value) } }
	for _, value := range []string{"", "../access.log", "sub/access.log", "a b.log", ".", ".."} { if ValidLogFileName(value) { t.Errorf("unsafe file name accepted: %q", value) } }
}

func TestRemoteSyslogPartialConfigurationRetainsDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "db:\n  driver: sqlite\n  name: ':memory:'\nserver:\n  logs:\n    remote:\n      syslog:\n        enabled: true\n        address: collector.example\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	settings := cfg.Server.Logs.Remote.Syslog
	if settings.Transport != "udp" || settings.Facility != "user" || settings.AppName != "postelyra" || settings.TLS.VerifyPeer == nil || !bool(*settings.TLS.VerifyPeer) {
		t.Fatalf("syslog defaults were not retained: %#v", settings)
	}
}

func TestRemoteSyslogAcceptsUnixSocketsOnlyForUDPAndTCP(t *testing.T) {
	for _,transport:=range []string{"udp","tcp"}{cfg:=RemoteLogsConfig{Syslog:RemoteSyslogConfig{Enabled:Boolean(true),Address:"/run/postelyra/syslog.sock",Transport:transport,AppName:"postelyra",Facility:"user"}};if err:=cfg.Validate();err!=nil{t.Errorf("%s Unix socket rejected: %v",transport,err)}}
	cfg:=RemoteLogsConfig{Syslog:RemoteSyslogConfig{Enabled:Boolean(true),Address:"/run/postelyra/syslog.sock",Transport:"tls",AppName:"postelyra",Facility:"user"}}
	if err:=cfg.Validate();err==nil{t.Fatal("TLS over a Unix socket must fail closed without a specified peer identity")}
}

func TestRemoteLoggingCredentialsMoveToPrivateSecrets(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	content := "db:\n  driver: sqlite\n  name: ':memory:'\nserver:\n  logs:\n    remote:\n      loki:\n        enabled: true\n        push_url: https://logs.example/loki/api/v1/push\n        auth:\n          type: basic\n          username: operator\n          password: sensitive-value\n"
	if err := os.WriteFile(configPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Logs.Remote.Loki.Auth.Username != "operator" || cfg.Server.Logs.Remote.Loki.Auth.Password != "sensitive-value" {
		t.Fatalf("loaded Loki credentials = %#v", cfg.Server.Logs.Remote.Loki.Auth)
	}
	publicConfig, err := os.ReadFile(configPath)
	if err != nil || strings.Contains(string(publicConfig), "sensitive-value") || strings.Contains(string(publicConfig), "operator") {
		t.Fatalf("credentials remain in server.yml: %s (error %v)", publicConfig, err)
	}
	secrets, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil || !strings.Contains(string(secrets), "sensitive-value") || !strings.Contains(string(secrets), "operator") {
		t.Fatalf("credentials missing from secrets.yml: %s (error %v)", secrets, err)
	}
	info, err := os.Stat(filepath.Join(directory, "secrets.yml"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml permissions = %v (error %v)", info.Mode().Perm(), err)
	}
	loaded, err := LoadFiles(configPath)
	if err != nil || loaded.Server.Logs.Remote.Loki.Auth.Password != "sensitive-value" {
		t.Fatalf("reload remote credentials: config %#v, error %v", loaded, err)
	}
}
