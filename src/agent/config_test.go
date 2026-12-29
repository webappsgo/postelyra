package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigRejectsNonpositiveDurationsAndUnsafeToken(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Timeout = "0s"
	if err := cfg.Validate(); err == nil {
		t.Fatal("zero request timeout was accepted")
	}
	cfg = DefaultConfig()
	cfg.Auth.Token = "adm_bad\ntoken"
	if err := cfg.Validate(); err == nil {
		t.Fatal("control characters in token were accepted")
	}
}

func TestTokenFileRequiresPrivateModeAndReadsOnlyFirstLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("adm_test-token\nignored\n"), 0600); err != nil {
		t.Fatal(err)
	}
	token, err := ReadTokenFile(path, nil)
	if err != nil || token != "adm_test-token" {
		t.Fatalf("ReadTokenFile() = %q, %v", token, err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTokenFile(path, nil); err == nil || !strings.Contains(err.Error(), "no group or other permissions") {
		t.Fatalf("insecure token file was accepted: %v", err)
	}
}

func TestTokenStdinReadsOneLine(t *testing.T) {
	token, err := ReadTokenFile("-", strings.NewReader("usr_test-token\nsecond-line\n"))
	if err != nil || token != "usr_test-token" {
		t.Fatalf("stdin token = %q, %v", token, err)
	}
}

func TestLoadConfigDefaultsAndRejectsInvalidDocuments(t *testing.T) {
	cfg, err := LoadConfig(t.TempDir())
	if err != nil {
		t.Fatalf("missing config should use defaults: %v", err)
	}
	if cfg.Server.APIVersion != "v1" || cfg.Server.AdminPath != "administration" {
		t.Fatalf("unexpected defaults: %+v", cfg.Server)
	}
	if cfg.Mail.Mode != "satellite" {
		t.Fatalf("default mail mode = %q, want satellite", cfg.Mail.Mode)
	}
	if !cfg.SMTP.Enabled || cfg.SMTP.Address != "[::]" || cfg.SMTP.Port != 25 {
		t.Fatalf("SMTP listener defaults = %+v, want enabled [::]:25", cfg.SMTP)
	}

	for name, contents := range map[string]string{
		"unknown field":   "unknown: true\n",
		"invalid yaml":    "server: [\n",
		"second document": "lang: en\n---\nlang: fr\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "agent.yml"), []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadConfig(dir); err == nil {
				t.Fatal("invalid config was accepted")
			}
		})
	}
}

func TestLoadConfigAppliesEnvironmentOverrides(t *testing.T) {
	t.Setenv("POSTELYRA_AGENT_SERVER_PRIMARY", "https://primary.example.test")
	t.Setenv("POSTELYRA_AGENT_TOKEN", "adm_config-test")
	t.Setenv("POSTELYRA_AGENT_ORG", "")
	t.Setenv("POSTELYRA_AGENT_HOSTNAME", "mx.example.test")
	t.Setenv("POSTELYRA_AGENT_COLLECTION_INTERVAL", "90s")
	t.Setenv("SMTP_PORT", "2525")
	t.Setenv("POSTELYRA_OUTPUT_COLOR", "false")
	t.Setenv("POSTELYRA_OUTPUT_EMOJI", "yes")
	t.Setenv("POSTELYRA_DEBUG", "true")

	cfg, err := LoadConfig(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != "https://primary.example.test" || cfg.Auth.Token != "adm_config-test" || cfg.Identity.Hostname != "mx.example.test" {
		t.Fatalf("server, token, or hostname environment override was not applied: %+v", cfg)
	}
	if cfg.Collection.Interval != "90s" || cfg.SMTP.Port != 2525 || cfg.Output.Color != "false" || cfg.Output.Emoji == nil || !*cfg.Output.Emoji || !cfg.Debug {
		t.Fatalf("other environment overrides were not applied: %+v", cfg)
	}
}

func TestAgentSMTPPortEnvironmentMustBeAnInteger(t *testing.T) {
	t.Setenv("SMTP_PORT", "twenty-five")
	if _, err := LoadConfig(t.TempDir()); err == nil {
		t.Fatal("non-integer SMTP_PORT was accepted")
	}
}

func TestAgentSMTPConfigRejectsInvalidListenerAndTrustedSources(t *testing.T) {
	cases := map[string]func(*Config){
		"disabled required listener":           func(cfg *Config) { cfg.SMTP.Enabled = false },
		"invalid port":                         func(cfg *Config) { cfg.SMTP.Port = 65536 },
		"invalid address":                      func(cfg *Config) { cfg.SMTP.Address = "smtp.example.test" },
		"partial TLS pair":                     func(cfg *Config) { cfg.SMTP.TLS.CertFile = "/etc/ssl/cert.pem" },
		"invalid trusted source":               func(cfg *Config) { cfg.Mail.TrustedSources = []string{"not-an-ip"} },
		"retry interval below SMTP guidance":   func(cfg *Config) { cfg.Mail.RetryInterval = "29m" },
		"retry maximum below initial interval": func(cfg *Config) { cfg.Mail.RetryMaxInterval = "15m" },
		"excessive retry jitter":               func(cfg *Config) { cfg.Mail.RetryJitterPercent = 51 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("invalid SMTP configuration was accepted")
			}
		})
	}
}

func TestSaveConfigWritesPrivateValidatedConfiguration(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agent")
	cfg := DefaultConfig()
	cfg.Mode = "production"
	cfg.Mail.Mode = "backup"
	if err := SaveConfig(dir, cfg); err != nil {
		t.Fatalf("SaveConfig() error = %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "agent.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("config permissions = %o, want 600", info.Mode().Perm())
	}
	loaded, err := LoadConfig(dir)
	if err != nil || loaded.Mode != cfg.Mode || loaded.Mail.Mode != cfg.Mail.Mode {
		t.Fatalf("saved config round trip = %+v, %v", loaded, err)
	}

	cfg.Mode = "unsupported"
	if err := SaveConfig(dir, cfg); err == nil {
		t.Fatal("invalid configuration was saved")
	}
	cfg = DefaultConfig()
	cfg.Mail.Mode = "unsupported"
	if err := cfg.Validate(); err == nil {
		t.Fatal("unsupported mail mode was accepted")
	}
}
