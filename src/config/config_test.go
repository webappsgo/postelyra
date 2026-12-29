package config

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mysqlDriver "github.com/go-sql-driver/mysql"
	"github.com/webappsgo/postelyra/src/paths"
	"gopkg.in/yaml.v3"
)

func TestLoadMovesLegacyLibSQLTokenToSecrets(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	configContents := "db:\n  driver: libsql\n  url: 'libsql://db.example.test?authToken=legacy-value&region=west'\n"
	if err := os.WriteFile(configPath, []byte(configContents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("load legacy libSQL URL: %v", err)
	}
	if cfg.Server.Database.Token != "legacy-value" || cfg.Server.Database.URL != "libsql://db.example.test?region=west" {
		t.Fatal("legacy libSQL URL credentials were not normalized")
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(configBytes), "legacy-value") || strings.Contains(string(configBytes), "authToken") {
		t.Fatal("legacy URL credential remained in server.yml")
	}
	secretsBytes, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretsBytes), "token: legacy-value") {
		t.Fatal("legacy URL credential was not moved to secrets.yml")
	}
	info, err := os.Stat(filepath.Join(directory, "secrets.yml"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml permissions = %v, %v", info, err)
	}
}

func TestLoadMovesCredentialedDatabaseURLToSecrets(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: pgx\n  url: 'postgres://operator:private-value@db.example.test/postelyra'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles(configPath); err != nil {
		t.Fatalf("load database URL: %v", err)
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(configBytes), "private-value") || strings.Contains(string(configBytes), "operator@") {
		t.Fatal("credential-bearing database URL remained in server.yml")
	}
	secretsBytes, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretsBytes), "postgres://operator:private-value@db.example.test/postelyra") {
		t.Fatal("credential-bearing database URL was not moved to secrets.yml")
	}
}

func TestLoadKeepsCredentialFreeDatabaseURLInServerConfig(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: pgx\n  url: postgres://db.example.test/postelyra\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles(configPath); err != nil {
		t.Fatalf("load database URL: %v", err)
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(configBytes), "url: postgres://db.example.test/postelyra") {
		t.Fatal("credential-free database URL was not kept in server.yml")
	}
}

func TestLoadRetainsRejectedDatabaseURLForMaintenanceStartup(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: sqlite\n  url: jdbc:postgresql://db.example.test/postelyra\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("rejected database URL prevented configuration load: %v", err)
	}
	if !cfg.Server.Database.URLInvalid || cfg.Server.Database.Driver != "sqlite" || cfg.Server.Database.URL != "jdbc:postgresql://db.example.test/postelyra" {
		t.Fatalf("rejected database URL was defaulted: %#v", cfg.Server.Database)
	}
}

func TestLoadIgnoresDatabaseURLEnvironmentWhenConnectionIsSaved(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: libsql\n  url: libsql://saved.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DATABASE_DRIVER", "")
	t.Setenv("DATABASE_URL", "libsql://environment.example.test?jwt=environment-value")
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("load saved connection: %v", err)
	}
	if cfg.Server.Database.Driver != "libsql" || cfg.Server.Database.URL != "libsql://saved.example.test" || cfg.Server.Database.Token != "" {
		t.Fatal("DATABASE_URL overrode the saved libSQL connection")
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(configBytes), "environment-value") || strings.Contains(string(configBytes), "jwt") || !strings.Contains(string(configBytes), "url: libsql://saved.example.test") {
		t.Fatal("the saved libSQL URL changed after loading")
	}
}

func TestLoadPrefersExistingLibSQLSecretToken(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	configContents := "db:\n  driver: libsql\n  url: 'https://db.example.test?auth_token=url-value'\n"
	if err := os.WriteFile(configPath, []byte(configContents), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), []byte("db:\n  token: saved-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("load libSQL URL with saved token: %v", err)
	}
	if cfg.Server.Database.Token != "saved-value" || cfg.Server.Database.URL != "https://db.example.test" {
		t.Fatal("saved libSQL token did not win over the URL credential")
	}
}

func TestNormalizeLibSQLURLRemovesEveryLegacyTokenParameter(t *testing.T) {
	for _, key := range []string{"authToken", "auth_token", "jwt"} {
		t.Run(key, func(t *testing.T) {
			got, sourceKey, token, err := normalizeLibSQLURL("https://db.example.test/?" + key + "=sensitive-value&region=west")
			if err != nil {
				t.Fatal("normalize legacy libSQL URL:", err)
			}
			parsed, err := url.Parse(got)
			if err != nil {
				t.Fatal(err)
			}
			if token != "sensitive-value" || sourceKey != key || parsed.Query().Has(key) || parsed.Query().Get("region") != "west" {
				t.Fatal("legacy token parameter was not isolated from the normalized URL")
			}
		})
	}
}

func TestValidateLibSQLURLRestrictsPlainHTTPAndRejectsTLSQuery(t *testing.T) {
	for _, test := range []struct {
		name string
		url  string
		want bool
	}{
		{name: "libsql TLS scheme", url: "libsql://db.example.test", want: true},
		{name: "HTTPS", url: "https://db.example.test", want: true},
		{name: "loopback HTTP", url: "http://127.0.0.1:8080", want: true},
		{name: "private IPv4 HTTP", url: "http://192.168.1.10:8080", want: true},
		{name: "private IPv6 HTTP", url: "http://[fd00::1]:8080", want: true},
		{name: "public HTTP", url: "http://8.8.8.8:8080", want: false},
		{name: "TLS query", url: "https://db.example.test?tls=true", want: false},
		{name: "legacy token query", url: "https://db.example.test?jwt=credential", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateLibSQLURL(test.url)
			if (err == nil) != test.want {
				t.Fatalf("validate URL acceptance = %t, want %t", err == nil, test.want)
			}
		})
	}
	privateLookup := func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.0.0.1"), net.ParseIP("fd00::1")}, nil
	}
	if err := validatePrivateHTTPHost("sqld.internal", privateLookup); err != nil {
		t.Fatalf("private DNS target was rejected: %v", err)
	}
	publicLookup := func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.0.0.1"), net.ParseIP("8.8.8.8")}, nil
	}
	if err := validatePrivateHTTPHost("mixed.internal", publicLookup); err == nil {
		t.Fatal("HTTP target resolving to a public address was accepted")
	}
}

func TestLibSQLDSNDoesNotAppendCredentials(t *testing.T) {
	database := DatabaseConfig{Driver: "libsql", URL: "libsql://db.example.test?authToken=legacy-value&region=west", Token: "private-token"}
	dsn := database.DSN()
	if strings.Contains(dsn, "legacy-value") || strings.Contains(dsn, "private-token") || strings.Contains(dsn, "authToken") {
		t.Fatal("libSQL DSN contains authentication credentials")
	}
}

func TestLoadDefaultsAndPrivateSecretsMerge(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  admin_path: /unsafe/../path\n  maintenance:\n    self_healing:\n      retry_interval: 45s\n      max_attempts: 3\n    cleanup:\n      disk_threshold: 85\n      log_retention_days: 5\n    notify:\n      on_enter: false\n      on_exit: true\ndb:\n  driver: sqlite\n  name: /tmp/postelyra.db\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("db:\n  password: secret-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Database.Password != "secret-value" || cfg.Server.Database.Driver != "sqlite" {
		t.Fatalf("loaded database settings = %#v", cfg.Server.Database)
	}
	if cfg.Server.AdminPath != "administration" || cfg.Server.APIVersion != "v1" || cfg.Server.AppName == "" || cfg.Server.Port <= 0 || cfg.Server.PIDFile == nil || !bool(*cfg.Server.PIDFile) {
		t.Fatalf("invalid defaults: %#v", cfg.Server)
	}
	if bool(cfg.Server.Healthz.Root.Enabled) {
		t.Fatal("root health alias should be disabled by default")
	}
	if cfg.Server.Orgs.InviteExpiration != "7d" {
		t.Fatalf("organization invite expiration = %q, want 7d", cfg.Server.Orgs.InviteExpiration)
	}
	cveTask := cfg.Server.Scheduler.Tasks["cve_update"]
	if cveTask.RetryOnFail == nil || !bool(*cveTask.RetryOnFail) || cveTask.RetryDelay != "5m" {
		t.Fatalf("CVE task retry defaults = %#v", cveTask)
	}
	if cfg.Server.Orgs.Creation.Mode != "open" {
		t.Fatalf("organization creation mode = %q, want open", cfg.Server.Orgs.Creation.Mode)
	}
	if cfg.Server.Users.Roles.Default != "user" || len(cfg.Server.Users.Roles.Available) != 3 {
		t.Fatalf("user role defaults = %#v", cfg.Server.Users.Roles)
	}
	if cfg.Server.Scheduler.Timezone != "America/New_York" || cfg.Server.Scheduler.CatchUpWindow != "1h" {
		t.Fatalf("scheduler defaults = %#v", cfg.Server.Scheduler)
	}
	customDomains := cfg.Server.Features.CustomDomains
	if customDomains.MaxDomainsPerUser == nil || *customDomains.MaxDomainsPerUser != 5 || customDomains.MaxDomainsPerOrg == nil || *customDomains.MaxDomainsPerOrg != 20 || customDomains.RequireSSL == nil || !bool(*customDomains.RequireSSL) || customDomains.AllowWildcard == nil || bool(*customDomains.AllowWildcard) {
		t.Fatalf("custom-domain defaults = %#v", customDomains)
	}
	if cfg.Server.RateLimit.Read.Requests != 120 || cfg.Server.RateLimit.Read.Window != 60 || cfg.Server.RateLimit.Write.Requests != 10 || cfg.Server.RateLimit.GlobalBurst != 240 {
		t.Fatalf("rate-limit defaults = %#v", cfg.Server.RateLimit)
	}
	if cfg.Server.Maintenance.SelfHealing.RetryInterval != "45s" || cfg.Server.Maintenance.SelfHealing.MaxAttempts != 3 || cfg.Server.Maintenance.Cleanup.DiskThreshold != 85 || cfg.Server.Maintenance.Cleanup.LogRetentionDays != 5 || cfg.Server.Maintenance.Notify.OnEnter == nil || bool(*cfg.Server.Maintenance.Notify.OnEnter) || cfg.Server.Maintenance.Notify.OnExit == nil || !bool(*cfg.Server.Maintenance.Notify.OnExit) {
		t.Fatalf("maintenance settings = %#v", cfg.Server.Maintenance)
	}
	if GetConfigPath() != configPath || Get() != cfg {
		t.Fatal("Load did not record the active config")
	}
}

func TestLoadValidatesCustomUserRoleConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	body := "server:\n  users:\n    roles:\n      available: [admin, moderator, user, readonly]\n      default: readonly\n      permissions:\n        readonly: [read]\n"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatalf("Load valid user role settings: %v", err)
	}
	if cfg.Server.Users.Roles.Default != "readonly" || len(cfg.Server.Users.Roles.Permissions["readonly"]) != 1 {
		t.Fatalf("loaded user roles = %#v", cfg.Server.Users.Roles)
	}
	invalid := strings.Replace(body, "readonly: [read]", "readonly: [unknown]", 1)
	if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFiles(path)
	if err != nil || cfg.Server.Users.Roles.Default != "user" {
		t.Fatalf("invalid custom-role configuration fallback = %#v, error %v", cfg, err)
	}
}

func TestCVEAPIKeyLoadsFromSecretsFile(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "config.yml")
	if err := os.WriteFile(configPath, []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(directory, "secrets.yml")
	secret := "data:\n  cve:\n    api_key: nvd-secret-value\n"
	if err := os.WriteFile(secretPath, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Data.CVE.APIKey != "nvd-secret-value" {
		t.Fatalf("NVD API key was not loaded from secrets.yml")
	}
	if cfg.Data.CVE.Source != "https://services.nvd.nist.gov/rest/json/cves/2.0" || cfg.Data.Trivy.Source != "ghcr.io/aquasecurity/trivy-db:2" {
		t.Fatalf("security dataset sources were not defaulted: %#v", cfg.Data)
	}
}

func TestCVEAPIKeyMigratesOutOfConfiguration(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "config.yml")
	config := "server:\ndata:\n  cve:\n    api_key: inline-nvd-key\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Data.CVE.APIKey != "inline-nvd-key" {
		t.Fatal("migrated NVD API key was not retained in runtime config")
	}
	base, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(base), "inline-nvd-key") || strings.Contains(string(base), "api_key") {
		t.Fatal("NVD API key remained in the application config")
	}
	secrets, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil || !strings.Contains(string(secrets), "inline-nvd-key") {
		t.Fatalf("secrets.yml does not contain the migrated NVD API key: %v", err)
	}
}

func TestSchedulerSettingsValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	body := "server:\n  scheduler:\n    timezone: UTC\n    catch_up_window: 2h\n    tasks:\n      cve_update:\n        schedule: \"0 5 * * *\"\n        enabled: true\n        retry_on_fail: true\n        retry_delay: 5m\n        timeout: 30m\n"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatalf("Load valid scheduler settings: %v", err)
	}
	task := cfg.Server.Scheduler.Tasks["cve_update"]
	if cfg.Server.Scheduler.Timezone != "UTC" || cfg.Server.Scheduler.CatchUpWindow != "2h" || task.Schedule != "0 5 * * *" || task.Enabled == nil || !bool(*task.Enabled) || task.RetryOnFail == nil || !bool(*task.RetryOnFail) || task.RetryDelay != "5m" || task.Timeout != "30m" {
		t.Fatalf("scheduler settings = %#v / %#v", cfg.Server.Scheduler, task)
	}
	invalid := strings.Replace(body, `schedule: "0 5 * * *"`, "schedule: invalid", 1)
	if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFiles(path)
	if err != nil || cfg.Server.Scheduler.Tasks["cve_update"].Schedule != "" {
		t.Fatalf("invalid scheduler schedule fallback = %#v, error %v", cfg, err)
	}
}

func TestOrganizationInviteExpirationValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	valid := "server:\n  orgs:\n    invite_expiration: 14d\n"
	if err := os.WriteFile(path, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil || cfg.Server.Orgs.InviteExpiration != "14d" {
		t.Fatalf("valid organization invite expiration: config=%#v err=%v", cfg, err)
	}
	invalid := "server:\n  orgs:\n    invite_expiration: 2d\n"
	if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFiles(path)
	if err != nil || cfg.Server.Orgs.InviteExpiration != "7d" {
		t.Fatalf("invalid organization invite expiration fallback = %#v, error %v", cfg, err)
	}
}

func TestOrganizationCreationModeValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	for _, mode := range []string{"open", "invite", "admin_only", "disabled"} {
		body := "server:\n  orgs:\n    creation:\n      mode: " + mode + "\n"
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadFiles(path)
		if err != nil || cfg.Server.Orgs.Creation.Mode != mode {
			t.Errorf("valid organization creation mode %q: config=%#v err=%v", mode, cfg, err)
		}
	}
	invalid := "server:\n  orgs:\n    creation:\n      mode: closed\n"
	if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil || cfg.Server.Orgs.Creation.Mode != "open" {
		t.Fatalf("invalid organization creation mode fallback = %#v, error %v", cfg, err)
	}
}

func TestSensitiveValuesCollectsUniqueCredentialsAndSkipsPlaceholders(t *testing.T) {
	cfg := &Config{}
	cfg.Server.Security.EncryptionKey = " encryption-key "
	cfg.Server.Database.Password = "shared-secret"
	cfg.Server.Database.Token = "database-token"
	cfg.Server.Database.URL = "postgres://database"
	cfg.Server.Cache.Password = "shared-secret"
	cfg.Server.Cache.URL = "valkey://cache"
	cfg.Server.Email.Password = "email-password"
	cfg.Server.Notifications.Email.SMTP.Password = "smtp-password"
	cfg.Server.Pages.Contact.CaptchaSecretKey = "captcha-secret"
	cfg.Server.Logs.Remote.Loki.Auth.BearerToken = "loki-token"
	cfg.Server.Logs.Remote.Loki.Auth.Username = "loki-user"
	cfg.Server.Logs.Remote.Loki.Auth.Password = "loki-password"
	cfg.Server.Metrics.Auth.Tokens = map[string]string{"first": "metric-token", "second": "metric-token", "placeholder": "xxxxx", "redacted": "[REDACTED]", "empty": "  "}
	cfg.Server.SSL.LetsEncryptSettings = &LetsEncryptConfig{DNSCredentials: map[string]string{"provider": "dns-secret"}}
	got := cfg.SensitiveValues()
	want := map[string]bool{
		"encryption-key": true, "shared-secret": true, "database-token": true,
		"postgres://database": true, "valkey://cache": true,
		"email-password": true, "smtp-password": true, "captcha-secret": true, "loki-token": true, "loki-user": true,
		"loki-password": true, "metric-token": true, "dns-secret": true,
	}
	if len(got) != len(want) {
		t.Fatalf("SensitiveValues() returned %d values, want %d: %#v", len(got), len(want), got)
	}
	for _, value := range got {
		if !want[value] {
			t.Errorf("SensitiveValues() returned unexpected value %q", value)
		}
		delete(want, value)
	}
	if len(want) != 0 {
		t.Fatalf("SensitiveValues() omitted values: %#v", want)
	}
	if (*Config)(nil).SensitiveValues() != nil {
		t.Fatal("nil configuration returned sensitive values")
	}
}

func TestNotificationWebUIDefaultsAndOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Notifications.WebUI.Position != "top-right" || cfg.Server.Notifications.WebUI.Duration != 3 || cfg.Server.Notifications.WebUI.WarningDuration != 5 || cfg.Server.Notifications.Policy.SSLExpiringDays != 7 || cfg.Server.Notify.DatabaseError.Enabled == nil || !bool(*cfg.Server.Notify.DatabaseError.Enabled) || cfg.Server.Notify.DatabaseError.Failures != 3 || cfg.Server.Notify.DatabaseError.Repeat != "24h" || cfg.Server.Notify.DiskLow.Enabled == nil || !bool(*cfg.Server.Notify.DiskLow.Enabled) || cfg.Server.Notify.DiskLow.ThresholdPercent != 85 || cfg.Server.Notify.DiskLow.Repeat != "24h" {
		t.Fatalf("notification WebUI defaults = %#v", cfg.Server.Notifications.WebUI)
	}
	settings := "server:\n  notifications:\n    ssl_expiring_days: 3\n    webui:\n      position: bottom-left\n      duration: 0\n      warning_duration: 9\n"
	if err := os.WriteFile(path, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Notifications.WebUI.Position != "bottom-left" || cfg.Server.Notifications.WebUI.Duration != 0 || cfg.Server.Notifications.WebUI.WarningDuration != 9 || cfg.Server.Notifications.Policy.SSLExpiringDays != 3 {
		t.Fatalf("configured notification WebUI = %#v", cfg.Server.Notifications.WebUI)
	}
	settings = "server:\n  notifications:\n    ssl_expiring_days: 5\n    webui:\n      position: center\n      duration: -1\n      warning_duration: -2\n"
	if err := os.WriteFile(path, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Notifications.WebUI.Position != "top-right" || cfg.Server.Notifications.WebUI.Duration != 3 || cfg.Server.Notifications.WebUI.WarningDuration != 5 || cfg.Server.Notifications.Policy.SSLExpiringDays != 7 {
		t.Fatalf("invalid notification WebUI values were not defaulted: %#v", cfg.Server.Notifications.WebUI)
	}
}

func TestLoadCanonicalNotificationEmailSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	settings := "server:\n  notify:\n    email:\n      ssl_expiring_days: 3\n      smtp_host: smtp.example.test\n      smtp_port: 2525\n      smtp_username: mailer\n      smtp_tls: starttls\n      from_name: Postelyra\n      from_email: mail@example.test\n      events_backup_complete: true\n      events_welcome: false\n"
	if err := os.WriteFile(path, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Notifications.Policy.SSLExpiringDays != 3 || cfg.Server.Notify.Email.SSLExpiringDays != 3 || !bool(cfg.Server.Notifications.Email.Events["backup_complete"]) || bool(cfg.Server.Notifications.Email.Events["welcome"]) {
		t.Fatalf("canonical notification email settings did not load: notify=%#v notifications=%#v", cfg.Server.Notify.Email, cfg.Server.Notifications.Email)
	}
	if cfg.Server.Notifications.Email.SMTP.Host != "smtp.example.test" || cfg.Server.Notifications.Email.SMTP.Port != 2525 || cfg.Server.Notifications.Email.SMTP.Username != "mailer" || cfg.Server.Notifications.Email.SMTP.TLS != "starttls" || cfg.Server.Notifications.Email.From.Name != "Postelyra" || cfg.Server.Notifications.Email.From.Email != "mail@example.test" {
		t.Fatalf("canonical SMTP and sender settings did not load: %#v", cfg.Server.Notifications.Email)
	}
}

func TestCanonicalNotificationEmailEmptyValuesOverrideLegacy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	settings := "server:\n  notifications:\n    ssl_expiring_days: 3\n    email:\n      smtp:\n        host: legacy.example.test\n        port: 2525\n        username: legacy-user\n        tls: tls\n      from:\n        name: Legacy Sender\n        email: legacy@example.test\n  notify:\n    email:\n      ssl_expiring_days: 0\n      smtp_host: ''\n      smtp_port: 0\n      smtp_username: ''\n      smtp_tls: ''\n      from_name: ''\n      from_email: ''\n"
	if err := os.WriteFile(path, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Notifications.Email.SMTP.Host != "" || cfg.Server.Notifications.Email.SMTP.Port != 587 || cfg.Server.Notifications.Email.SMTP.Username != "" || cfg.Server.Notifications.Email.SMTP.TLS != "auto" || cfg.Server.Notifications.Email.From.Name != "postelyra" || cfg.Server.Notifications.Email.From.Email == "legacy@example.test" || cfg.Server.Notifications.Policy.SSLExpiringDays != 7 {
		t.Fatalf("explicit canonical empty values did not override legacy settings: %#v", cfg.Server.Notifications.Email)
	}
}

func TestLoadCanonicalNotificationSMTPPasswordSecret(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  notify:\n    email:\n      smtp_host: smtp.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("server:\n  notify:\n    email:\n      smtp_password: canonical-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Notifications.Email.SMTP.Password != "canonical-secret" {
		t.Fatalf("canonical SMTP password was not loaded from secrets.yml")
	}
}

func TestLoadDefaultsMaintenanceSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Maintenance.SelfHealing.RetryInterval != "30s" || cfg.Server.Maintenance.Cleanup.DiskThreshold != 90 || cfg.Server.Maintenance.Cleanup.LogRetentionDays != 7 || cfg.Server.Maintenance.Notify.OnEnter == nil || !bool(*cfg.Server.Maintenance.Notify.OnEnter) || cfg.Server.Maintenance.Notify.OnExit == nil || !bool(*cfg.Server.Maintenance.Notify.OnExit) {
		t.Fatalf("maintenance defaults = %#v", cfg.Server.Maintenance)
	}
}

func TestLoadSecurityReportRetentionDefaultsAndOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Security.Reports.RetentionDays != 365 {
		t.Fatalf("default security report retention = %d, want 365", cfg.Server.Security.Reports.RetentionDays)
	}
	contents = "security:\n  reports:\n    retention_days: 45\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Security.Reports.RetentionDays != 45 {
		t.Fatalf("configured security report retention = %d, want 45", cfg.Server.Security.Reports.RetentionDays)
	}
}

func TestLoadWebSecuritySettingsAndKeyserverValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Web.Security.ReportURL != "https://github.com/webappsgo/postelyra/security/advisories/new" || len(cfg.Web.Security.Keyservers) != 1 || cfg.Web.Security.Keyservers[0] != "keys.openpgp.org" {
		t.Fatalf("default web security settings = %#v", cfg.Web.Security)
	}
	contents := "server:\nweb:\n  security:\n    report_url: https://github.com/example/project/security/advisories/new\n    expires: 2027-01-01\n    keyservers:\n      - keys.openpgp.org\n      - https://keys.openpgp.org\n      - keys.openpgp.org\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Web.Security.ReportURL != "https://github.com/example/project/security/advisories/new" || cfg.Web.Security.Expires != "2027-01-01T00:00:00Z" || len(cfg.Web.Security.Keyservers) != 1 || cfg.Web.Security.Keyservers[0] != "keys.openpgp.org" {
		t.Fatalf("configured web security settings = %#v", cfg.Web.Security)
	}
}

func TestLoadAuthenticationTTLs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  auth:\n    password_reset_ttl: 2h\n    email_verify_ttl: 72h\n    partial_session_ttl: 7m\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Auth.PasswordResetTTL != "2h" || cfg.Server.Auth.EmailVerifyTTL != "72h" || cfg.Server.Auth.PartialSessionTTL != "7m" {
		t.Fatalf("auth token TTLs = reset %q, verify %q, partial %q", cfg.Server.Auth.PasswordResetTTL, cfg.Server.Auth.EmailVerifyTTL, cfg.Server.Auth.PartialSessionTTL)
	}
	contents = "server:\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Auth.PasswordResetTTL != "1h" || cfg.Server.Auth.EmailVerifyTTL != "48h" || cfg.Server.Auth.PartialSessionTTL != "5m" {
		t.Fatalf("default auth token TTLs = reset %q, verify %q, partial %q", cfg.Server.Auth.PasswordResetTTL, cfg.Server.Auth.EmailVerifyTTL, cfg.Server.Auth.PartialSessionTTL)
	}
}

func TestLoadEncryptsDNSProviderCredentialsAndDecryptsInMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	secret := "operator-api-token"
	contents := "security:\n  encryption_key: " + key + "\nserver:\n  fqdn: panel.example.net\n  ssl:\n    letsencrypt:\n      enabled: true\n      email: admin@example.net\n      challenge: dns-01\n      dns_provider: cloudflare\n      dns_credentials:\n        CF_DNS_API_TOKEN: " + secret + "\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	settings := cfg.Server.SSL.LetsEncryptSettings
	if settings == nil || !bool(settings.Enabled) || cfg.Server.SSL.ACMEEmail() != "admin@example.net" || settings.Challenge != "dns-01" || settings.DNSProvider != "cloudflare" || !strings.HasPrefix(settings.DNSCredentials["CF_DNS_API_TOKEN"], "enc:v1:") {
		t.Fatalf("loaded ACME DNS settings = %#v", cfg.Server.SSL)
	}
	decrypted, err := settings.DecryptedDNSCredentials(cfg.Server.Security.EncryptionKey)
	if err != nil || decrypted["CF_DNS_API_TOKEN"] != secret {
		t.Fatalf("decrypted ACME DNS credentials = %#v, %v", decrypted, err)
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(filepath.Dir(path), "secrets.yml")
	secretData, err := os.ReadFile(secretPath)
	if err != nil || strings.Contains(string(stored), secret) || strings.Contains(string(stored), "dns_credentials:") || !strings.Contains(string(secretData), "enc:v1:") || strings.Contains(string(secretData), secret) {
		t.Fatalf("DNS credential was not migrated into encrypted secrets.yml: server=%s secrets=%s err=%v", stored, secretData, err)
	}
	if _, err := LoadFiles(path); err != nil {
		t.Fatalf("reload encrypted DNS credential: %v", err)
	}
	updatedSecret := "updated-api-token"
	if err := UpdateDNSCredentials(map[string]string{"CF_DNS_API_TOKEN": updatedSecret}); err != nil {
		t.Fatalf("UpdateDNSCredentials: %v", err)
	}
	stored, err = os.ReadFile(path)
	secretData, secretErr := os.ReadFile(secretPath)
	if err != nil || secretErr != nil || strings.Contains(string(stored), updatedSecret) || strings.Contains(string(secretData), updatedSecret) || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatalf("updated DNS credentials are not encrypted: server=%s secrets=%s err=%v secret_err=%v", stored, secretData, err, secretErr)
	}
	cfg, err = LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err = cfg.Server.SSL.LetsEncryptSettings.DecryptedDNSCredentials(cfg.Server.Security.EncryptionKey)
	if err != nil || decrypted["CF_DNS_API_TOKEN"] != updatedSecret {
		t.Fatalf("updated DNS credentials reload = %#v, %v", decrypted, err)
	}
}

func TestCustomDomainLimitsIgnoreUndeclaredEnvironmentOverrides(t *testing.T) {
	t.Setenv("POSTELYRA_CUSTOM_DOMAINS_MAX_PER_USER", "0")
	t.Setenv("POSTELYRA_CUSTOM_DOMAINS_MAX_PER_ORG", "1")
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  features:\n    custom_domains:\n      max_domains_per_user: 3\n      max_domains_per_org: 0\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	customDomains := cfg.Server.Features.CustomDomains
	if customDomains.MaxDomainsPerUser == nil || *customDomains.MaxDomainsPerUser != 3 || customDomains.MaxDomainsPerOrg == nil || *customDomains.MaxDomainsPerOrg != 0 {
		t.Fatalf("undeclared custom-domain environment variables changed saved values: %#v", customDomains)
	}
}

func TestLoadConfiguresRateLimitPolicies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  rate_limit:\n    read:\n      requests: 75\n      window: 30\n    write:\n      requests: 0\n      window: -1\n    global_burst: 150\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.RateLimit.Read.Requests != 75 || cfg.Server.RateLimit.Read.Window != 30 || cfg.Server.RateLimit.GlobalBurst != 150 || cfg.Server.RateLimit.Write.Requests != 10 || cfg.Server.RateLimit.Write.Window != 60 {
		t.Fatalf("configured rate-limit policies = %#v", cfg.Server.RateLimit)
	}
}

func TestLoadConfiguresSecurityTokenPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "security:\n  tokens:\n    default_expiry: 0\n    max_expiry: 365d\n    rotation_reminder: 90d\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	policy := cfg.Server.Security.Tokens
	if policy.DefaultExpiry != "0" || policy.MaxExpiry != "365d" || policy.RotationReminder != "90d" {
		t.Fatalf("security token policy = %#v", policy)
	}
}

func TestLoadConfiguresRootHealthAlias(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  healthz:\n    root:\n      enabled: yes\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bool(cfg.Server.Healthz.Root.Enabled) {
		t.Fatal("root health alias setting was not parsed")
	}
}

func TestUpdateAdminSettingsPersistsValidatedSettingsAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := "# keep this operator note\nserver:\n  healthz:\n    root:\n      enabled: true\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles(path); err != nil {
		t.Fatal(err)
	}
	restart, err := UpdateAdminSettings(AdminSettings{AppName: "Mail Operations", FQDN: "mx.example.test", Address: "127.0.0.1", Port: 64581, Mode: "debug", Timezone: "UTC", Daemonize: true, PIDFile: false})
	if err != nil || !restart {
		t.Fatalf("UpdateAdminSettings restart=%v err=%v", restart, err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), "# keep this operator note") || !strings.Contains(string(updated), "enabled: true") {
		t.Fatalf("unrelated configuration content was not preserved: %s", updated)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("updated config mode=%v err=%v", info.Mode().Perm(), err)
	}
	loaded, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.AppName != "Mail Operations" || loaded.Server.FQDN != "mx.example.test" || loaded.Server.Address != "127.0.0.1" || loaded.Server.Port != 64581 || loaded.Server.Mode != "debug" || loaded.Server.Timezone != "UTC" || !bool(loaded.Server.Healthz.Root.Enabled) || !bool(loaded.Server.Daemonize) || loaded.Server.PIDFile == nil || bool(*loaded.Server.PIDFile) {
		t.Fatalf("updated settings did not round-trip: %#v", loaded.Server)
	}
}

func TestUpdateAdminSettingsRejectsInvalidValuesWithoutWriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles(path); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = UpdateAdminSettings(AdminSettings{AppName: "x", Address: "0.0.0.0", Port: 70000, Mode: "other", Timezone: "Mars/Olympus"})
	if err == nil {
		t.Fatal("invalid settings were accepted")
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil || string(after) != string(before) {
		t.Fatalf("invalid settings changed config: readErr=%v before=%s after=%s", readErr, before, after)
	}
}

func TestLoadUsesConfiguredAPIVersionAndRejectsInvalidVersion(t *testing.T) {
	for _, test := range []struct {
		name    string
		version string
		want    string
	}{
		{name: "configured", version: "v2", want: "v2"},
		{name: "invalid", version: "../v2", want: "v1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.yml")
			contents := "server:\n  api_version: " + test.version + "\n"
			if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFiles(path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Server.APIVersion != test.want {
				t.Fatalf("API version = %q, want %q", cfg.Server.APIVersion, test.want)
			}
		})
	}
}

func TestReservedAdminRouteNames(t *testing.T) {
	for _, username := range []string{"settings", "DOMAINS", "mail", "search", "notifications", "users"} {
		if !IsReservedAdminUsername(username) {
			t.Errorf("IsReservedAdminUsername(%q) = false", username)
		}
	}
	for _, username := range []string{"administrator", "mail-operator", "panel.user"} {
		if IsReservedAdminUsername(username) {
			t.Errorf("IsReservedAdminUsername(%q) = true", username)
		}
	}
}

func TestPreferencesCannotBeAdminPath(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  admin_path: preferences\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.AdminPath != "administration" {
		t.Fatalf("admin_path = %q, want safe default", cfg.Server.AdminPath)
	}
}

func TestReservedIdentityNamesFollowSharedNamespaceRules(t *testing.T) {
	for _, name := range []string{"api", "@me", "ADMIN", "administrator1", "ａｄｍｉｎ", ".hidden", "_private", "manual.txt", "manifest.webmanifest"} {
		if !IsReservedIdentityName(name) {
			t.Errorf("IsReservedIdentityName(%q) = false", name)
		}
	}
	for _, name := range []string{"mail-operator", "ordinary-user", "acme-corp"} {
		if IsReservedIdentityName(name) {
			t.Errorf("IsReservedIdentityName(%q) = true", name)
		}
	}
}

func TestLoadRepairsPublicSecretsAndUsesLastGoodBaseOnMalformedYAML(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: debug\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("server: {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load public secrets: %v", err)
	}
	if got := loaded.Server.Mode; got != "debug" {
		t.Fatalf("loaded mode = %q, want debug", got)
	}
	secretInfo, err := os.Stat(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := secretInfo.Mode().Perm(); got != 0600 {
		t.Fatalf("secrets.yml mode = %04o, want 0600", got)
	}
	if err := os.WriteFile(configPath, []byte("server: [unterminated\n"), 0600); err != nil {
		t.Fatal(err)
	}
	recovered, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load malformed replacement using last good configuration: %v", err)
	}
	if got := recovered.Server.Mode; got != "debug" {
		t.Fatalf("recovered mode = %q, want last good value debug", got)
	}
}

func TestLoadUsesLastGoodBaseWhenBasePathIsUnavailable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  mode: debug\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFiles(path); err != nil {
		t.Fatalf("load initial configuration: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadFiles(path)
	if err != nil {
		t.Fatalf("load using cached configuration: %v", err)
	}
	if loaded.Server.Mode != "debug" {
		t.Fatalf("loaded mode = %q, want cached value debug", loaded.Server.Mode)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatal("unavailable configuration path was modified")
	}
}

func TestLoadUsesDefaultsWhenUnavailableBaseHasNoLastGoodCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadFiles(path)
	if err != nil {
		t.Fatalf("load with unavailable base and defaults: %v", err)
	}
	if loaded.Server.Mode != "production" {
		t.Fatalf("loaded mode = %q, want built-in default production", loaded.Server.Mode)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatal("unavailable configuration path was modified")
	}
}

func TestLoadUsesDefaultsForConfigurationValueTypeErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  mode: debug\n  port: invalid\ndb:\n  driver: sqlite\n  name: ':memory:'\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatalf("Load invalid port with defaults: %v", err)
	}
	if cfg.Server.Port <= 0 || cfg.Server.Database.Driver != "sqlite" || cfg.Server.Database.Name != ":memory:" || cfg.Server.Mode != "debug" {
		t.Fatalf("configuration defaults = %#v", cfg.Server)
	}
}

func TestLoadRecoversInvalidSecretConfigurationAndMetricsTokens(t *testing.T) {
	for _, test := range []struct {
		name    string
		secrets string
	}{
		{name: "invalid metrics token", secrets: "server:\n  metrics:\n    auth:\n      tokens:\n        prometheus: invalid\n"},
		{name: "invalid encryption key", secrets: "security:\n  encryption_key: invalid\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			configPath := filepath.Join(directory, "server.yml")
			if err := os.WriteFile(configPath, []byte("server:\n  mode: debug\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), []byte(test.secrets), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFiles(configPath)
			if err != nil {
				t.Fatalf("Load with invalid secret configuration: %v", err)
			}
			if cfg.Server.Mode != "debug" {
				t.Fatalf("server mode = %q, want debug", cfg.Server.Mode)
			}
			key, err := base64.StdEncoding.DecodeString(cfg.Server.Security.EncryptionKey)
			if err != nil || len(key) != 32 {
				t.Fatalf("encryption key length = %d, error = %v", len(key), err)
			}
			for name, token := range cfg.Server.Metrics.Auth.Tokens {
				if !validMetricsToken(token) {
					t.Errorf("metrics token %q is invalid", name)
				}
			}
			if len(cfg.Server.Metrics.Auth.Tokens) != 3 {
				t.Fatalf("metrics token count = %d, want 3", len(cfg.Server.Metrics.Auth.Tokens))
			}
		})
	}
}

func TestLoadMalformedSecretsPreservesFileAndFailsClosedWithoutCachedCopy(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: debug\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(directory, "secrets.yml")
	malformed := []byte("server: [unterminated\n")
	if err := os.WriteFile(secretPath, malformed, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("LoadFiles with malformed secrets: %v", err)
	}
	if !cfg.SecretsUnreadable {
		t.Fatal("SecretsUnreadable = false, want true without a cached copy")
	}
	if cfg.Server.Token != "" {
		t.Fatal("operator token was generated or loaded while secrets were unreadable")
	}
	after, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, malformed) {
		t.Fatal("malformed secrets.yml was modified")
	}
}

func TestLoadMalformedSecretsUsesLastGoodCopyWithoutRewritingFile(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: debug\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(directory, "secrets.yml")
	good := []byte("server:\n  token: adm_0123456789ABCDEFGHIJKLMNOPQRSTUV\nsecurity:\n  encryption_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n  encryption_key_version: 1\n")
	if err := os.WriteFile(secretPath, good, 0600); err != nil {
		t.Fatal(err)
	}
	initial, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("LoadFiles valid secrets: %v", err)
	}
	malformed := []byte("server: [unterminated\n")
	if err := os.WriteFile(secretPath, malformed, 0600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("LoadFiles malformed replacement: %v", err)
	}
	if reloaded.SecretsUnreadable {
		t.Fatal("SecretsUnreadable = true with a cached good copy")
	}
	if !reloaded.SecretsStale {
		t.Fatal("SecretsStale = false with malformed on-disk secrets and a cached copy")
	}
	if reloaded.Server.Token != initial.Server.Token || reloaded.Server.Security.EncryptionKey != initial.Server.Security.EncryptionKey {
		t.Fatal("last good secrets were not retained")
	}
	after, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, malformed) {
		t.Fatal("malformed secrets.yml was rewritten with the cached copy")
	}
}

func TestLoadUnreadableSecretsFailsClosedWithoutCachedCopy(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: debug\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(directory, "secrets.yml")
	if err := os.Mkdir(secretPath, 0700); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("LoadFiles with unreadable secrets: %v", err)
	}
	if !cfg.SecretsUnreadable {
		t.Fatal("SecretsUnreadable = false without a cached copy")
	}
	if cfg.Server.Token != "" {
		t.Fatal("operator token was generated while secrets were unreadable")
	}
	if info, err := os.Stat(secretPath); err != nil || !info.IsDir() {
		t.Fatalf("unreadable secrets path was changed: info=%v, error=%v", info, err)
	}
}

func TestLoadUnreadableSecretsKeepsLastGoodCopy(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: debug\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(directory, "secrets.yml")
	good := []byte("server:\n  token: adm_0123456789ABCDEFGHIJKLMNOPQRSTUV\nsecurity:\n  encryption_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n  encryption_key_version: 1\n")
	if err := os.WriteFile(secretPath, good, 0600); err != nil {
		t.Fatal(err)
	}
	initial, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("LoadFiles valid secrets: %v", err)
	}
	if err := os.Remove(secretPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(secretPath, 0700); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("LoadFiles unreadable replacement: %v", err)
	}
	if reloaded.SecretsUnreadable || !reloaded.SecretsStale {
		t.Fatalf("secret fallback flags = unreadable:%t stale:%t", reloaded.SecretsUnreadable, reloaded.SecretsStale)
	}
	if reloaded.Server.Token != initial.Server.Token || reloaded.Server.Security.EncryptionKey != initial.Server.Security.EncryptionKey {
		t.Fatal("last good secrets were not retained")
	}
	if info, err := os.Stat(secretPath); err != nil || !info.IsDir() {
		t.Fatalf("unreadable secrets path was modified: info=%v, error=%v", info, err)
	}
}

func TestLoadUsesDefaultsForInvalidCertificateAndCVEValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "data:\n  cve:\n    filter_by_cpe: true\nserver:\n  ssl:\n    letsencrypt:\n      domains: [\"invalid domain\"]\n      challenge: dns-01\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatalf("Load invalid certificate and CVE settings: %v", err)
	}
	if cfg.Data.CVE.FilterByCPE {
		t.Fatal("unsupported CPE filtering was not reset to its default")
	}
	if cfg.Server.SSL.LetsEncryptSettings == nil {
		t.Fatal("Let's Encrypt settings were not loaded")
	}
	if len(cfg.Server.SSL.LetsEncryptSettings.Domains) != 0 || cfg.Server.SSL.LetsEncryptSettings.Challenge != "http-01" {
		t.Fatalf("certificate setting defaults = %#v", cfg.Server.SSL.LetsEncryptSettings)
	}
}

func TestGeoIPDefaultsAndCountryCodeValidation(t *testing.T) {
	dir := t.TempDir()
	defaultPath := filepath.Join(dir, "default.yml")
	if err := os.WriteFile(defaultPath, []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	defaultConfig, err := LoadFiles(defaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(defaultConfig.Server.GeoIP.DenyCountries) != 0 || len(defaultConfig.Server.GeoIP.AllowCountries) != 0 {
		t.Fatal("GeoIP country rules should default to empty lists")
	}
	explicitPath := filepath.Join(dir, "explicit.yml")
	if err := os.WriteFile(explicitPath, []byte("server:\n  geoip:\n    enabled: false\n    deny_countries: [cn, invalid, RU]\n    allow_countries: [us]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	explicitConfig, err := LoadFiles(explicitPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(explicitConfig.Server.GeoIP.DenyCountries, ",") != "CN,RU" || strings.Join(explicitConfig.Server.GeoIP.AllowCountries, ",") != "US" {
		t.Fatalf("validated GeoIP config = %#v", explicitConfig.Server.GeoIP)
	}
}

func TestUpdateBrandingSettingsWritesAreaFileAndPreservesOtherKeys(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	areaDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(areaDir, 0755); err != nil {
		t.Fatal(err)
	}
	brandingPath := filepath.Join(areaDir, "branding.yml")
	if err := os.WriteFile(brandingPath, []byte("server:\n  branding:\n    content:\n      about: kept\n  seo:\n    verification:\n      google: token\nweb:\n  ui:\n    density: compact\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := BrandingSettings{
		Branding: BrandingConfig{Title: "Mail Operations", Tagline: "Reliable mail", Description: "Mail management", Logo: "https://example.test/logo.png", Favicon: "icon.svg"},
		SEO:      SEOConfig{Keywords: []string{"mail", "hosting"}, Author: "Example Org", OGImage: "https://example.test/share.png", TwitterHandle: "@mail", TitleSeparator: " | ", MetaTags: map[string]string{"color-scheme": "light"}, Canonical: "https://example.test", NoIndex: true, OpenGraph: OpenGraphConfig{Enabled: true, Type: "website"}, Twitter: TwitterCardConfig{Enabled: true, Card: "summary_large_image"}},
		UI:       UIConfig{Theme: "light", Accent: "#1177AA"},
	}
	if err := UpdateBrandingSettings(settings); err != nil {
		t.Fatalf("UpdateBrandingSettings: %v", err)
	}
	fileInfo, err := os.Stat(brandingPath)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fileInfo.Mode().Perm(); mode != 0600 {
		t.Fatalf("branding.yml mode = %04o, want 0600", mode)
	}
	dirInfo, err := os.Stat(areaDir)
	if err != nil {
		t.Fatal(err)
	}
	if mode := dirInfo.Mode().Perm(); mode != 0700 {
		t.Fatalf("server.d mode = %04o, want 0700", mode)
	}
	data, err := os.ReadFile(brandingPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, preserved := range []string{"about: kept", "google: token", "density: compact"} {
		if !strings.Contains(string(data), preserved) {
			t.Errorf("branding.yml lost %q: %s", preserved, data)
		}
	}
	loaded, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load saved branding: %v", err)
	}
	if loaded.Server.Branding.Title != "Mail Operations" || loaded.Server.SEO.OpenGraph.Type != "website" || loaded.Server.SEO.MetaTags["color-scheme"] != "light" || loaded.Web.UI.Theme != "light" {
		t.Fatalf("loaded branding settings = %#v / %#v / %#v", loaded.Server.Branding, loaded.Server.SEO, loaded.Web.UI)
	}
	for _, invalid := range []BrandingSettings{
		{Branding: BrandingConfig{Title: "Invalid"}, UI: UIConfig{Theme: "neon"}},
		{Branding: BrandingConfig{Title: "Invalid"}, SEO: SEOConfig{Canonical: "http://example.test"}, UI: UIConfig{Theme: "dark"}},
		{Branding: BrandingConfig{Title: "Invalid"}, SEO: SEOConfig{MetaTags: map[string]string{"description": "shadow"}}, UI: UIConfig{Theme: "dark"}},
	} {
		if err := UpdateBrandingSettings(invalid); err == nil {
			t.Errorf("UpdateBrandingSettings accepted invalid input: %#v", invalid)
		}
	}
}

func TestDatabaseDSNBuilders(t *testing.T) {
	pg := DatabaseConfig{Driver: "pgx", Host: "db.example", Port: 5432, Name: "mail", Username: "a user", Password: "p@ss", SSLMode: "require"}
	dsn := pg.DSN()
	for _, part := range []string{"postgres://", "db.example:5432", "/mail", "sslmode=require"} {
		if !strings.Contains(dsn, part) {
			t.Errorf("Postgres DSN %q missing %q", dsn, part)
		}
	}
	sqliteConfig := DatabaseConfig{Driver: "sqlite", Name: "/tmp/db.sqlite"}
	if sqlite := sqliteConfig.DSN(); sqlite != "/tmp/db.sqlite" {
		t.Errorf("SQLite DSN = %q", sqlite)
	}
	defaultSQLiteConfig := DatabaseConfig{Driver: "sqlite"}
	defaultSQLite := defaultSQLiteConfig.DSN()
	wantDefaultSQLite := filepath.Join(paths.GetDefaultPaths().DBDir, "server.db")
	if defaultSQLite != wantDefaultSQLite {
		t.Errorf("default SQLite DSN = %q, want %q", defaultSQLite, wantDefaultSQLite)
	}
	mysqlConfig := DatabaseConfig{Driver: "mysql", Username: "u", Password: "p", Host: "db", Port: 3306, Name: "mail"}
	mysql := mysqlConfig.DSN()
	if !strings.HasPrefix(mysql, "u:p@tcp(db:3306)/mail?") {
		t.Errorf("MySQL DSN = %q", mysql)
	}
	mysqlSocketConfig := DatabaseConfig{Driver: "mysql", Username: "u", Password: "p", Host: "/run/mysql/mysql.sock", Name: "mail"}
	mysqlSocket, err := mysqlDriver.ParseDSN(mysqlSocketConfig.DSN())
	if err != nil || mysqlSocket.Net != "unix" || mysqlSocket.Addr != "/run/mysql/mysql.sock" || mysqlSocket.DBName != "mail" {
		t.Errorf("MySQL Unix socket DSN = %#v, err %v", mysqlSocket, err)
	}
	mysqlURLConfig := DatabaseConfig{Driver: "mysql", URL: "mysql://u%40ser:p%40ss@db.example/mail?tls=true"}
	mysqlURL := mysqlURLConfig.DSN()
	parsedMySQL, err := mysqlDriver.ParseDSN(mysqlURL)
	if err != nil || parsedMySQL.User != "u@ser" || parsedMySQL.Passwd != "p@ss" || parsedMySQL.Addr != "db.example:3306" || parsedMySQL.DBName != "mail" || parsedMySQL.TLSConfig != "skip-verify" {
		t.Errorf("MySQL URL DSN = %q, parsed %#v, err %v", mysqlURL, parsedMySQL, err)
	}
	libsqlConfig := DatabaseConfig{Driver: "libsql", URL: "libsql://db.example/main?region=us", Token: "token&with=query"}
	libsqlDSN, err := url.Parse(libsqlConfig.DSN())
	if err != nil || libsqlDSN.Query().Get("authToken") != "" || libsqlDSN.Query().Get("region") != "us" {
		t.Errorf("libSQL DSN did not keep authentication separate and preserve public URL parameters: %q, %v", libsqlConfig.DSN(), err)
	}
	sqlserverConfig := DatabaseConfig{Driver: "sqlserver", Host: "db.example", Username: "user name", Password: "p@ss", Name: "mail"}
	sqlserver := sqlserverConfig.DSN()
	if !strings.HasPrefix(sqlserver, "sqlserver://user%20name:p%40ss@db.example:1433?") || !strings.Contains(sqlserver, "database=mail") {
		t.Errorf("SQL Server DSN did not escape credentials or apply defaults: %q", sqlserver)
	}
	mssqlURLConfig := DatabaseConfig{Driver: "sqlserver", URL: "mssql://db.example/mail?encrypt=true"}
	mssqlURL, err := url.Parse(mssqlURLConfig.DSN())
	if err != nil || mssqlURL.Scheme != "sqlserver" || mssqlURL.Query().Get("encrypt") != "true" {
		t.Errorf("MSSQL URL was not normalized for the SQL Server driver: %#v, %v", mssqlURL, err)
	}
}

func TestSecretsGenerateEncryptionKeyAndEncryptBackupPassword(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	secretsPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: sqlite\n  name: ':memory:'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, []byte("server:\n  backup:\n    encryption_password: backup-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Security.EncryptionKey == "" || cfg.Server.Security.EncryptionKeyVersion != 1 {
		t.Fatalf("server encryption key was not initialized: version=%d", cfg.Server.Security.EncryptionKeyVersion)
	}
	encrypted, err := EncryptSecret(cfg.Server.Security.EncryptionKey, "backup-secret")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(encrypted, "backup-secret") {
		t.Fatal("encrypted secret contains plaintext")
	}
	decrypted, err := DecryptSecret(cfg.Server.Security.EncryptionKey, encrypted)
	if err != nil || decrypted != "backup-secret" {
		t.Fatalf("DecryptSecret() = (%q, %v)", decrypted, err)
	}
	if _, err := DecryptSecret("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=", encrypted); err == nil {
		t.Fatal("DecryptSecret accepted a different encryption key")
	}
	data, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 || !strings.Contains(string(data), "encryption_key:") || !strings.Contains(string(data), "enc:v1:") || strings.Contains(string(data), "backup-secret") {
		t.Fatalf("generated secrets file has invalid contents or permissions: mode=%v", info.Mode().Perm())
	}
}

func TestLoadMovesInlineSecretsIntoPrivateSecretsFile(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	secretsPath := filepath.Join(dir, "secrets.yml")
	key := "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
	contents := "security:\n  encryption_key: " + key + "\n  encryption_key_version: 1\nserver:\n  backup:\n    encryption_password: backup-password\ndb:\n  driver: sqlite\n  name: ':memory:'\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatal(err)
	}
	configData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(configData), "encryption_key") || strings.Contains(string(configData), "backup-password") {
		t.Fatalf("inline secrets remain in server config: %s", configData)
	}
	secretData, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretData), "backup-password") || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatalf("backup password was not encrypted in secrets file: %s", secretData)
	}
	index := strings.Index(string(secretData), "enc:v1:")
	encrypted := strings.TrimSpace(strings.SplitN(string(secretData[index:]), "\n", 2)[0])
	password, err := DecryptSecret(cfg.Server.Security.EncryptionKey, encrypted)
	if err != nil || password != "backup-password" {
		t.Fatalf("decrypted migrated backup password = (%q, %v)", password, err)
	}
}

func TestSSLConfigACMECompatibilityAndOverrides(t *testing.T) {
	legacy := SSLConfig{LetsEncrypt: true, Email: " legacy@example.test ", Staging: true, Enabled: true}
	if !bool(legacy.ACMEEnabled()) || legacy.ACMEEmail() != "legacy@example.test" || !bool(legacy.ACMEStaging()) || legacy.ACMEChallenge() != "tls-alpn-01" {
		t.Fatalf("legacy ACME settings were not resolved: enabled=%v email=%q staging=%v challenge=%q", legacy.ACMEEnabled(), legacy.ACMEEmail(), legacy.ACMEStaging(), legacy.ACMEChallenge())
	}
	nested := SSLConfig{LetsEncrypt: false, Email: "legacy@example.test", Staging: false, Enabled: false, LetsEncryptSettings: &LetsEncryptConfig{
		Enabled: true, Email: " nested@example.test ", Staging: true, Challenge: " dns-01 ",
	}}
	if !bool(nested.ACMEEnabled()) || nested.ACMEEmail() != "nested@example.test" || !bool(nested.ACMEStaging()) || nested.ACMEChallenge() != "dns-01" {
		t.Fatalf("nested ACME settings did not override legacy settings: enabled=%v email=%q staging=%v challenge=%q", nested.ACMEEnabled(), nested.ACMEEmail(), nested.ACMEStaging(), nested.ACMEChallenge())
	}
	if got := (SSLConfig{}).ACMEChallenge(); got != "http-01" {
		t.Fatalf("default ACME challenge = %q", got)
	}
}

func TestLoadDualPortAndInvalidPortFallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: \"8090,8443\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Port != 8090 || cfg.Server.HTTPSPort != 8443 {
		t.Fatalf("dual port settings = HTTP %d, HTTPS %d", cfg.Server.Port, cfg.Server.HTTPSPort)
	}
	encoded, err := yaml.Marshal(cfg)
	if err != nil || !strings.Contains(string(encoded), "port: \"8090,8443\"") {
		t.Fatalf("dual port configuration did not serialize as a string: %s, %v", encoded, err)
	}
	if httpPort, httpsPort, err := ParsePortSpec(" 80, 443 "); err != nil || httpPort != 80 || httpsPort != 443 {
		t.Fatalf("ParsePortSpec = %d, %d, %v", httpPort, httpsPort, err)
	}
	if _, _, err := ParsePortSpec("80,80"); err == nil {
		t.Fatal("ParsePortSpec accepted duplicate ports")
	}
	if err := os.WriteFile(path, []byte("server:\n  port: \"invalid,8443\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFiles(path)
	if err != nil {
		t.Fatalf("invalid port prevented startup: %v", err)
	}
	if cfg.Server.Port < 64000 || cfg.Server.Port > 64999 || cfg.Server.HTTPSPort != 0 {
		t.Fatalf("invalid port fallback = HTTP %d, HTTPS %d", cfg.Server.Port, cfg.Server.HTTPSPort)
	}
}

func TestNormalizeAllowlistCIDR(t *testing.T) {
	tests := []struct {
		input string
		want  string
		valid bool
	}{
		{input: "192.0.2.5", want: "192.0.2.5/32", valid: true},
		{input: "2001:db8::1", want: "2001:db8::1/128", valid: true},
		{input: "192.0.2.17/24", want: "192.0.2.0/24", valid: true},
		{input: "2001:db8:1::7/48", want: "2001:db8:1::/48", valid: true},
		{input: "10.0.0.0/8", want: "10.0.0.0/8", valid: true},
		{input: "2001:db8::/16", want: "2001::/16", valid: true},
		{input: "0.0.0.0/7", valid: false},
		{input: "::/15", valid: false},
		{input: "not-an-ip", valid: false},
		{input: "fe80::1%eth0", valid: false},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			got, err := NormalizeAllowlistCIDR(test.input)
			if test.valid && (err != nil || got != test.want) {
				t.Fatalf("NormalizeAllowlistCIDR(%q) = %q, %v; want %q", test.input, got, err, test.want)
			}
			if !test.valid && err == nil {
				t.Fatalf("NormalizeAllowlistCIDR(%q) = %q, want error", test.input, got)
			}
		})
	}
}

func TestLoadNormalizesAllowlistAndSkipsInvalidEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "security:\n  allowlist:\n    - cidr: 198.51.100.7\n      description: CI host\n    - cidr: 2001:db8::1/64\n    - cidr: 0.0.0.0/0\n    - cidr: invalid\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	entries := cfg.Server.Security.Allowlist
	if len(entries) != 2 || entries[0].CIDR != "198.51.100.7/32" || entries[0].Description != "CI host" || entries[1].CIDR != "2001:db8::/64" || entries[1].Description != "(no description)" {
		t.Fatalf("normalized allowlist entries = %#v", entries)
	}
}

func TestUpdateAllowlistConfigPreservesSecuritySettings(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	area := filepath.Join(directory, "server.d")
	if err := os.Mkdir(area, 0700); err != nil {
		t.Fatal(err)
	}
	securityPath := filepath.Join(area, "security.yml")
	if err := os.WriteFile(securityPath, []byte("rate_limit:\n  global_burst: 90\nsecurity:\n  reports:\n    retention_days: 120\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := GetConfigPath()
	SetConfigPath(configPath)
	t.Cleanup(func() { SetConfigPath(previousPath) })
	if err := UpdateAllowlistConfig([]AllowlistConfigEntry{{CIDR: "192.0.2.7", Description: "  deploy runner  "}}); err != nil {
		t.Fatalf("UpdateAllowlistConfig: %v", err)
	}
	data, err := os.ReadFile(securityPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"global_burst: 90", "retention_days: 120", "cidr: 192.0.2.7/32", "description: deploy runner"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("security.yml does not contain %q: %s", expected, data)
		}
	}
}

func TestCacheURLEnvironmentDoesNotOverrideSavedConfiguration(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  cache:\n    type: valkey\n    url: valkey://saved.internal:6379/0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CACHE_URL", "valkey://replacement.internal:6379/0")
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Cache.URL != "valkey://saved.internal:6379/0" {
		t.Fatalf("cache URL = %q, want saved URL", cfg.Server.Cache.URL)
	}
}

func TestCacheUnixSocketURLSelectsValkey(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  cache:\n    url: unix:///run/valkey/valkey.sock\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Cache.Type != "valkey" {
		t.Fatalf("cache type = %q, want valkey", cfg.Server.Cache.Type)
	}
}

func TestWebHeaderClearSiteDataDefaultsAndOverride(t *testing.T) {
	for _, test := range []struct {
		name string
		yaml string
		want bool
	}{
		{name: "default", want: true},
		{name: "explicitly disabled", yaml: "web:\n  headers:\n    clear_site_data_on_logout: false\n", want: false},
		{name: "invalid uses default", yaml: "web:\n  headers:\n    clear_site_data_on_logout: maybe\n", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "server.yml")
			if err := os.WriteFile(configPath, []byte(test.yaml), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFiles(configPath)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if got := cfg.Web.Headers.ShouldClearSiteDataOnLogout(); got != test.want {
				t.Fatalf("ShouldClearSiteDataOnLogout() = %v, want %v", got, test.want)
			}
			if cfg.Web.Headers.ClearSiteDataOnAccountDelete == nil || !bool(*cfg.Web.Headers.ClearSiteDataOnAccountDelete) {
				t.Fatal("account-deletion Clear-Site-Data default is not enabled")
			}
			if cfg.Web.Headers.ClearSiteDataOnConsentWithdrawal == nil || !bool(*cfg.Web.Headers.ClearSiteDataOnConsentWithdrawal) {
				t.Fatal("consent-withdrawal Clear-Site-Data default is not enabled")
			}
		})
	}
}

func TestHSTSSubdomainAndPreloadDefaultsAndOverrides(t *testing.T) {
	for _, test := range []struct {
		name                  string
		yaml                  string
		wantIncludeSubdomains bool
		wantPreload           bool
	}{
		{name: "secure defaults", wantIncludeSubdomains: true, wantPreload: true},
		{name: "operator opt out", yaml: "web:\n  hsts:\n    include_subdomains: false\n    preload: false\n", wantIncludeSubdomains: false, wantPreload: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "server.yml")
			if err := os.WriteFile(configPath, []byte(test.yaml), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFiles(configPath)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Web.HSTS.IncludeSubdomains == nil || bool(*cfg.Web.HSTS.IncludeSubdomains) != test.wantIncludeSubdomains {
				t.Fatalf("include_subdomains = %v, want %v", cfg.Web.HSTS.IncludeSubdomains, test.wantIncludeSubdomains)
			}
			if cfg.Web.HSTS.Preload == nil || bool(*cfg.Web.HSTS.Preload) != test.wantPreload {
				t.Fatalf("preload = %v, want %v", cfg.Web.HSTS.Preload, test.wantPreload)
			}
		})
	}
}

func TestNELDefaultsAndOverrides(t *testing.T) {
	for _, test := range []struct {
		name                  string
		yaml                  string
		wantEnabled           bool
		wantMaxAge            int
		wantIncludeSubdomains bool
		wantSampleRate        float64
	}{
		{name: "secure defaults", wantEnabled: true, wantMaxAge: 2592000, wantIncludeSubdomains: true, wantSampleRate: 1},
		{name: "operator values", yaml: "web:\n  headers:\n    nel_enabled: false\n    nel_max_age_seconds: 86400\n    nel_include_subdomains: false\n    nel_sample_rate: 0.25\n", wantEnabled: false, wantMaxAge: 86400, wantIncludeSubdomains: false, wantSampleRate: 0.25},
	} {
		t.Run(test.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "server.yml")
			if err := os.WriteFile(configPath, []byte(test.yaml), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFiles(configPath)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Web.Headers.NELEnabled == nil || bool(*cfg.Web.Headers.NELEnabled) != test.wantEnabled || cfg.Web.Headers.NELMaxAgeSeconds == nil || *cfg.Web.Headers.NELMaxAgeSeconds != test.wantMaxAge || cfg.Web.Headers.NELIncludeSubdomains == nil || bool(*cfg.Web.Headers.NELIncludeSubdomains) != test.wantIncludeSubdomains || cfg.Web.Headers.NELSampleRate == nil || *cfg.Web.Headers.NELSampleRate != test.wantSampleRate {
				t.Fatalf("NEL config does not match expected values: %+v", cfg.Web.Headers)
			}
		})
	}
}

func TestIPBlockHistoryRetentionDefaultAndBounds(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("security:\n  ip_block:\n    history_retention_days: 4000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("load invalid IP block history retention: %v", err)
	}
	if cfg.Server.Security.IPBlock.HistoryRetentionDays != 90 {
		t.Fatalf("invalid retention normalized to %d days, want 90", cfg.Server.Security.IPBlock.HistoryRetentionDays)
	}
	if err := os.WriteFile(configPath, []byte("security:\n  ip_block:\n    history_retention_days: 3650\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFiles(configPath)
	if err != nil {
		t.Fatalf("load maximum IP block history retention: %v", err)
	}
	if cfg.Server.Security.IPBlock.HistoryRetentionDays != 3650 {
		t.Fatalf("maximum retention normalized to %d days, want 3650", cfg.Server.Security.IPBlock.HistoryRetentionDays)
	}
}
