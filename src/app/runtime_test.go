package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/common/output"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/geoip"
	"github.com/webappsgo/postelyra/src/paths"
	"github.com/webappsgo/postelyra/src/scheduler"
)

func TestStartupGeoIPRefreshWaitsForTorOutboundWhenConfigured(t *testing.T) {
	manager, err := geoip.New(filepath.Join(t.TempDir(), "geoip"))
	if err != nil {
		t.Fatal(err)
	}
	if needsStartupGeoIPRefresh(manager, true) {
		t.Fatal("startup queued a direct GeoIP refresh while Tor outbound was required")
	}
	if !needsStartupGeoIPRefresh(manager, false) {
		t.Fatal("startup did not queue a missing GeoIP dataset refresh")
	}
	if needsStartupGeoIPRefresh(nil, false) {
		t.Fatal("startup scheduled GeoIP refresh without a manager")
	}
}

func TestScheduleStartupTaskRespectsEnabledState(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	sched, err := scheduler.New(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sched.Stop)

	run := make(chan struct{}, 1)
	sched.RegisterTask("enabled_startup", "Enabled Startup", "@daily", func(context.Context) error {
		run <- struct{}{}
		return nil
	}, true)
	sched.RegisterTask("disabled_startup", "Disabled Startup", "@daily", func(context.Context) error {
		run <- struct{}{}
		return nil
	}, false)

	scheduleStartupTask(sched, "disabled_startup")
	select {
	case <-run:
		t.Fatal("disabled startup task ran")
	case <-time.After(50 * time.Millisecond):
	}

	scheduleStartupTask(sched, "enabled_startup")
	select {
	case <-run:
	case <-time.After(5 * time.Second):
		t.Fatal("enabled startup task did not run")
	}
}

func TestParseSecretRotationCLIArgs(t *testing.T) {
	validReason := "rotate after credential exposure"
	tests := []struct {
		name string
		args []string
		want secretRotationCLIOptions
		bad  bool
	}{
		{name: "interactive confirmation", args: []string{"rotate", "installation_secret", "--reason", validReason}, want: secretRotationCLIOptions{name: "installation_secret", reason: validReason}},
		{name: "noninteractive confirmation", args: []string{"rotate", "encryption_key", "--confirm=encryption_key", "--reason=" + validReason}, want: secretRotationCLIOptions{name: "encryption_key", confirm: "encryption_key", reason: validReason}},
		{name: "unknown secret", args: []string{"rotate", "csrf_token_secret", "--reason", validReason}, bad: true},
		{name: "reason too short", args: []string{"rotate", "installation_secret", "--reason", "short"}, bad: true},
		{name: "duplicate reason", args: []string{"rotate", "installation_secret", "--reason", validReason, "--reason", validReason}, bad: true},
		{name: "missing confirmation value", args: []string{"rotate", "installation_secret", "--confirm", "--reason", validReason}, bad: true},
		{name: "unexpected argument", args: []string{"rotate", "installation_secret", "--reason", validReason, "extra"}, bad: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseSecretRotationCLIArgs(test.args)
			if test.bad {
				if err == nil {
					t.Fatalf("parseSecretRotationCLIArgs(%v) unexpectedly succeeded: %#v", test.args, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseSecretRotationCLIArgs(%v): %v", test.args, err)
			}
			if got != test.want {
				t.Fatalf("parseSecretRotationCLIArgs(%v) = %#v, want %#v", test.args, got, test.want)
			}
		})
	}
}

func TestPrintPersistedUpdateStatusShowsRecentResultAndFailureContext(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	checkedAt := time.Now().UTC().Unix()
	if _, err := db.WriteServerExec(context.Background(), `INSERT INTO update_check_state (id,channel,current_version,latest_version,available,checked_at) VALUES ('server','stable',?,?,1,?)`, Version, "v9.9.9", checkedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteServerExec(context.Background(), `INSERT INTO scheduler_history (task_id,started_at,status) VALUES ('update_check',?,'failed')`, checkedAt); err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	printPersistedUpdateStatus(cfg)
	os.Stdout = previous
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), "Update status: available") || !strings.Contains(string(output), "latest update_check task attempt failed") {
		t.Fatalf("persisted update status output = %q", output)
	}
}

func TestResolvedBuildDateUsesExplicitValueOrEpoch(t *testing.T) {
	for _, test := range []struct {
		name, buildDate, epoch, want string
	}{
		{name: "explicit build date wins", buildDate: "2026-11-26T15:04:05Z", epoch: "1", want: "2026-11-26T15:04:05Z"},
		{name: "epoch fallback", buildDate: "unknown", epoch: "1704067200", want: "2024-01-01T00:00:00Z"},
		{name: "invalid epoch preserves fallback", buildDate: "unknown", epoch: "0", want: "unknown"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := resolvedBuildDate(test.buildDate, test.epoch); got != test.want {
				t.Fatalf("resolvedBuildDate() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestAIOEnvironmentDoesNotOverrideClusterOrStandaloneRemovalConfig(t *testing.T) {
	for _, test := range []struct {
		name      string
		configure func(*config.Config)
	}{
		{name: "cluster configuration", configure: func(cfg *config.Config) { cfg.Server.Cluster.ID = "node-1" }},
		{name: "standalone after cluster removal", configure: func(cfg *config.Config) { cfg.Server.StandaloneAfterClusterRemoval = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Server.Database.Driver = "sqlite"
			cfg.Server.Database.Name = "/data/db/server.db"
			cfg.Server.Cache.Type = "memory"
			test.configure(cfg)
			if shouldApplyAIOEnvironment(cfg) {
				t.Fatal("AIO environment would override persisted cluster mode")
			}
			if err := applyAIOEnvironment(cfg, "postgres://db.example.test/mail"); err != nil {
				t.Fatal(err)
			}
			if cfg.Server.Database.Driver != "sqlite" || cfg.Server.Database.Name != "/data/db/server.db" || cfg.Server.Cache.Type != "memory" {
				t.Fatalf("AIO values changed persisted configuration: %+v", cfg.Server)
			}
		})
	}
}

func TestInitDatabaseCreatesSchemaAndApplicationSecrets(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := initDatabase(cfg)
	if err != nil {
		t.Fatalf("initDatabase: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close initialized database: %v", err)
		}
	})
	var tables int
	if err := db.ReadUsersRow(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('admins','custom_domains','custom_domain_audit','custom_domain_audit_archive')`, nil, &tables); err != nil || tables != 4 {
		t.Fatalf("initialized user schema tables = %d, err=%v", tables, err)
	}
	var secrets int
	if err := db.ReadServerRow(context.Background(), `SELECT COUNT(*) FROM app_secrets WHERE name IN ('installation_secret','cookie_signing_key','csrf_token_secret')`, nil, &secrets); err != nil || secrets != 3 {
		t.Fatalf("application secret count = %d, err=%v", secrets, err)
	}
}

func TestInitDatabaseRejectsUnsupportedBackend(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "unsupported"
	if db, err := initDatabase(cfg); err == nil {
		if db != nil {
			t.Errorf("initDatabase returned a database with invalid backend")
			if closeErr := db.Close(); closeErr != nil {
				t.Errorf("close unexpected database: %v", closeErr)
			}
		}
		t.Fatal("initDatabase accepted an unsupported backend")
	}
}

func TestCreateDefaultConfigUsesRuntimeListenerOverrides(t *testing.T) {
	appPaths := &paths.Paths{DBDir: filepath.Join(t.TempDir(), "db")}
	t.Setenv("PORT", "8089,8443")
	t.Setenv("LISTEN", "127.0.0.1")
	t.Setenv("APPLICATION_NAME", "Mail Panel")
	cfg := createDefaultConfig(appPaths)
	if cfg.Server.Port != 8089 || cfg.Server.HTTPSPort != 8443 || cfg.Server.Address != "127.0.0.1" || cfg.Server.AppName != "postelyra" || cfg.Server.APIVersion != "v1" {
		t.Fatalf("first-run environment defaults = address %q, port %d, app name %q, API version %q", cfg.Server.Address, cfg.Server.Port, cfg.Server.AppName, cfg.Server.APIVersion)
	}
	if cfg.Server.Database.Name != filepath.Join(appPaths.DBDir, "server.db") {
		t.Fatalf("database path = %q", cfg.Server.Database.Name)
	}
}

func TestBackupPolicyAndConfiguredBooleans(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "server.yml")
	data := []byte("server:\n  compliance:\n    gdpr: true\n  backup:\n    encryption:\n      enabled: 'yes'\n")
	if err := os.WriteFile(configFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	compliance, encryption, err := backupPolicy(configFile)
	if err != nil || !compliance || !encryption {
		t.Fatalf("backupPolicy = (%v, %v, %v)", compliance, encryption, err)
	}
	for _, test := range []struct {
		value any
		want  bool
	}{{true, true}, {false, false}, {"enabled", true}, {"off", false}, {"invalid", false}, {nil, false}} {
		if got := parseConfiguredBool(test.value); got != test.want {
			t.Errorf("parseConfiguredBool(%v) = %v, want %v", test.value, got, test.want)
		}
	}
}

func TestExternalTLSFileClassification(t *testing.T) {
	appPaths := &paths.Paths{Config: "/etc/postelyra", SSL: "/etc/postelyra/ssl"}
	cfg := &config.Config{}
	cfg.Server.SSL.CertFile = "/etc/postelyra/ssl/cert.pem"
	cfg.Server.SSL.KeyFile = "/var/lib/postelyra/private.key"
	cert, key := externalTLSFiles(appPaths, cfg)
	if cert != "" || key != "/var/lib/postelyra/private.key" {
		t.Fatalf("external TLS paths = (%q, %q)", cert, key)
	}
	cfg.Server.SSL.CertFile = "ssl/cert.pem"
	cfg.Server.SSL.KeyFile = "outside/key.pem"
	cert, key = externalTLSFiles(appPaths, cfg)
	if cert != "" || key != filepath.Join(appPaths.Config, "outside/key.pem") {
		t.Fatalf("relative external TLS paths = (%q, %q)", cert, key)
	}
}

func TestRestoreStagesExternalTLSAndRewritesConfig(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	stage := filepath.Join(root, "stage")
	if err := os.MkdirAll(filepath.Join(stage, "ssl-external"), 0700); err != nil {
		t.Fatal(err)
	}
	serverConfig := []byte("server:\n  ssl:\n    cert_file: /external/cert.pem\n    key_file: /external/key.pem\n")
	if err := os.WriteFile(filepath.Join(stage, "server.yml"), serverConfig, 0600); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ name, content string }{{"cert.pem", "certificate"}, {"key.pem", "private key"}} {
		if err := os.WriteFile(filepath.Join(stage, "ssl-external", item.name), []byte(item.content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	appPaths := &paths.Paths{Config: configDir, SSL: filepath.Join(configDir, "ssl"), Data: filepath.Join(root, "data"), DBDir: filepath.Join(root, "db")}
	if err := applyRestoreStage(stage, appPaths, "postgres"); err != nil {
		t.Fatalf("applyRestoreStage: %v", err)
	}
	for _, name := range []string{"cert.pem", "key.pem"} {
		if _, err := os.Stat(filepath.Join(appPaths.SSL, name)); err != nil {
			t.Errorf("restored TLS file %s: %v", name, err)
		}
	}
	restored, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{filepath.Join(appPaths.SSL, "cert.pem"), filepath.Join(appPaths.SSL, "key.pem")} {
		if !strings.Contains(string(restored), want) {
			t.Errorf("restored config does not reference %q: %s", want, restored)
		}
	}
}

func TestPreserveRestoreOperatorTokenKeepsTargetTokenAndOtherSecrets(t *testing.T) {
	root := t.TempDir()
	restoreSecrets := filepath.Join(root, "restore", "secrets.yml")
	targetSecrets := filepath.Join(root, "target", "secrets.yml")
	if err := os.MkdirAll(filepath.Dir(restoreSecrets), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(targetSecrets), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(restoreSecrets, []byte("server:\n  token: \"\"\n  auth:\n    saml:\n      providers:\n        - name: workforce\n          sp_private_key_pem: enc:v1:keep-this-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetSecrets, []byte("server:\n  token: adm_0123456789ABCDEFGHIJKLMNOPQRSTUV\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := preserveRestoreOperatorToken(restoreSecrets, targetSecrets); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(restoreSecrets)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV") || !strings.Contains(string(data), "sp_private_key_pem: enc:v1:keep-this-key") {
		t.Fatal("restore token merge lost the target token or another encrypted credential")
	}
}

func TestPreserveRestoreOperatorTokenLeavesBlankTokenWhenTargetHasNone(t *testing.T) {
	root := t.TempDir()
	restoreSecrets := filepath.Join(root, "restore", "secrets.yml")
	targetSecrets := filepath.Join(root, "target", "secrets.yml")
	if err := os.MkdirAll(filepath.Dir(restoreSecrets), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(targetSecrets), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(restoreSecrets, []byte("server:\n  token: \"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetSecrets, []byte("server:\n  backup:\n    encryption_password: enc:v1:stored\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := preserveRestoreOperatorToken(restoreSecrets, targetSecrets); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(restoreSecrets)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "adm_") || !strings.Contains(string(data), "token: \"\"") {
		t.Fatal("restore generated or imported a token when target had none")
	}
}

func TestRestoreReplacementLeavesTargetsUntouchedOnPreparationFailure(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "new")
	target := filepath.Join(root, "target")
	if err := os.WriteFile(source, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	err := replaceRestoreTargets([]restoreTarget{{source: source, target: target}, {source: filepath.Join(root, "missing"), target: filepath.Join(root, "other")}})
	if err == nil {
		t.Fatal("replaceRestoreTargets accepted a missing source")
	}
	contents, err := os.ReadFile(target)
	if err != nil || string(contents) != "old" {
		t.Fatalf("existing target after failed preparation = %q, err %v", contents, err)
	}
}

func TestParseServerFlagsAppliesExplicitPortAndMode(t *testing.T) {
	previous := serverOptions
	serverOptions = serverCLIOptions{}
	t.Cleanup(func() { serverOptions = previous })
	if err := parseServerFlags([]string{"--port", "64581", "--mode", "debug", "--debug", "--address", "127.0.0.1"}); err != nil {
		t.Fatalf("parseServerFlags: %v", err)
	}
	if serverOptions.port != 64581 || serverOptions.mode != "debug" || !serverOptions.debug || serverOptions.address != "127.0.0.1" {
		t.Fatalf("parsed server options = %#v", serverOptions)
	}
	serverOptions = serverCLIOptions{}
	if err := parseServerFlags([]string{"--port", "8090,8443"}); err != nil {
		t.Fatalf("parse dual listener ports: %v", err)
	}
	if serverOptions.port != 8090 || serverOptions.httpsPort != 8443 {
		t.Fatalf("parsed dual listener ports = HTTP %d, HTTPS %d", serverOptions.port, serverOptions.httpsPort)
	}
	serverOptions = serverCLIOptions{}
	if err := parseServerFlags([]string{"--color", "0"}); err != nil || serverOptions.color != "off" {
		t.Fatalf("falsey server color option = %q, err %v", serverOptions.color, err)
	}
	serverOptions = serverCLIOptions{}
	if err := parseServerFlags([]string{"--color", "auto"}); err != nil || serverOptions.color != "auto" {
		t.Fatalf("automatic server color option = %q, err %v", serverOptions.color, err)
	}
}

func TestParseSMTPListenerProfileFlags(t *testing.T) {
	previous := serverOptions
	serverOptions = serverCLIOptions{}
	t.Cleanup(func() { serverOptions = previous })
	arguments := []string{
		"--mx-address", "127.0.0.1", "--mx-port", "2525",
		"--submission-address", "127.0.0.2", "--submission-port", "2587",
		"--smtps-address", "127.0.0.3", "--smtps-port", "2465",
	}
	if err := parseServerFlags(arguments); err != nil {
		t.Fatalf("parse SMTP listener profile flags: %v", err)
	}
	if serverOptions.mxAddress != "127.0.0.1" || serverOptions.mxPort != 2525 ||
		serverOptions.submissionAddress != "127.0.0.2" || serverOptions.submissionPort != 2587 ||
		serverOptions.smtpsAddress != "127.0.0.3" || serverOptions.smtpsPort != 2465 {
		t.Fatalf("parsed SMTP listener profile options = %#v", serverOptions)
	}
}

func TestApplyServerModeOptionsKeepsModeSeparateFromDebug(t *testing.T) {
	t.Setenv("DEBUG", "")
	cfg := &config.Config{}
	cfg.Server.Mode = "production"
	applyServerModeOptions(cfg, serverCLIOptions{debug: true})
	if cfg.Server.Mode != "production" || !bool(cfg.Server.Debug) {
		t.Fatalf("--debug changed mode or failed to enable diagnostics: mode=%q debug=%v", cfg.Server.Mode, cfg.Server.Debug)
	}

	cfg = &config.Config{}
	cfg.Server.Mode = "development"
	cfg.Server.Debug = config.Boolean(false)
	applyServerModeOptions(cfg, serverCLIOptions{mode: "debug"})
	if cfg.Server.Mode != "debug" || !bool(cfg.Server.Debug) {
		t.Fatalf("--mode debug should select debug mode and default diagnostics on: mode=%q debug=%v", cfg.Server.Mode, cfg.Server.Debug)
	}

	t.Setenv("DEBUG", "false")
	cfg = &config.Config{}
	cfg.Server.Mode = "production"
	applyServerModeOptions(cfg, serverCLIOptions{mode: "debug"})
	if cfg.Server.Mode != "debug" || bool(cfg.Server.Debug) {
		t.Fatalf("explicit DEBUG=false should override debug-mode default: mode=%q debug=%v", cfg.Server.Mode, cfg.Server.Debug)
	}
}

func TestUpdateChannelMatchingAndTagValidation(t *testing.T) {
	for _, test := range []struct {
		tag, channel string
		want         bool
	}{{"v1.2.3", "stable", true}, {"1.2.3", "stable", true}, {"202611241200-beta", "beta", true}, {"v1.2.3", "beta", true}, {"devel", "devel", true}, {"devel", "stable", false}, {"main", "stable", false}} {
		got := matchesUpdateBranch(githubRelease{TagName: test.tag}, test.channel)
		if got != test.want {
			t.Errorf("matchesUpdateBranch(%q, %q) = %v, want %v", test.tag, test.channel, got, test.want)
		}
	}
	for _, test := range []struct {
		tag, channel string
	}{{"stable", "stable"}, {"beta", "beta"}, {"daily", "devel"}, {"rolling", "devel"}, {"development", "devel"}} {
		if got := normalizedUpdateBranch(test.tag); got != test.channel {
			t.Errorf("normalizedUpdateBranch(%q) = %q, want %q", test.tag, got, test.channel)
		}
	}
	for _, tag := range []string{"1.2", "v1.2.3-beta", "release-1.0.0", "1.2.3.4"} {
		if stableUpdateTag(tag) {
			t.Errorf("stableUpdateTag(%q) = true, want false", tag)
		}
	}
}

func TestUpdateChecksumFetchAndVerification(t *testing.T) {
	content := []byte("verified update binary")
	digest := sha256.Sum256(content)
	checksum := hex.EncodeToString(digest[:])
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sha256.txt" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(checksum + "  postelyra-linux-amd64\n"))
	}))
	defer server.Close()
	got, err := fetchUpdateChecksum(context.Background(), server.URL+"/sha256.txt", "postelyra-linux-amd64")
	if err != nil || got != checksum {
		t.Fatalf("fetchUpdateChecksum = %q, %v", got, err)
	}
	file := filepath.Join(t.TempDir(), "update")
	if err := os.WriteFile(file, content, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyUpdateChecksum(file, checksum); err != nil {
		t.Fatalf("verifyUpdateChecksum valid content: %v", err)
	}
	if err := verifyUpdateChecksum(file, strings.Repeat("0", 64)); err == nil {
		t.Fatal("verifyUpdateChecksum accepted a mismatched digest")
	}
	if _, err := fetchUpdateChecksum(context.Background(), server.URL+"/sha256.txt", "missing-binary"); err == nil {
		t.Fatal("fetchUpdateChecksum accepted a missing asset entry")
	}
}

func TestMaintenanceModeUpdateIsValidatedAndAtomic(t *testing.T) {
	directory := t.TempDir()
	configFile := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  mode: production\n  app_name: postelyra\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := serverOptions
	serverOptions = serverCLIOptions{configDir: directory}
	t.Cleanup(func() { serverOptions = previous })
	if err := setApplicationMode("development"); err != nil {
		t.Fatalf("setApplicationMode: %v", err)
	}
	data, err := os.ReadFile(configFile)
	if err != nil || !strings.Contains(string(data), "mode: development") || !strings.Contains(string(data), "app_name: postelyra") {
		t.Fatalf("updated config = %s, err = %v", data, err)
	}
	info, err := os.Stat(configFile)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("updated config mode = %v, err = %v", info.Mode().Perm(), err)
	}
	if err := setApplicationMode("invalid"); err == nil {
		t.Fatal("setApplicationMode accepted an unsupported value")
	}
}

func TestSetupTokenWritesOnlyHashAndCanBeRotated(t *testing.T) {
	directory := t.TempDir()
	first, err := writeSetupToken(directory)
	if err != nil {
		t.Fatalf("writeSetupToken: %v", err)
	}
	stored, err := os.ReadFile(filepath.Join(directory, "setup_token.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), first) || len(strings.TrimSpace(string(stored))) != 64 {
		t.Fatalf("stored setup token is not a SHA-256 digest: %q", stored)
	}
	second, err := writeSetupToken(directory)
	if err != nil || first == second {
		t.Fatalf("setup token rotation = %q, %v", second, err)
	}
}

func TestScopedSetupTokenMarkerPreservesRestoreOrigin(t *testing.T) {
	directory := t.TempDir()
	token, err := writeScopedSetupToken(directory, "credentials", true)
	if err != nil {
		t.Fatalf("writeScopedSetupToken: %v", err)
	}
	marker, err := readSetupTokenMarker(directory)
	if err != nil {
		t.Fatalf("readSetupTokenMarker: %v", err)
	}
	digest := sha256.Sum256([]byte(token))
	if marker.scope != "credentials" || !marker.replacedRestore || marker.hash != hex.EncodeToString(digest[:]) {
		t.Fatalf("credentials recovery marker = %#v", marker)
	}
	contents, err := os.ReadFile(filepath.Join(directory, "setup_token.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), token) {
		t.Fatal("setup token was persisted in plaintext")
	}
	rotated, err := writeScopedSetupToken(directory, marker.scope, marker.replacedRestore)
	if err != nil {
		t.Fatalf("rotate scoped setup token: %v", err)
	}
	rotatedMarker, err := readSetupTokenMarker(directory)
	if err != nil {
		t.Fatal(err)
	}
	rotatedDigest := sha256.Sum256([]byte(rotated))
	if rotated == token || rotatedMarker.scope != "credentials" || !rotatedMarker.replacedRestore || rotatedMarker.hash != hex.EncodeToString(rotatedDigest[:]) {
		t.Fatalf("rotated recovery marker = %#v", rotatedMarker)
	}
}

func TestRotatePendingSetupTokenInvalidatesPreviousValue(t *testing.T) {
	root := t.TempDir()
	previousOptions := serverOptions
	t.Cleanup(func() { serverOptions = previousOptions })
	serverOptions = serverCLIOptions{
		configDir: filepath.Join(root, "config"),
		dataDir:   filepath.Join(root, "data"),
		cacheDir:  filepath.Join(root, "cache"),
		backupDir: filepath.Join(root, "backup"),
	}
	if err := os.MkdirAll(filepath.Join(serverOptions.dataDir, "db"), 0700); err != nil {
		t.Fatal(err)
	}
	first, err := writeSetupToken(serverOptions.configDir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := rotatePendingSetupToken(maintenancePaths())
	if err != nil {
		t.Fatalf("rotatePendingSetupToken: %v", err)
	}
	if first == second || len(second) != 32 {
		t.Fatalf("rotated token = %q, previous token = %q", second, first)
	}
	stored, err := os.ReadFile(filepath.Join(serverOptions.configDir, "setup_token.txt"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(second))
	if strings.TrimSpace(string(stored)) != hex.EncodeToString(digest[:]) || strings.Contains(string(stored), second) || strings.Contains(string(stored), first) {
		t.Fatal("rotated setup token was not stored as its SHA-256 digest")
	}
	info, err := os.Stat(filepath.Join(serverOptions.configDir, "setup_token.txt"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("rotated setup-token file mode = %v, err=%v", info, err)
	}
}

func TestSetupTokenRotationAuthorization(t *testing.T) {
	for _, test := range []struct {
		name                                string
		euid                                int
		inputTTY, outputTTY, serviceManaged bool
		adminCount                          int
		wantError                           bool
	}{
		{name: "root interactive pending", euid: 0, inputTTY: true, outputTTY: true},
		{name: "non-root", euid: 1000, inputTTY: true, outputTTY: true, wantError: true},
		{name: "non-interactive", euid: 0, inputTTY: true, wantError: true},
		{name: "service manager", euid: 0, inputTTY: true, outputTTY: true, serviceManaged: true, wantError: true},
		{name: "setup complete", euid: 0, inputTTY: true, outputTTY: true, adminCount: 1, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := setupTokenRotationAllowed(test.euid, test.inputTTY, test.outputTTY, test.serviceManaged, test.adminCount)
			if (err != nil) != test.wantError {
				t.Fatalf("setupTokenRotationAllowed() error = %v, wantError=%v", err, test.wantError)
			}
		})
	}
}

func TestMaintenancePrivilegeDropPolicy(t *testing.T) {
	for operation, wantDrop := range map[string]bool{
		"backup":      true,
		"mode":        true,
		"restore":     true,
		"setup":       true,
		"setup-token": false,
	} {
		if got := shouldDropMaintenancePrivileges(operation); got != wantDrop {
			t.Errorf("shouldDropMaintenancePrivileges(%q) = %t, want %t", operation, got, wantDrop)
		}
	}
}

func TestCommandAndShellHelpers(t *testing.T) {
	for _, test := range []struct {
		name    string
		args    []string
		shell   string
		want    string
		wantErr bool
	}{
		{name: "explicit basename", args: []string{"/bin/bash"}, want: "bash"},
		{name: "powershell alias", args: []string{"pwsh"}, want: "powershell"},
		{name: "environment shell", shell: "/usr/bin/zsh", want: "zsh"},
		{name: "unknown shell", args: []string{"fishy"}, wantErr: true},
		{name: "too many arguments", args: []string{"bash", "zsh"}, wantErr: true},
		{name: "missing shell", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("SHELL", test.shell)
			got, err := selectedShell(test.args)
			if (err != nil) != test.wantErr || got != test.want {
				t.Fatalf("selectedShell(%v) = %q, %v", test.args, got, err)
			}
		})
	}
	if got := shellQuote("mail-admin"); got != "'mail-admin'" {
		t.Fatalf("shellQuote() = %q", got)
	}
	if got := shellQuote("mail'admin"); got != "'mail'\\''admin'" {
		t.Fatalf("shellQuote() escaped value = %q", got)
	}
	if got := sanitizeCompletionName("mail-admin.cli"); got != "mail_admin_cli" {
		t.Fatalf("sanitizeCompletionName() = %q", got)
	}
}

func TestServiceManagerAndDaemonizationPolicies(t *testing.T) {
	for _, name := range []string{"INVOCATION_ID", "RC_SVCNAME", "SVDIR", "S6_LOGGING"} {
		t.Setenv(name, "")
	}
	if runningUnderServiceManager() {
		t.Fatal("empty service-manager environment was detected")
	}
	for _, name := range []string{"INVOCATION_ID", "RC_SVCNAME", "SVDIR", "S6_LOGGING"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "active")
			if !runningUnderServiceManager() {
				t.Errorf("%s did not identify a service-manager launch", name)
			}
			t.Setenv(name, "")
		})
	}
	if !setupTokenDisclosureAllowed(true, true, false) || setupTokenDisclosureAllowed(false, true, false) || setupTokenDisclosureAllowed(true, false, false) || setupTokenDisclosureAllowed(true, true, true) {
		t.Fatal("setup token disclosure policy accepted a non-operator terminal")
	}
	for _, test := range []struct {
		configured, requested, container, service, child bool
		want                                             bool
	}{
		{requested: true, want: true},
		{configured: true, want: true},
		{requested: true, container: true},
		{requested: true, service: true},
		{requested: true, child: true},
	} {
		if got := shouldDaemonizeForContext(test.configured, test.requested, test.container, test.service, test.child); got != test.want {
			t.Errorf("shouldDaemonizeForContext(%#v) = %v, want %v", test, got, test.want)
		}
	}
}

func TestBackupPolicyAndConfiguredBooleanParsing(t *testing.T) {
	for _, test := range []struct {
		name             string
		contents         string
		wantCompliance   bool
		wantEncryption   bool
		wantParseFailure bool
	}{
		{name: "enabled settings", contents: "server:\n  compliance:\n    mode: true\n  backup:\n    encryption:\n      enabled: 'yes'\n", wantCompliance: true, wantEncryption: true},
		{name: "disabled settings", contents: "server:\n  compliance:\n    mode: false\n  backup:\n    encryption:\n      enabled: false\n"},
		{name: "malformed YAML", contents: "server: [\n", wantParseFailure: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "server.yml")
			if err := os.WriteFile(filename, []byte(test.contents), 0600); err != nil {
				t.Fatal(err)
			}
			compliance, encryption, err := backupPolicy(filename)
			if (err != nil) != test.wantParseFailure {
				t.Fatalf("backupPolicy() error = %v", err)
			}
			if compliance != test.wantCompliance || encryption != test.wantEncryption {
				t.Fatalf("backupPolicy() = (%v, %v), want (%v, %v)", compliance, encryption, test.wantCompliance, test.wantEncryption)
			}
		})
	}
	for _, test := range []struct {
		value any
		want  bool
	}{
		{value: true, want: true},
		{value: "on", want: true},
		{value: "false"},
		{value: "maybe"},
		{value: 1},
		{value: nil},
	} {
		if got := parseConfiguredBool(test.value); got != test.want {
			t.Errorf("parseConfiguredBool(%#v) = %v, want %v", test.value, got, test.want)
		}
	}
}

func TestUpdateBranchAndAtomicConfigHelpers(t *testing.T) {
	for _, test := range []struct {
		tag  string
		want bool
	}{
		{tag: "1.2.3", want: true},
		{tag: "v1.2.3", want: true},
		{tag: "1.2", want: false},
		{tag: "1.2.3-beta", want: false},
		{tag: "1..3", want: false},
	} {
		if got := stableUpdateTag(test.tag); got != test.want {
			t.Errorf("stableUpdateTag(%q) = %v, want %v", test.tag, got, test.want)
		}
	}
	for input, want := range map[string]string{" STABLE ": "stable", "Beta": "beta", "daily": "devel", "development": "devel", "": "", "nightly": ""} {
		if got := normalizedUpdateBranch(input); got != want {
			t.Errorf("normalizedUpdateBranch(%q) = %q, want %q", input, got, want)
		}
	}
	previousEpoch := BuildEpoch
	BuildEpoch = "1796102400"
	if got := updateBuildEpoch(); got != 1796102400 {
		t.Fatalf("updateBuildEpoch() = %d", got)
	}
	BuildEpoch = "invalid"
	if got := updateBuildEpoch(); got != 0 {
		t.Fatalf("updateBuildEpoch() invalid value = %d, want 0", got)
	}
	BuildEpoch = previousEpoch
	configFile := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  mode: production\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := replaceConfigFile(configFile, []byte("server:\n  mode: development\n")); err != nil {
		t.Fatalf("replaceConfigFile: %v", err)
	}
	contents, err := os.ReadFile(configFile)
	if err != nil || !strings.Contains(string(contents), "development") {
		t.Fatalf("replaced config = %q, %v", contents, err)
	}
	info, err := os.Stat(configFile)
	if err != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("replaced config permissions = %v, %v", info, err)
	}
	if err := replaceConfigFile(filepath.Join(t.TempDir(), "missing.yml"), nil); err == nil {
		t.Fatal("replaceConfigFile succeeded for a missing config")
	}
}

func TestRunMaintenanceSetupInitializesFirstRunAndStoresOnlyTokenHash(t *testing.T) {
	root := t.TempDir()
	previousOptions, previousArgs := serverOptions, maintenanceArgs
	t.Cleanup(func() { serverOptions, maintenanceArgs = previousOptions, previousArgs })
	serverOptions = serverCLIOptions{
		configDir: filepath.Join(root, "config"),
		dataDir:   filepath.Join(root, "data"),
		cacheDir:  filepath.Join(root, "cache"),
		backupDir: filepath.Join(root, "backup"),
	}
	maintenanceArgs = nil
	if err := os.MkdirAll(filepath.Join(serverOptions.dataDir, "db"), 0700); err != nil {
		t.Fatal(err)
	}

	var setupErr error
	output := captureStdout(t, func() { setupErr = runMaintenanceSetup() })
	if setupErr != nil {
		t.Fatalf("runMaintenanceSetup: %v", setupErr)
	}
	marker := filepath.Join(serverOptions.configDir, "setup_token.txt")
	stored, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("read setup token digest: %v", err)
	}
	info, err := os.Stat(marker)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("setup token digest mode = %v, %v", info, err)
	}
	if strings.Contains(output, "Setup token:") || strings.Contains(output, "Setup token (shown once):") {
		t.Fatalf("non-interactive setup disclosed a token: %q", output)
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(string(stored)))
	if err != nil || len(decoded) != sha256.Size {
		t.Fatalf("stored setup marker is not a SHA-256 digest: %q", stored)
	}
}

func TestCommandArgumentHelpersAndValidation(t *testing.T) {
	if got := normalizeCommandArgs([]string{"--service", "--install", "--port", "8080"}); strings.Join(got, " ") != "--service=--install --port 8080" {
		t.Fatalf("normalizeCommandArgs = %v", got)
	}
	if !flagProvided([]string{"--mode=debug"}, "mode") || flagProvided([]string{"--mode"}, "debug") {
		t.Fatal("flagProvided returned incorrect results")
	}
	if name, ok := commandHelp([]string{"--maintenance", "help"}, "maintenance"); !ok || name != "maintenance" {
		t.Fatalf("commandHelp = (%q, %v)", name, ok)
	}
	if _, ok := commandHelp([]string{"--maintenance", "backup"}, "maintenance"); ok {
		t.Fatal("commandHelp recognized a non-help command")
	}
	for _, test := range []struct {
		value string
		want  bool
	}{{"start", true}, {"--disable", true}, {"--help", false}, {"remove", false}} {
		if got := validServiceCommand(test.value); got != test.want {
			t.Errorf("validServiceCommand(%q) = %v", test.value, got)
		}
	}
	if got := shellQuote("a'b"); got != "'a'\\''b'" {
		t.Errorf("shellQuote = %q", got)
	}
	if got := sanitizeCompletionName("mail-admin.cli"); got != "mail_admin_cli" {
		t.Errorf("sanitizeCompletionName = %q", got)
	}
}

func TestShellSelectionAndCompletionOutput(t *testing.T) {
	t.Setenv("SHELL", "/usr/bin/zsh")
	if got, err := selectedShell(nil); err != nil || got != "zsh" {
		t.Fatalf("selectedShell from environment = (%q, %v)", got, err)
	}
	if got, err := selectedShell([]string{"powershell.exe"}); err != nil || got != "powershell" {
		t.Fatalf("selectedShell PowerShell alias = (%q, %v)", got, err)
	}
	if _, err := selectedShell([]string{"fish", "extra"}); err == nil {
		t.Fatal("selectedShell accepted multiple shell arguments")
	}
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		previous := os.Stdout
		os.Stdout = writer
		err = printCompletions(shell)
		_ = writer.Close()
		os.Stdout = previous
		output, readErr := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil || readErr != nil || len(output) == 0 {
			t.Errorf("printCompletions(%q) = (%v, %v, %q)", shell, err, readErr, output)
		}
	}
	if err := printCompletions("unsupported"); err == nil {
		t.Fatal("printCompletions accepted an unsupported shell")
	}
}

func TestLoadConfigCreatesPrivateFirstRunFilesAndLoadsExistingConfig(t *testing.T) {
	directory := t.TempDir()
	appPaths := &paths.Paths{Config: directory, DBDir: filepath.Join(directory, "db")}
	configFile := filepath.Join(directory, "server.yml")
	previousToken := pendingSetupToken
	t.Cleanup(func() { pendingSetupToken = previousToken })
	pendingSetupToken = ""
	first, err := loadConfig(appPaths)
	if err != nil {
		t.Fatalf("first loadConfig: %v", err)
	}
	if first.Server.Database.Name != filepath.Join(appPaths.DBDir, "server.db") || pendingSetupToken == "" {
		t.Fatalf("first-run config = %#v, setup token pending=%v", first.Server, pendingSetupToken != "")
	}
	if first.Server.Security.EncryptionKey == "" || first.Server.Security.EncryptionKeyVersion != 1 {
		t.Fatal("first-run configuration did not initialize its secret encryption key")
	}
	for _, filename := range []string{configFile, filepath.Join(directory, "setup_token.txt"), filepath.Join(directory, "secrets.yml")} {
		info, err := os.Stat(filename)
		if err != nil {
			t.Errorf("first-run file %s: %v", filename, err)
		} else if info.Mode().Perm() != 0600 {
			t.Errorf("first-run file %s mode=%v, want 0600", filename, info.Mode().Perm())
		}
	}
	pendingSetupToken = ""
	loaded, err := loadConfig(appPaths)
	if err != nil || loaded.Server.AdminPath != first.Server.AdminPath || pendingSetupToken != "" {
		t.Fatalf("existing config load = %#v, pending=%q, err=%v", loaded, pendingSetupToken, err)
	}
}

func TestUpdateBranchWritesConfigAndRejectsInvalidValues(t *testing.T) {
	directory := t.TempDir()
	configFile := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  app_name: postelyra\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := serverOptions
	serverOptions = serverCLIOptions{configDir: directory}
	t.Cleanup(func() { serverOptions = previous })
	if err := setUpdateBranch("rolling"); err != nil {
		t.Fatalf("setUpdateBranch: %v", err)
	}
	data, err := os.ReadFile(configFile)
	if err != nil || !strings.Contains(string(data), "branch: devel") {
		t.Fatalf("updated branch config = %s, err=%v", data, err)
	}
	if err := setUpdateBranch("nightly"); err == nil {
		t.Fatal("setUpdateBranch accepted an unsupported branch")
	}
}

func TestParseServerFlagsSeparatesCommandArgumentsAndMaintenanceOptions(t *testing.T) {
	previousOptions, previousArgs := serverOptions, maintenanceArgs
	previousPassword, previousSSL, previousData := maintenancePassword, maintenanceIncludeSSL, maintenanceIncludeData
	t.Cleanup(func() {
		serverOptions, maintenanceArgs = previousOptions, previousArgs
		maintenancePassword, maintenanceIncludeSSL, maintenanceIncludeData = previousPassword, previousSSL, previousData
	})
	serverOptions = serverCLIOptions{}
	maintenanceArgs = nil
	maintenancePassword = ""
	maintenanceIncludeSSL = false
	maintenanceIncludeData = false
	if err := parseServerFlags([]string{"--maintenance", "backup", "--include-ssl", "--include-data", "daily.tar.gz"}); err != nil {
		t.Fatalf("parseServerFlags backup: %v", err)
	}
	if serverOptions.maintenance != "backup" || !maintenanceIncludeSSL || !maintenanceIncludeData || len(maintenanceArgs) != 1 || maintenanceArgs[0] != "daily.tar.gz" {
		t.Fatalf("parsed maintenance options = %#v, args=%v, ssl=%v, data=%v", serverOptions, maintenanceArgs, maintenanceIncludeSSL, maintenanceIncludeData)
	}
	serverOptions = serverCLIOptions{}
	maintenanceArgs = nil
	maintenanceIncludeSSL = false
	maintenanceIncludeData = false
	if err := parseServerFlags([]string{"--service", "--install"}); err != nil || serverOptions.service != "--install" {
		t.Fatalf("literal service command = %q, err=%v", serverOptions.service, err)
	}
	serverOptions = serverCLIOptions{}
	if err := parseServerFlags([]string{"--port", "0"}); err == nil {
		t.Fatal("parseServerFlags accepted port zero")
	}
}

func TestGenerateSetupTokenDoesNotRevealStoredSecret(t *testing.T) {
	directory := t.TempDir()
	token, err := generateSetupToken(directory)
	if err != nil {
		t.Fatalf("generateSetupToken: %v", err)
	}
	if len(token) != 32 {
		t.Fatalf("setup token length = %d", len(token))
	}
	stored, err := os.ReadFile(filepath.Join(directory, "setup_token.txt"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(token))
	if strings.TrimSpace(string(stored)) != hex.EncodeToString(digest[:]) {
		t.Fatal("setup token file does not contain its SHA-256 digest")
	}
	if repeated, err := generateSetupToken(directory); err != nil || repeated != "" {
		t.Fatalf("generateSetupToken with existing token = %q, %v", repeated, err)
	}
}

func TestMainHelpAndVersionDispatch(t *testing.T) {
	previousArgs := os.Args
	previousOptions := serverOptions
	previousCommandArgs := commandArgs
	previousMaintenanceArgs := maintenanceArgs
	t.Cleanup(func() {
		os.Args = previousArgs
		serverOptions = previousOptions
		commandArgs = previousCommandArgs
		maintenanceArgs = previousMaintenanceArgs
	})

	for _, test := range []struct {
		args []string
		want string
	}{
		{args: []string{"--help"}, want: "Usage:"},
		{args: []string{"--shell", "--help"}, want: "shell integration"},
		{args: []string{"--service", "--help"}, want: "service management"},
		{args: []string{"--maintenance", "--help"}, want: "maintenance operations"},
		{args: []string{"--update", "--help"}, want: "update operations"},
		{args: []string{"--version"}, want: "Email Infrastructure Management Panel"},
	} {
		os.Args = append([]string{binaryName}, test.args...)
		cfg, err := config.Load(test.args)
		if err != nil {
			t.Fatalf("parse CLI args %v: %v", test.args, err)
		}
		var runErr error
		output := captureStdout(t, func() {
			runErr = run(context.Background(), cfg, func(context.Context, config.ServerConfig) error { return nil })
		})
		if runErr != nil {
			t.Errorf("dispatch CLI args %v: %v", test.args, runErr)
		}
		if !strings.Contains(output, test.want) {
			t.Errorf("main(%v) output %q does not contain %q", test.args, output, test.want)
		}
	}
}

func TestShellInitOutput(t *testing.T) {
	for _, test := range []struct {
		shell string
		want  string
	}{
		{shell: "bash", want: "--shell completions bash"},
		{shell: "zsh", want: "--shell completions zsh"},
		{shell: "fish", want: "--shell completions fish | source"},
		{shell: "powershell", want: "--shell completions powershell"},
	} {
		output := captureStdout(t, func() { printShellInit(test.shell) })
		if !strings.Contains(output, test.want) {
			t.Errorf("printShellInit(%q) = %q, want substring %q", test.shell, output, test.want)
		}
	}
}

func TestStartupBannerAndOutputPreferences(t *testing.T) {
	if getPIDPath(&paths.Paths{PID: "/run/postelyra.pid"}) != "/run/postelyra.pid" {
		t.Fatal("getPIDPath did not return the configured PID path")
	}
	if got := serverMode(&config.Config{}); got != "production" {
		t.Fatalf("serverMode() = %q, want production", got)
	}
	debugConfig := &config.Config{}
	debugConfig.Server.Debug = config.Boolean(true)
	if got := serverMode(debugConfig); got != "debug" {
		t.Fatalf("serverMode() = %q, want debug", got)
	}
	if got := outputLanguage("ES-MX"); got != "es" {
		t.Fatalf("outputLanguage() = %q, want es", got)
	}
	if value, valid := parseOutputPreference("auto"); !valid || value != nil {
		t.Fatalf("parseOutputPreference(auto) = %v, %t", value, valid)
	}
	if value, valid := parseOutputPreference("yes"); !valid || value == nil || !*value {
		t.Fatalf("parseOutputPreference(yes) = %v, %t", value, valid)
	}
	if _, valid := parseOutputPreference("maybe"); valid {
		t.Fatal("parseOutputPreference accepted an invalid value")
	}
	cfg := &config.Config{}
	cfg.Server.Notifications.Email.SMTP.Host = "mail.example.test"
	cfg.Server.Notifications.Email.SMTP.Port = 587
	if got := smtpBannerAddress(cfg); got != "mail.example.test:587" {
		t.Fatalf("smtpBannerAddress() = %q", got)
	}
}

func TestConfigureOutputPreferencesHonorsEnvironmentAndConfiguration(t *testing.T) {
	t.Cleanup(func() {
		output.ConfigureColor(nil)
		output.ConfigureEmoji(nil)
	})
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "")
	t.Setenv("POSTELYRA_OUTPUT_COLOR", "yes")
	t.Setenv("POSTELYRA_OUTPUT_EMOJI", "no")
	cfg := &config.Config{}
	cfg.Server.Output.Color = "off"
	configureOutputPreferences(cfg)
	if !output.ColorEnabledForTTY(true, nil) {
		t.Fatal("POSTELYRA_OUTPUT_COLOR did not override the configured preference")
	}

	t.Setenv("POSTELYRA_OUTPUT_COLOR", "invalid")
	t.Setenv("POSTELYRA_OUTPUT_EMOJI", "auto")
	configureOutputPreferences(cfg)
	if output.ColorEnabledForTTY(true, nil) {
		t.Fatal("invalid environment value did not preserve the configured color preference")
	}
	if output.ColorEnabledForTTY(true, boolPointer(true)) != true {
		t.Fatal("explicit color override was not honored")
	}
}

func boolPointer(value bool) *bool { return &value }

func captureStdout(t *testing.T, run func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = writer
	defer func() { os.Stdout = previous }()
	run()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(reader)
	if closeErr := reader.Close(); closeErr != nil {
		t.Errorf("close stdout capture: %v", closeErr)
	}
	if err != nil {
		t.Fatalf("read stdout capture: %v", err)
	}
	return string(output)
}

func TestDaemonizationRespectsManualAndManagedContexts(t *testing.T) {
	tests := []struct {
		name       string
		configured bool
		requested  bool
		container  bool
		managed    bool
		child      bool
		want       bool
	}{
		{name: "default foreground"},
		{name: "configured manual daemon", configured: true, want: true},
		{name: "explicit manual daemon", requested: true, want: true},
		{name: "container remains foreground", requested: true, container: true},
		{name: "service manager remains foreground", configured: true, managed: true},
		{name: "daemon child does not loop", requested: true, child: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := shouldDaemonizeForContext(test.configured, test.requested, test.container, test.managed, test.child); got != test.want {
				t.Fatalf("shouldDaemonizeForContext() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestShouldDaemonizeRespectsEnvironmentRestrictions(t *testing.T) {
	previous := serverOptions
	serverOptions = serverCLIOptions{daemon: true}
	t.Cleanup(func() { serverOptions = previous })
	t.Setenv("INVOCATION_ID", "service-manager")
	t.Setenv("RC_SVCNAME", "")
	t.Setenv("SVDIR", "")
	t.Setenv("S6_LOGGING", "")
	t.Setenv("_DAEMON_CHILD", "")
	if shouldDaemonize(&config.Config{Server: config.ServerSettings{Daemonize: true}}) {
		t.Fatal("shouldDaemonize enabled a managed or containerized process")
	}
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("_DAEMON_CHILD", "1")
	if shouldDaemonize(nil) {
		t.Fatal("shouldDaemonize enabled a daemon child")
	}
}

func TestExtractMaintenanceFlagsValidAndInvalidValues(t *testing.T) {
	previousPassword, previousSSL, previousData := maintenancePassword, maintenanceIncludeSSL, maintenanceIncludeData
	t.Cleanup(func() {
		maintenancePassword, maintenanceIncludeSSL, maintenanceIncludeData = previousPassword, previousSSL, previousData
	})
	maintenancePassword, maintenanceIncludeSSL, maintenanceIncludeData = "", false, false
	filtered, err := extractMaintenanceFlags([]string{"--maintenance", "backup", "--password", "safe phrase", "--include-ssl", "--include-data", "daily.tar.gz"})
	if err != nil || strings.Join(filtered, " ") != "--maintenance backup daily.tar.gz" || maintenancePassword != "safe phrase" || !maintenanceIncludeSSL || !maintenanceIncludeData {
		t.Fatalf("extractMaintenanceFlags = args %v, password %q, ssl %v, data %v, err %v", filtered, maintenancePassword, maintenanceIncludeSSL, maintenanceIncludeData, err)
	}
	for _, args := range [][]string{{"--password"}, {"--password", ""}, {"--password="}, {"--password=first", "--password=second"}, {"--password", "first", "--password", "second"}} {
		maintenancePassword = ""
		if filtered, err := extractMaintenanceFlags(args); err == nil {
			t.Errorf("extractMaintenanceFlags(%v) = %v, nil error", args, filtered)
		}
	}
}

func TestMaintenancePathsAppliesDirectoryOverrides(t *testing.T) {
	root := t.TempDir()
	previous := serverOptions
	serverOptions = serverCLIOptions{
		configDir: filepath.Join(root, "config"),
		dataDir:   filepath.Join(root, "data"),
		cacheDir:  filepath.Join(root, "cache"),
		backupDir: filepath.Join(root, "backup"),
	}
	t.Cleanup(func() { serverOptions = previous })
	appPaths := maintenancePaths()
	if appPaths.Config != serverOptions.configDir || appPaths.SSL != filepath.Join(serverOptions.configDir, "ssl") || appPaths.Data != serverOptions.dataDir || appPaths.Security != filepath.Join(serverOptions.dataDir, "security") || appPaths.DBDir != filepath.Join(serverOptions.dataDir, "db") || appPaths.Cache != serverOptions.cacheDir || appPaths.Backup != serverOptions.backupDir || appPaths.Temp != filepath.Join(serverOptions.cacheDir, "tmp") {
		t.Fatalf("maintenance paths did not apply directory overrides: %#v", appPaths)
	}
}

func TestMaintenanceConfigDefaultsAndIgnoresMalformedConfig(t *testing.T) {
	directory := t.TempDir()
	appPaths := &paths.Paths{Config: directory, DBDir: filepath.Join(directory, "db")}
	t.Setenv("PORT", "8080")
	cfg, err := maintenanceConfig(appPaths)
	if err != nil || cfg.Server.Port != 8080 || cfg.Server.Database.Name != filepath.Join(appPaths.DBDir, "server.db") {
		t.Fatalf("maintenanceConfig defaults = %#v, err %v", cfg, err)
	}
	configFile := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configFile, []byte("server: [\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = maintenanceConfig(appPaths)
	if err != nil || cfg.Server.Port < 1 || cfg.Server.Database.Driver == "" {
		t.Fatalf("maintenanceConfig did not retain sane defaults for malformed YAML: port=%d driver=%q, err %v", cfg.Server.Port, cfg.Server.Database.Driver, err)
	}
}

func TestMaintenanceCommandsRejectInvalidInputBeforeOpeningDatabase(t *testing.T) {
	directory := t.TempDir()
	previousOptions, previousArgs := serverOptions, maintenanceArgs
	previousPassword, previousSSL, previousData := maintenancePassword, maintenanceIncludeSSL, maintenanceIncludeData
	t.Cleanup(func() {
		serverOptions, maintenanceArgs = previousOptions, previousArgs
		maintenancePassword, maintenanceIncludeSSL, maintenanceIncludeData = previousPassword, previousSSL, previousData
	})
	serverOptions = serverCLIOptions{configDir: filepath.Join(directory, "config"), dataDir: filepath.Join(directory, "data"), cacheDir: filepath.Join(directory, "cache")}
	t.Setenv("PORT", "8080")
	maintenanceArgs = []string{"one", "two"}
	if err := runBackupCommand(); err == nil || !strings.Contains(err.Error(), "at most one filename") {
		t.Fatalf("runBackupCommand with multiple filenames = %v", err)
	}
	maintenanceArgs = nil
	if err := runBackupCommand(); err == nil || !strings.Contains(err.Error(), "existing server.yml") {
		t.Fatalf("runBackupCommand without config = %v", err)
	}
	maintenanceArgs = nil
	if err := runRestoreCommand(); err == nil || !strings.Contains(err.Error(), "select newest full backup") {
		t.Fatalf("runRestoreCommand without archive = %v", err)
	}
	maintenanceArgs = []string{"archive"}
	maintenanceIncludeSSL = true
	if err := runRestoreCommand(); err == nil || !strings.Contains(err.Error(), "apply only to backup") {
		t.Fatalf("runRestoreCommand with backup-only flag = %v", err)
	}
	maintenanceIncludeSSL = false
	if err := runRestoreCommand(); err == nil || !strings.Contains(err.Error(), "open backup") {
		t.Fatalf("runRestoreCommand with missing archive = %v", err)
	}
	directoryArchive := filepath.Join(directory, "archive-dir")
	if err := os.Mkdir(directoryArchive, 0700); err != nil {
		t.Fatal(err)
	}
	maintenanceArgs = []string{directoryArchive}
	if err := runRestoreCommand(); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("runRestoreCommand with directory = %v", err)
	}
	link := filepath.Join(directory, "archive-link")
	if err := os.Symlink(directoryArchive, link); err != nil {
		t.Fatal(err)
	}
	maintenanceArgs = []string{link}
	if err := runRestoreCommand(); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("runRestoreCommand with symlink = %v", err)
	}
}

func TestSetupAndConfigWritersReturnFilesystemErrors(t *testing.T) {
	root := t.TempDir()
	blocker := filepath.Join(root, "file")
	if err := os.WriteFile(blocker, []byte("blocker"), 0600); err != nil {
		t.Fatal(err)
	}
	if token, err := writeSetupToken(filepath.Join(blocker, "child")); err == nil || token != "" {
		t.Fatalf("writeSetupToken under a file = %q, %v", token, err)
	}
	if token, err := generateSetupToken(filepath.Join(blocker, "child")); err == nil || token != "" {
		t.Fatalf("generateSetupToken under a file = %q, %v", token, err)
	}
	if err := replaceConfigFile(filepath.Join(root, "missing.yml"), []byte("server: {}\n")); err == nil {
		t.Fatal("replaceConfigFile accepted a missing target")
	}
}

func TestConfirmActionAndSetupTokenDisplay(t *testing.T) {
	previous := os.Stdin
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdin = reader
	if _, err := writer.WriteString("YeS\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	confirmed, err := confirmAction("confirm? ")
	_ = reader.Close()
	os.Stdin = previous
	if err != nil || !confirmed {
		t.Fatalf("confirmAction accepted yes = %v, %v", confirmed, err)
	}
	reader, writer, err = os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdin = reader
	if _, err := writer.WriteString("no\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	confirmed, err = confirmAction("confirm? ")
	_ = reader.Close()
	os.Stdin = previous
	if err != nil || confirmed {
		t.Fatalf("confirmAction accepted no = %v, %v", confirmed, err)
	}
	output := captureStdout(t, func() {
		displaySetupToken("0123456789abcdef0123456789abcdef", &config.Config{Server: config.ServerSettings{Address: "127.0.0.1", Port: 8080, AdminPath: "administration"}})
	})
	for _, want := range []string{"SETUP REQUIRED", "0123456789abcdef0123456789abcdef", "http://127.0.0.1:8080/server/administration/setup", "only be shown ONCE"} {
		if !strings.Contains(output, want) {
			t.Errorf("displaySetupToken output missing %q: %s", want, output)
		}
	}
}

func TestSetupTokenDisclosureRequiresInteractiveOperatorTTY(t *testing.T) {
	for _, test := range []struct {
		name                string
		inputTTY, outputTTY bool
		serviceManaged      bool
		want                bool
	}{
		{name: "interactive operator", inputTTY: true, outputTTY: true, want: true},
		{name: "stdin is not a tty", outputTTY: true},
		{name: "stdout is not a tty", inputTTY: true},
		{name: "service manager capture", inputTTY: true, outputTTY: true, serviceManaged: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := setupTokenDisclosureAllowed(test.inputTTY, test.outputTTY, test.serviceManaged); got != test.want {
				t.Fatalf("setup token disclosure allowed = %v, want %v", got, test.want)
			}
		})
	}
}

func TestMainDispatchesShellCommands(t *testing.T) {
	previousArgs, previousOptions, previousCommands, previousMaintenance := os.Args, serverOptions, commandArgs, maintenanceArgs
	t.Cleanup(func() {
		os.Args, serverOptions, commandArgs, maintenanceArgs = previousArgs, previousOptions, previousCommands, previousMaintenance
	})
	for _, test := range []struct {
		args []string
		want string
	}{
		{args: []string{"--shell", "completions", "bash"}, want: "auto on off"},
		{args: []string{"--shell", "init", "fish"}, want: "| source"},
	} {
		os.Args = append([]string{binaryName}, test.args...)
		cfg, err := config.Load(test.args)
		if err != nil {
			t.Fatalf("parse CLI args %v: %v", test.args, err)
		}
		var runErr error
		output := captureStdout(t, func() {
			runErr = run(context.Background(), cfg, func(context.Context, config.ServerConfig) error { return nil })
		})
		if runErr != nil {
			t.Errorf("dispatch CLI args %v: %v", test.args, runErr)
		}
		if !strings.Contains(output, test.want) {
			t.Errorf("main(%v) output %q does not contain %q", test.args, output, test.want)
		}
	}
}

func TestUpdateVersionAndBuildEpochHelpers(t *testing.T) {
	if !sameUpdateVersion("v1.2.3", "1.2.3") || sameUpdateVersion("v1.2.3", "1.2.4") {
		t.Fatal("sameUpdateVersion returned incorrect results")
	}
	previous := BuildEpoch
	t.Cleanup(func() { BuildEpoch = previous })
	for _, test := range []struct {
		value string
		want  int64
	}{{"1704067200", 1704067200}, {"invalid", 0}, {"-1", -1}} {
		BuildEpoch = test.value
		if got := updateBuildEpoch(); got != test.want {
			t.Errorf("updateBuildEpoch(%q) = %d, want %d", test.value, got, test.want)
		}
	}
}

func TestApplyAIOEnvironment(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	if err := applyAIOEnvironment(cfg, ""); err != nil {
		t.Fatalf("empty DATABASE_URL: %v", err)
	}
	if cfg.Server.Database.Driver != "sqlite" {
		t.Fatalf("empty DATABASE_URL changed driver to %q", cfg.Server.Database.Driver)
	}
	for _, test := range []struct {
		value  string
		driver string
	}{
		{value: "libsql://db.example.test?region=west", driver: "libsql"},
		{value: "mysql://db.example.test/postelyra", driver: "mysql"},
		{value: "sqlserver://db.example.test?database=postelyra", driver: "mssql"},
		{value: "sqlite:///var/lib/postelyra/server.db", driver: "sqlite"},
	} {
		configured := &config.Config{}
		if err := applyAIOEnvironment(configured, test.value); err != nil {
			t.Fatalf("applyAIOEnvironment(%q): %v", test.value, err)
		}
		if configured.Server.Database.Driver != test.driver || configured.Server.Database.URL != test.value {
			t.Fatalf("database config for scheme %q was not seeded", test.driver)
		}
	}
	for _, value := range []string{
		"postgres://app:secret@db.example.test/postelyra",
		"postgresql://app:secret@db.example.test/postelyra?sslmode=require",
		"postgresql://app:secret@/postelyra?host=/run/postgresql",
	} {
		configured := &config.Config{}
		if err := applyAIOEnvironment(configured, value); err != nil {
			t.Fatalf("applyAIOEnvironment(%q): %v", value, err)
		}
		if configured.Server.Database.Driver != "pgx" || configured.Server.Database.URL != value {
			t.Fatalf("database config = %#v, want pgx with supplied URL", configured.Server.Database)
		}
	}
	for _, value := range []string{
		"postgres://db.example.test/",
		"postgres://",
		"postgresql://app:secret@/postelyra?host=relative",
	} {
		configured := &config.Config{}
		if err := applyAIOEnvironment(configured, value); err != nil {
			t.Fatalf("applyAIOEnvironment(%q): %v", value, err)
		}
		if !configured.Server.Database.URLInvalid || configured.Server.Database.URL != value {
			t.Fatalf("invalid URL was replaced instead of retained for maintenance: %#v", configured.Server.Database)
		}
	}
}
