package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestConfigAreaDirectoryMigratesLegacyDirectory(t *testing.T) {
	directory := t.TempDir()
	legacy := filepath.Join(directory, "yaml.d")
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(legacy, "branding.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  branding:\n    title: Legacy\n"), 0600); err != nil {
		t.Fatal(err)
	}

	got := configAreaDirectory(directory)
	if got != filepath.Join(directory, "server.d") {
		t.Fatalf("configAreaDirectory() = %q", got)
	}
	if _, err := os.Stat(filepath.Join(got, "branding.yml")); err != nil {
		t.Fatalf("migrated drop-in missing: %v", err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy directory still exists: %v", err)
	}
}

func TestConfigAreaDirectoryPrefersCurrentDirectory(t *testing.T) {
	directory := t.TempDir()
	legacy := filepath.Join(directory, "yaml.d")
	current := filepath.Join(directory, "server.d")
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(current, 0700); err != nil {
		t.Fatal(err)
	}

	if got := configAreaDirectory(directory); got != current {
		t.Fatalf("configAreaDirectory() = %q, want %q", got, current)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("legacy directory was changed: %v", err)
	}
}

func TestMergedConfigDocumentOrdersDropInsAndMergesProviders(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(base, []byte("server:\n  mode: base\n  auth:\n    oidc:\n      providers:\n        - name: example\n          client_id: id\n          client_secret: old\n"), 0600); err != nil {
		t.Fatal(err)
	}
	area := filepath.Join(dir, "server.d")
	if err := os.Mkdir(area, 0700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{
		"20-last.yaml":      "server:\n  mode: later\n  auth:\n    oidc:\n      providers:\n        - name: example\n          client_secret: new\n        - name: second\n          client_id: second-id\n",
		"10-first.yml":      "server:\n  mode: first\n",
		".hidden.yml":       "server:\n  mode: hidden\n",
		"30-backup.yml.bak": "server:\n  mode: backup\n",
	} {
		if err := os.WriteFile(filepath.Join(area, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	merged, err := mergedConfigDocument(base, mustRead(t, base))
	if err != nil {
		t.Fatal(err)
	}
	server := merged["server"].(map[string]any)
	if server["mode"] != "later" {
		t.Fatalf("mode = %v, want later", server["mode"])
	}
	auth := server["auth"].(map[string]any)
	oidc := auth["oidc"].(map[string]any)
	providers := oidc["providers"].([]any)
	if len(providers) != 2 {
		t.Fatalf("provider count = %d, want 2", len(providers))
	}
	first := providers[0].(map[string]any)
	if first["client_id"] != "id" || first["client_secret"] != "new" {
		t.Fatalf("merged provider = %#v", first)
	}
}

func TestDecodeConfigMapRejectsDuplicateKeysAndOmitsNull(t *testing.T) {
	var values map[string]any
	if err := decodeConfigMap([]byte("server:\n  mode: debug\n  mode: release\n"), &values); err == nil {
		t.Fatal("duplicate key was accepted")
	}
	if err := decodeConfigMap([]byte("server:\n  mode: null\n  port: 8080\n"), &values); err != nil {
		t.Fatal(err)
	}
	server := values["server"].(map[string]any)
	if _, ok := server["mode"]; ok {
		t.Fatalf("null key was retained: %#v", server)
	}
	if server["port"] != 8080 {
		t.Fatalf("unrelated key lost: %#v", server)
	}
}

func TestMergedConfigMigratesLegacyOverlaySectionsInPlace(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  tor:\n    expose: true\n    contact_email: legacy@example.test\n  i2p:\n    enabled: true\ntor:\n  expose: false\n")
	if err := os.WriteFile(base, original, 0600); err != nil {
		t.Fatal(err)
	}
	merged, err := mergedConfigDocument(base, original)
	if err != nil {
		t.Fatal(err)
	}
	tor := merged["tor"].(map[string]any)
	if tor["expose"] != false || tor["contact_email"] != "legacy@example.test" {
		t.Fatalf("canonical tor settings did not win while retaining legacy-only values: %#v", tor)
	}
	i2p := merged["i2p"].(map[string]any)
	if i2p["enabled"] != true {
		t.Fatalf("legacy I2P setting was not migrated: %#v", i2p)
	}
	if _, ok := merged["server"].(map[string]any)["tor"]; ok {
		t.Fatal("legacy server.tor section remained in merged configuration")
	}
	backup, err := os.ReadFile(base + ".bak")
	if err != nil {
		t.Fatalf("legacy backup missing: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatal("legacy backup does not preserve the exact source bytes")
	}
	info, err := os.Stat(base + ".bak")
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("backup mode = %v, err = %v; want 0600", info.Mode().Perm(), err)
	}
}

func TestMergedConfigMigratesRateLimitAliasesToCanonicalLimit(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  rate_limit:\n    read:\n      requests: 77\n      window: 45\n    auth_failures:\n      prefix_requests: 8\n      global_requests: 80\n    file_upload:\n      requests: 6\n      window: 7200\n    global_burst: 180\n  limits:\n    max_body_size: 2MB\n    max_active_requests: 55\n    read_timeout: 45s\n")
	if err := os.WriteFile(base, original, 0600); err != nil {
		t.Fatal(err)
	}

	merged, err := mergedConfigDocument(base, original)
	if err != nil {
		t.Fatal(err)
	}
	limit := merged["limit"].(map[string]any)
	read := limit["read"].(map[string]any)
	if read["requests"] != 77 || read["window"] != 45 || limit["global_burst"] != 180 || limit["max_body_size"] != "2MB" || limit["max_active_requests"] != 55 || limit["read_timeout"] != "45s" || limit["auth_failures"].(map[string]any)["prefix_requests"] != 8 || limit["auth_failures"].(map[string]any)["global_requests"] != 80 || limit["file_upload"].(map[string]any)["requests"] != 6 {
		t.Fatalf("canonical limit values = %#v", limit)
	}
	server := merged["server"].(map[string]any)
	if server["rate_limit"] != nil || server["limits"] != nil {
		t.Fatalf("legacy aliases remain in memory: %#v", server)
	}

	cfg := defaultConfig()
	encoded, err := yaml.Marshal(merged)
	if err != nil {
		t.Fatal(err)
	}
	decodeConfigWithDefaults(encoded, cfg, base)
	if cfg.Server.RateLimit.Read.Requests != 77 || cfg.Server.RateLimit.Read.Window != 45 || cfg.Server.RateLimit.AuthFailures.PrefixRequests != 8 || cfg.Server.RateLimit.AuthFailures.GlobalRequests != 80 || cfg.Server.RateLimit.FileUpload.Requests != 6 || cfg.Server.RateLimit.FileUpload.Window != 7200 || cfg.Server.RateLimit.GlobalBurst != 180 || cfg.Server.Limits.MaxBodySize != "2MB" || cfg.Server.Limits.MaxActiveRequests != 55 || cfg.Server.Limits.ReadTimeout != "45s" {
		t.Fatalf("runtime settings did not receive migrated values: %#v", cfg.Server)
	}

	migrated, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	if _, exists := document["limit"]; !exists {
		t.Fatalf("migrated file has no canonical limit section: %s", migrated)
	}
	if _, exists := document["server"].(map[string]any)["rate_limit"]; exists {
		t.Fatalf("migrated file retains rate_limit alias: %s", migrated)
	}
	backup, err := os.ReadFile(base + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("backup = %q, err = %v; want original bytes", backup, err)
	}
	info, err := os.Stat(base + ".bak")
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("backup mode = %v, err = %v; want 0600", info.Mode().Perm(), err)
	}
}

func TestMergedConfigLimitAliasesPreferCanonicalAndDetectConflicts(t *testing.T) {
	t.Run("canonical value wins", func(t *testing.T) {
		dir := t.TempDir()
		base := filepath.Join(dir, "server.yml")
		original := []byte("limit:\n  read:\n    requests: 120\nserver:\n  rate_limit:\n    read:\n      requests: 77\n      window: 30\n")
		if err := os.WriteFile(base, original, 0600); err != nil {
			t.Fatal(err)
		}
		merged, err := mergedConfigDocument(base, original)
		if err != nil {
			t.Fatal(err)
		}
		read := merged["limit"].(map[string]any)["read"].(map[string]any)
		if read["requests"] != 120 || read["window"] != 30 {
			t.Fatalf("canonical and legacy values = %#v", read)
		}
		if ConfigConflictDetected() {
			t.Fatal("canonical precedence was incorrectly marked as a conflict")
		}
	})

	t.Run("equal aliases migrate once", func(t *testing.T) {
		dir := t.TempDir()
		base := filepath.Join(dir, "server.yml")
		original := []byte("server:\n  rate_limit:\n    read:\n      requests: 77\n      window: 30\n  limits:\n    read:\n      requests: 77\n      window: 30\n")
		if err := os.WriteFile(base, original, 0600); err != nil {
			t.Fatal(err)
		}
		merged, err := mergedConfigDocument(base, original)
		if err != nil {
			t.Fatal(err)
		}
		read := merged["limit"].(map[string]any)["read"].(map[string]any)
		if read["requests"] != 77 || read["window"] != 30 || ConfigConflictDetected() {
			t.Fatalf("equal aliases = %#v, conflict=%t", read, ConfigConflictDetected())
		}
		server := merged["server"].(map[string]any)
		if server["rate_limit"] != nil || server["limits"] != nil {
			t.Fatalf("equal aliases were not removed: %#v", server)
		}
	})

	t.Run("differing aliases default and remain preserved", func(t *testing.T) {
		dir := t.TempDir()
		base := filepath.Join(dir, "server.yml")
		original := []byte("server:\n  rate_limit:\n    read:\n      requests: 77\n      window: 30\n  limits:\n    read:\n      requests: 88\n      window: 30\n")
		if err := os.WriteFile(base, original, 0600); err != nil {
			t.Fatal(err)
		}
		merged, err := mergedConfigDocument(base, original)
		if err != nil {
			t.Fatal(err)
		}
		if ConfigConflictDetected() != true {
			t.Fatal("differing aliases did not set configuration conflict state")
		}
		if got := merged["limit"].(map[string]any)["read"].(map[string]any); got["requests"] != nil || got["window"] != 30 {
			t.Fatalf("conflicting alias fields were not handled individually: %#v", got)
		}
		cfg := defaultConfig()
		encoded, err := yaml.Marshal(merged)
		if err != nil {
			t.Fatal(err)
		}
		decodeConfigWithDefaults(encoded, cfg, base)
		if cfg.Server.RateLimit.Read.Requests != 120 || cfg.Server.RateLimit.Read.Window != 30 {
			t.Fatalf("conflicting aliases did not use defaults: %#v", cfg.Server.RateLimit.Read)
		}
		persisted, err := os.ReadFile(base)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(persisted), "requests: 77") || !strings.Contains(string(persisted), "requests: 88") {
			t.Fatalf("conflicting aliases were not preserved in source: %s", persisted)
		}
		backup, err := os.ReadFile(base + ".bak")
		if err != nil || string(backup) != string(original) {
			t.Fatalf("backup = %q, err = %v; want original bytes", backup, err)
		}
	})
}

func TestReadOnlyLimitMigrationUsesLegacyValuesInMemory(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  rate_limit:\n    read:\n      requests: 77\n      window: 30\n")
	migrated := migrateOverlayConfigFileWithWriter(base, original, func(string, []byte) error {
		return os.ErrPermission
	})
	if string(migrated) != string(original) {
		t.Fatalf("failed migration modified source bytes: %q", migrated)
	}
	var values map[string]any
	if err := yaml.Unmarshal(original, &values); err != nil {
		t.Fatal(err)
	}
	canonicalizeLegacyLimitMap(values, base)
	server := values["server"].(map[string]any)
	if server["rate_limit"] != nil {
		t.Fatalf("legacy settings remained in runtime map: %#v", server)
	}
	read := values["limit"].(map[string]any)["read"].(map[string]any)
	if read["requests"] != 77 || read["window"] != 30 {
		t.Fatalf("read-only fallback values = %#v", read)
	}
}

func TestTopLevelOverlaySectionsDecodeIntoRuntimeSettings(t *testing.T) {
	cfg := defaultConfig()
	decodeConfigWithDefaults([]byte("tor:\n  expose: true\ni2p:\n  enabled: true\n  expose: true\n"), cfg, "server.yml")
	if !cfg.Server.Tor.Expose {
		t.Fatal("top-level tor.expose was not applied to runtime settings")
	}
	if cfg.Server.I2P.Enabled == nil || !bool(*cfg.Server.I2P.Enabled) || !cfg.Server.I2P.Expose {
		t.Fatal("top-level i2p settings were not applied to runtime settings")
	}
}

func TestDecodeConfigWithDefaultsRejectsMalformedAndNonMappingDocuments(t *testing.T) {
	for _, test := range []struct {
		name string
		data string
	}{
		{name: "malformed yaml", data: "server: [unterminated\n"},
		{name: "non-mapping root", data: "- server\n- mode\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := defaultConfig()
			cfg.Server.Mode = "overridden"
			decodeConfigWithDefaults([]byte(test.data), cfg, "server.yml")
			if cfg.Server.Mode != defaultConfig().Server.Mode {
				t.Fatalf("mode = %q, want default %q", cfg.Server.Mode, defaultConfig().Server.Mode)
			}
		})
	}

	cfg := defaultConfig()
	decodeConfigWithDefaults([]byte("server:\n  mode: debug\n"), cfg, "server.yml")
	if cfg.Server.Mode != "debug" {
		t.Fatalf("valid configuration mode = %q, want debug", cfg.Server.Mode)
	}
}

func TestMergedConfigDocumentNullResetsEarlierValueToDefaults(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(base, []byte("server:\n  mode: debug\n  rate_limit:\n    read:\n      requests: 77\n  auth:\n    oidc:\n      providers:\n        - name: example\n          client_id: saved-id\n          client_secret: saved-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	area := filepath.Join(dir, "server.d")
	if err := os.Mkdir(area, 0700); err != nil {
		t.Fatal(err)
	}
	dropIn := "server:\n  mode: null\n  rate_limit:\n    read:\n      requests: null\n  auth:\n    oidc:\n      providers:\n        - name: example\n          client_id: null\n"
	if err := os.WriteFile(filepath.Join(area, "90-local.yml"), []byte(dropIn), 0600); err != nil {
		t.Fatal(err)
	}
	merged, err := mergedConfigDocument(base, mustRead(t, base))
	if err != nil {
		t.Fatal(err)
	}
	server := merged["server"].(map[string]any)
	if _, exists := server["mode"]; exists {
		t.Fatalf("null mode retained earlier value: %#v", server["mode"])
	}
	limit := merged["limit"].(map[string]any)
	read := limit["read"].(map[string]any)
	if _, exists := read["requests"]; exists {
		t.Fatalf("null rate limit retained earlier value: %#v", read["requests"])
	}
	providers := server["auth"].(map[string]any)["oidc"].(map[string]any)["providers"].([]any)
	provider := providers[0].(map[string]any)
	if _, exists := provider["client_id"]; exists {
		t.Fatalf("null provider field retained earlier value: %#v", provider["client_id"])
	}
	if provider["client_secret"] != "saved-secret" {
		t.Fatalf("unrelated provider field = %#v, want preserved value", provider["client_secret"])
	}
}

func TestMergedConfigDocumentKeepsLastGoodDropIn(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(base, []byte("server:\n  mode: base\n"), 0600); err != nil {
		t.Fatal(err)
	}
	area := filepath.Join(dir, "server.d")
	if err := os.Mkdir(area, 0700); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(area, "20-local.yml")
	if err := os.WriteFile(dropIn, []byte("server:\n  mode: local\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := mergedConfigDocument(base, mustRead(t, base)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("server:\n  mode: [broken\n"), 0600); err != nil {
		t.Fatal(err)
	}
	merged, err := mergedConfigDocument(base, mustRead(t, base))
	if err != nil {
		t.Fatal(err)
	}
	if got := merged["server"].(map[string]any)["mode"]; got != "local" {
		t.Fatalf("mode after malformed replacement = %v, want last good value local", got)
	}
	if err := os.Remove(dropIn); err != nil {
		t.Fatal(err)
	}
	merged, err = mergedConfigDocument(base, mustRead(t, base))
	if err != nil {
		t.Fatal(err)
	}
	if got := merged["server"].(map[string]any)["mode"]; got != "base" {
		t.Fatalf("mode after drop-in removal = %v, want base", got)
	}
}

func TestMergedConfigDocumentKeepsLastGoodBaseFile(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "server.yml")
	good := []byte("server:\n  mode: local\n")
	if err := os.WriteFile(base, good, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := mergedConfigDocument(base, good); err != nil {
		t.Fatal(err)
	}
	merged, err := mergedConfigDocument(base, []byte("server:\n  mode: [broken\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := merged["server"].(map[string]any)["mode"]; got != "local" {
		t.Fatalf("mode after malformed base replacement = %v, want last good value local", got)
	}

	otherBase := filepath.Join(dir, "other.yml")
	merged, err = mergedConfigDocument(otherBase, []byte("server: [broken\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(merged) != 0 {
		t.Fatalf("first malformed base should use defaults, got %#v", merged)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
