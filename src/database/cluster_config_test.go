package database

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestClusterConfigDriverAvailability(t *testing.T) {
	tests := []struct {
		driver  string
		enabled bool
	}{
		{driver: "sqlite", enabled: false},
		{driver: "libsql", enabled: false},
		{driver: "pgx", enabled: true},
		{driver: "mysql", enabled: true},
		{driver: "sqlserver", enabled: true},
	}
	for _, test := range tests {
		t.Run(test.driver, func(t *testing.T) {
			db := &DB{driver: test.driver}
			if got := db.ClusterConfigEnabled(); got != test.enabled {
				t.Fatalf("ClusterConfigEnabled() = %t, want %t", got, test.enabled)
			}
			if test.enabled {
				if _, _, err := db.ReadClusterConfig(context.Background()); !errors.Is(err, ErrClusterConfigUnavailable) {
					t.Fatalf("ReadClusterConfig() error = %v, want ErrClusterConfigUnavailable", err)
				}
				return
			}
			if err := db.EnsureClusterConfigSchema(); err != nil {
				t.Fatalf("EnsureClusterConfigSchema() = %v, want nil for a single-instance driver", err)
			}
			if _, _, err := db.ReadClusterConfig(context.Background()); !errors.Is(err, ErrClusterConfigUnavailable) {
				t.Fatalf("ReadClusterConfig() error = %v, want ErrClusterConfigUnavailable", err)
			}
		})
	}
}

func TestClusterConfigEntryValidation(t *testing.T) {
	valid := []struct {
		key       string
		value     string
		updatedBy string
	}{
		{key: "server.public_origin", value: "https://mail.example.test", updatedBy: "admin"},
		{key: "project.custom.value", value: "", updatedBy: "node:node-1"},
	}
	for _, entry := range valid {
		if err := validateClusterConfigEntry(entry.key, entry.value, entry.updatedBy); err != nil {
			t.Errorf("validateClusterConfigEntry(%q) = %v", entry.key, err)
		}
	}
	invalid := []struct {
		name      string
		key       string
		value     string
		updatedBy string
	}{
		{name: "blank key", key: " ", updatedBy: "admin"},
		{name: "oversized key", key: strings.Repeat("k", 256), updatedBy: "admin"},
		{name: "NUL key", key: "project.\x00value", updatedBy: "admin"},
		{name: "blank updater", key: "project.value"},
		{name: "oversized updater", key: "project.value", updatedBy: strings.Repeat("u", 256)},
		{name: "NUL updater", key: "project.value", updatedBy: "admin\x00"},
		{name: "NUL value", key: "project.value", value: "bad\x00value", updatedBy: "admin"},
	}
	for _, entry := range invalid {
		t.Run(entry.name, func(t *testing.T) {
			if err := validateClusterConfigEntry(entry.key, entry.value, entry.updatedBy); err == nil {
				t.Fatal("validateClusterConfigEntry() error = nil, want validation error")
			}
		})
	}
}

func TestClusterConfigSchemaUsesRemoteDriverTypes(t *testing.T) {
	tests := []struct {
		driver string
		want   string
		unwant string
	}{
		{driver: "pgx", want: "TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP", unwant: "DATETIME2"},
		{driver: "mysql", want: "DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)", unwant: "TIMESTAMPTZ"},
		{driver: "sqlserver", want: "DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()", unwant: "TIMESTAMPTZ"},
	}
	for _, test := range tests {
		t.Run(test.driver, func(t *testing.T) {
			statements := clusterConfigSchemaStatements(test.driver)
			if len(statements) != 2 {
				t.Fatalf("clusterConfigSchemaStatements() returned %d statements, want 2", len(statements))
			}
			joined := strings.Join(strings.Fields(strings.Join(statements, "\n")), " ")
			for _, required := range []string{"srv_config", "srv_config_meta", "revision BIGINT", "version BIGINT", test.want} {
				if !strings.Contains(joined, required) {
					t.Errorf("schema statements do not contain %q", required)
				}
			}
			if strings.Contains(joined, test.unwant) {
				t.Errorf("schema statements contain incompatible type %q", test.unwant)
			}
		})
	}
}

func TestClusterConfigDisabledForSQLiteDoesNotCreateTables(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	db := &DB{driver: "sqlite", serverStore: store}
	if err := db.EnsureClusterConfigSchema(); err != nil {
		t.Fatalf("EnsureClusterConfigSchema() = %v, want nil", err)
	}
	if db.ClusterConfigEnabled() {
		t.Fatal("SQLite must remain a single-instance database")
	}
	var tables int
	if err := testStoreQueryRow(store, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('srv_config','srv_config_meta')`).Scan(&tables); err != nil {
		t.Fatalf("inspect SQLite cluster configuration tables: %v", err)
	}
	if tables != 0 {
		t.Errorf("SQLite has %d cluster configuration tables, want none", tables)
	}
}

func TestRemoteClusterConfigWritesUseRevisionsAndAtomicBatches(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "cluster.db"), 1)
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	db := &DB{driver: "pgx", serverStore: store}
	if err := db.EnsureClusterConfigSchema(); err != nil {
		t.Fatalf("EnsureClusterConfigSchema() error = %v", err)
	}
	ctx := context.Background()
	revision, version, err := db.PutClusterConfig(ctx, "server.app_name", `"Mail Admin"`, "admin", 0)
	if err != nil || revision != 1 || version != 1 {
		t.Fatalf("insert shared setting = revision %d version %d error %v", revision, version, err)
	}
	revision, version, err = db.PutClusterConfig(ctx, "server.app_name", `"Mail Service"`, "admin", revision)
	if err != nil || revision != 2 || version != 2 {
		t.Fatalf("compare-and-swap shared setting = revision %d version %d error %v", revision, version, err)
	}
	if _, _, err := db.PutClusterConfig(ctx, "server.app_name", `"stale"`, "admin", 1); !errors.Is(err, ErrClusterConfigConflict) {
		t.Fatalf("stale compare-and-swap error = %v, want conflict", err)
	}
	version, err = db.PutClusterConfigBatch(ctx, map[string]ClusterConfigUpdate{
		"server.app_name":      {Value: `"Batched"`, ExpectedRevision: 2},
		"server.public_origin": {Value: `"https://mail.example.com"`},
	}, "admin")
	if err != nil || version != 4 {
		t.Fatalf("batch shared settings version = %d, error = %v", version, err)
	}
	entries, readVersion, err := db.ReadClusterConfig(ctx)
	if err != nil || readVersion != version || len(entries) != 2 {
		t.Fatalf("ReadClusterConfig() returned %d entries at version %d, error %v", len(entries), readVersion, err)
	}
	if entries[0].Key != "server.app_name" || entries[0].Value != `"Batched"` || entries[0].Revision != 3 {
		t.Errorf("batched app name = %+v", entries[0])
	}
	if entries[1].Key != "server.public_origin" || entries[1].Revision != 1 {
		t.Errorf("inserted public origin = %+v", entries[1])
	}
}

func TestSeedClusterSecretsOnlyInitializesAnEmptyRemoteTable(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "cluster-secrets.db"), 1)
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	db := &DB{driver: "pgx", serverStore: store}
	if err := db.EnsureClusterConfigSchema(); err != nil {
		t.Fatalf("EnsureClusterConfigSchema() error = %v", err)
	}
	if err := db.ensureClusterSecretsSchema(); err != nil {
		t.Fatalf("ensureClusterSecretsSchema() error = %v", err)
	}
	key := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	values := map[string]string{"server.token": `"adm_first"`, "server.notifications.email.smtp.password": `"smtp-first"`}
	seeded, err := db.SeedClusterSecrets(context.Background(), values, key, "node-a")
	if err != nil || !seeded {
		t.Fatalf("first SeedClusterSecrets() = %t, %v; want true, nil", seeded, err)
	}
	seeded, err = db.SeedClusterSecrets(context.Background(), map[string]string{"server.token": `"adm_second"`}, key, "node-b")
	if err != nil || seeded {
		t.Fatalf("second SeedClusterSecrets() = %t, %v; want false, nil", seeded, err)
	}
	secrets, err := db.LoadClusterSecrets(context.Background(), key, "node-test")
	if err != nil {
		t.Fatalf("LoadClusterSecrets(): %v", err)
	}
	if len(secrets) != 2 || secrets["server.token"].Value != `"adm_first"` {
		t.Fatalf("seeded secrets = %#v", secrets)
	}
}
