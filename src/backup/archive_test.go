package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/paths"
)

func TestCreateVerifyAndExtractUnencryptedArchive(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  port: 64580\n"), 0600); err != nil {
		t.Fatal(err)
	}
	appPaths := &paths.Paths{Config: configDir, Backup: backupDir}
	archive, err := Create(context.Background(), Options{Paths: appPaths, ConfigFile: configFile, Driver: "postgres", Filename: "test.tar.gz"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	manifest, err := Verify(context.Background(), archive, "", Limits{})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if manifest.Encrypted || len(manifest.Contents) == 0 {
		t.Fatalf("unexpected manifest: %#v", manifest)
	}
	destination := filepath.Join(root, "restored")
	if _, err := Extract(context.Background(), archive, "", destination, Limits{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	contents, err := os.ReadFile(filepath.Join(destination, "server.yml"))
	if err != nil || string(contents) != "server:\n  port: 64580\n" {
		t.Fatalf("restored server.yml = %q, err %v", contents, err)
	}
}

func TestBackupRedactsTargetHostCredentialsAndKeepsGeneratedSAMLKey(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  port: 64580\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secrets := []byte("server:\n  token: adm_0123456789ABCDEFGHIJKLMNOPQRSTUV\n  backup:\n    encryption_password: enc:v1:scheduled-password\n  auth:\n    saml:\n      providers:\n        - name: workforce\n          sp_private_key_pem: enc:v1:generated-saml-key\n")
	if err := os.WriteFile(secretsPath, secrets, 0600); err != nil {
		t.Fatal(err)
	}
	archive, err := Create(context.Background(), Options{Paths: &paths.Paths{Config: configDir, Backup: filepath.Join(root, "backup")}, ConfigFile: configFile, Driver: "postgres", Filename: "redacted.tar.gz"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	restored := filepath.Join(root, "restored")
	if _, err := Extract(context.Background(), archive, "", restored, Limits{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	backupSecrets, err := os.ReadFile(filepath.Join(restored, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"adm_0123456789ABCDEFGHIJKLMNOPQRSTUV", "scheduled-password"} {
		if strings.Contains(string(backupSecrets), forbidden) {
			t.Errorf("backup secrets contain target-host credential %q", forbidden)
		}
	}
	for _, required := range []string{"token: \"\"", "encryption_password: \"\"", "sp_private_key_pem: enc:v1:generated-saml-key"} {
		if !strings.Contains(string(backupSecrets), required) {
			t.Errorf("backup secrets are missing the required redacted field or encrypted application credential")
		}
	}
	original, err := os.ReadFile(secretsPath)
	if err != nil || !strings.Contains(string(original), "scheduled-password") || !strings.Contains(string(original), "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV") {
		t.Fatalf("backup redaction modified source secrets.yml: %v", err)
	}
}

func TestBackupRejectsMalformedSecretsInsteadOfIncludingRawFile(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  port: 64580\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server: [malformed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(context.Background(), Options{Paths: &paths.Paths{Config: configDir, Backup: filepath.Join(root, "backup")}, ConfigFile: configFile, Driver: "postgres", Filename: "invalid.tar.gz"}); err == nil {
		t.Fatal("Create included unparseable secrets.yml without redaction")
	}
}

func TestCreateSQLiteArchiveSnapshotsBothDatabases(t *testing.T) {
	root := t.TempDir()
	configDirectory := filepath.Join(root, "config")
	dataDirectory := filepath.Join(root, "data")
	backupDirectory := filepath.Join(root, "backups")
	for _, directory := range []string{configDirectory, dataDirectory} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	configFile := filepath.Join(configDirectory, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  port: 64580\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(dataDirectory, "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO users (username,email,password,enabled) VALUES ('backup-user','backup@example.test','hash',1)`); err != nil {
		t.Fatal(err)
	}
	archive, err := Create(context.Background(), Options{
		Paths:      &paths.Paths{Config: configDirectory, Data: dataDirectory, Backup: backupDirectory},
		ConfigFile: configFile, Driver: "sqlite", Database: db, Filename: "sqlite.tar.gz",
	})
	if err != nil {
		t.Fatalf("create SQLite archive: %v", err)
	}
	destination := filepath.Join(root, "restored")
	if _, err := Restore(context.Background(), archive, "", destination, Limits{}); err != nil {
		t.Fatalf("restore SQLite archive: %v", err)
	}
	for _, filename := range []string{"server.db", "users.db"} {
		if info, err := os.Stat(filepath.Join(destination, filename)); err != nil || info.Size() == 0 {
			t.Fatalf("restored %s size = %v, err=%v", filename, info, err)
		}
	}
}

func TestCreateIncrementalIsCumulativeAndVerifiesBase(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backups")
	templateDir := filepath.Join(configDir, "template")
	dataDir := filepath.Join(root, "data")
	assetsDir := filepath.Join(dataDir, "assets")
	for _, directory := range []string{templateDir, assetsDir} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  port: 64580\n"), 0600); err != nil {
		t.Fatal(err)
	}
	changedFile := filepath.Join(templateDir, "changed.txt")
	mtimeFile := filepath.Join(templateDir, "mtime-only.txt")
	removedFile := filepath.Join(assetsDir, "removed.txt")
	for name, content := range map[string]string{changedFile: "before", mtimeFile: "stable", removedFile: "removed"} {
		if err := os.WriteFile(name, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	baseTime := time.Date(2025, 1, 1, 1, 0, 0, 0, time.UTC)
	for _, name := range []string{changedFile, mtimeFile, removedFile} {
		if err := os.Chtimes(name, baseTime, baseTime); err != nil {
			t.Fatal(err)
		}
	}
	appPaths := &paths.Paths{Config: configDir, Data: dataDir, Backup: backupDir}
	baseSnapshot := time.Date(2025, 1, 1, 2, 0, 0, 0, time.UTC)
	base, err := Create(context.Background(), Options{Paths: appPaths, ConfigFile: configFile, Driver: "postgres", Filename: "base.tar.gz", SnapshotAt: baseSnapshot})
	if err != nil {
		t.Fatalf("Create full base: %v", err)
	}
	if err := os.WriteFile(changedFile, []byte("after"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(mtimeFile, baseTime.Add(time.Hour), baseTime.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(templateDir, "new.txt"), []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(removedFile); err != nil {
		t.Fatal(err)
	}
	incrementalSnapshot := baseSnapshot.Add(24 * time.Hour)
	incremental, err := CreateIncremental(context.Background(), Options{Paths: appPaths, ConfigFile: configFile, Driver: "postgres", SnapshotAt: incrementalSnapshot}, filepath.Base(base))
	if err != nil {
		t.Fatalf("CreateIncremental: %v", err)
	}
	manifest, err := Verify(context.Background(), incremental, "", Limits{})
	if err != nil {
		t.Fatalf("Verify incremental: %v", err)
	}
	if manifest.Type != "incremental" || manifest.BaseBackup != filepath.Base(base) || !manifest.SnapshotAt.Equal(incrementalSnapshot) {
		t.Fatalf("incremental metadata = %#v", manifest)
	}
	if manifest.BaseSHA256 != mustHashBackup(t, base) {
		t.Fatalf("base checksum = %q", manifest.BaseSHA256)
	}
	files := make(map[string]bool)
	for _, file := range manifest.Files {
		files[file.Path] = true
	}
	for _, want := range []string{"template/changed.txt", "template/mtime-only.txt", "template/new.txt"} {
		if !files[want] {
			t.Errorf("incremental did not include %q", want)
		}
	}
	if files["server.yml"] {
		t.Error("incremental included an unchanged file")
	}
	if len(manifest.Deleted) != 1 || manifest.Deleted[0] != "assets/removed.txt" {
		t.Fatalf("deleted paths = %#v", manifest.Deleted)
	}
	restoreDir := filepath.Join(root, "restored")
	if _, err := Extract(context.Background(), incremental, "", restoreDir, Limits{}); err != nil {
		t.Fatalf("Extract incremental pair: %v", err)
	}
	for name, want := range map[string]string{
		"template/changed.txt":    "after",
		"template/mtime-only.txt": "stable",
		"template/new.txt":        "new",
		"server.yml":              "server:\n  port: 64580\n",
	} {
		contents, err := os.ReadFile(filepath.Join(restoreDir, filepath.FromSlash(name)))
		if err != nil || string(contents) != want {
			t.Errorf("restored %s = (%q, %v), want %q", name, contents, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(restoreDir, "assets", "removed.txt")); !os.IsNotExist(err) {
		t.Errorf("deleted base file remains after incremental restore: %v", err)
	}
	if err := os.WriteFile(base, []byte("corrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(context.Background(), incremental, "", Limits{}); err == nil || !strings.Contains(err.Error(), "ERR_BASE_CORRUPT") {
		t.Fatalf("Verify with a corrupt base = %v", err)
	}
	if err := os.Remove(base); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(context.Background(), incremental, "", Limits{}); err == nil || !strings.Contains(err.Error(), "ERR_BASE_MISSING") {
		t.Fatalf("Verify without a base = %v", err)
	}
}

func TestPasswordMatchesArchiveKeyHeader(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	options := Options{
		Paths:      &paths.Paths{Config: configDir, Backup: filepath.Join(root, "backups")},
		ConfigFile: configFile, Driver: "postgres", Password: "correct horse battery staple", Filename: "encrypted.tar.gz",
	}
	archive, err := Create(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, []byte("server:\n  app_name: changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	options.Filename = "mail-daily.tar.gz"
	incremental, err := CreateIncremental(context.Background(), options, filepath.Base(archive))
	if err != nil {
		t.Fatalf("CreateIncremental encrypted archive: %v", err)
	}
	manifest, err := Verify(context.Background(), incremental, options.Password, Limits{})
	if err != nil || manifest.Type != "incremental" || !manifest.Encrypted {
		t.Fatalf("encrypted incremental manifest = (%#v, %v)", manifest, err)
	}
	if matches, err := PasswordMatchesArchive(archive, "correct horse battery staple"); err != nil || !matches {
		t.Fatalf("PasswordMatchesArchive correct password = (%v, %v)", matches, err)
	}
	if matches, err := PasswordMatchesArchive(archive, "different password"); err != nil || matches {
		t.Fatalf("PasswordMatchesArchive changed password = (%v, %v)", matches, err)
	}
}

func TestSnapshotCoordinatesFullAndIncrementalState(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  app_name: old\n"), 0600); err != nil {
		t.Fatal(err)
	}
	appPaths := &paths.Paths{Config: configDir, Backup: backupDir}
	base, err := Create(context.Background(), Options{Paths: appPaths, ConfigFile: configFile, Driver: "postgres", Filename: "base.tar.gz"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, []byte("server:\n  app_name: snapshot\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2025, 2, 1, 2, 0, 0, 0, time.UTC)
	snapshot, err := Capture(context.Background(), Options{Paths: appPaths, ConfigFile: configFile, Driver: "postgres", SnapshotAt: t0})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, []byte("server:\n  app_name: later\n"), 0600); err != nil {
		t.Fatal(err)
	}
	incremental, err := snapshot.CreateIncremental(context.Background(), filepath.Base(base), "daily.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	full, err := snapshot.CreateFull(context.Background(), "full.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	incrementalManifest, err := Verify(context.Background(), incremental, "", Limits{})
	if err != nil {
		t.Fatal(err)
	}
	fullManifest, err := Verify(context.Background(), full, "", Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if !incrementalManifest.SnapshotAt.Equal(t0) || !fullManifest.SnapshotAt.Equal(t0) {
		t.Fatalf("coordinated snapshot times = (%s, %s), want %s", incrementalManifest.SnapshotAt, fullManifest.SnapshotAt, t0)
	}
	restored := filepath.Join(root, "restored")
	if _, err := Extract(context.Background(), incremental, "", restored, Limits{}); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(filepath.Join(restored, "server.yml"))
	if err != nil || string(contents) != "server:\n  app_name: snapshot\n" {
		t.Fatalf("coordinated restore contents = (%q, %v)", contents, err)
	}
}

func mustHashBackup(t *testing.T, filename string) string {
	t.Helper()
	digest, err := hashBackup(filename)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestCreateRequiresEncryptionInComplianceMode(t *testing.T) {
	_, err := Create(context.Background(), Options{Paths: &paths.Paths{Backup: t.TempDir()}, ComplianceMode: true})
	if err == nil {
		t.Fatal("Create accepted a compliance backup without a password")
	}
}

func TestVerifyRejectsSymlinkArchive(t *testing.T) {
	root := t.TempDir()
	archive := filepath.Join(root, "archive.tar.gz")
	if err := os.WriteFile(archive, []byte("content"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.tar.gz")
	if err := os.Symlink(archive, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := Verify(context.Background(), link, "", Limits{}); err == nil {
		t.Fatal("Verify accepted a symlink archive")
	}
}

func TestEncryptedArchiveIncludesSelectedDataAndEnforcesLimits(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	sslDir := filepath.Join(configDir, "ssl")
	for _, directory := range []string{configDir, dataDir, sslDir} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  app_name: postelyra\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "state.db"), []byte("state"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "cert.pem"), []byte("certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	archive, err := Create(context.Background(), Options{
		Paths:      &paths.Paths{Config: configDir, Data: dataDir, SSL: sslDir, Backup: filepath.Join(root, "backups")},
		ConfigFile: configFile, ProjectName: "postelyra", Driver: "postgres", Password: "correct horse battery staple",
		ComplianceMode: true, IncludeSSL: true, IncludeData: true,
	})
	if err != nil {
		t.Fatalf("Create encrypted backup: %v", err)
	}
	if !strings.HasSuffix(archive, ".tar.gz.enc") {
		t.Fatalf("encrypted archive name = %q", archive)
	}
	manifest, err := Verify(context.Background(), archive, "correct horse battery staple", Limits{})
	if err != nil {
		t.Fatalf("Verify encrypted backup: %v", err)
	}
	if !manifest.Encrypted || manifest.EncryptionMethod != "AES-256-GCM" {
		t.Fatalf("encrypted manifest = %#v", manifest)
	}
	if _, err := Verify(context.Background(), archive, "wrong password", Limits{}); err == nil {
		t.Fatal("Verify accepted an incorrect password")
	}
	if _, err := Verify(context.Background(), archive, "correct horse battery staple", Limits{MaxArchiveBytes: 1}); err == nil {
		t.Fatal("Verify ignored the archive-size limit")
	}
	destination := filepath.Join(root, "extract")
	if _, err := Extract(context.Background(), archive, "correct horse battery staple", destination, Limits{}); err != nil {
		t.Fatalf("Extract encrypted backup: %v", err)
	}
	for _, filename := range []string{filepath.Join(destination, "data", "state.db"), filepath.Join(destination, "ssl", "cert.pem")} {
		if _, err := os.Stat(filename); err != nil {
			t.Errorf("selected backup content %s missing: %v", filename, err)
		}
	}
}

func TestSafeArchiveNamesAndCancellation(t *testing.T) {
	for _, name := range []string{"../escape", "/absolute", "a/../../b", "."} {
		if _, err := safeArchiveName(name, 4096); err == nil {
			t.Errorf("safeArchiveName(%q) accepted traversal", name)
		}
	}
	if clean, err := safeArchiveName("config/server.yml", 4096); err != nil || clean != "config/server.yml" {
		t.Fatalf("safeArchiveName valid path = %q, %v", clean, err)
	}
	if _, err := safeArchiveName("four", 3); err == nil {
		t.Fatal("safeArchiveName ignored the configured path-length limit")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Create(ctx, Options{Paths: &paths.Paths{Config: t.TempDir(), Backup: t.TempDir()}}); err == nil {
		t.Fatal("Create ignored a cancelled context")
	}
}

func TestConfiguredRestoreLimits(t *testing.T) {
	limits := ConfiguredRestoreLimits("20GB", "50GB", 1_000_000, 4096)
	if limits.MaxArchiveBytes != 20<<30 || limits.MaxExpandedBytes != 50<<30 || limits.MaxFiles != 1_000_000 || limits.MaxPathLength != 4096 {
		t.Fatalf("configured limits = %#v", limits)
	}
	limits = ConfiguredRestoreLimits("bad", "0", -1, -1)
	if limits.MaxArchiveBytes != 20<<30 || limits.MaxExpandedBytes != 50<<30 || limits.MaxFiles != 1_000_000 || limits.MaxPathLength != 4096 {
		t.Fatalf("invalid settings did not use defaults: %#v", limits)
	}
}

func TestCreateRejectsSymlinkInsideConfigurationTree(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "outside")
	if err := os.WriteFile(target, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(configDir, "secrets.yml")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	_, err := Create(context.Background(), Options{Paths: &paths.Paths{Config: configDir, Backup: filepath.Join(root, "backups")}, ConfigFile: configFile, Driver: "postgres"})
	if err == nil {
		t.Fatal("Create followed a symlink in the configuration tree")
	}
}
