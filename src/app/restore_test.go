package app

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/backup"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/paths"
	"gopkg.in/yaml.v3"
)

func TestApplyRestoreStageRestoresPrivateSecurityFiles(t *testing.T) {
	root := t.TempDir()
	stage := filepath.Join(root, "stage")
	security := filepath.Join(stage, "security")
	if err := os.MkdirAll(security, 0700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"pgp.priv.asc.enc": "encrypted private key", "keyservers.state": "{}"} {
		if err := os.WriteFile(filepath.Join(security, name), []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	appPaths := &paths.Paths{Config: filepath.Join(root, "config"), SSL: filepath.Join(root, "config", "ssl"), Data: filepath.Join(root, "data"), DBDir: filepath.Join(root, "db")}
	if err := applyRestoreStage(stage, appPaths, "sqlite"); err != nil {
		t.Fatalf("applyRestoreStage: %v", err)
	}
	for name, want := range map[string]string{"pgp.priv.asc.enc": "encrypted private key", "keyservers.state": "{}"} {
		filename := filepath.Join(appPaths.Config, "security", name)
		got, err := os.ReadFile(filename)
		if err != nil || string(got) != want {
			t.Errorf("restored %s = %q, error %v", name, got, err)
		}
		info, err := os.Stat(filename)
		if err != nil {
			t.Errorf("stat restored %s: %v", name, err)
		} else if info.Mode().Perm() != 0600 {
			t.Errorf("restored %s mode = %v, want 0600", name, info.Mode().Perm())
		}
	}
}

func TestRestoreBackupArchiveVerifiesAndAppliesSQLiteArchive(t *testing.T) {
	root := t.TempDir()
	sourceRoot := filepath.Join(root, "source")
	sourcePaths := &paths.Paths{
		Config: filepath.Join(sourceRoot, "config"), Data: filepath.Join(sourceRoot, "data"),
		Backup: filepath.Join(sourceRoot, "backups"), DBDir: filepath.Join(sourceRoot, "db"),
		SSL: filepath.Join(sourceRoot, "config", "ssl"), Security: filepath.Join(sourceRoot, "data", "security"),
	}
	for _, directory := range []string{sourcePaths.Config, sourcePaths.Data, sourcePaths.DBDir} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	configFile := filepath.Join(sourcePaths.Config, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	encryptionKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := os.WriteFile(filepath.Join(sourcePaths.Config, "secrets.yml"), []byte("security:\n  encryption_key: "+encryptionKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sourceConfig := &config.Config{}
	sourceConfig.Server.Database.Driver = "sqlite"
	sourceConfig.Server.Database.Name = filepath.Join(sourcePaths.DBDir, "server.db")
	db, err := database.Connect(sourceConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO admins(id,username,password,is_primary,enabled) VALUES(41,'archive-owner','hashed',1,1)`); err != nil {
		t.Fatal(err)
	}
	archivePath, err := backup.Create(context.Background(), backup.Options{
		Paths: sourcePaths, ProjectName: "postelyra", AppVersion: "test", CreatedBy: "test",
		ConfigFile: configFile, Driver: "sqlite", Database: db,
	})
	if err != nil {
		t.Fatal(err)
	}
	encryptedArchivePath, err := backup.Create(context.Background(), backup.Options{
		Paths: sourcePaths, ProjectName: "postelyra", AppVersion: "test", CreatedBy: "test",
		ConfigFile: configFile, Driver: "sqlite", Database: db,
		Password: "archive-password", Filename: "encrypted.tar.gz",
	})
	if err != nil {
		t.Fatalf("create encrypted restore fixture: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	targetRoot := filepath.Join(root, "target")
	targetPaths := &paths.Paths{
		Config: filepath.Join(targetRoot, "config"), Data: filepath.Join(targetRoot, "data"),
		Backup: filepath.Join(targetRoot, "backups"), DBDir: filepath.Join(targetRoot, "db"),
		SSL: filepath.Join(targetRoot, "config", "ssl"), Security: filepath.Join(targetRoot, "data", "security"),
	}
	targetConfig := &config.Config{}
	targetConfig.Server.Database.Driver = "sqlite"
	targetConfig.Server.Database.Name = filepath.Join(targetPaths.DBDir, "server.db")
	targetConfig.Server.Security.EncryptionKey = encryptionKey
	if err := restoreBackupArchive(archivePath, "", targetPaths, targetConfig); err != nil {
		t.Fatalf("restore valid backup: %v", err)
	}
	restoredConfig, err := os.ReadFile(filepath.Join(targetPaths.Config, "server.yml"))
	if err != nil || !strings.Contains(string(restoredConfig), "mode: production") {
		t.Fatalf("restored config=%q err=%v", restoredConfig, err)
	}
	if _, err := os.Stat(targetConfig.Server.Database.Name); err != nil {
		t.Fatalf("restored server database is unavailable: %v", err)
	}
	restoredDatabase, err := database.Connect(targetConfig)
	if err != nil {
		t.Fatalf("open restored database: %v", err)
	}
	var restoredAdmin string
	if err := restoredDatabase.ReadUsersRow(context.Background(), `SELECT username FROM admins WHERE id=41`, nil, &restoredAdmin); err != nil || restoredAdmin != "archive-owner" {
		closeRestoreTestDB(t, restoredDatabase)
		t.Fatalf("restored admin = %q, error %v", restoredAdmin, err)
	}
	closeRestoreTestDB(t, restoredDatabase)
	alternateKeyBytes := make([]byte, 32)
	for index := range alternateKeyBytes {
		alternateKeyBytes[index] = 1
	}
	targetConfig.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(alternateKeyBytes)
	if err := restoreBackupArchiveWithScheduledPassword(encryptedArchivePath, "archive-password", "next-backup-password", targetPaths, targetConfig); err != nil {
		t.Fatalf("restore encrypted archive with scheduled password: %v", err)
	}
	secretsData, err := os.ReadFile(filepath.Join(targetPaths.Config, "secrets.yml"))
	if err != nil || strings.Contains(string(secretsData), "next-backup-password") || !strings.Contains(string(secretsData), "enc:v1:") {
		t.Fatalf("restored scheduled-backup password was not encrypted at rest: %s, %v", secretsData, err)
	}
	var restoredSecrets struct {
		Server struct {
			Backup struct {
				EncryptionPassword string `yaml:"encryption_password"`
			} `yaml:"backup"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(secretsData, &restoredSecrets); err != nil {
		t.Fatal(err)
	}
	decryptedPassword, err := config.DecryptSecret(encryptionKey, restoredSecrets.Server.Backup.EncryptionPassword)
	if err != nil || decryptedPassword != "next-backup-password" {
		t.Fatalf("decrypt restored scheduled-backup password with archived key = (%q, %v)", decryptedPassword, err)
	}
	if err := restoreBackupArchive(archivePath+".missing", "", targetPaths, targetConfig); err == nil {
		t.Fatal("restore accepted a missing backup archive")
	}
}

func TestStoreRestoredScheduledBackupPasswordEncryptsBeforeApply(t *testing.T) {
	stage := t.TempDir()
	configPath := filepath.Join(stage, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  backup:\n    compliance_mode: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	secretsPath := filepath.Join(stage, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("security:\n  encryption_key: "+key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const scheduledPassword = "next-backup-password"
	if err := storeRestoredScheduledBackupPassword(stage, key, scheduledPassword); err != nil {
		t.Fatalf("stage scheduled backup password: %v", err)
	}
	secretsData, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretsData), scheduledPassword) {
		t.Fatal("scheduled backup password was stored in plaintext")
	}
	var secrets struct {
		Server struct {
			Backup struct {
				EncryptionPassword string `yaml:"encryption_password"`
			} `yaml:"backup"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(secretsData, &secrets); err != nil {
		t.Fatal(err)
	}
	password, err := config.DecryptSecret(key, secrets.Server.Backup.EncryptionPassword)
	if err != nil || password != scheduledPassword {
		t.Fatalf("decrypt staged scheduled backup password = (%q, %v)", password, err)
	}
	serverData, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(serverData), "enabled: true") {
		t.Fatalf("restored config did not enable backup encryption: %s, %v", serverData, err)
	}
}

func TestApplyRestoreStageRejectsUnexpectedSecurityFiles(t *testing.T) {
	root := t.TempDir()
	stage := filepath.Join(root, "stage")
	security := filepath.Join(stage, "security")
	if err := os.MkdirAll(security, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(security, "unexpected.txt"), []byte("unexpected"), 0600); err != nil {
		t.Fatal(err)
	}
	appPaths := &paths.Paths{Config: filepath.Join(root, "config"), SSL: filepath.Join(root, "config", "ssl"), Data: filepath.Join(root, "data"), DBDir: filepath.Join(root, "db")}
	if err := applyRestoreStage(stage, appPaths, "sqlite"); err == nil {
		t.Fatal("applyRestoreStage accepted an unexpected security file")
	}
}

func TestImportRemoteAppSecretsOnlySeedsAnEmptyDatabase(t *testing.T) {
	root := t.TempDir()
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(root, "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeRestoreTestDB(t, db)
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	secrets := []database.ApplicationSecret{
		{Name: "installation_secret", Value: "backup-secret-value", UpdatedAt: "2026-01-02T03:04:05Z"},
		{Name: "cookie_signing_key", Value: "cookie-secret-value", UpdatedAt: "2026-01-02T03:04:05Z"},
	}
	if err := db.ImportAppSecrets(context.Background(), secrets); err != nil {
		t.Fatalf("seed empty app_secrets table: %v", err)
	}
	var count int
	if err := db.ReadServerRow(context.Background(), `SELECT COUNT(*) FROM app_secrets`, nil, &count); err != nil || count != 2 {
		t.Fatalf("seeded app_secrets count = %d, error %v", count, err)
	}
	secrets[0].Value = "different-backup-secret"
	if err := db.ImportAppSecrets(context.Background(), secrets); err != nil {
		t.Fatalf("import into nonempty app_secrets table: %v", err)
	}
	var actual string
	if err := db.ReadServerRow(context.Background(), `SELECT value FROM app_secrets WHERE name='installation_secret'`, nil, &actual); err != nil || actual != "backup-secret-value" {
		t.Fatalf("existing app secret = %q, error %v", actual, err)
	}
}

func TestRestoreRemoteSeedsEmptyDatabaseFromSQLiteBackup(t *testing.T) {
	root := t.TempDir()
	stage := filepath.Join(root, "stage")
	if err := os.MkdirAll(stage, 0700); err != nil {
		t.Fatal(err)
	}
	createSQLiteRestoreBackup(t, stage, "archive-admin")
	backupConfig := &config.Config{}
	backupConfig.Server.Database.Driver = "sqlite"
	backupConfig.Server.Database.Name = filepath.Join(stage, "server.db")
	backupDB, err := database.Connect(backupConfig)
	if err != nil {
		t.Fatal(err)
	}
	closeRestoreTestDB(t, backupDB)
	targetConfig := &config.Config{}
	targetConfig.Server.Database.Driver = "sqlite"
	targetConfig.Server.Database.Name = filepath.Join(root, "remote.db")
	if err := restoreRemoteDatabaseFromArchive(stage, targetConfig); err != nil {
		t.Fatalf("restoreRemoteDatabaseFromArchive: %v", err)
	}
	target, err := database.Connect(targetConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer closeRestoreTestDB(t, target)
	var admin string
	if err := target.ReadUsersRow(context.Background(), `SELECT username FROM admins WHERE id=42`, nil, &admin); err != nil || admin != "archive-admin" {
		t.Fatalf("seeded admin = %q, error %v", admin, err)
	}
}

func TestRestoreRemoteLeavesPopulatedDatabaseUntouched(t *testing.T) {
	root := t.TempDir()
	stage := filepath.Join(root, "stage")
	if err := os.MkdirAll(stage, 0700); err != nil {
		t.Fatal(err)
	}
	createSQLiteRestoreBackup(t, stage, "archive-admin")
	targetConfig := &config.Config{}
	targetConfig.Server.Database.Driver = "sqlite"
	targetConfig.Server.Database.Name = filepath.Join(root, "remote.db")
	target, err := database.Connect(targetConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.EnsureSchema(); err != nil {
		closeRestoreTestDB(t, target)
		t.Fatal(err)
	}
	if _, err := target.WriteUsersExec(context.Background(), `INSERT INTO admins(id,username,password,is_primary,enabled) VALUES(99,'existing-admin','hashed',1,1)`); err != nil {
		closeRestoreTestDB(t, target)
		t.Fatal(err)
	}
	if err := target.Close(); err != nil {
		t.Fatal(err)
	}
	if err := restoreRemoteDatabaseFromArchive(stage, targetConfig); err != nil {
		t.Fatalf("restoreRemoteDatabaseFromArchive: %v", err)
	}
	target, err = database.Connect(targetConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer closeRestoreTestDB(t, target)
	var admin string
	if err := target.ReadUsersRow(context.Background(), `SELECT username FROM admins WHERE id=99`, nil, &admin); err != nil || admin != "existing-admin" {
		t.Fatalf("existing database admin = %q, error %v", admin, err)
	}
}

func TestDatabaseWasEmptyRecognizesMissingAndUninitializedSQLite(t *testing.T) {
	root := t.TempDir()
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(root, "server.db")
	if empty, err := databaseWasEmpty(cfg); err != nil || !empty {
		t.Fatalf("missing database state = (%t, %v), want empty", empty, err)
	}
	if err := os.WriteFile(cfg.Server.Database.Name, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if empty, err := databaseWasEmpty(cfg); err != nil || !empty {
		t.Fatalf("uninitialized database state = (%t, %v), want empty", empty, err)
	}

	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(); err != nil {
		closeRestoreTestDB(t, db)
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO admins (username,password,is_primary,enabled) VALUES ('restore-admin','hashed',1,1)`); err != nil {
		closeRestoreTestDB(t, db)
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if empty, err := databaseWasEmpty(cfg); err != nil || empty {
		t.Fatalf("initialized database state = (%t, %v), want populated", empty, err)
	}
}

func closeRestoreTestDB(t *testing.T, db *database.DB) {
	t.Helper()
	if err := db.Close(); err != nil {
		t.Errorf("close restore test database: %v", err)
	}
}

func TestAuthorizeRestoreAllowsFirstRunAndRoot(t *testing.T) {
	cfg := &config.Config{}
	if err := authorizeRestore(cfg, true); err != nil {
		t.Fatalf("first-run restore authorization: %v", err)
	}
	if os.Geteuid() == 0 {
		if err := authorizeRestore(cfg, false); err != nil {
			t.Fatalf("root restore authorization: %v", err)
		}
	}
}

func TestIsServiceAccountUsesProjectIdentity(t *testing.T) {
	if !isServiceAccount("postelyra") {
		t.Fatal("project service account was not authorized")
	}
	if isServiceAccount("mail") {
		t.Fatal("legacy mail account was authorized")
	}
}

func TestRollbackRestoreRestoresPreviousTargetsAndRemovesNewTargets(t *testing.T) {
	root := t.TempDir()
	targetWithPrevious := filepath.Join(root, "existing")
	previous := filepath.Join(root, "existing.previous")
	targetNew := filepath.Join(root, "new")
	for _, directory := range []string{targetWithPrevious, previous, targetNew} {
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(targetWithPrevious, "value"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(previous, "value"), []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetNew, "value"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	rollbackRestore([]restoreReplacement{{target: targetWithPrevious, previous: previous, hadPrevious: true}, {target: targetNew}}, 2)
	if got, err := os.ReadFile(filepath.Join(targetWithPrevious, "value")); err != nil || string(got) != "original" {
		t.Fatalf("restored previous target = %q, error %v", got, err)
	}
	if _, err := os.Stat(targetNew); !os.IsNotExist(err) {
		t.Fatalf("new target remains after rollback: %v", err)
	}
}

func createSQLiteRestoreBackup(t *testing.T, stage, adminUsername string) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(stage, "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(); err != nil {
		closeRestoreTestDB(t, db)
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO admins(id,username,password,is_primary,enabled) VALUES(42,?,'hashed',1,1)`, adminUsername); err != nil {
		closeRestoreTestDB(t, db)
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}
