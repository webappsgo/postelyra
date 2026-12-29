package app

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/backup"
	"github.com/webappsgo/postelyra/src/paths"
)

func TestSelectBackupTestArchivesUsesNewestFullAndFixedIncrementals(t *testing.T) {
	root := projectScopedTempDir(t)
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	names := []string{
		"postelyra_backup_2025-12-01_120000.tar.gz",
		"postelyra_backup_2026-01-02_030405.tar.gz.enc",
		"postelyra-daily.tar.gz.enc",
		"postelyra-hourly.tar.gz",
		"not-an-archive.txt",
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(backupDir, name), []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := selectBackupTestArchives(backupDir, mailProjectName, "")
	if err != nil {
		t.Fatalf("select default backup test set: %v", err)
	}
	want := []string{
		filepath.Join(backupDir, "postelyra_backup_2026-01-02_030405.tar.gz.enc"),
		filepath.Join(backupDir, "postelyra-daily.tar.gz.enc"),
		filepath.Join(backupDir, "postelyra-hourly.tar.gz"),
	}
	if len(got) != len(want) {
		t.Fatalf("selected archives = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("selected archive[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestSelectBackupTestArchivesRejectsUnsafeAndNonRegularNames(t *testing.T) {
	root := projectScopedTempDir(t)
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(backupDir, "postelyra_backup_2026-01-02.tar.gz")
	if err := os.WriteFile(archive, []byte("archive"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../postelyra_backup_2026-01-02.tar.gz", "postelyra_backup_2026-01-02.zip"} {
		if _, err := selectBackupTestArchives(backupDir, mailProjectName, name); err == nil {
			t.Errorf("accepted unsafe backup name %q", name)
		}
	}
	link := filepath.Join(backupDir, "postelyra_backup_2026-01-03.tar.gz")
	if err := os.Symlink(archive, link); err == nil {
		if _, err := selectBackupTestArchives(backupDir, mailProjectName, filepath.Base(link)); err == nil {
			t.Error("accepted a symlink as a named backup")
		}
	}
}

func projectScopedTempDir(t *testing.T) string {
	t.Helper()
	root, err := backupTestTempRoot()
	if err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(root, "mail-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Errorf("remove project-scoped temp directory: %v", err)
		}
	})
	return directory
}

func TestBackupDateFromFilenameUsesUTCAndModificationTieBreak(t *testing.T) {
	fallback := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.FixedZone("offset", -5*60*60))
	got := backupDateFromFilename("postelyra_backup_2026-01-02_030405.tar.gz.enc", fallback)
	want := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	if !got.Equal(want) || got.Location() != time.UTC {
		t.Fatalf("backup date = %s (%s), want %s UTC", got, got.Location(), want)
	}
	fallbackDate := backupDateFromFilename("custom.tar.gz", fallback)
	if !fallbackDate.Equal(fallback.UTC()) {
		t.Fatalf("fallback backup date = %s, want %s", fallbackDate, fallback.UTC())
	}
}

func TestVerifyBackupArchiveExtractsAnUnencryptedArchive(t *testing.T) {
	root := projectScopedTempDir(t)
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  port: 64580\n"), 0600); err != nil {
		t.Fatal(err)
	}
	archivePath, err := backup.Create(context.Background(), backup.Options{
		Paths:       &paths.Paths{Config: configDir, Backup: backupDir},
		ProjectName: mailProjectName, ConfigFile: configFile, Driver: "postgres",
	})
	if err != nil {
		t.Fatalf("create backup fixture: %v", err)
	}
	manifest, err := verifyBackupArchive(context.Background(), archivePath, "")
	if err != nil {
		t.Fatalf("verify CLI backup fixture: %v", err)
	}
	if manifest.Type != "full" || manifest.Encrypted {
		t.Fatalf("verified manifest = %#v, want unencrypted full backup", manifest)
	}
}

func TestRunBackupTestCommandVerifiesSelectedArchives(t *testing.T) {
	root := projectScopedTempDir(t)
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  port: 64580\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Create(context.Background(), backup.Options{
		Paths: &paths.Paths{Config: configDir, Backup: backupDir}, ProjectName: mailProjectName,
		ConfigFile: configFile, Driver: "postgres",
	}); err != nil {
		t.Fatalf("create backup fixture: %v", err)
	}

	previousOptions, previousArgs := serverOptions, maintenanceArgs
	previousStdout := os.Stdout
	previousPassword, passwordSet := os.LookupEnv("POSTELYRA_BACKUP_PASSWORD")
	t.Cleanup(func() {
		serverOptions, maintenanceArgs = previousOptions, previousArgs
		os.Stdout = previousStdout
		if passwordSet {
			_ = os.Setenv("POSTELYRA_BACKUP_PASSWORD", previousPassword)
		} else {
			_ = os.Unsetenv("POSTELYRA_BACKUP_PASSWORD")
		}
	})
	serverOptions = serverCLIOptions{backupDir: backupDir}
	maintenanceArgs = nil
	if err := os.Unsetenv("POSTELYRA_BACKUP_PASSWORD"); err != nil {
		t.Fatal(err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	commandErr := runBackupTestCommand()
	closeErr := writer.Close()
	os.Stdout = previousStdout
	if commandErr != nil {
		t.Fatalf("run backup test: %v", commandErr)
	}
	if closeErr != nil {
		t.Fatalf("close captured output: %v", closeErr)
	}
	var output bytes.Buffer
	if _, err := io.Copy(&output, reader); err != nil {
		t.Fatalf("read captured output: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close captured reader: %v", err)
	}
	if !bytes.Contains(output.Bytes(), []byte("PASS: postelyra_backup_")) || !bytes.Contains(output.Bytes(), []byte("Verified 1 backup archive(s).")) {
		t.Fatalf("backup test output = %q", output.String())
	}
}

func TestRunBackupTestCommandReturnsFailureForCorruptArchive(t *testing.T) {
	backupDir := t.TempDir()
	archive := filepath.Join(backupDir, "postelyra_backup_2026-12-14.tar.gz")
	if err := os.WriteFile(archive, []byte("not a backup archive"), 0600); err != nil {
		t.Fatal(err)
	}
	previousOptions, previousArgs := serverOptions, maintenanceArgs
	t.Cleanup(func() {
		serverOptions, maintenanceArgs = previousOptions, previousArgs
	})
	serverOptions = serverCLIOptions{backupDir: backupDir}
	maintenanceArgs = nil
	if err := runBackupTestCommand(); err == nil || !strings.Contains(err.Error(), "backup verification failed for 1 of 1") {
		t.Fatalf("corrupt backup result = %v", err)
	}
}
