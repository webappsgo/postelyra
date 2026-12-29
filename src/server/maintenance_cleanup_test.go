package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestRemoveOldFilesPreservesRecentActiveAndLinkedFiles(t *testing.T) {
	root := t.TempDir()
	old := filepath.Join(root, "rotated.log.1")
	recent := filepath.Join(root, "rotated.log.2")
	active := filepath.Join(root, "audit.log")
	outside := filepath.Join(t.TempDir(), "outside.log")
	for _, path := range []string{old, recent, active, outside} {
		if err := os.WriteFile(path, []byte("log data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().Add(-48 * time.Hour)
	for _, path := range []string{old, active} {
		if err := os.Chtimes(path, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "linked.log")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}

	freed, removed, err := removeOldFiles(t.Context(), root, time.Now().Add(-24*time.Hour), activeLogFiles)
	if err != nil {
		t.Fatal(err)
	}
	if freed != int64(len("log data")) || removed != 1 {
		t.Fatalf("cleanup = freed %d, removed %d; want %d and 1", freed, removed, len("log data"))
	}
	for _, path := range []string{recent, active, outside, link} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("cleanup removed protected path %s: %v", path, err)
		}
	}
	if _, err := os.Lstat(old); !os.IsNotExist(err) {
		t.Errorf("expired file remains: %v", err)
	}
}

func TestCriticalComponentProbeDetectsDatabaseWriteAndFileReadFailures(t *testing.T) {
	root := t.TempDir()
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(root, "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	logDirectory := filepath.Join(root, "logs")
	if err := os.Mkdir(logDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	server := NewWithDependencies(cfg, db, panelTestAuth{}, panelTestStore{})
	server.SetLogDirectory(logDirectory)
	if err := server.checkCriticalComponents(context.Background()); err != nil {
		t.Fatalf("healthy critical component probe: %v", err)
	}
	if _, err := testUsersStore(t, db).Exec(`CREATE TRIGGER reject_maintenance_probe BEFORE INSERT ON maintenance_probe BEGIN SELECT RAISE(FAIL, 'probe write denied'); END`); err != nil {
		t.Fatal(err)
	}
	err = server.checkCriticalComponents(context.Background())
	var failure criticalComponentFailure
	if !errors.As(err, &failure) || failure.reason != "users_database_write" {
		t.Fatalf("users database write failure = %#v, error %v", failure, err)
	}
	if _, err := testUsersStore(t, db).Exec(`DROP TRIGGER reject_maintenance_probe`); err != nil {
		t.Fatal(err)
	}
	server.SetLogDirectory(filepath.Join(root, "missing-logs"))
	err = server.checkCriticalComponents(context.Background())
	if !errors.As(err, &failure) || failure.reason != "file_read" {
		t.Fatalf("required file read failure = %#v, error %v", failure, err)
	}
}

func TestDirectoryUsagePercentRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	link := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := directoryUsagePercent(link); err == nil {
		t.Fatal("directoryUsagePercent accepted a symlink cleanup root")
	}
}

func TestFilesystemUsagePercentBoundsAvailableBlocks(t *testing.T) {
	tests := []struct {
		name      string
		blocks    uint64
		available int64
		want      float64
	}{
		{name: "normal", blocks: 100, available: 25, want: 75},
		{name: "negative available blocks", blocks: 100, available: -1, want: 100},
		{name: "available exceeds total blocks", blocks: 100, available: 120, want: 0},
		{name: "zero blocks", available: 10, want: 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := filesystemUsagePercent(test.blocks, test.available); got != test.want {
				t.Fatalf("filesystemUsagePercent(%d, %d) = %v; want %v", test.blocks, test.available, got, test.want)
			}
		})
	}
}

func TestCleanupPathsStayCachedAcrossMaintenanceTransitions(t *testing.T) {
	s := &Server{}
	s.SetCleanupPaths("/configured/backups", "/configured/cache/tmp")
	s.setMaintenanceFailure("database_connection", "unavailable", false)
	if backup, temp := s.cleanupPaths(); backup != "/configured/backups" || temp != "/configured/cache/tmp" {
		t.Fatalf("cached cleanup paths after entering maintenance = %q, %q", backup, temp)
	}
	s.clearMaintenanceFailure()
	if backup, temp := s.cleanupPaths(); backup != "/configured/backups" || temp != "/configured/cache/tmp" {
		t.Fatalf("cached cleanup paths after leaving maintenance = %q, %q", backup, temp)
	}
}
