package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/paths"
)

func TestParseRetentionPolicyDefaultsFalseyValuesAndValidation(t *testing.T) {
	policy := ParseRetentionPolicy(nil)
	if policy.MaxBackups != 1 || policy.MaxTotalSize != "10%" {
		t.Fatalf("default retention policy = %#v", policy)
	}
	policy = ParseRetentionPolicy(map[string]any{
		"max_backups": "3", "keep_weekly": "2", "keep_monthly": 4,
		"keep_yearly": "off", "max_total_size": "50G",
	})
	if policy.MaxBackups != 3 || policy.KeepWeekly != 2 || policy.KeepMonthly != 4 || policy.KeepYearly != 0 || policy.MaxTotalSize != "53687091200" {
		t.Fatalf("parsed retention policy = %#v", policy)
	}
	policy = ParseRetentionPolicy(map[string]any{"max_backups": 0, "keep_weekly": -1, "max_total_size": "140%"})
	if policy.MaxBackups != 1 || policy.KeepWeekly != 0 || policy.MaxTotalSize != "10%" {
		t.Fatalf("invalid retention settings did not use defaults: %#v", policy)
	}
}

func TestValidateRetentionSizeMatchesRetentionParser(t *testing.T) {
	for _, value := range []string{"10%", "50G", "53687091200", "off", "false"} {
		if !ValidateRetentionSize(value) {
			t.Errorf("ValidateRetentionSize(%q) = false", value)
		}
	}
	for _, value := range []string{"140%", "-1", "not-a-size"} {
		if ValidateRetentionSize(value) {
			t.Errorf("ValidateRetentionSize(%q) = true", value)
		}
	}
}

func TestApplyRetentionKeepsCountAndCalendarBackups(t *testing.T) {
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
	for _, date := range []string{"2025-01-01", "2025-01-05", "2025-01-12", "2025-02-01", "2025-02-02", "2025-02-03"} {
		snapshot, err := time.Parse("2006-01-02", date)
		if err != nil {
			t.Fatal(err)
		}
		name := "mail_backup_" + date + ".tar.gz"
		if _, err := Create(context.Background(), Options{
			Paths: &paths.Paths{Config: configDir, Backup: backupDir}, ConfigFile: configFile,
			Driver: "postgres", Filename: name, SnapshotAt: snapshot,
		}); err != nil {
			t.Fatalf("Create(%s): %v", name, err)
		}
	}
	deleted, err := ApplyRetention(context.Background(), backupDir, "", RetentionPolicy{
		MaxBackups: 1, KeepWeekly: 2, KeepMonthly: 1, KeepYearly: 1, MaxTotalSize: "0",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, date := range []string{"2025-01-01", "2025-01-12", "2025-02-01", "2025-02-02", "2025-02-03"} {
		filename := filepath.Join(backupDir, "mail_backup_"+date+".tar.gz")
		if _, err := os.Stat(filename); err != nil {
			t.Errorf("retention removed required calendar backup %s: %v", date, err)
		}
	}
	if _, err := os.Stat(filepath.Join(backupDir, "mail_backup_2025-01-05.tar.gz")); !os.IsNotExist(err) {
		t.Errorf("retention kept an unselected weekly backup, stat error=%v", err)
	}
	if len(deleted) != 1 || !strings.Contains(deleted[0], "2025-01-05") {
		t.Errorf("deleted backups = %v, want only January 5", deleted)
	}
}

func TestApplyRetentionSizeCapOverridesCount(t *testing.T) {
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
	for _, date := range []string{"2025-01-01", "2025-01-02"} {
		snapshot, _ := time.Parse("2006-01-02", date)
		if _, err := Create(context.Background(), Options{
			Paths: &paths.Paths{Config: configDir, Backup: backupDir}, ConfigFile: configFile,
			Driver: "postgres", Filename: "mail_backup_" + date + ".tar.gz", SnapshotAt: snapshot,
		}); err != nil {
			t.Fatal(err)
		}
	}
	deleted, err := ApplyRetention(context.Background(), backupDir, "", RetentionPolicy{MaxBackups: 1, MaxTotalSize: "1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 2 {
		t.Fatalf("size cap deleted %d files, want both backups", len(deleted))
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("backup directory after hard cap = %d files, err=%v", len(entries), err)
	}
}
