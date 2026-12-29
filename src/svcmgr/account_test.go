package svcmgr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/paths"
)

func TestSystemAccountUtilityPaths(t *testing.T) {
	t.Run("marker absent during uninstall", func(t *testing.T) {
		if err := DeleteSystemAccount(t.TempDir()); err != nil {
			t.Fatalf("DeleteSystemAccount without an ownership marker: %v", err)
		}
	})

	t.Run("writable backup directory", func(t *testing.T) {
		if err := VerifyDirectoryWritable(t.TempDir()); err != nil {
			t.Fatalf("VerifyDirectoryWritable: %v", err)
		}
	})

	t.Run("unwritable backup directory", func(t *testing.T) {
		if err := VerifyDirectoryWritable(filepath.Join(t.TempDir(), "missing")); err == nil {
			t.Fatal("VerifyDirectoryWritable accepted a missing directory")
		}
	})

	t.Run("account command", func(t *testing.T) {
		if err := runAccountCommand("true"); err != nil {
			t.Fatalf("successful account command: %v", err)
		}
		if err := runAccountCommand("false"); err == nil {
			t.Fatal("failed account command returned no error")
		}
	})

	t.Run("candidate does not exist", func(t *testing.T) {
		name, available, err := serviceAccountCandidate("postelyra-test-absent-account")
		if err != nil || !available || name != "postelyra-test-absent-account" {
			t.Fatalf("serviceAccountCandidate = %q, %t, %v", name, available, err)
		}
	})

	if shell := nologinShell(); shell == "" {
		t.Fatal("nologinShell returned an empty path")
	}
}

func TestWriteServiceAccountMarkerCreatesPrivateOwnedMarker(t *testing.T) {
	directory := t.TempDir()
	if err := writeServiceAccountMarker(directory, "postelyra"); err != nil {
		t.Fatalf("writeServiceAccountMarker() error = %v", err)
	}
	marker := filepath.Join(directory, ".service-account")
	info, err := os.Stat(marker)
	if err != nil {
		t.Fatalf("stat marker: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("marker permissions = %o, want 600", info.Mode().Perm())
	}
	contents, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	if string(contents) != "postelyra\n" {
		t.Fatalf("marker contents = %q, want postelyra", contents)
	}
	if err := writeServiceAccountMarker(directory, "different-account"); err != nil {
		t.Fatalf("idempotent writeServiceAccountMarker() error = %v", err)
	}
	contents, err = os.ReadFile(marker)
	if err != nil {
		t.Fatalf("read marker after idempotent call: %v", err)
	}
	if string(contents) != "postelyra\n" {
		t.Fatalf("idempotent call changed marker contents to %q", contents)
	}
}

func TestWriteServiceAccountMarkerRejectsInvalidDirectory(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(filename, []byte("file"), 0600); err != nil {
		t.Fatalf("create blocking file: %v", err)
	}
	if err := writeServiceAccountMarker(filename, "postelyra"); err == nil {
		t.Fatal("writeServiceAccountMarker() succeeded when its directory path is a file")
	}
}

func TestContainerMountRootsAreLimitedToApplicationMounts(t *testing.T) {
	roots := containerMountRoots(&paths.Paths{
		Config: "/config/postelyra",
		Data:   "/data/postelyra",
	})
	if len(roots) != 2 || roots[0] != "/config" || roots[1] != "/data" {
		t.Fatalf("containerMountRoots() = %v, want [/config /data]", roots)
	}
	if roots := containerMountRoots(&paths.Paths{Config: "/config-other/postelyra", Data: "/srv/postelyra"}); len(roots) != 0 {
		t.Fatalf("containerMountRoots() modified non-mount paths: %v", roots)
	}
}

func TestEnsureDirectoryTraversableAddsExecuteOnly(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatalf("restrict directory permissions: %v", err)
	}
	if err := ensureDirectoryTraversable(directory); err != nil {
		t.Fatalf("ensureDirectoryTraversable(): %v", err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatalf("stat directory: %v", err)
	}
	if got, want := info.Mode().Perm(), os.FileMode(0711); got != want {
		t.Fatalf("directory permissions = %04o, want %04o", got, want)
	}
}

func TestEnsureDirectoryTraversableRejectsSymlinks(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "mount")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink is unavailable: %v", err)
	}
	if err := ensureDirectoryTraversable(link); err == nil {
		t.Fatal("ensureDirectoryTraversable() followed a symlink")
	}
}

func TestDeleteSystemAccountRejectsUnownedMarker(t *testing.T) {
	directory := t.TempDir()
	marker := filepath.Join(directory, ".service-account")
	if err := os.WriteFile(marker, []byte("unrelated-account\n"), 0600); err != nil {
		t.Fatalf("write unowned marker: %v", err)
	}
	if err := DeleteSystemAccount(directory); err == nil {
		t.Fatal("DeleteSystemAccount accepted a marker for an unrelated account")
	}
}

func TestServiceAccountCandidateRejectsExistingRootIdentity(t *testing.T) {
	name, available, err := serviceAccountCandidate("root")
	if err != nil {
		t.Fatalf("serviceAccountCandidate(root): %v", err)
	}
	if available || name != "root" {
		t.Fatalf("serviceAccountCandidate(root) = %q, %t; want unavailable root identity", name, available)
	}
}

func TestRunAccountCommandIncludesCommandOutput(t *testing.T) {
	err := runAccountCommand("sh", "-c", "printf failure-detail >&2; exit 1")
	if err == nil || !strings.Contains(err.Error(), "failure-detail") {
		t.Fatalf("runAccountCommand error = %v, want command output", err)
	}
}
