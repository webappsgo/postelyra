package paths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateLegacyEntryMovesDatabaseFiles(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "legacy", "db")
	target := filepath.Join(root, "current", "db")
	if err := os.MkdirAll(source, 0700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"server.db": "server", "users.db": "users"} {
		if err := os.WriteFile(filepath.Join(source, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrateLegacyEntry(source, target); err != nil {
		t.Fatalf("migrateLegacyEntry: %v", err)
	}
	if _, err := os.Lstat(source); !os.IsNotExist(err) {
		t.Fatalf("legacy directory remains: %v", err)
	}
	for name, want := range map[string]string{"server.db": "server", "users.db": "users"} {
		got, err := os.ReadFile(filepath.Join(target, name))
		if err != nil {
			t.Fatalf("read migrated %s: %v", name, err)
		}
		if string(got) != want {
			t.Errorf("migrated %s = %q, want %q", name, got, want)
		}
	}
}

func TestMigrateLegacyEntryPreservesConflicts(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "legacy.db")
	target := filepath.Join(root, "current", "db", "server.db")
	if err := os.WriteFile(source, []byte("legacy"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("current"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyEntry(source, target); err == nil {
		t.Fatal("migrateLegacyEntry succeeded despite a destination conflict")
	}
	for filename, want := range map[string]string{source: "legacy", target: "current"} {
		got, err := os.ReadFile(filename)
		if err != nil {
			t.Fatalf("read %s: %v", filename, err)
		}
		if string(got) != want {
			t.Errorf("%s = %q, want %q", filename, got, want)
		}
	}
}

func TestMigrateLegacyEntryRejectsSymlinks(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "legacy.db")
	target := filepath.Join(root, "current.db")
	if err := os.Symlink("outside.db", source); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := migrateLegacyEntry(source, target); err == nil {
		t.Fatal("migrateLegacyEntry accepted a symlink")
	}
	if _, err := os.Lstat(source); err != nil {
		t.Fatalf("legacy symlink was changed: %v", err)
	}
}

func TestMigrateLegacyEntryRejectsSymlinkedParent(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "legacy.db")
	external := filepath.Join(root, "external")
	linked := filepath.Join(root, "linked")
	if err := os.WriteFile(source, []byte("legacy"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(external, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, linked); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := migrateLegacyEntry(source, filepath.Join(linked, "db", "server.db")); err == nil {
		t.Fatal("migrateLegacyEntry followed a symlinked destination parent")
	}
	if _, err := os.Stat(source); err != nil {
		t.Fatalf("legacy source was changed: %v", err)
	}
}
