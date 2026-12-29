package common

import (
	"path/filepath"
	"testing"
)

func TestFilesystemCapacity(t *testing.T) {
	directory := t.TempDir()
	total, free, available, err := FilesystemCapacity(directory)
	if err != nil {
		t.Fatalf("FilesystemCapacity(%q): %v", directory, err)
	}
	if total == 0 || free > total || available > total {
		t.Fatalf("FilesystemCapacity(%q) = total %d, free %d, available %d", directory, total, free, available)
	}
	if _, _, _, err := FilesystemCapacity(filepath.Join(directory, "missing")); err == nil {
		t.Fatal("FilesystemCapacity accepted a missing path")
	}
}
