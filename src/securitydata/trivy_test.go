package securitydata

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadTrivyArchiveExtractsOnlyValidatedFiles(t *testing.T) {
	metadata := []byte(`{"Version":2,"NextUpdate":"2026-12-04T00:00:00Z","UpdatedAt":"2026-12-03T00:00:00Z"}`)
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	for name, value := range map[string][]byte{"trivy.db": []byte("database"), "metadata.json": metadata, "../ignored": []byte("ignored")} {
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(value)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(value); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	db, gotMetadata, err := readTrivyArchive(bytes.NewReader(archive.Bytes()))
	if err != nil {
		t.Fatalf("readTrivyArchive: %v", err)
	}
	if string(db) != "database" || !bytes.Equal(gotMetadata, metadata) {
		t.Fatalf("extracted database=%q metadata=%s", db, gotMetadata)
	}
}

func TestTrivyUpdateSkipsDatabaseBeforeNextUpdate(t *testing.T) {
	directory := t.TempDir()
	nextUpdate := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	metadata, err := json.Marshal(trivyMetadata{Version: 2, NextUpdate: nextUpdate})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "trivy.db"), []byte("database"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "metadata.json"), metadata, 0600); err != nil {
		t.Fatal(err)
	}
	if err := UpdateTrivy(context.Background(), "invalid reference", directory, nextUpdate.Add(-time.Hour)); err != nil {
		t.Fatalf("UpdateTrivy did not honor NextUpdate: %v", err)
	}
}

func TestReplaceTrivyDirectoryKeepsExistingDataOnInvalidMetadata(t *testing.T) {
	parent := t.TempDir()
	directory := filepath.Join(parent, "trivy")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	previous := []byte("previous")
	if err := os.WriteFile(filepath.Join(directory, "trivy.db"), previous, 0600); err != nil {
		t.Fatal(err)
	}
	if err := replaceTrivyDirectory(directory, []byte("next"), []byte(`{"Version":2}`), time.Now().UTC()); err == nil {
		t.Fatal("expected invalid metadata to be rejected")
	}
	after, err := os.ReadFile(filepath.Join(directory, "trivy.db"))
	if err != nil || !bytes.Equal(after, previous) {
		t.Fatalf("failed replacement changed the previous database: %q, error %v", after, err)
	}
}

func TestReplaceTrivyDirectoryAtomicallyReplacesValidData(t *testing.T) {
	parent := t.TempDir()
	directory := filepath.Join(parent, "trivy")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "trivy.db"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	metadata := []byte(`{"Version":2,"NextUpdate":"2026-12-04T00:00:00Z"}`)
	if err := replaceTrivyDirectory(directory, []byte("new database"), metadata, now); err != nil {
		t.Fatalf("replaceTrivyDirectory: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "trivy.db"))
	if err != nil || string(data) != "new database" {
		t.Fatalf("replacement database = %q, error %v", data, err)
	}
	status := FileDatasetStatus(filepath.Join(directory, "trivy.db"), filepath.Join(directory, ".last_updated"), now)
	if status != "healthy" {
		t.Fatalf("replacement freshness status = %q, want healthy", status)
	}
}
