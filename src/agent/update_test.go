package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestAgentUpdateChecksumValidation(t *testing.T) {
	contents := []byte("verified agent binary")
	digest := sha256.Sum256(contents)
	checksum := hex.EncodeToString(digest[:])
	if !validAgentChecksum(contents, checksum) {
		t.Fatal("valid published checksum was rejected")
	}
	wrong := "0" + checksum[1:]
	if wrong == checksum {
		wrong = "1" + checksum[1:]
	}
	if validAgentChecksum(contents, wrong) {
		t.Fatal("mismatched published checksum was accepted")
	}
	if validAgentChecksum(contents, "not-a-checksum") {
		t.Fatal("malformed published checksum was accepted")
	}
}

func TestAgentUpdateAtomicReplacement(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "staged")
	destination := filepath.Join(dir, "agent")
	want := []byte("new agent executable")
	if err := os.WriteFile(source, want, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, []byte("old agent executable"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := atomicReplaceAgentFile(source, destination, 0750); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("replacement contents = %q, want %q", got, want)
	}
	info, err := os.Stat(destination)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0750 {
		t.Fatalf("replacement mode = %04o, want 0750", info.Mode().Perm())
	}
}

func TestAgentUpdateRejectsSymlinkDestination(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "staged")
	destination := filepath.Join(dir, "agent")
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(source, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("old"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, destination); err != nil {
		t.Fatal(err)
	}
	if err := atomicReplaceAgentFile(source, destination, 0700); err == nil {
		t.Fatal("symlink destination was accepted")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "old" {
		t.Fatalf("symlink target changed: contents=%q err=%v", got, err)
	}
}
