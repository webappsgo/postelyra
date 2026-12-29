package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestEncryptionKeyRotationStagesMigratesAndPromotesSecrets(t *testing.T) {
	configPath, activePath, oldKey, newKey, encryptedValue := newEncryptionRotationFixture(t)
	stagePath := activePath + ".new"

	stage, err := StageEncryptionKeyRotation(configPath, oldKey, newKey)
	if err != nil {
		t.Fatalf("StageEncryptionKeyRotation: %v", err)
	}
	if stage.Key != newKey || stage.Version != 4 {
		t.Fatalf("staged key metadata = (key matches: %t, version: %d)", stage.Key == newKey, stage.Version)
	}
	activeData, err := os.ReadFile(activePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(activeData), oldKey) || strings.Contains(string(activeData), newKey) {
		t.Fatal("staging changed the active secrets file")
	}
	stageInfo, err := os.Stat(stagePath)
	if err != nil {
		t.Fatalf("stat staged file: %v", err)
	}
	if stageInfo.Mode().Perm() != 0600 {
		t.Fatalf("staged file permissions = %04o, want 0600", stageInfo.Mode().Perm())
	}
	stagedData, err := os.ReadFile(stagePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stagedData), "# preserved comment") {
		t.Fatal("staging did not preserve the YAML comment")
	}
	var parsed struct {
		Security struct {
			EncryptionKey          string `yaml:"encryption_key"`
			EncryptionKeyVersion   int    `yaml:"encryption_key_version"`
			EncryptionKeyRotatedAt string `yaml:"encryption_key_rotated_at"`
		} `yaml:"security"`
		Server struct {
			Email struct {
				Password string `yaml:"password"`
			} `yaml:"email"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(stagedData, &parsed); err != nil {
		t.Fatalf("parse staged secrets file: %v", err)
	}
	if parsed.Security.EncryptionKey != newKey || parsed.Security.EncryptionKeyVersion != 4 {
		t.Fatal("staged secrets file has the wrong key or version")
	}
	if _, err := time.Parse(time.RFC3339Nano, parsed.Security.EncryptionKeyRotatedAt); err != nil {
		t.Fatalf("staged secrets file has an invalid rotation timestamp %q: %v", parsed.Security.EncryptionKeyRotatedAt, err)
	}
	plaintext, err := DecryptSecret(newKey, parsed.Server.Email.Password)
	if err != nil || plaintext != "smtp-password" {
		t.Fatalf("staged encrypted value = %q, err=%v", plaintext, err)
	}
	if parsed.Server.Email.Password == encryptedValue {
		t.Fatal("staged encrypted value was not rotated")
	}
	if _, err := DecryptSecret(oldKey, parsed.Server.Email.Password); err == nil {
		t.Fatal("staged encrypted value still decrypts with the old key")
	}

	inspected, exists, err := InspectEncryptionKeyRotationStage(configPath)
	if err != nil || !exists || inspected.Key != newKey || inspected.Version != 4 || inspected.RotatedAt != parsed.Security.EncryptionKeyRotatedAt {
		t.Fatalf("InspectEncryptionKeyRotationStage = (exists: %t, version: %d, err: %v)", exists, inspected.Version, err)
	}
	if err := PromoteEncryptionKeyRotationStage(configPath); err != nil {
		t.Fatalf("PromoteEncryptionKeyRotationStage: %v", err)
	}
	if _, err := os.Lstat(stagePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stage after promotion error = %v, want not-exist", err)
	}
	activeInfo, err := os.Stat(activePath)
	if err != nil {
		t.Fatal(err)
	}
	if activeInfo.Mode().Perm() != 0600 {
		t.Fatalf("promoted file permissions = %04o, want 0600", activeInfo.Mode().Perm())
	}
	activeData, err = os.ReadFile(activePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(activeData), newKey) || strings.Contains(string(activeData), oldKey) {
		t.Fatal("promotion did not install the staged secrets file")
	}
	if _, exists, err := InspectEncryptionKeyRotationStage(configPath); err != nil || exists {
		t.Fatalf("InspectEncryptionKeyRotationStage after promotion = (exists: %t, err: %v)", exists, err)
	}
}

func TestLoadFilesReadsEncryptionKeyRotationTimestamp(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	secretsPath := filepath.Join(directory, "secrets.yml")
	if err := os.WriteFile(configPath, []byte("db:\n  driver: sqlite\n  name: ':memory:'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rotatedAt := "2026-01-02T03:04:05Z"
	secrets := fmt.Sprintf("security:\n  encryption_key: %q\n  encryption_key_version: 4\n  encryption_key_rotated_at: %q\n", testEncryptionRotationKey(1), rotatedAt)
	if err := os.WriteFile(secretsPath, []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(configPath)
	if err != nil {
		t.Fatalf("LoadFiles: %v", err)
	}
	if cfg.Server.Security.EncryptionKeyRotatedAt != rotatedAt || cfg.Security.EncryptionKeyRotatedAt != rotatedAt {
		t.Fatalf("loaded rotation timestamp = server %q, security %q; want %q", cfg.Server.Security.EncryptionKeyRotatedAt, cfg.Security.EncryptionKeyRotatedAt, rotatedAt)
	}
}

func TestEncryptionKeyRotationStageRejectsWrongCurrentKey(t *testing.T) {
	configPath, activePath, _, newKey, _ := newEncryptionRotationFixture(t)
	wrongKey := testEncryptionRotationKey(3)
	if _, err := StageEncryptionKeyRotation(configPath, wrongKey, newKey); err == nil {
		t.Fatal("staging accepted a key that does not match the active secrets file")
	}
	if _, err := os.Lstat(activePath + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed stage path error = %v, want not-exist", err)
	}
}

func TestReencryptSecretForCurrentKeyIsCurrentFirstAndIdempotent(t *testing.T) {
	_, _, oldKey, newKey, encrypted := newEncryptionRotationFixture(t)

	rotated, changed, err := ReencryptSecretForCurrentKey(encrypted, newKey, oldKey)
	if err != nil {
		t.Fatalf("ReencryptSecretForCurrentKey: %v", err)
	}
	if !changed || rotated == encrypted {
		t.Fatalf("old-key ciphertext changed=%t, same=%t", changed, rotated == encrypted)
	}
	plaintext, err := DecryptSecret(newKey, rotated)
	if err != nil || plaintext != "smtp-password" {
		t.Fatalf("rotated ciphertext decrypt = (%q, %v)", plaintext, err)
	}
	if _, err := DecryptSecret(oldKey, rotated); err == nil {
		t.Fatal("rotated ciphertext remained readable with the old key")
	}

	again, changed, err := ReencryptSecretForCurrentKey(rotated, newKey, oldKey)
	if err != nil || changed || again != rotated {
		t.Fatalf("current-key ciphertext was not idempotent: changed=%t, err=%v", changed, err)
	}
}

func TestReencryptSecretForCurrentKeyFailsClosedForUnreadableCiphertext(t *testing.T) {
	_, _, oldKey, newKey, _ := newEncryptionRotationFixture(t)
	if _, changed, err := ReencryptSecretForCurrentKey("enc:v1:invalid", newKey, oldKey); err == nil || changed {
		t.Fatalf("unreadable ciphertext result changed=%t, err=%v", changed, err)
	}
}

func TestInspectEncryptionKeyRotationStageHandlesAbsentCorruptAndSymlink(t *testing.T) {
	configPath, activePath, _, _, _ := newEncryptionRotationFixture(t)
	stagePath := activePath + ".new"
	if _, exists, err := InspectEncryptionKeyRotationStage(configPath); err != nil || exists {
		t.Fatalf("absent stage = (exists: %t, err: %v)", exists, err)
	}
	if err := PromoteEncryptionKeyRotationStage(configPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("promotion without stage error = %v, want not-exist", err)
	}
	if err := os.WriteFile(stagePath, []byte("server: [invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := InspectEncryptionKeyRotationStage(configPath); err == nil || exists {
		t.Fatal("inspection accepted a corrupt staged secrets file")
	}
	if err := RemoveEncryptionKeyRotationStage(configPath); err != nil {
		t.Fatalf("RemoveEncryptionKeyRotationStage: %v", err)
	}
	if err := RemoveEncryptionKeyRotationStage(configPath); err != nil {
		t.Fatalf("RemoveEncryptionKeyRotationStage when absent: %v", err)
	}
	if err := os.Symlink(activePath, stagePath); err != nil {
		t.Skipf("symlink unavailable on this platform: %v", err)
	}
	if _, exists, err := InspectEncryptionKeyRotationStage(configPath); err == nil || exists {
		t.Fatal("inspection followed a symlinked rotation stage")
	}
	if err := RemoveEncryptionKeyRotationStage(configPath); err == nil {
		t.Fatal("removal accepted a symlinked rotation stage")
	}
	if err := os.Remove(stagePath); err != nil {
		t.Fatal(err)
	}
}

func newEncryptionRotationFixture(t *testing.T) (string, string, string, string, string) {
	t.Helper()
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	oldKey := testEncryptionRotationKey(1)
	newKey := testEncryptionRotationKey(2)
	encryptedValue, err := EncryptSecret(oldKey, "smtp-password")
	if err != nil {
		t.Fatal(err)
	}
	secretsData := fmt.Sprintf("# preserved comment\nsecurity:\n  encryption_key: %q\n  encryption_key_version: 3\nserver:\n  email:\n    password: %q\n", oldKey, encryptedValue)
	activePath := filepath.Join(directory, "secrets.yml")
	if err := os.WriteFile(activePath, []byte(secretsData), 0600); err != nil {
		t.Fatal(err)
	}
	return configPath, activePath, oldKey, newKey, encryptedValue
}

func testEncryptionRotationKey(value byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
}
