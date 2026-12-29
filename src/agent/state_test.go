package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestBackupMXStateAndEncryptedCredentialsRestoreWithoutPlaintext(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := ensurePrivateDirectory(configDir); err != nil {
		t.Fatal(err)
	}
	secrets, err := LoadLocalSecrets(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := secrets.SetSMTPCredentials(configDir, "mx-user", "mx-secret"); err != nil {
		t.Fatal(err)
	}
	state, err := OpenState(filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := state.Close(); err != nil {
			t.Errorf("close state: %v", err)
		}
	})
	cfg := BackupMXConfig{Domains: []string{"example.test"}, PrimaryHost: "mx.example.test", PrimaryPort: 25, MXPriority: 50, RelayMode: "smtp_auth", SMTPUsername: "mx-user", SMTPPassword: "mx-secret"}
	if err := state.SaveBackupConfig(cfg); err != nil {
		t.Fatal(err)
	}
	stored, err := state.Get("backup_mx_config")
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(stored), &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["smtp_username"]; ok {
		t.Fatal("SMTP username was stored in the agent database")
	}
	if _, ok := raw["smtp_password"]; ok {
		t.Fatal("SMTP password was stored in the agent database")
	}
	restored, err := state.BackupConfig()
	if err != nil {
		t.Fatal(err)
	}
	local, err := LoadLocalSecrets(configDir)
	if err != nil {
		t.Fatal(err)
	}
	restored.SMTPUsername, restored.SMTPPassword = local.SMTPUsername, local.SMTPPassword
	if err := restored.Validate(); err != nil {
		t.Fatal(err)
	}
	if restored.SMTPUsername != "mx-user" || restored.SMTPPassword != "mx-secret" {
		t.Fatal("encrypted SMTP credentials were not restored")
	}
	secretBytes, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(secretBytes) == "" {
		t.Fatal("agent secrets file is empty")
	}
}

func TestAgentStatePinsTrustsRevokesAndSequencesInstructionKeys(t *testing.T) {
	state, err := OpenState(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := state.Close(); err != nil {
			t.Errorf("close state: %v", err)
		}
	})
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(publicKey)
	keyID := hex.EncodeToString(digest[:])[:16]
	encoded := base64.RawURLEncoding.EncodeToString(publicKey)
	if err := state.PinRegistration(Enrollment{AgentID: "agent-id", KeyID: keyID, PublicKey: encoded}); err != nil {
		t.Fatal(err)
	}
	pinned, sequence, err := state.Pin(keyID, encoded)
	if err != nil || sequence != 0 || string(pinned) != string(publicKey) {
		t.Fatalf("pinned key and sequence = %x, %d, %v", pinned, sequence, err)
	}
	if _, _, err := state.Pin(keyID, "different-key"); err == nil {
		t.Fatal("changed pinned key was accepted")
	}
	nextPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nextDigest := sha256.Sum256(nextPublic)
	nextID := hex.EncodeToString(nextDigest[:])[:16]
	nextEncoded := base64.RawURLEncoding.EncodeToString(nextPublic)
	if err := state.TrustKey(nextID, nextEncoded); err != nil {
		t.Fatal(err)
	}
	if _, _, err := state.Pin(nextID, nextEncoded); err != nil {
		t.Fatalf("new trusted key could not be pinned: %v", err)
	}
	if err := state.RevokeKey(keyID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := state.Pin(keyID, ""); err == nil {
		t.Fatal("revoked signing key was accepted")
	}
	if err := state.RevokeKey("missing-key"); err != nil {
		t.Fatalf("unknown signing key revocation was not idempotent: %v", err)
	}
	if err := state.RecordSequence(1); err != nil {
		t.Fatal(err)
	}
	if err := state.RecordSequence(2); err != nil {
		t.Fatalf("sequence did not advance after an unknown-key revocation: %v", err)
	}
	if err := state.RecordSequence(1); err == nil {
		t.Fatal("replayed instruction sequence was accepted")
	}
	if err := state.PinRegistration(Enrollment{AgentID: "agent-id", KeyID: "0000000000000000", PublicKey: encoded}); err == nil {
		t.Fatal("mismatched enrollment signing key ID was accepted")
	}
}

func TestAgentSampleBufferKeepsOnlyBoundedHealthSamples(t *testing.T) {
	state, err := OpenState(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := state.Close(); err != nil {
			t.Errorf("close state: %v", err)
		}
	})
	for _, count := range []int{1, 2, 3} {
		sample, _ := json.Marshal(map[string]any{"recorded_at": "2026-12-14T00:00:00Z", "custom_metrics": map[string]any{"queue_count": count}})
		if err := state.QueueSample(sample, 2); err != nil {
			t.Fatal(err)
		}
	}
	items, err := state.PendingSamples(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("buffer contains %d samples, want 2", len(items))
	}
	if err := state.DeleteSamples(2); err != nil {
		t.Fatal(err)
	}
	items, err = state.PendingSamples(10)
	if err != nil || len(items) != 0 {
		t.Fatalf("buffer after flush = %d samples, err=%v", len(items), err)
	}
}
