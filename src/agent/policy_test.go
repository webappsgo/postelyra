package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func signedTestInstruction(t *testing.T, private ed25519.PrivateKey, kid, agentID string, sequence int64, kind string, body any, now time.Time) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"agent_id": agentID, "seq": sequence, "issued_at": now.UTC().Format(time.RFC3339), "expires_at": now.UTC().Add(time.Hour).Format(time.RFC3339), "type": kind, "body": body})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := json.Marshal(SignedEnvelope{KeyID: kid, Alg: "ed25519", Payload: base64.RawURLEncoding.EncodeToString(payload), Sig: base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, payload))})
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func TestVerifyBackupMXPolicyRejectsTamperingReplayAndUnknownFields(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(public)
	kid := hex.EncodeToString(digest[:])[:16]
	now := time.Now().UTC()
	body := BackupMXConfig{Domains: []string{"example.test"}, PrimaryHost: "mx.example.test", PrimaryPort: 25, MXPriority: 50, RelayMode: "trusted_ip"}
	valid := signedTestInstruction(t, private, kid, "agent-1", 2, "backup_mx_config", body, now)
	if _, got, err := VerifyInstruction(valid, public, kid, "agent-1", 1, now); err != nil || got.Domains[0] != "example.test" {
		t.Fatalf("valid policy rejected: body=%+v err=%v", got, err)
	}
	if _, _, err := VerifyInstruction(valid, public, kid, "agent-1", 2, now); err == nil {
		t.Fatal("replayed sequence was accepted")
	}
	tampered := append([]byte(nil), valid...)
	tampered[len(tampered)-3] ^= 1
	if _, _, err := VerifyInstruction(tampered, public, kid, "agent-1", 1, now); err == nil {
		t.Fatal("tampered envelope was accepted")
	}
	unknown := signedTestInstruction(t, private, kid, "agent-1", 3, "backup_mx_config", map[string]any{"domains": []string{"example.test"}, "primary_host": "mx.example.test", "primary_port": 25, "mx_priority": 50, "relay_mode": "trusted_ip", "command": "id"}, now)
	if _, _, err := VerifyInstruction(unknown, public, kid, "agent-1", 2, now); err == nil {
		t.Fatal("unknown instruction field was accepted")
	}
}

func TestVerifyKeyRolloverAndRejectSelfRevocation(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldHash := sha256.Sum256(public)
	newHash := sha256.Sum256(newPublic)
	kid := hex.EncodeToString(oldHash[:])[:16]
	newID := hex.EncodeToString(newHash[:])[:16]
	now := time.Now().UTC()
	body := KeyRollover{KeyID: newID, PublicKey: base64.RawURLEncoding.EncodeToString(newPublic)}
	rollover := signedTestInstruction(t, private, kid, "agent-1", 1, "key_rollover", body, now)
	if instruction, _, err := VerifyInstruction(rollover, public, kid, "agent-1", 0, now); err != nil || instruction.Type != "key_rollover" {
		t.Fatalf("signed rollover rejected: %v", err)
	}
	revoke := signedTestInstruction(t, private, kid, "agent-1", 2, "key_revoke", KeyRevoke{KeyID: kid}, now)
	if _, _, err := VerifyInstruction(revoke, public, kid, "agent-1", 1, now); err == nil {
		t.Fatal("self-revocation was accepted")
	}
}

func TestBackupMXConfigRejectsUnsafeValues(t *testing.T) {
	valid := BackupMXConfig{Domains: []string{"example.test"}, PrimaryHost: "mx.example.test", PrimaryPort: 25, MXPriority: 50, RelayMode: "trusted_ip"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	unsafe := valid
	unsafe.Domains = []string{"example.test\npostfix=bad"}
	if err := unsafe.Validate(); err == nil {
		t.Fatal("newline in domain was accepted")
	}
	unsafe = valid
	unsafe.RelayMode = "smtp_auth"
	unsafe.SMTPUsername, unsafe.SMTPPassword = "user", "secret\ncommand"
	if err := unsafe.Validate(); err == nil {
		t.Fatal("newline in credential was accepted")
	}
}

func TestBackupMXConfigValidatesMailModeAndTrustedSources(t *testing.T) {
	valid := BackupMXConfig{Domains: []string{"example.test"}, PrimaryHost: "mx.example.test", PrimaryPort: 25, MXPriority: 50, RelayMode: "trusted_ip", Mail: AgentMailConfig{Mode: "satellite", TrustedSources: []string{"192.0.2.12", "2001:db8::/32"}}}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid mail ingress settings rejected: %v", err)
	}
	invalidMode := valid
	invalidMode.Mail.Mode = "primary"
	if err := invalidMode.Validate(); err == nil {
		t.Fatal("unsupported mail mode was accepted")
	}
	invalidSource := valid
	invalidSource.Mail.TrustedSources = []string{"mail.example.test"}
	if err := invalidSource.Validate(); err == nil {
		t.Fatal("hostname was accepted as a trusted source")
	}
}
