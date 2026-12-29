package server

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestInstallationSecretRotationAcceptsPriorSecurityIDsDuringGrace(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	window := time.Now().UTC().Unix() / securityIDWindowSeconds
	priorID, err := s.securityIDAt(window)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.rotateInstallationSecret(t.Context(), "panel-user", "routine security maintenance", "local"); err != nil {
		t.Fatalf("rotate installation secret: %v", err)
	}
	if !s.validSecurityID(priorID) {
		t.Fatal("security ID signed by previous installation secret did not validate during grace period")
	}
	if got := s.securityIDWindow(priorID); got != window {
		t.Fatalf("security ID window = %d, want %d", got, window)
	}
}

func TestInstallationSecretRotationReencryptsStoredOpenPGPPrivateKey(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.cfg.Server.Contact.Security.Email = "security@example.test"
	material, err := s.generateSecurityKeyMaterial()
	if err != nil {
		t.Fatal(err)
	}
	defer wipeBytes(material.privateEncrypted)
	if _, err := testServerStore(t, db).Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, securityPGPPrivateSecret, base64.StdEncoding.EncodeToString(material.privateEncrypted), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := s.rotateInstallationSecret(t.Context(), "panel-user", "routine security maintenance", "local"); err != nil {
		t.Fatalf("rotate installation secret: %v", err)
	}
	secret, err := db.EnsureAppSecret("installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	defer wipeBytes(secret)
	var encoded string
	if err := db.ReadServerRow(t.Context(), `SELECT value FROM app_secrets WHERE name=?`, []any{securityPGPPrivateSecret}, &encoded); err != nil {
		t.Fatal(err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := decryptSecurityPrivateKey(secret, ciphertext)
	if err != nil {
		t.Fatalf("decrypt rotated OpenPGP private key: %v", err)
	}
	defer wipeBytes(plain)
	fingerprint, err := securityKeyFingerprint(plain)
	if err != nil || fingerprint != material.fingerprint {
		t.Fatalf("rotated OpenPGP fingerprint = %q, err=%v; want %q", fingerprint, err, material.fingerprint)
	}
}
