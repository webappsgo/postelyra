package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/webappsgo/postelyra/src/config"
)

func TestSecurityPrivateKeyEnvelopeRoundTripAndAuthentication(t *testing.T) {
	secret := bytes.Repeat([]byte{0x5a}, 32)
	plain := []byte("armored private key fixture")
	encrypted, err := encryptSecurityPrivateKey(secret, plain)
	if err != nil {
		t.Fatalf("encryptSecurityPrivateKey: %v", err)
	}
	if bytes.Contains(encrypted, plain) {
		t.Fatal("encrypted private key contains plaintext")
	}
	decrypted, err := decryptSecurityPrivateKey(secret, encrypted)
	if err != nil || !bytes.Equal(decrypted, plain) {
		t.Fatalf("decrypt result = %q, err %v", decrypted, err)
	}
	wipeBytes(decrypted)

	wrongSecret := bytes.Repeat([]byte{0x6b}, 32)
	if _, err := decryptSecurityPrivateKey(wrongSecret, encrypted); err == nil {
		t.Fatal("decryptSecurityPrivateKey accepted the wrong installation secret")
	}
	tampered := append([]byte(nil), encrypted...)
	tampered[len(tampered)-1] ^= 0x80
	if _, err := decryptSecurityPrivateKey(secret, tampered); err == nil {
		t.Fatal("decryptSecurityPrivateKey accepted modified ciphertext")
	}
	if _, err := encryptSecurityPrivateKey([]byte("short"), plain); err == nil {
		t.Fatal("encryptSecurityPrivateKey accepted a malformed installation secret")
	}
}

func TestSecurityKeyDirectoryUsesSiblingSecurityDirectory(t *testing.T) {
	files, err := securityKeyDirectory("/srv/postelyra/config/server.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if files.directory != "/srv/postelyra/config/security" || !strings.HasSuffix(files.private, "/pgp.priv.asc.enc") || !strings.HasSuffix(files.old, "/pgp.priv.old.asc.enc") {
		t.Fatalf("unexpected security key file paths: %#v", files)
	}
	if _, err := securityKeyDirectory("  "); err == nil {
		t.Fatal("securityKeyDirectory accepted an empty config path")
	}
}

func TestGenerateSecurityKeyMaterialUsesConfiguredIdentityAndLifetime(t *testing.T) {
	server, _ := newRecoveryTestServer(t)
	server.cfg.Server.AppName = "Postelyra Test"
	server.cfg.Server.Contact.Security.Email = "security@example.test"
	material, err := server.generateSecurityKeyMaterial()
	if err != nil {
		t.Fatalf("generateSecurityKeyMaterial: %v", err)
	}
	if material.entity == nil || material.fingerprint == "" {
		t.Fatal("generated key material is incomplete")
	}
	secret, err := server.db.EnsureAppSecret("installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	private, err := decryptSecurityPrivateKey(secret, material.privateEncrypted)
	wipeBytes(secret)
	if err != nil {
		t.Fatalf("decrypt generated private key: %v", err)
	}
	defer wipeBytes(private)
	if !strings.Contains(string(material.publicArmored), "BEGIN PGP PUBLIC KEY BLOCK") || !strings.Contains(string(private), "BEGIN PGP PRIVATE KEY BLOCK") {
		t.Fatal("generated key material is not armored")
	}
	if material.expiresAt.Sub(material.createdAt) != securityKeyLifetime {
		t.Fatalf("key lifetime = %s, want %s", material.expiresAt.Sub(material.createdAt), securityKeyLifetime)
	}
	if material.entity.PrimaryKey.CreationTime.After(time.Now().Add(time.Minute)) {
		t.Fatal("generated key creation time is unexpectedly in the future")
	}
}

func TestSecurityKeypairLifecycleRotatesReportsAndSupportsImport(t *testing.T) {
	server, db := newRecoveryTestServer(t)
	server.cfg.Server.AppName = "Postelyra Test"
	server.cfg.Server.Contact.Security.Email = "security@example.test"
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(filepath.Join(t.TempDir(), "server.yml"))
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	ctx := context.Background()

	created, err := server.generateSecurityKeypair(ctx)
	if err != nil {
		t.Fatalf("generateSecurityKeypair: %v", err)
	}
	if len(created.Fingerprint) != 40 || created.Fingerprint != strings.ToUpper(created.Fingerprint) {
		t.Fatalf("generated fingerprint = %q", created.Fingerprint)
	}
	public, publicMetadata, err := server.securityKeypairPublic(ctx)
	if err != nil || publicMetadata.Fingerprint != created.Fingerprint {
		t.Fatalf("securityKeypairPublic = %q, %v", publicMetadata.Fingerprint, err)
	}
	publicResponse := httptest.NewRecorder()
	server.router.ServeHTTP(publicResponse, httptest.NewRequest(http.MethodGet, "/.well-known/pgp-key.asc", nil))
	if publicResponse.Code != http.StatusOK || !bytes.Equal(publicResponse.Body.Bytes(), public) {
		t.Fatalf("public key endpoint = %d, body matches = %t", publicResponse.Code, bytes.Equal(publicResponse.Body.Bytes(), public))
	}

	oldEntity, _, err := server.securityKeypairPrivate(ctx)
	if err != nil {
		t.Fatalf("load generated private key: %v", err)
	}
	oldEncryptedReport, err := encryptSecurityPGP(oldEntity, []byte("encrypted disclosure body"))
	if err != nil {
		t.Fatalf("encrypt report with current key: %v", err)
	}
	if _, err := testServerStore(t, db).Exec(`INSERT INTO security_reports (tracking_id,id_window,severity,component,status,body_enc,body_alg,token_hash) VALUES ('sec_rotate000000000001',1,'high','mail','received',?,'pgp','test-token-hash')`, oldEncryptedReport); err != nil {
		t.Fatalf("insert PGP report fixture: %v", err)
	}

	rotated, err := server.rotateSecurityKeypair(ctx)
	if err != nil {
		t.Fatalf("rotateSecurityKeypair: %v", err)
	}
	if rotated.Fingerprint == created.Fingerprint || rotated.LastRotatedAt == nil {
		t.Fatalf("rotation metadata = %#v", rotated)
	}
	files, err := server.securityKeyFiles()
	if err != nil {
		t.Fatal(err)
	}
	retired, err := os.ReadFile(files.old)
	if err != nil || len(retired) == 0 {
		t.Fatalf("retired private key file length=%d, err=%v", len(retired), err)
	}
	signature, err := os.ReadFile(files.signature)
	if err != nil {
		t.Fatalf("read rotated public-key signature: %v", err)
	}
	rotatedPublic, err := os.ReadFile(files.public)
	if err != nil {
		t.Fatalf("read rotated public key: %v", err)
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(openpgp.EntityList{oldEntity}, bytes.NewReader(rotatedPublic), bytes.NewReader(signature), nil); err != nil {
		t.Fatalf("rotated public key signature is invalid: %v", err)
	}
	newEntity, _, err := server.securityKeypairPrivate(ctx)
	if err != nil {
		t.Fatalf("load rotated private key: %v", err)
	}
	var reencrypted []byte
	if err := testServerStore(t, db).QueryRow(`SELECT body_enc FROM security_reports WHERE tracking_id='sec_rotate000000000001'`).Scan(&reencrypted); err != nil {
		t.Fatalf("load re-encrypted report: %v", err)
	}
	decryptedReport, err := decryptSecurityPGP(newEntity, reencrypted)
	if err != nil || string(decryptedReport) != "encrypted disclosure body" {
		t.Fatalf("report after rotation = %q, err=%v", decryptedReport, err)
	}
	wipeBytes(decryptedReport)

	retiredAt := rotated.LastRotatedAt.Add(securityRetiredKeyAge)
	if err := server.cleanupRetiredSecurityPrivateKey(ctx, retiredAt); err != nil {
		t.Fatalf("cleanupRetiredSecurityPrivateKey: %v", err)
	}
	if _, err := os.Stat(files.old); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired key still exists after retention: %v", err)
	}

	privateExport, exportedMetadata, err := server.exportSecurityPrivateKey(ctx)
	if err != nil || exportedMetadata.Fingerprint != rotated.Fingerprint || !bytes.Contains(privateExport, []byte("BEGIN PGP PRIVATE KEY BLOCK")) {
		t.Fatalf("exportSecurityPrivateKey fingerprint=%q, err=%v", exportedMetadata.Fingerprint, err)
	}
	defer wipeBytes(privateExport)
	if err := server.deleteSecurityKeypair(ctx); err != nil {
		t.Fatalf("deleteSecurityKeypair: %v", err)
	}
	if _, _, err := server.securityKeypairPublic(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("public key lookup after deletion = %v, want sql.ErrNoRows", err)
	}
	missingPublic := httptest.NewRecorder()
	server.router.ServeHTTP(missingPublic, httptest.NewRequest(http.MethodGet, "/.well-known/pgp-key.asc", nil))
	if missingPublic.Code != http.StatusNotFound {
		t.Fatalf("public key endpoint after deletion = %d, want 404", missingPublic.Code)
	}

	imported, err := server.importSecurityKeypair(ctx, privateExport, nil, false)
	wipeBytes(privateExport)
	if err != nil {
		t.Fatalf("importSecurityKeypair with matching configured identity: %v", err)
	}
	if imported.Fingerprint != rotated.Fingerprint {
		t.Fatalf("imported fingerprint = %q, want %q", imported.Fingerprint, rotated.Fingerprint)
	}
	if _, err := os.Stat(files.private); err != nil {
		t.Fatalf("imported private key file missing: %v", err)
	}
}

func TestSecurityKeypairStageAndFingerprintRejectInvalidInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stage.asc")
	if err := writeSecurityStageFile(path, []byte("stage")); err != nil {
		t.Fatalf("writeSecurityStageFile: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("stage permissions = %v, err=%v", info, err)
	}
	if err := writeSecurityStageFile(path, []byte("duplicate")); err == nil {
		t.Fatal("writeSecurityStageFile replaced an existing staged file")
	}
	if _, err := securityKeyFingerprint([]byte("not an armored OpenPGP key")); err == nil {
		t.Fatal("securityKeyFingerprint accepted malformed key bytes")
	}
	if _, err := securityKeyFingerprint(nil); err == nil {
		t.Fatal("securityKeyFingerprint accepted an empty key")
	}
}

func TestSecurityKeypairMetadataRejectsInvalidTimestampsAndMissingContact(t *testing.T) {
	server, db := newRecoveryTestServer(t)
	if _, err := server.generateSecurityKeyMaterial(); err == nil {
		t.Fatal("generateSecurityKeyMaterial accepted missing security contact email")
	}
	if _, err := testServerStore(t, db).Exec(`INSERT INTO security_key_metadata(id,fingerprint,created_at,expires_at,keyservers_published,revoked) VALUES(1,'0123456789012345678901234567890123456789','invalid','2026-01-01T00:00:00Z','[]',0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := server.loadSecurityKeyMetadata(context.Background()); err == nil || err.Error() != "invalid OpenPGP key metadata" {
		t.Fatalf("invalid metadata load error = %v", err)
	}
}
