package customdomain

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func newSSLTestManager(t *testing.T) (*Manager, *database.DB) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "custom-domain-ssl.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(db)
	if err != nil {
		t.Fatal(err)
	}
	manager.now = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	manager.encryptionKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("s", 32)))
	manager.acmeEmail = "admin@example.net"
	return manager, db
}

func insertSSLTestDomain(t *testing.T, db *database.DB, name string, wildcard bool) Domain {
	t.Helper()
	wild := 0
	if wildcard {
		wild = 1
	}
	if _, err := execUsersForTest(db, `INSERT INTO custom_domains (owner_type,owner_id,domain,is_wildcard,verification_status,verification_token,status) VALUES ('user',7,?,?, 'verified','hidden','active')`, name, wild); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := queryUsersForTest(db, `SELECT id FROM custom_domains WHERE domain=?`, name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return Domain{ID: id, OwnerType: "user", OwnerID: 7, Name: name, VerificationStatus: "verified", Status: "active"}
}

func selfSignedTestCertificate(t *testing.T, name string, now time.Time) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func TestSaveAndLoadCustomDomainCertificateEncrypted(t *testing.T) {
	manager, db := newSSLTestManager(t)
	item := insertSSLTestDomain(t, db, "panel.example.net", false)
	cert := selfSignedTestCertificate(t, item.Name, manager.now())
	if err := manager.saveCertificate(context.Background(), item, cert, "tls-alpn-01", "admin", 9); err != nil {
		t.Fatal(err)
	}
	var storedCert, storedKey string
	if err := queryUsersForTest(db, `SELECT ssl_cert_pem,ssl_key_pem FROM custom_domains WHERE id=?`, item.ID).Scan(&storedCert, &storedKey); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(storedCert, "BEGIN CERTIFICATE") || strings.Contains(storedKey, "PRIVATE KEY") {
		t.Fatal("certificate material was stored in plaintext")
	}
	stored, err := manager.storedCertificate(context.Background(), item.Name)
	if err != nil || stored.Leaf.Subject.CommonName != item.Name {
		t.Fatalf("storedCertificate = %#v, %v", stored, err)
	}
	updated, err := manager.GetAny(context.Background(), item.Name)
	if err != nil {
		t.Fatal(err)
	}
	updated.SSLExpiresAt = &cert.Leaf.NotAfter
	updated.SSLStatus = "active"
	if err := manager.saveCertificate(context.Background(), updated, cert, "tls-alpn-01", "admin", 9); err != nil {
		t.Fatalf("saving identical active cert: %v", err)
	}
	if err := manager.recordSSLError(context.Background(), updated, errors.New(strings.Repeat("x", 600))); err != nil {
		t.Fatalf("record SSL error: %v", err)
	}
	if err := queryUsersForTest(db, `SELECT ssl_status,length(ssl_last_error) FROM custom_domains WHERE id=?`, item.ID).Scan(&updated.SSLStatus, new(int)); err != nil {
		t.Fatal(err)
	}
	if updated.SSLStatus != "active" {
		t.Fatalf("recordSSLError discarded an unexpired certificate: status=%q", updated.SSLStatus)
	}
}

func TestStoredCertificateMigratesPreviousKeyCiphertexts(t *testing.T) {
	manager, db := newSSLTestManager(t)
	item := insertSSLTestDomain(t, db, "rotate.example.net", false)
	cert := selfSignedTestCertificate(t, item.Name, manager.now())
	if err := manager.saveCertificate(context.Background(), item, cert, "tls-alpn-01", "admin", 9); err != nil {
		t.Fatal(err)
	}
	previousKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("p", 32)))
	wrappedPreviousKey, err := config.EncryptSecret(manager.encryptionKey, previousKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for name, value := range map[string]string{
		"encryption_key_previous":       wrappedPreviousKey,
		"encryption_key_previous_until": now.Add(time.Hour).Format(time.RFC3339Nano),
	} {
		if _, err := db.WriteServerExec(context.Background(), `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, name, value, now.Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("store previous-key state: %v", err)
		}
	}
	var certPEM, keyPEM string
	if err := queryUsersForTest(db, `SELECT ssl_cert_pem,ssl_key_pem FROM custom_domains WHERE id=?`, item.ID).Scan(&certPEM, &keyPEM); err != nil {
		t.Fatal(err)
	}
	oldCert, err := config.EncryptSecret(previousKey, mustDecryptSecret(t, manager.encryptionKey, certPEM))
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := config.EncryptSecret(previousKey, mustDecryptSecret(t, manager.encryptionKey, keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := execUsersForTest(db, `UPDATE custom_domains SET ssl_cert_pem=?,ssl_key_pem=? WHERE id=?`, oldCert, oldKey, item.ID); err != nil {
		t.Fatal(err)
	}
	stored, err := manager.storedCertificate(context.Background(), item.Name)
	if err != nil || stored.Leaf.Subject.CommonName != item.Name {
		t.Fatalf("storedCertificate migrated value = %#v, %v", stored, err)
	}
	var migratedCert, migratedKey string
	if err := queryUsersForTest(db, `SELECT ssl_cert_pem,ssl_key_pem FROM custom_domains WHERE id=?`, item.ID).Scan(&migratedCert, &migratedKey); err != nil {
		t.Fatal(err)
	}
	for field, ciphertext := range map[string]string{"ssl_cert_pem": migratedCert, "ssl_key_pem": migratedKey} {
		if _, err := config.DecryptSecret(manager.encryptionKey, ciphertext); err != nil {
			t.Fatalf("migrated %s does not use the current key: %v", field, err)
		}
	}
}

func mustDecryptSecret(t *testing.T, key, ciphertext string) string {
	t.Helper()
	plaintext, err := config.DecryptSecret(key, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	return plaintext
}

func TestCustomDomainCertificateGuardsAndWildcardLookup(t *testing.T) {
	manager, db := newSSLTestManager(t)
	if _, err := manager.CertificateForClientHello(context.Background(), nil); !errors.Is(err, ErrSSLUnavailable) {
		t.Fatalf("TLS callback without ACME manager = %v", err)
	}
	if err := manager.ConfigureACME("admin@example.net", true, manager.encryptionKey, 7, false); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.CertificateForClientHello(context.Background(), nil); err == nil {
		t.Fatal("TLS callback accepted a nil client hello")
	}
	if _, err := manager.CertificateForHost(context.Background(), "unknown.example.net"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown host certificate = %v", err)
	}
	wildcard := insertSSLTestDomain(t, db, "*.wild.example.net", true)
	found, err := manager.domainForHost(context.Background(), "shop.wild.example.net")
	if err != nil || found.Name != wildcard.Name {
		t.Fatalf("domainForHost wildcard = %#v, %v", found, err)
	}
	if _, err := manager.domainForHost(context.Background(), "deep.shop.wild.example.net"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("nested wildcard lookup = %v", err)
	}
	if _, err := manager.CertificateForHost(context.Background(), "shop.wild.example.net"); !errors.Is(err, ErrSSLUnavailable) {
		t.Fatalf("wildcard without DNS-01 = %v", err)
	}
	if err := manager.RenewExpiring(context.Background()); err == nil {
		t.Fatal("renew active wildcard without configured DNS-01 unexpectedly succeeded")
	}
}

func TestLegoAccountStateEncryptedAndProviderErrorsSanitized(t *testing.T) {
	manager, db := newSSLTestManager(t)
	ctx := context.Background()
	user, err := manager.loadLegoAccount(ctx)
	if err != nil || user.key == nil || user.registration != nil {
		t.Fatalf("new lego account = %#v, %v", user, err)
	}
	user.registration = &acme.ExtendedAccount{}
	if err := manager.saveLegoAccount(ctx, user); err != nil {
		t.Fatal(err)
	}
	loaded, err := manager.loadLegoAccount(ctx)
	if err != nil || loaded.key == nil || loaded.registration == nil {
		t.Fatalf("loaded lego account = %#v, %v", loaded, err)
	}
	for _, name := range []string{"custom_domain_lego_account", "custom_domain_lego_registration"} {
		var stored string
		if err := queryServerForTest(db, `SELECT value FROM app_secrets WHERE name=?`, name).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(stored, "enc:v1:") {
			t.Fatalf("lego account state %q is not encrypted", name)
		}
	}
	if err := manager.setDNSValidatedAt(ctx); err != nil {
		t.Fatal(err)
	}
	var validated string
	if err := queryServerForTest(db, `SELECT value FROM app_secrets WHERE name='dns_validated_at'`).Scan(&validated); err != nil || validated == "" {
		t.Fatalf("DNS validation time = %q, %v", validated, err)
	}
	safe := sanitizedDNSProviderError("cloudflare", errors.New("missing CF_DNS_API_TOKEN with raw-secret-value"))
	if strings.Contains(safe.Error(), "raw-secret-value") || !strings.Contains(safe.Error(), "CF_DNS_API_TOKEN") {
		t.Fatalf("provider error was not sanitized: %v", safe)
	}
}
