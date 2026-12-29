package server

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

	"golang.org/x/crypto/acme/autocert"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestGlobalACMERequiresValidConfiguration(t *testing.T) {
	if _, err := newGlobalACME(nil, "admin@example.test", "panel.example.test", "", false); err == nil {
		t.Fatal("missing database unexpectedly accepted")
	}
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "acme-config.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := newGlobalACME(db, "", "panel.example.test", "valid", false); err == nil {
		t.Fatal("missing contact email unexpectedly accepted")
	}
	if _, err := newGlobalACME(db, "admin@example.test", "reference-only.example.test", "valid", false); err == nil {
		t.Fatal("missing configured certificate domain unexpectedly accepted")
	}
	if _, err := newGlobalACME(db, "admin@example.test", "panel.example.test", "invalid", false); err == nil {
		t.Fatal("invalid encryption key unexpectedly accepted")
	}
	key := testACMEEncryptionKey(t)
	domainSource := func() []string { return []string{"mail.example.test"} }
	manager, err := newGlobalACME(db, "admin@example.test", "reference-only.example.test", key, true, domainSource)
	if err != nil {
		t.Fatal(err)
	}
	if manager.Client.DirectoryURL != "https://acme-staging-v02.api.letsencrypt.org/directory" {
		t.Fatalf("staging ACME directory = %q", manager.Client.DirectoryURL)
	}
	if err := manager.HostPolicy(context.Background(), "MAIL.EXAMPLE.TEST:443"); err != nil {
		t.Fatalf("configured DOMAIN rejected: %v", err)
	}
	if err := manager.HostPolicy(context.Background(), "reference-only.example.test"); err == nil {
		t.Fatal("unconfigured host passed ACME host policy")
	}
}

func TestEncryptedACMECacheRoundTripAndDelete(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "acme-cache.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	key := testACMEEncryptionKey(t)
	cache := encryptedACMECache{db: db, key: key}
	if _, err := cache.Get(context.Background(), "cert/example.test"); !errors.Is(err, autocert.ErrCacheMiss) {
		t.Fatalf("missing cache result = %v", err)
	}
	payload := []byte("certificate cache payload")
	if err := cache.Put(context.Background(), "cert/example.test", payload); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := testServerStore(t, db).QueryRow(`SELECT value FROM app_secrets WHERE name=?`, acmeCacheKey("cert/example.test")).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, string(payload)) || !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatalf("ACME cache was not encrypted at rest: %q", stored)
	}
	got, err := cache.Get(context.Background(), "cert/example.test")
	if err != nil || string(got) != string(payload) {
		t.Fatalf("cache read = %q, %v", got, err)
	}
	previousKey := testACMEEncryptionKey(t)
	wrappedPreviousKey, err := config.EncryptSecret(key, previousKey)
	if err != nil {
		t.Fatalf("wrap previous key: %v", err)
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
	previousCiphertext, err := config.EncryptSecret(previousKey, string(payload))
	if err != nil {
		t.Fatalf("encrypt cache with previous key: %v", err)
	}
	if _, err := db.WriteServerExec(context.Background(), `UPDATE app_secrets SET value=? WHERE name=?`, previousCiphertext, acmeCacheKey("cert/example.test")); err != nil {
		t.Fatalf("stage prior-key cache value: %v", err)
	}
	got, err = cache.Get(context.Background(), "cert/example.test")
	if err != nil || string(got) != string(payload) {
		t.Fatalf("previous-key cache read = %q, %v", got, err)
	}
	if err := testServerStore(t, db).QueryRow(`SELECT value FROM app_secrets WHERE name=?`, acmeCacheKey("cert/example.test")).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if migrated, err := config.DecryptSecret(key, stored); err != nil || migrated != string(payload) {
		t.Fatalf("ACME cache was not migrated to current key: err=%v", err)
	}
	if err := cache.Delete(context.Background(), "cert/example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Get(context.Background(), "cert/example.test"); !errors.Is(err, autocert.ErrCacheMiss) {
		t.Fatalf("deleted cache result = %v", err)
	}
}

func TestGlobalDNSCertificateLoadsEncryptedPersistedCertificate(t *testing.T) {
	t.Setenv("MODE", "development")
	t.Setenv("DOMAIN", "panel.example.test")
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "global-dns-acme.db")
	cfg.Server.AdminPath = "administration"
	cfg.Server.FQDN = "panel.example.test"
	cfg.Server.Security.EncryptionKey = testACMEEncryptionKey(t)
	cfg.Server.SSL.LetsEncryptSettings = &config.LetsEncryptConfig{
		Enabled: true, Email: "admin@example.test", Challenge: "dns-01", DNSProvider: "dnsupdate",
		DNSCredentials: map[string]string{},
	}
	secret, err := config.EncryptSecret(cfg.Server.Security.EncryptionKey, "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.SSL.LetsEncryptSettings.DNSCredentials["DNSUPDATE_NAMESERVER"] = secret
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	s := New(cfg, db)
	if s.globalACMEErr != nil {
		t.Fatalf("global DNS ACME configuration: %v", s.globalACMEErr)
	}
	now := time.Now().UTC()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: cfg.Server.FQDN}, DNSNames: []string{cfg.Server.FQDN},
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
	certificate := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	if err := s.saveGlobalDNSCertificate(context.Background(), certificate); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := testServerStore(t, db).QueryRow(`SELECT value FROM app_secrets WHERE name='global_dns_key'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatal("global DNS certificate key was not encrypted")
	}
	loaded, err := s.globalDNSCertificate(context.Background())
	if err != nil || loaded.Leaf.Subject.CommonName != cfg.Server.FQDN {
		t.Fatalf("globalDNSCertificate = %#v, %v", loaded, err)
	}
}

func testACMEEncryptionKey(t *testing.T) string {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key)
}
