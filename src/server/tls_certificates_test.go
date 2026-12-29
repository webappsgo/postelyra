package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestLoadGlobalTLSCertificateUsesManagedPathAndValidatesIdentity(t *testing.T) {
	t.Setenv("DOMAIN", "mail.example.test")
	previousPath := config.GetConfigPath()
	configPath := filepath.Join(t.TempDir(), "config.yml")
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })

	cfg := &config.Config{}
	cfg.Server.FQDN = "reference-only.example.test"
	certificatePath := filepath.Join(filepath.Dir(configPath), "ssl", "letsencrypt", "mail.example.test", "fullchain.pem")
	privateKeyPath := filepath.Join(filepath.Dir(certificatePath), "privkey.pem")
	if err := os.MkdirAll(filepath.Dir(certificatePath), 0700); err != nil {
		t.Fatalf("create certificate directory: %v", err)
	}
	certificatePEM, privateKeyPEM := testTLSCertificate(t, "mail.example.test", time.Now().Add(24*time.Hour))
	if err := os.WriteFile(certificatePath, certificatePEM, 0600); err != nil {
		t.Fatalf("write test certificate: %v", err)
	}
	if err := os.WriteFile(privateKeyPath, privateKeyPEM, 0600); err != nil {
		t.Fatalf("write test private key: %v", err)
	}

	certificate, source, err := loadGlobalTLSCertificate(cfg)
	if err != nil || certificate == nil || source != "managed" {
		t.Fatalf("load managed certificate = (%v, %q, %v)", certificate, source, err)
	}

	wrongHostCertificate, wrongHostKey := testTLSCertificate(t, "other.example.test", time.Now().Add(24*time.Hour))
	if err := os.WriteFile(certificatePath, wrongHostCertificate, 0600); err != nil {
		t.Fatalf("replace test certificate: %v", err)
	}
	if err := os.WriteFile(privateKeyPath, wrongHostKey, 0600); err != nil {
		t.Fatalf("replace test private key: %v", err)
	}
	if _, _, err := loadGlobalTLSCertificate(cfg); err == nil {
		t.Fatal("accepted a certificate for a different hostname")
	}

	expiredCertificate, expiredKey := testTLSCertificate(t, "mail.example.test", time.Now().Add(-time.Hour))
	if err := os.WriteFile(certificatePath, expiredCertificate, 0600); err != nil {
		t.Fatalf("write expired test certificate: %v", err)
	}
	if err := os.WriteFile(privateKeyPath, expiredKey, 0600); err != nil {
		t.Fatalf("write expired test private key: %v", err)
	}
	if _, _, err := loadGlobalTLSCertificate(cfg); err == nil {
		t.Fatal("accepted an expired certificate")
	}
}

func testTLSCertificate(t *testing.T, hostname string, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test certificate key: %v", err)
	}
	now := time.Now()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatalf("generate test certificate serial: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hostname},
		DNSNames:     []string{hostname},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("encode test private key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}
