package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func newGlobalACME(db *database.DB, email, _ string, encryptionKey string, staging bool, domainSource ...func() []string) (*autocert.Manager, error) {
	if db == nil || !db.HasServerStore() {
		return nil, errors.New("server database is required for encrypted ACME storage")
	}
	if strings.TrimSpace(email) == "" {
		return nil, errors.New("contact email is required for Let's Encrypt")
	}
	if _, err := config.EncryptSecret(encryptionKey, ""); err != nil {
		return nil, fmt.Errorf("configure encrypted ACME storage: %w", err)
	}
	directory := acme.LetsEncryptURL
	if staging {
		directory = "https://acme-staging-v02.api.letsencrypt.org/directory"
	}
	getDomains := func() []string { return nil }
	if len(domainSource) > 0 && domainSource[0] != nil {
		getDomains = domainSource[0]
	}
	if len(getDomains()) == 0 {
		return nil, errors.New("at least one configured certificate domain is required for Let's Encrypt")
	}
	return &autocert.Manager{
		Prompt:      autocert.AcceptTOS,
		Email:       strings.TrimSpace(email),
		RenewBefore: 30 * 24 * time.Hour,
		Cache:       encryptedACMECache{db: db, key: encryptionKey},
		HostPolicy: func(_ context.Context, host string) error {
			host = normalizeRequestHost(host)
			for _, domain := range getDomains() {
				if host == normalizeRequestHost(domain) {
					return nil
				}
			}
			return errors.New("ACME certificate request host is not a configured certificate domain")
		},
		Client: &acme.Client{DirectoryURL: directory},
	}, nil
}

func (s *Server) globalACMESnapshot() *autocert.Manager {
	s.globalACMEMu.RLock()
	defer s.globalACMEMu.RUnlock()
	return s.globalACME
}

func (s *Server) setGlobalACME(manager *autocert.Manager) {
	s.globalACMEMu.Lock()
	s.globalACME = manager
	s.globalACMEMu.Unlock()
}

func (s *Server) setGlobalACMEDomains(domains []string) {
	s.globalACMEDomainsMu.Lock()
	s.globalACMEDomains = append([]string(nil), domains...)
	s.globalACMEDomainsMu.Unlock()
}

func (s *Server) globalACMEDomainSnapshot() []string {
	s.globalACMEDomainsMu.RLock()
	domains := append([]string(nil), s.globalACMEDomains...)
	s.globalACMEDomainsMu.RUnlock()
	return domains
}

func (s *Server) primaryGlobalACMEDomain() string {
	domains := s.globalACMEDomainSnapshot()
	if len(domains) == 0 {
		return ""
	}
	return domains[0]
}

func (s *Server) isGlobalACMEDomain(host string) bool {
	host = normalizeRequestHost(host)
	for _, domain := range s.globalACMEDomainSnapshot() {
		if host == normalizeRequestHost(domain) {
			return true
		}
	}
	return false
}

func (s *Server) httpACMEHandler(fallback http.Handler) http.Handler {
	domainHandler := fallback
	if s.domains != nil {
		domainHandler = s.domains.ACMEHTTPHandler(fallback)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		manager := s.globalACMESnapshot()
		if manager != nil && s.cfg.Server.SSL.ACMEChallenge() != "dns-01" && s.isGlobalACMEDomain(r.Host) {
			manager.HTTPHandler(fallback).ServeHTTP(w, r)
			return
		}
		domainHandler.ServeHTTP(w, r)
	})
}

func (s *Server) globalDNSCertificate(ctx context.Context) (*tls.Certificate, error) {
	if s.db == nil || !s.db.HasServerStore() || s.domains == nil {
		return nil, errors.New("global DNS-01 certificate storage is unavailable")
	}
	s.globalDNSMu.Lock()
	defer s.globalDNSMu.Unlock()
	force, _ := ctx.Value(forceGlobalDNSRenewalKey{}).(bool)
	now := time.Now().UTC()
	renewAfter := now.Add(30 * 24 * time.Hour)
	domains := s.globalACMEDomainSnapshot()
	if !force && certificateCoversDomains(s.globalDNSCert, domains) && s.globalDNSCert.Leaf.NotAfter.After(renewAfter) {
		return s.globalDNSCert, nil
	}
	previous, previousErr := s.loadGlobalDNSCertificate(ctx)
	if !force && previousErr == nil && certificateCoversDomains(previous, domains) && previous.Leaf.NotAfter.After(renewAfter) {
		s.globalDNSCert = previous
		return previous, nil
	}
	if !force && now.Before(s.globalDNSRetry) {
		if previousErr == nil && certificateCoversDomains(previous, domains) && previous.Leaf.NotAfter.After(now) {
			return previous, nil
		}
		return nil, errors.New("global DNS-01 certificate issuance is temporarily backed off")
	}
	settings := s.cfg.Server.SSL.LetsEncryptSettings
	if settings == nil {
		return nil, errors.New("global DNS-01 provider settings are unavailable")
	}
	credentials, err := settings.DecryptedDNSCredentials(s.cfg.Server.Security.EncryptionKey)
	if err != nil {
		return nil, err
	}
	issueContext, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	certificate, err := s.domains.IssueDNSCertificateForHosts(issueContext, domains, settings.DNSProvider, credentials)
	if err != nil {
		s.globalDNSRetry = now.Add(5 * time.Minute)
		if previousErr == nil && certificateCoversDomains(previous, domains) && previous.Leaf.NotAfter.After(now) {
			return previous, nil
		}
		return nil, errors.New("global DNS-01 certificate issuance failed")
	}
	if !certificateCoversDomains(certificate, domains) {
		return nil, errors.New("global DNS-01 certificate does not cover every configured domain")
	}
	if err := s.saveGlobalDNSCertificate(ctx, certificate); err != nil {
		return nil, err
	}
	s.globalDNSCert = certificate
	s.globalDNSRetry = time.Time{}
	return certificate, nil
}

func certificateCoversDomains(certificate *tls.Certificate, domains []string) bool {
	if certificate == nil || certificate.Leaf == nil || len(domains) == 0 {
		return false
	}
	for _, domain := range domains {
		if certificate.Leaf.VerifyHostname(domain) != nil {
			return false
		}
	}
	return true
}

func (s *Server) loadGlobalDNSCertificate(ctx context.Context) (*tls.Certificate, error) {
	var encryptedCert, encryptedKey string
	if err := serverRow(ctx, s.db, s.globalACMECacheBind(`SELECT value FROM app_secrets WHERE name=?`), "global_dns_cert").Scan(&encryptedCert); err != nil {
		return nil, err
	}
	if err := serverRow(ctx, s.db, s.globalACMECacheBind(`SELECT value FROM app_secrets WHERE name=?`), "global_dns_key").Scan(&encryptedKey); err != nil {
		return nil, err
	}
	certPEM, err := s.decryptStoredSecret(ctx, encryptedCert, "app_secrets", "global_dns_cert", func(ctx context.Context, expected, replacement string) error {
		return persistAppSecretCiphertext(ctx, s.db, "global_dns_cert", expected, replacement)
	})
	if err != nil {
		return nil, err
	}
	keyPEM, err := s.decryptStoredSecret(ctx, encryptedKey, "app_secrets", "global_dns_key", func(ctx context.Context, expected, replacement string) error {
		return persistAppSecretCiphertext(ctx, s.db, "global_dns_key", expected, replacement)
	})
	if err != nil {
		return nil, err
	}
	certificate, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, err
	}
	if len(certificate.Certificate) == 0 {
		return nil, errors.New("stored global DNS-01 certificate is empty")
	}
	certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, err
	}
	return &certificate, nil
}

func (s *Server) saveGlobalDNSCertificate(ctx context.Context, certificate *tls.Certificate) error {
	if certificate == nil || certificate.PrivateKey == nil || len(certificate.Certificate) == 0 {
		return errors.New("global DNS-01 certificate is incomplete")
	}
	var certPEM []byte
	for _, der := range certificate.Certificate {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	for name, value := range map[string]string{"global_dns_cert": string(certPEM), "global_dns_key": string(keyPEM)} {
		encrypted, err := config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, value)
		if err != nil {
			return err
		}
		statement := `INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`
		if s.db.Driver() == "mysql" {
			statement = `INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value),updated_at=VALUES(updated_at)`
		}
		if _, err := serverExec(ctx, s.db, s.globalACMECacheBind(statement), name, encrypted, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("save encrypted global DNS-01 certificate: %w", err)
		}
	}
	return nil
}

func (s *Server) globalACMECacheBind(statement string) string {
	if s.db.Driver() != "pgx" {
		return statement
	}
	for index := 1; strings.Contains(statement, "?"); index++ {
		statement = strings.Replace(statement, "?", fmt.Sprintf("$%d", index), 1)
	}
	return statement
}

type encryptedACMECache struct {
	db  *database.DB
	key string
}

func (c encryptedACMECache) Get(ctx context.Context, name string) ([]byte, error) {
	var encrypted string
	key := acmeCacheKey(name)
	if err := serverRow(ctx, c.db, c.bind(`SELECT value FROM app_secrets WHERE name=?`), key).Scan(&encrypted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, autocert.ErrCacheMiss
		}
		return nil, fmt.Errorf("read encrypted ACME cache: %w", err)
	}
	value, err := decryptStoredSecret(ctx, c.db, c.key, encrypted, "app_secrets", key, func(ctx context.Context, expected, replacement string) error {
		return persistAppSecretCiphertext(ctx, c.db, key, expected, replacement)
	})
	if err != nil {
		return nil, fmt.Errorf("decrypt ACME cache: %w", err)
	}
	return []byte(value), nil
}

func (c encryptedACMECache) Put(ctx context.Context, name string, value []byte) error {
	encrypted, err := config.EncryptSecret(c.key, string(value))
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	statement := `INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`
	if c.db.Driver() == "mysql" {
		statement = `INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value),updated_at=VALUES(updated_at)`
	}
	if _, err := serverExec(ctx, c.db, c.bind(statement), acmeCacheKey(name), encrypted, now); err != nil {
		return fmt.Errorf("write encrypted ACME cache: %w", err)
	}
	return nil
}

func (c encryptedACMECache) Delete(ctx context.Context, name string) error {
	if _, err := serverExec(ctx, c.db, c.bind(`DELETE FROM app_secrets WHERE name=?`), acmeCacheKey(name)); err != nil {
		return fmt.Errorf("delete encrypted ACME cache: %w", err)
	}
	return nil
}

func acmeCacheKey(name string) string {
	digest := sha256.Sum256([]byte(name))
	return "global_acme_" + hex.EncodeToString(digest[:])
}

func (c encryptedACMECache) bind(statement string) string {
	if c.db.Driver() != "pgx" {
		return statement
	}
	for index := 1; strings.Contains(statement, "?"); index++ {
		statement = strings.Replace(statement, "?", fmt.Sprintf("$%d", index), 1)
	}
	return statement
}
