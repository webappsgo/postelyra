package customdomain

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
)

var ErrSSLUnavailable = errors.New("custom-domain certificate issuance is unavailable")

// ConfigureACME enables encrypted, database-backed automatic certificate storage.
func (m *Manager) ConfigureACME(email string, staging bool, encryptionKey string, renewalDays int, httpChallenge bool) error {
	if strings.TrimSpace(encryptionKey) == "" {
		return ErrSSLUnavailable
	}
	if _, err := config.EncryptSecret(encryptionKey, ""); err != nil {
		return fmt.Errorf("configure encrypted ACME storage: %w", err)
	}
	if renewalDays < 1 || renewalDays > 30 {
		renewalDays = 7
	}
	directory := acme.LetsEncryptURL
	if staging {
		directory = "https://acme-staging-v02.api.letsencrypt.org/directory"
	}
	m.acme = &autocert.Manager{
		Prompt:      autocert.AcceptTOS,
		Email:       strings.TrimSpace(email),
		RenewBefore: time.Duration(renewalDays) * 24 * time.Hour,
		Cache:       encryptedDatabaseCache{manager: m, key: encryptionKey},
		HostPolicy:  m.acmeHostPolicy,
		Client:      &acme.Client{DirectoryURL: directory},
	}
	m.encryptionKey = encryptionKey
	m.sslRenewalDays = renewalDays
	m.acmeEmail = strings.TrimSpace(email)
	m.acmeStaging = staging
	m.acmeChallenge = "tls-alpn-01"
	if httpChallenge {
		m.acmeChallenge = "http-01"
	}
	return nil
}

// ACMEHTTPHandler serves HTTP-01 challenges and delegates normal requests.
func (m *Manager) ACMEHTTPHandler(fallback http.Handler) http.Handler {
	if m.acme == nil {
		return fallback
	}
	return m.acme.HTTPHandler(fallback)
}

// CertificateForHost obtains or renews a verified domain certificate for TLS.
func (m *Manager) CertificateForHost(ctx context.Context, name string) (*tls.Certificate, error) {
	return m.CertificateForClientHello(ctx, &tls.ClientHelloInfo{ServerName: strings.TrimSuffix(strings.ToLower(name), ".")})
}

// CertificateForClientHello obtains the certificate selected by a TLS handshake.
func (m *Manager) CertificateForClientHello(ctx context.Context, hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if m.acme == nil {
		return nil, ErrSSLUnavailable
	}
	if hello == nil {
		return nil, errors.New("TLS client hello is required")
	}
	item, err := m.domainForHost(ctx, hello.ServerName)
	if err != nil {
		return nil, err
	}
	if item.VerificationStatus != "verified" {
		return nil, ErrNotVerified
	}
	if item.Status != "active" {
		return nil, ErrDomainUnavailable
	}
	if strings.HasPrefix(item.Name, "*.") && item.SSLChallenge != "dns-01" {
		return nil, ErrSSLUnavailable
	}
	if item.SSLChallenge == "dns-01" || strings.HasPrefix(item.Name, "*.") {
		if strings.HasPrefix(item.Name, "*.") && item.SSLChallenge != "dns-01" {
			return nil, ErrSSLUnavailable
		}
		if cert, loadErr := m.storedCertificate(ctx, item.Name); loadErr == nil && cert.Leaf.NotAfter.After(m.now().UTC().Add(time.Duration(m.sslRenewalDays)*24*time.Hour)) {
			return cert, nil
		}
		verified, verifyErr := m.Verify(ctx, item.OwnerType, item.OwnerID, item.Name)
		if verifyErr != nil {
			return nil, fmt.Errorf("custom-domain ownership verification failed before certificate renewal: %w", verifyErr)
		}
		item = verified
		cert, issueErr := m.issueDNSCertificate(ctx, item)
		if issueErr != nil {
			if recordErr := m.recordSSLError(ctx, item, issueErr); recordErr != nil {
				return nil, errors.Join(issueErr, recordErr)
			}
			if previous, loadErr := m.storedCertificate(ctx, item.Name); loadErr == nil && previous.Leaf.NotAfter.After(m.now().UTC()) {
				return previous, nil
			}
			return nil, issueErr
		}
		if err := m.saveCertificate(ctx, item, cert, "dns-01", "system", 0); err != nil {
			return nil, err
		}
		return cert, nil
	}
	cert, err := m.acme.GetCertificate(hello)
	if err != nil {
		if recordErr := m.recordSSLError(ctx, item, err); recordErr != nil {
			return nil, errors.Join(err, recordErr)
		}
		if previous, loadErr := m.storedCertificate(ctx, item.Name); loadErr == nil {
			return previous, nil
		}
		return nil, fmt.Errorf("obtain custom-domain certificate: %w", err)
	}
	if err := m.saveCertificate(ctx, item, cert, m.acmeChallenge, "system", 0); err != nil {
		return nil, err
	}
	return cert, nil
}

func (m *Manager) domainForHost(ctx context.Context, host string) (Domain, error) {
	item, err := m.getAny(ctx, host)
	if err == nil || !errors.Is(err, ErrNotFound) {
		return item, err
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	labels := strings.Split(host, ".")
	if len(labels) < 3 {
		return Domain{}, ErrNotFound
	}
	return m.getAny(ctx, "*."+strings.Join(labels[1:], "."))
}

func (m *Manager) storedCertificate(ctx context.Context, name string) (*tls.Certificate, error) {
	item, err := m.getAny(ctx, name)
	if err != nil {
		return nil, err
	}
	if item.SSLStatus != "active" || item.SSLExpiresAt == nil || !item.SSLExpiresAt.After(m.now().UTC()) {
		return nil, ErrSSLUnavailable
	}
	var encryptedCert, encryptedKey string
	if err := m.readRow(ctx, `SELECT ssl_cert_pem,ssl_key_pem FROM custom_domains WHERE id=?`, []any{item.ID}, &encryptedCert, &encryptedKey); err != nil {
		return nil, err
	}
	certPEM, err := m.decryptDomainSecret(ctx, item.ID, "ssl_cert_pem", encryptedCert)
	if err != nil {
		return nil, err
	}
	keyPEM, err := m.decryptDomainSecret(ctx, item.ID, "ssl_key_pem", encryptedKey)
	if err != nil {
		return nil, err
	}
	certificate, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, err
	}
	if len(certificate.Certificate) == 0 {
		return nil, errors.New("stored custom-domain certificate is empty")
	}
	certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, err
	}
	return &certificate, nil
}

func (m *Manager) issueCertificate(ctx context.Context, item Domain, actorType string, actorID int64) (*tls.Certificate, error) {
	if m.acme == nil {
		return nil, ErrSSLUnavailable
	}
	if strings.HasPrefix(item.Name, "*.") && item.SSLChallenge != "dns-01" {
		return nil, ErrSSLUnavailable
	}
	verified, err := m.Verify(ctx, item.OwnerType, item.OwnerID, item.Name)
	if err != nil {
		return nil, fmt.Errorf("custom-domain ownership verification failed before certificate issuance: %w", err)
	}
	item = verified
	if item.Status != "active" {
		return nil, ErrDomainUnavailable
	}
	if item.SSLChallenge == "dns-01" || strings.HasPrefix(item.Name, "*.") {
		if !strings.HasPrefix(item.Name, "*.") || item.SSLChallenge == "dns-01" {
			cert, err := m.issueDNSCertificate(ctx, item)
			if err != nil {
				if recordErr := m.recordSSLError(ctx, item, err); recordErr != nil {
					return nil, errors.Join(err, recordErr)
				}
				return nil, err
			}
			if err := m.saveCertificate(ctx, item, cert, "dns-01", actorType, actorID); err != nil {
				return nil, err
			}
			return cert, nil
		}
		return nil, ErrSSLUnavailable
	}
	cert, err := m.acme.GetCertificate(&tls.ClientHelloInfo{ServerName: strings.TrimSuffix(strings.ToLower(item.Name), ".")})
	if err != nil {
		if recordErr := m.recordSSLError(ctx, item, err); recordErr != nil {
			return nil, errors.Join(err, recordErr)
		}
		return nil, fmt.Errorf("obtain custom-domain certificate: %w", err)
	}
	if err := m.saveCertificate(ctx, item, cert, m.acmeChallenge, actorType, actorID); err != nil {
		return nil, err
	}
	return cert, nil
}

// IssueCertificate requests a certificate for an owned, verified domain.
func (m *Manager) IssueCertificate(ctx context.Context, ownerType string, ownerID int64, name string) (Domain, error) {
	item, err := m.Get(ctx, ownerType, ownerID, name)
	if err != nil {
		return Domain{}, err
	}
	if _, err := m.issueCertificate(ctx, item, ownerType, ownerID); err != nil {
		return Domain{}, err
	}
	return m.Get(ctx, ownerType, ownerID, item.Name)
}

// IssueCertificateAny lets a Server Admin renew any verified custom domain.
func (m *Manager) IssueCertificateAny(ctx context.Context, name string, actorID int64) (Domain, error) {
	item, err := m.getAny(ctx, name)
	if err != nil {
		return Domain{}, err
	}
	if _, err := m.issueCertificate(ctx, item, "admin", actorID); err != nil {
		return Domain{}, err
	}
	return m.getAny(ctx, item.Name)
}

// RenewExpiring obtains certificates for verified domains in the renewal window.
func (m *Manager) RenewExpiring(ctx context.Context) error {
	if m.acme == nil {
		return ErrSSLUnavailable
	}
	cutoff := m.now().UTC().Add(time.Duration(m.sslRenewalDays) * 24 * time.Hour).Unix()
	items := make([]Domain, 0)
	err := m.readRows(ctx, `SELECT id,owner_type,owner_id,domain,verification_status,status,verified_at,last_check_at,check_count,ssl_enabled,ssl_status,ssl_challenge,ssl_expires_at,ssl_last_error,created_at FROM custom_domains WHERE verification_status='verified' AND status='active' AND (ssl_status!='active' OR ssl_expires_at<=?) ORDER BY id LIMIT 100`, []any{cutoff}, func(rows *sql.Rows) error {
		for rows.Next() {
			item, scanErr := scanDomain(rows)
			if scanErr != nil {
				return scanErr
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	var failures []error
	for _, item := range items {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		if _, err := m.Verify(ctx, item.OwnerType, item.OwnerID, item.Name); err != nil {
			failures = append(failures, fmt.Errorf("renew %s: ownership verification failed: %w", item.Name, err))
			continue
		}
		if _, err := m.CertificateForHost(ctx, item.Name); err != nil {
			failures = append(failures, fmt.Errorf("renew %s: %w", item.Name, err))
		}
	}
	return errors.Join(failures...)
}

func (m *Manager) acmeHostPolicy(ctx context.Context, host string) error {
	item, err := m.getAny(ctx, host)
	if err != nil {
		return err
	}
	if item.VerificationStatus != "verified" || item.Status != "active" || strings.HasPrefix(item.Name, "*.") {
		return ErrDomainUnavailable
	}
	if _, err := m.Verify(ctx, item.OwnerType, item.OwnerID, item.Name); err != nil {
		return fmt.Errorf("custom-domain ownership verification failed before certificate issuance: %w", err)
	}
	return nil
}

func (m *Manager) saveCertificate(ctx context.Context, item Domain, cert *tls.Certificate, challenge, actorType string, actorID int64) error {
	if cert == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return errors.New("ACME returned an incomplete certificate")
	}
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return fmt.Errorf("parse issued certificate: %w", err)
		}
	}
	if item.Status == "active" && item.SSLStatus == "active" && item.SSLExpiresAt != nil && item.SSLExpiresAt.Equal(leaf.NotAfter.UTC()) {
		return nil
	}
	var certPEM []byte
	for _, der := range cert.Certificate {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return fmt.Errorf("encode issued private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	encodedCert, err := config.EncryptSecret(m.encryptionKey, string(certPEM))
	if err != nil {
		return err
	}
	encodedKey, err := config.EncryptSecret(m.encryptionKey, string(keyPEM))
	if err != nil {
		return err
	}
	status := item.Status
	if status != "suspended" {
		status = "active"
	}
	err = m.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, m.bind(`UPDATE custom_domains SET ssl_enabled=1,ssl_status='active',ssl_challenge=?,ssl_cert_pem=?,ssl_key_pem=?,ssl_issued_at=?,ssl_expires_at=?,ssl_last_error=NULL,status=?,updated_at=? WHERE id=?`), challenge, encodedCert, encodedKey, leaf.NotBefore.UTC().Unix(), leaf.NotAfter.UTC().Unix(), status, m.now().UTC().Unix(), item.ID); err != nil {
			return err
		}
		action := "ssl_issued"
		if item.SSLStatus == "active" {
			action = "ssl_renewed"
		}
		return m.audit(ctx, tx, item.ID, action, actorType, nullableActor(actorID), leaf.NotAfter.UTC().Format(time.RFC3339))
	})
	if err != nil {
		return err
	}
	m.invalidateName(item.Name)
	return nil
}

func (m *Manager) recordSSLError(ctx context.Context, item Domain, cause error) error {
	message := cause.Error()
	if len(message) > 500 {
		message = message[:500]
	}
	_, err := m.db.WriteUsersExec(ctx, `UPDATE custom_domains SET ssl_status=CASE WHEN ssl_status='active' AND ssl_expires_at>? THEN 'active' ELSE 'error' END,ssl_last_error=?,updated_at=? WHERE id=?`, m.now().UTC().Unix(), message, m.now().UTC().Unix(), item.ID)
	return err
}

type encryptedDatabaseCache struct {
	manager *Manager
	key     string
}

func (c encryptedDatabaseCache) Get(ctx context.Context, key string) ([]byte, error) {
	var encrypted string
	cacheName := "acme_cache_" + hashCacheKey(key)
	if err := c.manager.db.ReadServerRow(ctx, `SELECT value FROM app_secrets WHERE name=?`, []any{cacheName}, &encrypted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, autocert.ErrCacheMiss
		}
		return nil, err
	}
	plain, err := c.manager.decryptAppSecret(ctx, cacheName, encrypted)
	return []byte(plain), err
}

func (c encryptedDatabaseCache) Put(ctx context.Context, key string, data []byte) error {
	encrypted, err := config.EncryptSecret(c.key, string(data))
	if err != nil {
		return err
	}
	query := `INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`
	if c.manager.db.Driver() == "mysql" {
		query = `INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value),updated_at=VALUES(updated_at)`
	}
	_, err = c.manager.db.WriteServerExec(ctx, query, "acme_cache_"+hashCacheKey(key), encrypted, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func (c encryptedDatabaseCache) Delete(ctx context.Context, key string) error {
	_, err := c.manager.db.WriteServerExec(ctx, `DELETE FROM app_secrets WHERE name=?`, "acme_cache_"+hashCacheKey(key))
	return err
}

func hashCacheKey(key string) string {
	digest := sha256.Sum256([]byte(key))
	return hex.EncodeToString(digest[:])
}
