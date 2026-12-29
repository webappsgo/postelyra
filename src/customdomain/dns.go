package customdomain

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/providers/dns"
	"github.com/go-acme/lego/v5/registration"

	"github.com/webappsgo/postelyra/src/config"
)

var (
	legoEnvironmentMu = sync.Mutex{}
	dnsVariableRE     = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	dnsVariableInErr  = regexp.MustCompile(`[A-Z][A-Z0-9_]{1,127}`)
)

type legoAccount struct {
	email        string
	key          crypto.Signer
	registration *acme.ExtendedAccount
}

func (u *legoAccount) GetEmail() string { return u.email }

func (u *legoAccount) GetRegistration() *acme.ExtendedAccount { return u.registration }

func (u *legoAccount) GetPrivateKey() crypto.Signer { return u.key }

// DNSProviders returns every provider registered by the linked lego release.
func DNSProviders() []string {
	providers := dns.GetProviderCodes()
	sort.Strings(providers)
	return providers
}

// ValidateDNSProvider constructs a lego provider without touching DNS records.
func ValidateDNSProvider(name string, credentials map[string]string) error {
	_, err := buildDNSProvider(name, credentials)
	return err
}

// ConfigureDNSChallenge validates and encrypts provider settings for an owned domain.
func (m *Manager) ConfigureDNSChallenge(ctx context.Context, ownerType string, ownerID int64, name, provider string, credentials map[string]string) (Domain, error) {
	item, err := m.Get(ctx, ownerType, ownerID, name)
	if err != nil {
		return Domain{}, err
	}
	if item.VerificationStatus != "verified" || item.Status != "active" {
		return Domain{}, ErrNotVerified
	}
	if strings.TrimSpace(m.encryptionKey) == "" {
		return Domain{}, ErrSSLUnavailable
	}
	if _, err := buildDNSProvider(provider, credentials); err != nil {
		return Domain{}, err
	}
	encoded, err := json.Marshal(credentials)
	if err != nil {
		return Domain{}, fmt.Errorf("encode DNS provider credentials: %w", err)
	}
	encrypted, err := config.EncryptSecret(m.encryptionKey, string(encoded))
	if err != nil {
		return Domain{}, err
	}
	err = m.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, m.db.Bind(`UPDATE custom_domains SET ssl_enabled=1,ssl_status='pending',ssl_challenge='dns-01',ssl_provider=?,ssl_credentials=?,ssl_last_error=NULL,updated_at=? WHERE id=?`), strings.ToLower(strings.TrimSpace(provider)), encrypted, m.now().UTC().Unix(), item.ID); err != nil {
			return err
		}
		return m.audit(ctx, tx, item.ID, "ssl_dns_configured", ownerType, nullableActor(ownerID), "DNS-01 provider configured")
	})
	if err != nil {
		return Domain{}, err
	}
	if err := m.clearDNSValidatedAt(ctx); err != nil {
		return Domain{}, err
	}
	m.invalidateName(item.Name)
	return m.Get(ctx, ownerType, ownerID, item.Name)
}

func buildDNSProvider(name string, credentials map[string]string) (challengeProvider, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "rfc2136" {
		name = "dnsupdate"
	}
	if name == "" || len(credentials) == 0 || len(credentials) > 64 {
		return nil, errors.New("DNS provider name or credential map is invalid")
	}
	providerCredentials := make(map[string]string, len(credentials))
	for key, value := range credentials {
		if !dnsVariableRE.MatchString(key) || value == "" || len(value) > 4096 || strings.IndexByte(value, 0) >= 0 {
			return nil, fmt.Errorf("DNS provider credential %q is invalid", key)
		}
		providerKey := key
		if name == "dnsupdate" && strings.HasPrefix(key, "RFC2136_") {
			providerKey = "DNSUPDATE_" + strings.TrimPrefix(key, "RFC2136_")
		}
		if existing, ok := providerCredentials[providerKey]; ok && existing != value {
			return nil, fmt.Errorf("DNS provider credential aliases conflict for %q", providerKey)
		}
		providerCredentials[providerKey] = value
	}
	legoEnvironmentMu.Lock()
	defer legoEnvironmentMu.Unlock()
	previous := make(map[string]envValue, len(providerCredentials))
	for key := range providerCredentials {
		value, exists := os.LookupEnv(key)
		previous[key] = envValue{value: value, exists: exists}
	}
	defer func() {
		for key, value := range previous {
			if value.exists {
				_ = os.Setenv(key, value.value)
			} else {
				_ = os.Unsetenv(key)
			}
		}
	}()
	for key, value := range providerCredentials {
		if err := os.Setenv(key, value); err != nil {
			return nil, fmt.Errorf("set DNS provider credential %q", key)
		}
	}
	provider, err := dns.NewDNSChallengeProviderByName(name)
	if err != nil {
		return nil, sanitizedDNSProviderError(name, err)
	}
	return provider, nil
}

type challengeProvider interface {
	Present(ctx context.Context, domain, token, keyAuth string) error
	CleanUp(ctx context.Context, domain, token, keyAuth string) error
}

type envValue struct {
	value  string
	exists bool
}

func sanitizedDNSProviderError(provider string, cause error) error {
	variables := dnsVariableInErr.FindAllString(cause.Error(), -1)
	unique := make(map[string]struct{}, len(variables))
	for _, variable := range variables {
		unique[variable] = struct{}{}
	}
	variables = variables[:0]
	for variable := range unique {
		variables = append(variables, variable)
	}
	sort.Strings(variables)
	if len(variables) > 0 {
		return fmt.Errorf("DNS provider %q requires or rejected credential variable(s): %s", provider, strings.Join(variables, ", "))
	}
	return fmt.Errorf("DNS provider %q is invalid or unavailable", provider)
}

func (m *Manager) issueDNSCertificate(ctx context.Context, item Domain) (*tls.Certificate, error) {
	var providerName, encrypted string
	if err := m.readRow(ctx, `SELECT ssl_provider,ssl_credentials FROM custom_domains WHERE id=?`, []any{item.ID}, &providerName, &encrypted); err != nil {
		return nil, err
	}
	decoded, err := m.decryptDomainSecret(ctx, item.ID, "ssl_credentials", encrypted)
	if err != nil {
		return nil, fmt.Errorf("decrypt DNS challenge credentials: %w", err)
	}
	var credentials map[string]string
	if err := json.Unmarshal([]byte(decoded), &credentials); err != nil {
		return nil, errors.New("stored DNS challenge credentials are invalid")
	}
	return m.issueDNSCertificateWithCredentials(ctx, item.Name, providerName, credentials)
}

// IssueDNSCertificateForHost obtains a certificate for an explicitly configured server hostname.
func (m *Manager) IssueDNSCertificateForHost(ctx context.Context, name, providerName string, credentials map[string]string) (*tls.Certificate, error) {
	name = strings.TrimSpace(name)
	if name == "" || strings.ContainsAny(name, "*/ \t\r\n") || m.acme == nil || strings.TrimSpace(m.encryptionKey) == "" {
		return nil, ErrSSLUnavailable
	}
	return m.issueDNSCertificateWithDomains(ctx, []string{name}, providerName, credentials)
}

// IssueDNSCertificateForHosts obtains one certificate covering the configured host list.
func (m *Manager) IssueDNSCertificateForHosts(ctx context.Context, names []string, providerName string, credentials map[string]string) (*tls.Certificate, error) {
	if len(names) == 0 || len(names) > 100 || m.acme == nil || strings.TrimSpace(m.encryptionKey) == "" {
		return nil, ErrSSLUnavailable
	}
	for index, name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		if !validACMEHostname(name) {
			return nil, ErrSSLUnavailable
		}
		names[index] = name
	}
	return m.issueDNSCertificateWithDomains(ctx, names, providerName, credentials)
}

func validACMEHostname(value string) bool {
	if value == "" || len(value) > 253 || net.ParseIP(value) != nil || !strings.Contains(value, ".") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if !labelRE.MatchString(label) {
			return false
		}
	}
	return true
}

func (m *Manager) issueDNSCertificateWithCredentials(ctx context.Context, name, providerName string, credentials map[string]string) (*tls.Certificate, error) {
	return m.issueDNSCertificateWithDomains(ctx, []string{name}, providerName, credentials)
}

func (m *Manager) issueDNSCertificateWithDomains(ctx context.Context, names []string, providerName string, credentials map[string]string) (*tls.Certificate, error) {
	m.dnsIssueMu.Lock()
	defer m.dnsIssueMu.Unlock()
	provider, err := buildDNSProvider(providerName, credentials)
	if err != nil {
		return nil, err
	}
	user, err := m.loadLegoAccount(ctx)
	if err != nil {
		return nil, err
	}
	config := lego.NewConfig(user)
	if m.acmeStaging {
		config.CADirURL = "https://acme-staging-v02.api.letsencrypt.org/directory"
	}
	client, err := lego.NewClient(config)
	if err != nil {
		return nil, fmt.Errorf("create DNS ACME client: %w", err)
	}
	if user.registration == nil {
		account, err := client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("register DNS ACME account: %w", err)
		}
		user.registration = account
		if err := m.saveLegoAccount(ctx, user); err != nil {
			return nil, err
		}
	}
	if err := client.Challenge.SetDNS01Provider(provider); err != nil {
		return nil, fmt.Errorf("configure DNS-01 solver: %w", err)
	}
	resource, err := client.Certificate.Obtain(ctx, certificate.ObtainRequest{Domains: names, Bundle: true})
	if err != nil {
		return nil, fmt.Errorf("obtain DNS-01 certificate: %w", err)
	}
	certificate, err := tls.X509KeyPair(resource.Certificate, resource.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("parse DNS-01 certificate: %w", err)
	}
	if len(certificate.Certificate) == 0 {
		return nil, errors.New("DNS-01 certificate response is empty")
	}
	certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse DNS-01 certificate leaf: %w", err)
	}
	if err := m.setDNSValidatedAt(ctx); err != nil {
		return nil, err
	}
	return &certificate, nil
}

func (m *Manager) clearDNSValidatedAt(ctx context.Context) error {
	if !m.db.Ready() {
		return errors.New("server database is required for DNS validation state")
	}
	if _, err := m.db.WriteServerExec(ctx, `DELETE FROM app_secrets WHERE name=?`, "dns_validated_at"); err != nil {
		return fmt.Errorf("clear DNS provider validation time: %w", err)
	}
	return nil
}

func (m *Manager) setDNSValidatedAt(ctx context.Context) error {
	if !m.db.Ready() {
		return errors.New("server database is required for DNS validation state")
	}
	statement := `INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`
	if m.db.Driver() == "mysql" {
		statement = `INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value),updated_at=VALUES(updated_at)`
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := m.db.WriteServerExec(ctx, statement, "dns_validated_at", now, now); err != nil {
		return fmt.Errorf("save DNS provider validation time: %w", err)
	}
	return nil
}

func (m *Manager) loadLegoAccount(ctx context.Context) (*legoAccount, error) {
	if strings.TrimSpace(m.acmeEmail) == "" {
		return nil, errors.New("ACME contact email is required for DNS-01 issuance")
	}
	user := &legoAccount{email: m.acmeEmail}
	var encryptedKey, encryptedRegistration string
	err := m.db.ReadServerRow(ctx, `SELECT value FROM app_secrets WHERE name=?`, []any{"custom_domain_lego_account"}, &encryptedKey)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if errors.Is(err, sql.ErrNoRows) {
		privateKey, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if keyErr != nil {
			return nil, keyErr
		}
		user.key = privateKey
		return user, nil
	}
	keyPEM, err := m.decryptAppSecret(ctx, "custom_domain_lego_account", encryptedKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt DNS ACME account key: %w", err)
	}
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("stored DNS ACME account key is invalid")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse DNS ACME account key: %w", err)
	}
	key, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, errors.New("stored DNS ACME account key cannot sign")
	}
	user.key = key
	if err := m.db.ReadServerRow(ctx, `SELECT value FROM app_secrets WHERE name=?`, []any{"custom_domain_lego_registration"}, &encryptedRegistration); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return user, nil
		}
		return nil, err
	}
	registrationJSON, err := m.decryptAppSecret(ctx, "custom_domain_lego_registration", encryptedRegistration)
	if err != nil {
		return nil, fmt.Errorf("decrypt DNS ACME account registration: %w", err)
	}
	var account acme.ExtendedAccount
	if err := json.Unmarshal([]byte(registrationJSON), &account); err != nil {
		return nil, errors.New("stored DNS ACME account registration is invalid")
	}
	user.registration = &account
	return user, nil
}

func (m *Manager) saveLegoAccount(ctx context.Context, user *legoAccount) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(user.key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	registrationJSON, err := json.Marshal(user.registration)
	if err != nil {
		return err
	}
	for name, value := range map[string]string{
		"custom_domain_lego_account":      string(keyPEM),
		"custom_domain_lego_registration": string(registrationJSON),
	} {
		encrypted, err := config.EncryptSecret(m.encryptionKey, value)
		if err != nil {
			return err
		}
		statement := `INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`
		if m.db.Driver() == "mysql" {
			statement = `INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value),updated_at=VALUES(updated_at)`
		}
		if _, err := m.db.WriteServerExec(ctx, statement, name, encrypted, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("save encrypted DNS ACME account state: %w", err)
		}
	}
	return nil
}
