package server

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/paths"
)

type tlsCertificateCandidate struct {
	certificate string
	privateKey  string
	source      string
}

func globalTLSCertificatePaths(cfg *config.Config) []tlsCertificateCandidate {
	if cfg == nil {
		return nil
	}
	domains := config.CertificateDomainsForMode(cfg.Server.SSL.LetsEncryptSettings, cfg.Server.Mode)
	appPaths := paths.GetDefaultPaths()
	if configured := config.GetConfigPath(); configured != "" {
		appPaths.Config = filepath.Dir(configured)
	}
	sslDir := filepath.Join(appPaths.Config, "ssl")
	result := make([]tlsCertificateCandidate, 0, len(domains)*3+1)
	for _, domain := range domains {
		result = append(result,
			tlsCertificateCandidate{certificate: filepath.Join("/etc/letsencrypt/live", domain, "fullchain.pem"), privateKey: filepath.Join("/etc/letsencrypt/live", domain, "privkey.pem"), source: "system"},
			tlsCertificateCandidate{certificate: filepath.Join(sslDir, "letsencrypt", domain, "fullchain.pem"), privateKey: filepath.Join(sslDir, "letsencrypt", domain, "privkey.pem"), source: "managed"},
			tlsCertificateCandidate{certificate: filepath.Join(sslDir, "local", domain, "cert.pem"), privateKey: filepath.Join(sslDir, "local", domain, "key.pem"), source: "local"},
		)
	}
	result = append(result, tlsCertificateCandidate{certificate: "/etc/letsencrypt/live/domain/fullchain.pem", privateKey: "/etc/letsencrypt/live/domain/privkey.pem", source: "system"})
	if cfg.Server.SSL.CertFile != "" || cfg.Server.SSL.KeyFile != "" {
		result = append(result, tlsCertificateCandidate{certificate: cfg.Server.SSL.CertFile, privateKey: cfg.Server.SSL.KeyFile, source: "explicit"})
	}
	return result
}

func loadGlobalTLSCertificate(cfg *config.Config) (*tls.Certificate, string, error) {
	for _, candidate := range globalTLSCertificatePaths(cfg) {
		certInfo, certErr := os.Stat(candidate.certificate)
		keyInfo, keyErr := os.Stat(candidate.privateKey)
		if errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist) {
			continue
		}
		if certErr != nil || keyErr != nil {
			return nil, "", fmt.Errorf("read TLS certificate files %q and %q: certificate=%v key=%v", candidate.certificate, candidate.privateKey, certErr, keyErr)
		}
		if !certInfo.Mode().IsRegular() || !keyInfo.Mode().IsRegular() {
			return nil, "", fmt.Errorf("TLS certificate and private key must be regular files: %q and %q", candidate.certificate, candidate.privateKey)
		}
		certificate, err := tls.LoadX509KeyPair(candidate.certificate, candidate.privateKey)
		if err != nil {
			return nil, "", fmt.Errorf("load TLS certificate %q: %w", candidate.certificate, err)
		}
		if len(certificate.Certificate) == 0 {
			return nil, "", fmt.Errorf("TLS certificate %q is empty", candidate.certificate)
		}
		leaf, err := x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			return nil, "", fmt.Errorf("parse TLS certificate %q: %w", candidate.certificate, err)
		}
		domains := config.CertificateDomainsForMode(cfg.Server.SSL.LetsEncryptSettings, cfg.Server.Mode)
		matched := false
		for _, domain := range domains {
			if leaf.VerifyHostname(domain) == nil {
				matched = true
				break
			}
		}
		if !matched {
			return nil, "", fmt.Errorf("TLS certificate %q does not match a configured DOMAIN entry", candidate.certificate)
		}
		if !leaf.NotAfter.After(time.Now()) {
			return nil, "", fmt.Errorf("TLS certificate %q is expired", candidate.certificate)
		}
		certificate.Leaf = leaf
		return &certificate, candidate.source, nil
	}
	return nil, "", nil
}

func persistManagedGlobalTLSCertificate(cfg *config.Config, certificate *tls.Certificate) error {
	if cfg == nil || certificate == nil || certificate.PrivateKey == nil || len(certificate.Certificate) == 0 {
		return errors.New("managed TLS certificate is incomplete")
	}
	domains := config.CertificateDomainsForMode(cfg.Server.SSL.LetsEncryptSettings, cfg.Server.Mode)
	if len(domains) == 0 {
		return errors.New("managed TLS certificate requires a configured DOMAIN entry")
	}
	appPaths := paths.GetDefaultPaths()
	if configured := config.GetConfigPath(); configured != "" {
		appPaths.Config = filepath.Dir(configured)
	}
	directory := filepath.Join(appPaths.Config, "ssl", "letsencrypt", domains[0])
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create managed TLS certificate directory: %w", err)
	}
	var certificatePEM []byte
	for _, der := range certificate.Certificate {
		certificatePEM = append(certificatePEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		return fmt.Errorf("encode managed TLS private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := atomicSecurityFile(filepath.Join(directory, "fullchain.pem"), certificatePEM); err != nil {
		return fmt.Errorf("persist managed TLS certificate: %w", err)
	}
	if err := atomicSecurityFile(filepath.Join(directory, "privkey.pem"), keyPEM); err != nil {
		return fmt.Errorf("persist managed TLS private key: %w", err)
	}
	return nil
}

func (s *Server) setGlobalTLSCertificate(certificate *tls.Certificate, source string) {
	s.globalTLSMu.Lock()
	s.globalTLSCert = certificate
	s.globalTLSCertSource = source
	s.globalTLSMu.Unlock()
}

func (s *Server) globalTLSCertificateSnapshot() *tls.Certificate {
	s.globalTLSMu.RLock()
	certificate := s.globalTLSCert
	s.globalTLSMu.RUnlock()
	return certificate
}

func (s *Server) publishGlobalTLSCertificate(certificate *tls.Certificate) error {
	if certificate == nil || len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
		return errors.New("issued global TLS certificate is incomplete")
	}
	leaf := certificate.Leaf
	if leaf == nil {
		var err error
		leaf, err = x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			return fmt.Errorf("parse issued global TLS certificate: %w", err)
		}
		certificate.Leaf = leaf
	}
	domains := config.CertificateDomainsForMode(s.cfg.Server.SSL.LetsEncryptSettings, s.cfg.Server.Mode)
	matched := false
	for _, domain := range domains {
		if leaf.VerifyHostname(domain) == nil {
			matched = true
			break
		}
	}
	if !matched {
		return errors.New("issued global TLS certificate does not match a configured DOMAIN entry")
	}
	if !leaf.NotAfter.After(time.Now()) {
		return errors.New("issued global TLS certificate is expired")
	}
	s.globalTLSMu.RLock()
	source := s.globalTLSCertSource
	s.globalTLSMu.RUnlock()
	if source == "" || source == "managed" {
		if err := persistManagedGlobalTLSCertificate(s.cfg, certificate); err != nil {
			return err
		}
		source = "managed"
	}
	s.setGlobalTLSCertificate(certificate, source)
	return nil
}
