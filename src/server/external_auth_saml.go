package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/russellhaering/goxmldsig"
	"github.com/supatype/saml"
	"github.com/supatype/saml/samlsp"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
	"github.com/webappsgo/postelyra/src/paths"
	"github.com/webappsgo/postelyra/src/svcmgr"
)

const samlMetadataLimit = 2 << 20

var externalSAMLValidationMu sync.Mutex
var externalSAMLPathErrors sync.Map

func (s *Server) enabledSAMLProvider(name string) (config.SAMLProviderConfig, bool) {
	if s.cfg == nil || !bool(s.cfg.Server.Auth.SAML.Enabled) || !configProviderName(name) {
		return config.SAMLProviderConfig{}, false
	}
	for _, provider := range s.cfg.Server.Auth.SAML.Providers {
		if provider.Name == name && provider.Enabled != nil && bool(*provider.Enabled) && provider.RuntimeError == "" {
			if !samlProviderAutoGeneratesCertificate(provider) {
				if _, _, err := loadSAMLSigningKey(provider.SPCertPath, provider.SPKeyPath); err != nil {
					s.logSAMLFileProviderError(provider, err)
					return config.SAMLProviderConfig{}, false
				}
			}
			return provider, true
		}
	}
	return config.SAMLProviderConfig{}, false
}

func (s *Server) listSAMLLoginProviders(w http.ResponseWriter, r *http.Request) {
	if len(s.samlLoginProviders()) == 0 {
		s.writeFailure(w, r, http.StatusNotFound, "SAML sign-in is unavailable.")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"providers": s.samlLoginProviders()}})
		return
	}
	s.renderPage(w, r, "login", pageData{Title: "SAML sign-in", Description: "Choose an identity provider to continue.", Items: []string{}})
}

func (s *Server) samlLoginProviders() []externalLoginProvider {
	if s.cfg == nil || !bool(s.cfg.Server.Auth.SAML.Enabled) {
		return nil
	}
	providers := make([]externalLoginProvider, 0, len(s.cfg.Server.Auth.SAML.Providers))
	for _, provider := range s.cfg.Server.Auth.SAML.Providers {
		if provider.Enabled == nil || !bool(*provider.Enabled) || provider.RuntimeError != "" || !configProviderName(provider.Name) {
			continue
		}
		if !samlProviderAutoGeneratesCertificate(provider) {
			if _, _, err := loadSAMLSigningKey(provider.SPCertPath, provider.SPKeyPath); err != nil {
				s.logSAMLFileProviderError(provider, err)
				continue
			}
		}
		name := strings.TrimSpace(provider.DisplayName)
		if name == "" {
			name = provider.Name
		}
		providers = append(providers, externalLoginProvider{Name: provider.Name, DisplayName: name})
	}
	return providers
}

func (s *Server) startExternalSAMLLogin(w http.ResponseWriter, r *http.Request) {
	apiRequestID, err := externalAPIRequestID(r)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
		return
	}
	name := chi.URLParam(r, "provider")
	provider, ok := s.enabledSAMLProvider(name)
	if !ok {
		auditSAMLLoginFailure(r, name, "provider_unavailable")
		s.writeFailure(w, r, http.StatusNotFound, "The identity provider is unavailable.")
		return
	}
	sp, err := s.samlServiceProvider(r, provider)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
		return
	}
	relayState, err := randomExternalValue(32)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	now := time.Now().UTC()
	expiresAt := now.Add(5 * time.Minute)
	apiRequestHash := ""
	if apiRequestID != "" {
		apiRequestHash = externalValueHash(apiRequestID)
		if err := s.beginExternalAPIExchange(r, "saml:"+name, apiRequestID, expiresAt); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
			return
		}
	}
	if _, err := usersExec(ctx, s.db, s.externalAuthQuery(`DELETE FROM external_auth_transactions WHERE expires_at<=?`), now.Unix()); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
		return
	}
	authn, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
		return
	}
	if _, err := usersExec(ctx, s.db, s.externalAuthQuery(`INSERT INTO external_auth_transactions(state_hash,provider,nonce,code_verifier,api_request_hash,expires_at,created_at) VALUES(?,?,?,?,?,?,?)`), externalValueHash(relayState), "saml:"+name, authn.ID, "", apiRequestHash, expiresAt.Unix(), now.Unix()); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
		return
	}
	destination, err := authn.Redirect(relayState, sp)
	if err != nil {
		_, _ = usersExec(ctx, s.db, s.externalAuthQuery(`DELETE FROM external_auth_transactions WHERE state_hash=?`), externalValueHash(relayState))
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
		return
	}
	if apiRequestID != "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"redirect_url": destination.String(), "request_id": apiRequestID}})
		return
	}
	http.Redirect(w, r, destination.String(), http.StatusFound)
}

func (s *Server) acceptExternalSAMLAssertion(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	name := chi.URLParam(r, "provider")
	provider, ok := s.enabledSAMLProvider(name)
	if !ok {
		auditSAMLLoginFailure(r, name, "provider_unavailable")
		s.writeFailure(w, r, http.StatusNotFound, "The identity provider is unavailable.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		auditSAMLLoginFailure(r, name, "invalid_response_form")
		s.writeFailure(w, r, http.StatusBadRequest, "SAML sign-in could not be completed.")
		return
	}
	relayState := r.FormValue("RelayState")
	if len(relayState) > 256 || len(r.FormValue("SAMLResponse")) == 0 || len(r.FormValue("SAMLResponse")) > 1<<20 {
		auditSAMLLoginFailure(r, name, "invalid_response_size_or_state")
		s.writeFailure(w, r, http.StatusBadRequest, "SAML sign-in could not be completed.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if s.db == nil || !s.db.HasUsersStore() {
		auditSAMLLoginFailure(r, name, "user_database_unavailable")
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
		return
	}
	var requestID string
	var apiRequestHash string
	var expiresAt int64
	err := sql.ErrNoRows
	if relayState != "" {
		err = usersRow(ctx, s.db, s.externalAuthQuery(`SELECT nonce,api_request_hash,expires_at FROM external_auth_transactions WHERE state_hash=? AND provider=?`), externalValueHash(relayState), "saml:"+name).Scan(&requestID, &apiRequestHash, &expiresAt)
	}
	apiExchangeHandled := false
	defer func() {
		if !apiExchangeHandled {
			_ = s.failExternalAPIExchange(r, apiRequestHash, "saml:"+name)
		}
	}()
	idpInitiated := errors.Is(err, sql.ErrNoRows) && bool(provider.AllowIDPInitiated)
	if err != nil && !idpInitiated || expiresAt <= time.Now().UTC().Unix() && !idpInitiated {
		auditSAMLLoginFailure(r, name, "invalid_or_expired_transaction")
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-in could not be completed.")
		return
	}
	sp, err := s.samlServiceProvider(r, provider)
	if err != nil {
		auditSAMLLoginFailure(r, name, "metadata_or_signing_unavailable")
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
		return
	}
	possibleRequestIDs := []string(nil)
	if !idpInitiated {
		possibleRequestIDs = []string{requestID}
	}
	externalSAMLValidationMu.Lock()
	previousClockSkew := saml.MaxClockSkew
	saml.MaxClockSkew = samlClockSkew(provider)
	assertion, err := sp.ParseResponse(r, possibleRequestIDs)
	saml.MaxClockSkew = previousClockSkew
	externalSAMLValidationMu.Unlock()
	if err != nil || assertion == nil || assertion.Subject == nil || assertion.Subject.NameID == nil || assertion.Subject.NameID.Value == "" {
		auditSAMLLoginFailure(r, name, "assertion_validation")
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-in could not be completed.")
		return
	}
	if !idpInitiated {
		result, err := usersExec(ctx, s.db, s.externalAuthQuery(`DELETE FROM external_auth_transactions WHERE state_hash=? AND provider=? AND nonce=? AND expires_at>?`), externalValueHash(relayState), "saml:"+name, requestID, time.Now().UTC().Unix())
		if err != nil {
			auditSAMLLoginFailure(r, name, "transaction_consume_failed")
			s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
			return
		}
		if count, _ := result.RowsAffected(); count != 1 {
			auditSAMLLoginFailure(r, name, "transaction_replayed")
			s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-in could not be completed.")
			return
		}
	}
	attrs := samlAssertionAttributes(assertion)
	get := func(key string) string {
		return firstSAMLAttribute(attrs, provider.AttributeMapping[key])
	}
	groups := samlAttributeValues(attrs, provider.AttributeMapping["groups"])
	nameID := assertion.Subject.NameID
	sessionIndex := ""
	if len(assertion.AuthnStatements) > 0 {
		sessionIndex = assertion.AuthnStatements[0].SessionIndex
	}
	r = r.WithContext(auth.WithExternalSessionMetadata(r.Context(), auth.ExternalSessionMetadata{SAMLNameID: nameID.Value, SAMLSessionIndex: sessionIndex}))
	externalID, identityErr := samlExternalIdentity(nameID.Value, nameID.Format, attrs, provider.AttributeMapping)
	if identityErr != nil {
		auditSAMLLoginFailure(r, name, "external_id_unavailable")
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-in could not be completed.")
		return
	}
	if len(externalID) > 255 || strings.ContainsRune(externalID, '\x00') {
		auditSAMLLoginFailure(r, name, "invalid_identity")
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-in could not be completed.")
		return
	}
	source := "saml:" + name
	accountKind, accountID, err := s.resolveExternalSAMLAccount(ctx, r, provider, source, externalID, groups)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) && bool(provider.AutoRegister) {
			adminMatch, _ := evaluateProviderGroups(provider, groups)
			kind := "user"
			if adminMatch {
				kind = "admin"
			} else if !bool(s.cfg.Server.Users.Enabled) {
				auditSAMLLoginFailure(r, name, "account_not_enabled")
				s.writeFailure(w, r, http.StatusUnauthorized, "This external identity is not linked to an enabled account.")
				return
			}
			role := "user"
			if kind == "user" {
				_, role = evaluateProviderGroups(provider, groups)
			}
			if err := s.beginExternalOIDCUsernameSelection(w, r, name, source, externalID, kind, get("username"), get("email"), get("name"), groups, role, apiRequestHash); err != nil {
				auditSAMLLoginFailure(r, name, "username_confirmation_unavailable")
				s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
			} else if apiRequestHash != "" {
				apiExchangeHandled = true
			}
			return
		}
		s.writeFailure(w, r, http.StatusUnauthorized, "This external identity is not linked to an enabled account.")
		auditSAMLLoginFailure(r, name, "account_not_linked")
		return
	}
	if apiRequestHash != "" {
		if err := s.completeExternalAPIExchange(r, apiRequestHash, source, accountKind, accountID, auth.ExternalSessionMetadata{SAMLNameID: nameID.Value, SAMLSessionIndex: sessionIndex}); err != nil {
			auditSAMLLoginFailure(r, name, "api_exchange_failed")
			s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
			return
		}
		apiExchangeHandled = true
		s.renderExternalAPICompletion(w, r)
		return
	}
	issuer, ok := s.auth.(externalSessionIssuer)
	if !ok {
		auditSAMLLoginFailure(r, name, "session_service_unavailable")
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML sign-in is temporarily unavailable.")
		return
	}
	_, err = issuer.CompleteExternalLogin(w, r, accountKind, accountID, source)
	if err != nil {
		auditSAMLLoginFailure(r, name, "session_creation_failed")
		s.writeFailure(w, r, http.StatusUnauthorized, "SAML sign-in could not be completed.")
		return
	}
	s.auditRequestAsAccount(r, "saml.login", accountKind, accountID, map[string]any{"user_id": accountID, "provider": name})
	if accountKind == "user" {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
	} else {
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath, http.StatusSeeOther)
	}
}

func samlExternalIdentity(nameID, format string, attributes map[string][]string, mapping map[string]string) (string, error) {
	if format == string(saml.PersistentNameIDFormat) && strings.TrimSpace(nameID) != "" {
		return strings.TrimSpace(nameID), nil
	}
	attribute := strings.TrimSpace(mapping["external_id"])
	if attribute == "" || attribute == strings.TrimSpace(mapping["email"]) {
		return "", errors.New("a stable external_id attribute is required")
	}
	value := firstSAMLAttribute(attributes, attribute)
	if value == "" {
		return "", errors.New("the mapped external_id attribute is missing")
	}
	return value, nil
}

func auditSAMLLoginFailure(r *http.Request, provider, reason string) {
	logger.AuditRequest(r, "saml.login_failed", "anonymous", map[string]any{"actor_type": "anonymous", "category": "authentication", "severity": "warn", "result": "failure", "provider": provider, "ip": profileClientIP(r)})
}

func (s *Server) samlServiceProvider(r *http.Request, provider config.SAMLProviderConfig) (*saml.ServiceProvider, error) {
	metadata, err := s.fetchSAMLMetadata(r.Context(), provider)
	if err != nil {
		return nil, err
	}
	metadataURL := s.BuildURL(r, "/server/auth/saml/"+provider.Name+"/metadata")
	entityID := provider.SPEntityID
	if entityID == "" {
		entityID = metadataURL
	}
	acsURL := provider.ACSURL
	if acsURL == "" {
		acsURL = s.BuildURL(r, "/server/auth/saml/"+provider.Name+"/acs")
	}
	sloURL := s.BuildURL(r, "/server/auth/saml/"+provider.Name+"/slo/callback")
	if metadataURL == "" || entityID == "" || acsURL == "" || sloURL == "" {
		return nil, errors.New("SAML service provider URLs are unavailable")
	}
	key, certificate, err := s.samlSigningKey(provider)
	if err != nil {
		return nil, err
	}
	spMetadataURL, _ := url.Parse(metadataURL)
	spACSURL, _ := url.Parse(acsURL)
	spSLOURL, _ := url.Parse(sloURL)
	sp := &saml.ServiceProvider{EntityID: entityID, MetadataURL: *spMetadataURL, AcsURL: *spACSURL, SloURL: *spSLOURL, Key: key, Certificate: certificate, IDPMetadata: metadata, AuthnNameIDFormat: saml.NameIDFormat(provider.NameIDFormat), AllowIDPInitiated: bool(provider.AllowIDPInitiated), ReplayCache: samlAssertionReplayCache{s: s}, LogoutBindings: []string{saml.HTTPRedirectBinding}}
	if provider.SignRequests {
		sp.SignatureMethod, err = samlSigningSignatureMethod(key)
		if err != nil {
			return nil, err
		}
	}
	return sp, nil
}

func samlClockSkew(provider config.SAMLProviderConfig) time.Duration {
	clockSkew, err := time.ParseDuration(provider.ClockSkew)
	if err != nil || clockSkew < 0 || clockSkew > 10*time.Minute {
		return 2 * time.Minute
	}
	return clockSkew
}

func (s *Server) fetchSAMLMetadata(ctx context.Context, provider config.SAMLProviderConfig) (*saml.EntityDescriptor, error) {
	if strings.TrimSpace(provider.IDPMetadataXML) != "" {
		return samlsp.ParseMetadata([]byte(provider.IDPMetadataXML))
	}
	parsed, err := url.Parse(provider.IDPMetadataURL)
	if err != nil || (parsed.Scheme != "https" && (parsed.Scheme != "http" || !issuerAllowsLoopback(parsed.String()))) {
		return nil, errors.New("SAML metadata URL is invalid")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	client := externalProviderHTTPClient(issuerAllowsLoopback(parsed.String()))
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("SAML metadata returned status %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, samlMetadataLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > samlMetadataLimit {
		return nil, errors.New("SAML metadata exceeds the size limit")
	}
	return samlsp.ParseMetadata(data)
}

func (s *Server) samlSigningKey(provider config.SAMLProviderConfig) (crypto.Signer, *x509.Certificate, error) {
	if provider.RuntimeError != "" {
		return nil, nil, errors.New(provider.RuntimeError)
	}
	if provider.AutoGenerateCert == nil || !bool(*provider.AutoGenerateCert) {
		if configPath := config.GetConfigPath(); configPath != "" {
			if err := config.RemoveSAMLProviderPrivateKey(configPath, provider.Name); err != nil {
				return nil, nil, err
			}
		}
		key, certificate, err := loadSAMLSigningKey(provider.SPCertPath, provider.SPKeyPath)
		if err != nil {
			s.logSAMLFileProviderError(provider, err)
		}
		return key, certificate, err
	}
	if s.cfg == nil || s.cfg.Server.Security.EncryptionKey == "" {
		return nil, nil, errors.New("SAML signing key storage is unavailable")
	}
	configPath := config.GetConfigPath()
	stored, err := config.ReadSAMLProviderPrivateKey(configPath, s.cfg.Server.Security.EncryptionKey, provider.Name)
	if err != nil {
		return nil, nil, err
	}
	if stored != "" {
		key, certificate, err := parseSAMLPrivateKey([]byte(stored))
		if err != nil {
			return nil, nil, err
		}
		validDays := provider.CertExpiryDays
		if validDays < 30 || validDays > 3650 {
			validDays = 3650
		}
		rotationWindow := time.Duration(validDays) * 24 * time.Hour / 10
		if rotationWindow > 30*24*time.Hour {
			rotationWindow = 30 * 24 * time.Hour
		}
		if certificate.NotAfter.After(time.Now().UTC().Add(rotationWindow)) {
			return key, certificate, nil
		}
	}
	pair, err := generateSAMLSigningPEM(provider)
	if err != nil {
		return nil, nil, err
	}
	if err := s.storeSAMLSigningPEM(context.Background(), provider.Name, pair); err != nil {
		return nil, nil, err
	}
	return parseSAMLPrivateKey(pair)
}

// PrepareSAMLSigningFiles repairs configured file-backed signing materials before privilege drop.
func (s *Server) PrepareSAMLSigningFiles() {
	if s.cfg == nil {
		return
	}
	providers := s.cfg.Server.Auth.SAML.Providers
	for index := range providers {
		provider := providers[index]
		if provider.Enabled == nil || !bool(*provider.Enabled) || samlProviderAutoGeneratesCertificate(provider) {
			continue
		}
		certificatePath, err := resolveSAMLProviderFilePath(provider.SPCertPath)
		keyPath, keyPathErr := resolveSAMLProviderFilePath(provider.SPKeyPath)
		if err == nil {
			err = keyPathErr
		}
		if err == nil {
			err = svcmgr.EnsureServiceFile(certificatePath, 0644)
		}
		if err == nil {
			err = svcmgr.EnsureServiceFile(keyPath, 0600)
		}
		if err == nil {
			_, _, err = loadSAMLSigningKey(certificatePath, keyPath)
		}
		provider.RuntimeError = ""
		if err != nil {
			provider.RuntimeError = err.Error()
			s.logSAMLFileProviderError(provider, err)
		}
		providers[index] = provider
	}
	s.cfg.Server.Auth.SAML.Providers = providers
}

func (s *Server) storeSAMLSigningPEM(_ context.Context, providerName string, pair []byte) error {
	if s.cfg == nil || strings.TrimSpace(providerName) == "" || s.cfg.Server.Security.EncryptionKey == "" {
		return errors.New("SAML signing key storage is unavailable")
	}
	if _, _, err := parseSAMLPrivateKey(pair); err != nil {
		return err
	}
	return config.StoreSAMLProviderPrivateKey(config.GetConfigPath(), s.cfg.Server.Security.EncryptionKey, providerName, string(pair))
}

func generateSAMLSigningPEM(provider config.SAMLProviderConfig) ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	validDays := provider.CertExpiryDays
	if validDays < 30 || validDays > 3650 {
		validDays = 3650
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "postelyra SAML SP " + provider.Name},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})...)
	return data, nil
}

func loadSAMLSigningKey(certificatePath, keyPath string) (crypto.Signer, *x509.Certificate, error) {
	if certificatePath == "" || keyPath == "" {
		return nil, nil, errors.New("SAML SP certificate and key paths are both required")
	}
	certificatePath, err := resolveSAMLProviderFilePath(certificatePath)
	if err != nil {
		return nil, nil, fmt.Errorf("SAML SP certificate path %q: %w", certificatePath, err)
	}
	keyPath, err = resolveSAMLProviderFilePath(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("SAML SP private key path %q: %w", keyPath, err)
	}
	certificatePEM, err := readSAMLProviderFile(certificatePath, false)
	if err != nil {
		return nil, nil, fmt.Errorf("SAML SP certificate path %q: %w", certificatePath, err)
	}
	keyPEM, err := readSAMLProviderFile(keyPath, true)
	if err != nil {
		return nil, nil, fmt.Errorf("SAML SP private key path %q: %w", keyPath, err)
	}
	certificateBlock, _ := pem.Decode(certificatePEM)
	if certificateBlock == nil {
		return nil, nil, errors.New("invalid SAML SP certificate")
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, _, err := parseSAMLPrivateKey(keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("SAML SP private key path %q: %w", keyPath, err)
	}
	if keyPublic, keyErr := x509.MarshalPKIXPublicKey(key.Public()); keyErr != nil {
		return nil, nil, keyErr
	} else if certificatePublic, certificateErr := x509.MarshalPKIXPublicKey(certificate.PublicKey); certificateErr != nil || !bytes.Equal(keyPublic, certificatePublic) {
		return nil, nil, fmt.Errorf("SAML SP certificate %q does not match private key %q", certificatePath, keyPath)
	}
	return key, certificate, nil
}

func samlProviderAutoGeneratesCertificate(provider config.SAMLProviderConfig) bool {
	return provider.AutoGenerateCert != nil && bool(*provider.AutoGenerateCert)
}

func resolveSAMLProviderFilePath(value string) (string, error) {
	if filepath.IsAbs(value) {
		return filepath.Clean(value), nil
	}
	configPath := config.GetConfigPath()
	configDir := paths.GetDefaultPaths().Config
	if configPath != "" {
		configDir = filepath.Dir(configPath)
	}
	sslDir, err := filepath.Abs(filepath.Join(configDir, "ssl"))
	if err != nil {
		return "", err
	}
	resolved, err := filepath.Abs(filepath.Join(sslDir, value))
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(sslDir, resolved)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("relative paths must remain inside config_dir/ssl")
	}
	return resolved, nil
}

func readSAMLProviderFile(path string, private bool) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("path must be a regular file, not a symlink")
	}
	if private && info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return nil, fmt.Errorf("repair private key permissions to 0600: %w", err)
		}
	}
	return os.ReadFile(path)
}

func (s *Server) logSAMLFileProviderError(provider config.SAMLProviderConfig, err error) {
	key := provider.Name + ":" + err.Error()
	if _, loaded := externalSAMLPathErrors.LoadOrStore(key, struct{}{}); !loaded {
		logger.Errorf("SAML provider %q disabled because its signing files are unavailable: %v", provider.Name, err)
	}
}

func parseSAMLPrivateKey(data []byte) (crypto.Signer, *x509.Certificate, error) {
	var certificate *x509.Certificate
	var key crypto.Signer
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type == "CERTIFICATE" {
			parsed, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, nil, err
			}
			certificate = parsed
		}
		if block.Type == "RSA PRIVATE KEY" {
			parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes)
			if err != nil {
				return nil, nil, err
			}
			key = parsed
		}
		if block.Type == "EC PRIVATE KEY" {
			parsed, err := x509.ParseECPrivateKey(block.Bytes)
			if err != nil {
				return nil, nil, err
			}
			key = parsed
		}
		if block.Type == "PRIVATE KEY" {
			parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, nil, err
			}
			switch typed := parsed.(type) {
			case *rsa.PrivateKey:
				key = typed
			case *ecdsa.PrivateKey:
				key = typed
			default:
				return nil, nil, errors.New("SAML signing key must be RSA or ECDSA")
			}
		}
	}
	if key == nil {
		return nil, nil, errors.New("SAML RSA/ECDSA signing key is missing")
	}
	if certificate == nil {
		return key, nil, nil
	}
	keyPublic, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, nil, err
	}
	certificatePublic, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil || !bytes.Equal(keyPublic, certificatePublic) {
		return nil, nil, errors.New("SAML SP certificate does not match its signing key")
	}
	return key, certificate, nil
}

func samlSigningSignatureMethod(key crypto.Signer) (string, error) {
	switch key.(type) {
	case *rsa.PrivateKey:
		return dsig.RSASHA256SignatureMethod, nil
	case *ecdsa.PrivateKey:
		return dsig.ECDSASHA256SignatureMethod, nil
	default:
		return "", errors.New("SAML signing key must be RSA or ECDSA")
	}
}

func (s *Server) getExternalSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.enabledSAMLProvider(chi.URLParam(r, "provider"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	sp, err := s.samlServiceProvider(r, provider)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "SAML metadata is unavailable.")
		return
	}
	metadata, err := xml.Marshal(sp.Metadata())
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "SAML metadata is unavailable.")
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeResponse(w, metadata)
}

func (s *Server) resolveExternalSAMLAccount(ctx context.Context, request *http.Request, provider config.SAMLProviderConfig, source, subject string, groups []string) (string, int64, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return "", 0, errors.New("external auth database unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	groupJSON, err := json.Marshal(groups)
	if err != nil {
		return "", 0, err
	}
	var adminID int64
	var enabled bool
	err = usersRow(ctx, s.db, s.externalAuthQuery(`SELECT id,enabled FROM admins WHERE source=? AND external_id=?`), source, subject).Scan(&adminID, &enabled)
	if err == nil {
		isAdmin, _ := evaluateProviderGroups(provider, groups)
		if !enabled {
			return "", 0, errors.New("external identity lacks server administrator mapping")
		}
		if !isAdmin {
			if err := s.revokeExternalAdminProviderAccess(ctx, source, adminID); err != nil {
				return "", 0, err
			}
			s.auditRequest(request, "saml.admin_revoked", "", map[string]any{"admin_id": adminID, "provider": provider.Name, "groups": groups})
			return "", 0, errors.New("external identity lacks server administrator mapping")
		}
		if _, err := usersExec(ctx, s.db, s.externalAuthQuery(`UPDATE admins SET groups=?,last_sync=?,last_login=? WHERE id=? AND source=? AND external_id=?`), string(groupJSON), time.Now().UTC().Unix(), time.Now().UTC().Unix(), adminID, source, subject); err != nil {
			return "", 0, err
		}
		return "admin", adminID, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", 0, err
	}
	if !bool(s.cfg.Server.Users.Enabled) {
		return "", 0, sql.ErrNoRows
	}
	var userID int64
	err = usersRow(ctx, s.db, s.externalAuthQuery(`SELECT id,enabled FROM users WHERE source=? AND external_id=?`), source, subject).Scan(&userID, &enabled)
	if err != nil {
		return "", 0, err
	}
	if !enabled {
		return "", 0, errors.New("external user account is disabled")
	}
	_, role := evaluateProviderGroups(provider, groups)
	var roleID int64
	if err := usersRow(ctx, s.db, s.externalAuthQuery(`SELECT id FROM server_roles WHERE name=?`), role).Scan(&roleID); err != nil {
		return "", 0, fmt.Errorf("external role is unavailable: %w", err)
	}
	if _, err := usersExec(ctx, s.db, s.externalAuthQuery(`UPDATE users SET role_id=?,groups=?,last_sync=?,last_login=? WHERE id=? AND source=? AND external_id=?`), roleID, string(groupJSON), time.Now().UTC().Unix(), time.Now().UTC().Unix(), userID, source, subject); err != nil {
		return "", 0, err
	}
	return "user", userID, nil
}

func samlAssertionAttributes(assertion *saml.Assertion) map[string][]string {
	attributes := make(map[string][]string)
	for _, statement := range assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			for _, value := range attribute.Values {
				if value.Value != "" {
					attributes[attribute.Name] = append(attributes[attribute.Name], value.Value)
				}
			}
		}
	}
	return attributes
}

func firstSAMLAttribute(attributes map[string][]string, name string) string {
	if values := attributes[name]; len(values) > 0 {
		return strings.TrimSpace(values[0])
	}
	return ""
}

func samlAttributeValues(attributes map[string][]string, name string) []string {
	values := attributes[name]
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && len(value) <= 512 && !strings.ContainsRune(value, '\x00') {
			result = append(result, value)
		}
	}
	return result
}

type samlAssertionReplayCache struct{ s *Server }

func (cache samlAssertionReplayCache) Consume(assertionID string, expiresAt time.Time) error {
	if cache.s == nil || cache.s.db == nil || !cache.s.db.HasUsersStore() || assertionID == "" || len(assertionID) > 255 {
		return errors.New("SAML replay storage is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	now := time.Now().UTC().Unix()
	if _, err := usersExec(ctx, cache.s.db, cache.s.externalAuthQuery(`DELETE FROM saml_assertion_replays WHERE expires_at<=?`), now); err != nil {
		return err
	}
	_, err := usersExec(ctx, cache.s.db, cache.s.externalAuthQuery(`INSERT INTO saml_assertion_replays(assertion_id,expires_at) VALUES(?,?)`), assertionID, expiresAt.UTC().Unix())
	if err != nil {
		return saml.ErrAssertionReplayed
	}
	return nil
}
