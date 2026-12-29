package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/supatype/saml"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestSAMLExternalIdentityRequiresStableMappedAttributeForMutableNameIDs(t *testing.T) {
	attributes := map[string][]string{"employeeNumber": {"employee-42"}, "mail": {"person@example.test"}}
	if got, err := samlExternalIdentity("persistent-subject", string(saml.PersistentNameIDFormat), attributes, map[string]string{}); err != nil || got != "persistent-subject" {
		t.Fatalf("persistent NameID = %q, %v", got, err)
	}
	if got, err := samlExternalIdentity("person@example.test", string(saml.EmailAddressNameIDFormat), attributes, map[string]string{"email": "mail", "external_id": "employeeNumber"}); err != nil || got != "employee-42" {
		t.Fatalf("email NameID mapped external id = %q, %v", got, err)
	}
	for _, mapping := range []map[string]string{{"external_id": "mail", "email": "mail"}, {"email": "mail"}} {
		if _, err := samlExternalIdentity("transient", string(saml.TransientNameIDFormat), attributes, mapping); err == nil {
			t.Fatalf("mutable or missing email NameID mapping was accepted: %#v", mapping)
		}
	}
}

func TestSAMLProviderListExposesEnabledProvidersOnly(t *testing.T) {
	server := newRateLimitAdminTestServer(t)
	enabled := config.Boolean(true)
	disabled := config.Boolean(false)
	autoGenerate := config.Boolean(true)
	server.cfg.Server.Auth.SAML.Enabled = config.Boolean(true)
	server.cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{
		{Name: "workforce", DisplayName: "Workforce", Enabled: &enabled, AutoGenerateCert: &autoGenerate},
		{Name: "disabled", DisplayName: "Disabled", Enabled: &disabled, AutoGenerateCert: &autoGenerate},
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/saml", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	body := compactJSONBody(response.Body.Bytes())
	if response.Code != http.StatusOK || !strings.Contains(body, `"id":"workforce"`) || !strings.Contains(body, `"display_name":"Workforce"`) || strings.Contains(body, "disabled") {
		t.Fatalf("SAML provider list = %d %s", response.Code, body)
	}
	login := httptest.NewRecorder()
	loginRequest := httptest.NewRequest(http.MethodGet, "/server/auth/login", nil)
	loginRequest.Header.Set("Accept", "text/html")
	server.router.ServeHTTP(login, loginRequest)
	if login.Code != http.StatusOK || !strings.Contains(login.Body.String(), "/server/auth/saml/workforce") || strings.Contains(login.Body.String(), "/server/auth/saml/disabled") {
		t.Fatalf("shared login page SAML links = %d %s", login.Code, login.Body.String())
	}
}

func TestSAMLProviderCertificateAPIRegeneratesAndRejectsMismatchedUpload(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	server.cfg.Server.Security.EncryptionKey = testACMEEncryptionKey(t)
	enabled := config.Boolean(true)
	autoGenerate := config.Boolean(true)
	provider := config.SAMLProviderConfig{Name: "workforce", DisplayName: "Workforce", Enabled: &enabled, AutoGenerateCert: &autoGenerate, CertExpiryDays: 3650, IDPMetadataXML: `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://id.example.test"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></EntityDescriptor>`}
	server.cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{provider}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/auth/saml/providers/workforce/certificate", strings.NewReader(`{"mode":"generate"}`))
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"fingerprint_sha256"`) {
		t.Fatalf("regenerate SAML certificate = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	firstPair, err := generateSAMLSigningPEM(provider)
	if err != nil {
		t.Fatal(err)
	}
	secondPair, err := generateSAMLSigningPEM(provider)
	if err != nil {
		t.Fatal(err)
	}
	_, firstCertificate, err := parseSAMLPrivateKey(firstPair)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: firstCertificate.Raw})
	_, secondCertificate, err := parseSAMLPrivateKey(secondPair)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(mustSAMLPrivateKey(t, secondPair))})
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if err := form.WriteField("mode", "upload"); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"certificate": certificatePEM, "private_key": privateKeyPEM} {
		part, err := form.CreateFormFile(name, name+".pem")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if bytes.Equal(firstCertificate.Raw, secondCertificate.Raw) {
		t.Fatal("generated SAML certificates unexpectedly matched")
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	upload := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/auth/saml/providers/workforce/certificate", &body)
	upload.Header.Set("Authorization", "Bearer adm_test-token")
	upload.Header.Set("Content-Type", form.FormDataContentType())
	uploadResponse := httptest.NewRecorder()
	server.router.ServeHTTP(uploadResponse, upload)
	if uploadResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched SAML certificate upload = %d %s", uploadResponse.Code, compactJSONBody(uploadResponse.Body.Bytes()))
	}
}

func mustSAMLPrivateKey(t *testing.T, pair []byte) *rsa.PrivateKey {
	t.Helper()
	key, _, err := parseSAMLPrivateKey(pair)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		t.Fatal("generated SAML key is not RSA")
	}
	return rsaKey
}

func TestSAMLAssertionAttributeMappingAndClockSkew(t *testing.T) {
	assertion := &saml.Assertion{AttributeStatements: []saml.AttributeStatement{{Attributes: []saml.Attribute{
		{Name: "uid", Values: []saml.AttributeValue{{Value: "alice"}}},
		{Name: "mail", Values: []saml.AttributeValue{{Value: "alice@example.test"}}},
		{Name: "groups", Values: []saml.AttributeValue{{Value: "operators"}, {Value: ""}, {Value: "staff"}}},
	}}}}
	attributes := samlAssertionAttributes(assertion)
	if firstSAMLAttribute(attributes, "uid") != "alice" || firstSAMLAttribute(attributes, "missing") != "" {
		t.Fatalf("SAML scalar attributes = %#v", attributes)
	}
	if got := samlAttributeValues(attributes, "groups"); len(got) != 2 || got[0] != "operators" || got[1] != "staff" {
		t.Fatalf("SAML group attributes = %#v", got)
	}
	if got := samlClockSkew(config.SAMLProviderConfig{ClockSkew: "30s"}); got != 30*time.Second {
		t.Fatalf("configured SAML clock skew = %s", got)
	}
	if got := samlClockSkew(config.SAMLProviderConfig{ClockSkew: "invalid"}); got != 2*time.Minute {
		t.Fatalf("default SAML clock skew = %s", got)
	}
}

func TestSAMLMetadataRequiresAnIdentityProviderDescriptor(t *testing.T) {
	server := newRateLimitAdminTestServer(t)
	metadata, err := server.fetchSAMLMetadata(t.Context(), config.SAMLProviderConfig{IDPMetadataXML: `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://id.example.test"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://id.example.test/sso"/></IDPSSODescriptor></EntityDescriptor>`})
	if err != nil || metadata.EntityID != "https://id.example.test" || len(metadata.IDPSSODescriptors) != 1 {
		t.Fatalf("valid SAML metadata = %#v, %v", metadata, err)
	}
	if _, err := server.fetchSAMLMetadata(t.Context(), config.SAMLProviderConfig{IDPMetadataXML: `<EntityDescriptor/>`}); err == nil {
		t.Fatal("invalid SAML metadata was accepted")
	}
}

func TestSAMLSPMetadataAndLoginUsePersistedEncryptedSigningKey(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	server.cfg.Server.Security.EncryptionKey = testACMEEncryptionKey(t)
	enabled := config.Boolean(true)
	autoGenerate := config.Boolean(true)
	server.cfg.Server.Auth.SAML.Enabled = config.Boolean(true)
	server.cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{{
		Name: "workforce", DisplayName: "Workforce", Enabled: &enabled, AutoGenerateCert: &autoGenerate, CertExpiryDays: 3650, ClockSkew: "2m",
		IDPMetadataXML: `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://id.example.test"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://id.example.test/sso"/></IDPSSODescriptor></EntityDescriptor>`,
	}}
	certificateFields := server.samlCertificateSummaryFields(httptest.NewRequest(http.MethodGet, "/server/admin/auth/saml", nil), server.cfg.Server.Auth.SAML.Providers[0])
	if len(certificateFields) != 2 || certificateFields[0].Value == "" || certificateFields[1].Value == "" {
		t.Fatalf("SAML certificate summary fields = %#v", certificateFields)
	}
	adminPageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/auth/saml/workforce", nil)
	adminPageRequest.Header.Set("X-Test-Identity", "admin")
	adminPageRequest.Header.Set("Accept", "text/html")
	adminPageResponse := httptest.NewRecorder()
	server.router.ServeHTTP(adminPageResponse, adminPageRequest)
	if adminPageResponse.Code != http.StatusOK || !strings.Contains(adminPageResponse.Body.String(), "SP certificate SHA-256 fingerprint") || !strings.Contains(adminPageResponse.Body.String(), "SP certificate expires") {
		t.Fatalf("SAML provider detail certificate summary = %d %s", adminPageResponse.Code, adminPageResponse.Body.String())
	}
	request := httptest.NewRequest(http.MethodGet, "http://mail.example.test/server/auth/saml/workforce/metadata", nil)
	metadata := httptest.NewRecorder()
	server.router.ServeHTTP(metadata, request)
	if metadata.Code != http.StatusOK || !strings.Contains(metadata.Body.String(), "SPSSODescriptor") || !strings.Contains(metadata.Body.String(), "/server/auth/saml/workforce/acs") {
		t.Fatalf("SP metadata = %d %s", metadata.Code, metadata.Body.String())
	}
	var legacyKeyCount int
	if err := testServerStore(t, db).QueryRow("SELECT COUNT(*) FROM app_secrets WHERE name=?", "saml_sp_key:workforce").Scan(&legacyKeyCount); err != nil || legacyKeyCount != 0 {
		t.Fatalf("SAML signing key remains in app_secrets: count=%d err=%v", legacyKeyCount, err)
	}
	secrets, err := os.ReadFile(filepath.Join(filepath.Dir(config.GetConfigPath()), "secrets.yml"))
	if err != nil || !strings.Contains(string(secrets), "sp_private_key_pem: enc:v1:") {
		t.Fatalf("generated SAML key is not stored encrypted in secrets.yml: error=%v", err)
	}
	if strings.Contains(string(secrets), "BEGIN CERTIFICATE") || strings.Contains(string(secrets), "BEGIN RSA PRIVATE KEY") {
		t.Fatal("plaintext SAML key material was written to secrets.yml")
	}
	plaintext, err := config.ReadSAMLProviderPrivateKey(config.GetConfigPath(), server.cfg.Server.Security.EncryptionKey, "workforce")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseSAMLPrivateKey([]byte(plaintext)); err != nil {
		t.Fatalf("stored SAML key could not be decrypted: %v", err)
	}
	login := httptest.NewRecorder()
	server.router.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "http://mail.example.test/server/auth/saml/workforce", nil))
	location := login.Header().Get("Location")
	parsed, err := url.Parse(location)
	if login.Code != http.StatusFound || err != nil || parsed.Host != "id.example.test" || parsed.Query().Get("SAMLRequest") == "" || parsed.Query().Get("RelayState") == "" {
		t.Fatalf("SAML start login = %d location=%q err=%v", login.Code, location, err)
	}
	var transactions int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM external_auth_transactions WHERE provider='saml:workforce'`).Scan(&transactions); err != nil || transactions != 1 {
		t.Fatalf("SAML login transaction count = %d, %v", transactions, err)
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "http://mail.example.test/api/v1/server/auth/saml/workforce", nil)
	apiRequest.Header.Set("Accept", "application/json")
	apiStart := httptest.NewRecorder()
	server.router.ServeHTTP(apiStart, apiRequest)
	var apiResponse struct {
		Data struct {
			RedirectURL string `json:"redirect_url"`
			RequestID   string `json:"request_id"`
		} `json:"data"`
	}
	if apiStart.Code != http.StatusOK || json.Unmarshal(apiStart.Body.Bytes(), &apiResponse) != nil || apiResponse.Data.RequestID == "" {
		t.Fatalf("SAML API start = %d %s", apiStart.Code, compactJSONBody(apiStart.Body.Bytes()))
	}
	apiRedirect, err := url.Parse(apiResponse.Data.RedirectURL)
	if err != nil || apiRedirect.Query().Get("SAMLRequest") == "" || apiRedirect.Query().Get("RelayState") == "" {
		t.Fatalf("SAML API redirect = %q, %v", apiResponse.Data.RedirectURL, err)
	}
	var apiRequestHash string
	if err := testUsersStore(t, db).QueryRow(`SELECT api_request_hash FROM external_auth_transactions WHERE state_hash=?`, externalValueHash(apiRedirect.Query().Get("RelayState"))).Scan(&apiRequestHash); err != nil || apiRequestHash != externalValueHash(apiResponse.Data.RequestID) {
		t.Fatalf("SAML API transaction binding = %q, %v", apiRequestHash, err)
	}
}

func TestSAMLGeneratedSigningKeyRotatesBeforeExpiry(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	server.cfg.Server.Security.EncryptionKey = testACMEEncryptionKey(t)
	autoGenerate := config.Boolean(true)
	provider := config.SAMLProviderConfig{Name: "workforce", AutoGenerateCert: &autoGenerate, CertExpiryDays: 30}
	if _, _, err := server.samlSigningKey(provider); err != nil {
		t.Fatal(err)
	}
	plaintext, err := config.ReadSAMLProviderPrivateKey(config.GetConfigPath(), server.cfg.Server.Security.EncryptionKey, "workforce")
	if err != nil {
		t.Fatal(err)
	}
	key, certificate, err := parseSAMLPrivateKey([]byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("generated SAML key type = %T, want RSA", key)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	expiring := *certificate
	expiring.SerialNumber = serial
	expiring.NotBefore = now.Add(-time.Minute)
	expiring.NotAfter = now.Add(24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, &expiring, &expiring, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	nearExpiryPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	nearExpiryPEM = append(nearExpiryPEM, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})...)
	if err := config.StoreSAMLProviderPrivateKey(config.GetConfigPath(), server.cfg.Server.Security.EncryptionKey, "workforce", string(nearExpiryPEM)); err != nil {
		t.Fatal(err)
	}
	_, rotated, err := server.samlSigningKey(provider)
	if err != nil {
		t.Fatal(err)
	}
	if !rotated.NotAfter.After(now.Add(20 * 24 * time.Hour)) {
		t.Fatalf("rotated SAML certificate expires too soon: %s", rotated.NotAfter)
	}
}

func TestSAMLConfiguredSigningKeyUsesFileWithoutSecretStorage(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	certificatePath, keyPath := writeTestCertificate(t)
	disabled := config.Boolean(false)
	provider := config.SAMLProviderConfig{Name: "workforce", AutoGenerateCert: &disabled, SPCertPath: certificatePath, SPKeyPath: keyPath}
	_, certificate, err := server.samlSigningKey(provider)
	if err != nil || certificate == nil {
		t.Fatalf("configured SAML key pair = %v, %v", certificate, err)
	}
	privateKey, err := config.ReadSAMLProviderPrivateKey(config.GetConfigPath(), server.cfg.Server.Security.EncryptionKey, provider.Name)
	if err != nil || privateKey != "" {
		t.Fatalf("configured SAML key was also persisted as a secret: present=%t err=%v", privateKey != "", err)
	}
}

func TestSAMLProviderFilePathsArePrivateRegularFiles(t *testing.T) {
	certificatePath, keyPath := writeTestCertificate(t)
	configPath := filepath.Join(t.TempDir(), "server.yml")
	previous := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previous) })
	resolved, err := resolveSAMLProviderFilePath("sp.key")
	want := filepath.Join(filepath.Dir(configPath), "ssl", "sp.key")
	if err != nil || resolved != want {
		t.Fatalf("relative SAML path = %q, %v; want %q", resolved, err, want)
	}
	if _, err := resolveSAMLProviderFilePath("../outside.key"); err == nil {
		t.Fatal("relative SAML path escaped config_dir/ssl")
	}
	if _, err := resolveSAMLProviderFilePath(keyPath); err != nil {
		t.Fatalf("absolute SAML path was rejected: %v", err)
	}
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadSAMLSigningKey(certificatePath, keyPath); err != nil {
		t.Fatalf("valid SAML key pair = %v", err)
	}
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("SAML private-key permissions = %v, %v; want 0600", info, err)
	}
	symlinkPath := filepath.Join(t.TempDir(), "key-link.pem")
	if err := os.Symlink(keyPath, symlinkPath); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, _, err := loadSAMLSigningKey(certificatePath, symlinkPath); err == nil {
		t.Fatal("symlinked SAML private key was accepted")
	}
}

func TestInvalidSAMLSigningFilesDisableOnlyTheirProvider(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	enabled := config.Boolean(true)
	disabled := config.Boolean(false)
	autoGenerate := config.Boolean(false)
	server.cfg.Server.Auth.SAML.Enabled = config.Boolean(true)
	server.cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{
		{Name: "broken", Enabled: &enabled, AutoGenerateCert: &autoGenerate, SPCertPath: filepath.Join(t.TempDir(), "missing-cert.pem"), SPKeyPath: filepath.Join(t.TempDir(), "missing-key.pem")},
		{Name: "disabled", Enabled: &disabled, AutoGenerateCert: &autoGenerate, SPCertPath: "unused.crt", SPKeyPath: "unused.key"},
	}
	server.PrepareSAMLSigningFiles()
	providers := server.cfg.Server.Auth.SAML.Providers
	if providers[0].RuntimeError == "" || providers[1].RuntimeError != "" {
		t.Fatalf("SAML file preparation errors = %#v", providers)
	}
	if _, ok := server.enabledSAMLProvider("broken"); ok {
		t.Fatal("SAML provider with unavailable signing files remained enabled")
	}
	if got := server.samlLoginProviders(); len(got) != 0 {
		t.Fatalf("SAML login list included unavailable provider: %#v", got)
	}
}

func TestSAMLReplayCacheConsumesEachAssertionOnce(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	cache := samlAssertionReplayCache{s: server}
	expires := time.Now().UTC().Add(time.Minute)
	if err := cache.Consume("assertion-1", expires); err != nil {
		t.Fatalf("first assertion use = %v", err)
	}
	if err := cache.Consume("assertion-1", expires); !errors.Is(err, saml.ErrAssertionReplayed) {
		t.Fatalf("replayed assertion error = %v", err)
	}
	if err := cache.Consume("assertion-old", time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatalf("expired replay cleanup = %v", err)
	}
}

func TestSAMLUnavailableProviderAndMalformedAssertionAreRejected(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	start := httptest.NewRecorder()
	server.router.ServeHTTP(start, httptest.NewRequest(http.MethodGet, "/server/auth/saml/missing", nil))
	if start.Code != http.StatusNotFound {
		t.Fatalf("disabled SAML provider start status = %d", start.Code)
	}
	metadata := httptest.NewRecorder()
	server.router.ServeHTTP(metadata, httptest.NewRequest(http.MethodGet, "/server/auth/saml/missing/metadata", nil))
	if metadata.Code != http.StatusNotFound {
		t.Fatalf("disabled SAML metadata status = %d", metadata.Code)
	}
	enabled := config.Boolean(true)
	autoGenerate := config.Boolean(true)
	server.cfg.Server.Auth.SAML.Enabled = config.Boolean(true)
	server.cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "workforce", Enabled: &enabled, AutoGenerateCert: &autoGenerate}}
	acs := httptest.NewRecorder()
	server.router.ServeHTTP(acs, httptest.NewRequest(http.MethodPost, "/server/auth/saml/workforce/acs", strings.NewReader("RelayState=state")))
	if acs.Code != http.StatusBadRequest {
		t.Fatalf("SAML ACS without assertion status = %d", acs.Code)
	}
	oversized := httptest.NewRequest(http.MethodPost, "/server/auth/saml/workforce/acs", strings.NewReader("SAMLResponse="+strings.Repeat("x", (2<<20)+1)))
	oversized.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, oversized)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("oversized SAML ACS body status = %d", response.Code)
	}
}

func TestSAMLMetadataFetchValidatesURLStatusAndSize(t *testing.T) {
	server := newRateLimitAdminTestServer(t)
	metadataXML := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://id.example.test"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://id.example.test/sso"/></IDPSSODescriptor></EntityDescriptor>`
	for _, test := range []struct {
		name    string
		status  int
		body    string
		wantErr bool
	}{
		{name: "valid", status: http.StatusOK, body: metadataXML},
		{name: "status", status: http.StatusBadGateway, body: metadataXML, wantErr: true},
		{name: "oversized", status: http.StatusOK, body: strings.Repeat("x", samlMetadataLimit+1), wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				_, _ = fmt.Fprint(w, test.body)
			}))
			defer idp.Close()
			metadata, err := server.fetchSAMLMetadata(t.Context(), config.SAMLProviderConfig{IDPMetadataURL: idp.URL})
			if (err != nil) != test.wantErr {
				t.Fatalf("metadata fetch = %#v, %v; want error %v", metadata, err, test.wantErr)
			}
		})
	}
	if _, err := server.fetchSAMLMetadata(t.Context(), config.SAMLProviderConfig{IDPMetadataURL: "file:///etc/passwd"}); err == nil {
		t.Fatal("non-HTTP SAML metadata URL was accepted")
	}
}

func TestSAMLSigningKeyRejectsIncompleteAndUnavailableConfiguration(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	if _, _, err := loadSAMLSigningKey("cert.pem", ""); err == nil {
		t.Fatal("incomplete configured SAML certificate paths were accepted")
	}
	autoGenerate := config.Boolean(true)
	server.cfg.Server.Security.EncryptionKey = ""
	if _, _, err := server.samlSigningKey(config.SAMLProviderConfig{Name: "workforce", AutoGenerateCert: &autoGenerate}); err == nil {
		t.Fatal("SAML signing key was created without an encryption key for secrets.yml storage")
	}
}

func TestSAMLProviderResolutionAndEmptyProviderList(t *testing.T) {
	server := newRateLimitAdminTestServer(t)
	if _, ok := server.enabledSAMLProvider("workforce"); ok {
		t.Fatal("disabled SAML family exposed a provider")
	}
	server.cfg.Server.Auth.SAML.Enabled = config.Boolean(true)
	disabled := config.Boolean(false)
	server.cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "workforce", Enabled: &disabled}}
	if _, ok := server.enabledSAMLProvider("workforce"); ok {
		t.Fatal("disabled SAML provider was enabled")
	}
	if _, ok := server.enabledSAMLProvider("invalid/provider"); ok {
		t.Fatal("invalid SAML provider name was accepted")
	}
	response := httptest.NewRecorder()
	server.listSAMLLoginProviders(response, httptest.NewRequest(http.MethodGet, "/server/auth/ldap", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("empty SAML provider list status = %d", response.Code)
	}
}

func TestSAMLAccountResolutionAppliesAdminAndUserGroupMappings(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Users.Enabled = config.Boolean(true)
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(username,password,role,enabled,source,external_id) VALUES('sso-admin','','admin',1,'saml:corp','subject-admin')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(username,password,role,enabled,source,external_id) VALUES('sso-user','','user',1,'saml:corp','subject-user')`); err != nil {
		t.Fatal(err)
	}
	server := &Server{cfg: cfg, db: db}
	provider := config.SAMLProviderConfig{AdminGroups: []string{"server-admins"}, RoleMapping: map[string][]string{"moderator": {"support"}, "user": {"employees"}}}
	kind, adminID, err := server.resolveExternalSAMLAccount(t.Context(), nil, provider, "saml:corp", "subject-admin", []string{"server-admins"})
	if err != nil || kind != "admin" || adminID != 1 {
		t.Fatalf("mapped SAML administrator = %q/%d, %v", kind, adminID, err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,source) VALUES('admin',?,'saml','saml-token-hash','adm_saml','saml:corp')`, adminID); err != nil {
		t.Fatal(err)
	}
	if _, err := testServerStore(t, db).Exec(`INSERT INTO admin_sessions(id,admin_id,ip_address,expires_at,source) VALUES('saml-admin-session',?,'127.0.0.1',?,'saml:corp')`, adminID, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := server.resolveExternalSAMLAccount(t.Context(), nil, provider, "saml:corp", "subject-admin", []string{"employees"}); err == nil {
		t.Fatal("admin identity without admin mapping was accepted")
	}
	var remainingTokens, remainingSessions int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM tokens WHERE owner_type='admin' AND owner_id=?`, adminID).Scan(&remainingTokens); err != nil || remainingTokens != 0 {
		t.Fatalf("SAML administrator tokens after group revocation = %d, %v", remainingTokens, err)
	}
	if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM admin_sessions WHERE admin_id=? AND source='saml:corp'`, adminID).Scan(&remainingSessions); err != nil || remainingSessions != 0 {
		t.Fatalf("SAML administrator sessions after group revocation = %d, %v", remainingSessions, err)
	}
	kind, adminID, err = server.resolveExternalSAMLAccount(t.Context(), nil, provider, "saml:corp", "subject-admin", []string{"server-admins"})
	if err != nil || kind != "admin" || adminID != 1 {
		t.Fatalf("remapped SAML administrator = %q/%d, %v", kind, adminID, err)
	}
	kind, userID, err := server.resolveExternalSAMLAccount(t.Context(), nil, provider, "saml:corp", "subject-user", []string{"support"})
	if err != nil || kind != "user" || userID != 1 {
		t.Fatalf("mapped SAML user = %q/%d, %v", kind, userID, err)
	}
	var role, groups string
	if err := testUsersStore(t, db).QueryRow(`SELECT server_roles.name,users.groups FROM users JOIN server_roles ON server_roles.id=users.role_id WHERE users.id=?`, userID).Scan(&role, &groups); err != nil || role != "moderator" || !strings.Contains(groups, "support") {
		t.Fatalf("synced SAML user role/groups = %q/%q, %v", role, groups, err)
	}
}

func TestTerminateSAMLSessionsMatchesProviderNameIDAndSessionIndex(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	fixtures := []struct {
		db    testDatabaseStore
		query string
		args  []any
	}{
		{testServerStore(t, db), `INSERT INTO admin_sessions(id,admin_id,ip_address,expires_at,source,saml_name_id,saml_session_index) VALUES(?,?,'127.0.0.1',?,'saml:workforce',?,?)`, []any{"admin-match", 7, time.Now().Add(time.Hour).Unix(), "subject-1", "index-1"}},
		{testUsersStore(t, db), `INSERT INTO user_sessions(id,user_id,ip_address,expires_at,source,saml_name_id,saml_session_index) VALUES(?,?,'127.0.0.1',?,'saml:workforce',?,?)`, []any{"user-match", 9, time.Now().Add(time.Hour).Unix(), "subject-1", "index-1"}},
		{testUsersStore(t, db), `INSERT INTO user_sessions(id,user_id,ip_address,expires_at,source,saml_name_id,saml_session_index) VALUES(?,?,'127.0.0.1',?,'saml:workforce',?,?)`, []any{"user-other-index", 10, time.Now().Add(time.Hour).Unix(), "subject-1", "index-2"}},
		{testUsersStore(t, db), `INSERT INTO user_sessions(id,user_id,ip_address,expires_at,source,saml_name_id,saml_session_index) VALUES(?,?,'127.0.0.1',?,'saml:other',?,?)`, []any{"user-other-provider", 11, time.Now().Add(time.Hour).Unix(), "subject-1", "index-1"}},
	}
	for _, fixture := range fixtures {
		if _, err := fixture.db.Exec(fixture.query, fixture.args...); err != nil {
			t.Fatal(err)
		}
	}
	server := &Server{cfg: cfg, db: db}
	admins, users, err := server.terminateSAMLSessions(t.Context(), "workforce", "subject-1", &saml.SessionIndex{Value: "index-1"})
	if err != nil || len(admins) != 1 || admins[0] != 7 || len(users) != 1 || users[0] != 9 {
		t.Fatalf("terminated admin/user sessions = %v/%v, %v", admins, users, err)
	}
	var remaining int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_sessions`).Scan(&remaining); err != nil || remaining != 2 {
		t.Fatalf("unmatched SAML sessions remaining = %d, %v", remaining, err)
	}
}

func TestCreateSAMLSLOPersistsCorrelationAndReturnsRedirectBinding(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	server.cfg.Server.Security.EncryptionKey = testACMEEncryptionKey(t)
	enabled := config.Boolean(true)
	autoGenerate := config.Boolean(true)
	provider := config.SAMLProviderConfig{
		Name: "workforce", Enabled: &enabled, AutoGenerateCert: &autoGenerate, CertExpiryDays: 3650,
		IDPSLOURL:      "https://id.example.test/logout",
		IDPMetadataXML: `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://id.example.test"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://id.example.test/sso"/></IDPSSODescriptor></EntityDescriptor>`,
	}
	request := httptest.NewRequest(http.MethodGet, "https://mail.example.test/", nil)
	info := auth.ExternalSessionInfo{
		Principal: auth.Principal{ID: 17, Username: "sso-admin", Kind: "admin"},
		Source:    "saml:workforce", SAMLNameID: "subject-17", SAMLSessionIndex: "index-17",
	}
	redirect, requestID, relayState, err := server.createSAMLSLO(request, provider, info)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(redirect)
	if err != nil || parsed.Host != "id.example.test" || parsed.Path != "/logout" || parsed.Query().Get("SAMLRequest") == "" || parsed.Query().Get("RelayState") != relayState || requestID == "" {
		t.Fatalf("SAML SLO redirect = %q, %v", redirect, err)
	}
	var storedID, nameID, sessionIndex, accountKind string
	var accountID int64
	if err := testUsersStore(t, db).QueryRow(`SELECT request_id,name_id,session_index,account_kind,account_id FROM saml_slo_transactions WHERE relay_state_hash=?`, externalValueHash(relayState)).Scan(&storedID, &nameID, &sessionIndex, &accountKind, &accountID); err != nil {
		t.Fatal(err)
	}
	if storedID != requestID || nameID != info.SAMLNameID || sessionIndex != info.SAMLSessionIndex || accountKind != "admin" || accountID != info.Principal.ID {
		t.Fatalf("stored SLO correlation = %q/%q/%q/%q/%d", storedID, nameID, sessionIndex, accountKind, accountID)
	}
}

type samlSLOTestAuthenticator struct {
	panelTestAuth
	info auth.ExternalSessionInfo
}

func (a samlSLOTestAuthenticator) CurrentExternalSession(*http.Request) (auth.ExternalSessionInfo, bool) {
	return a.info, true
}

func (a samlSLOTestAuthenticator) CurrentExternalAPISession(*http.Request) (auth.ExternalSessionInfo, bool) {
	return a.info, true
}

func TestSAMLSLOStartsBrowserAndAPIFlowsAndRejectsUnmatchedCallbacks(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	server.cfg.Server.Security.EncryptionKey = testACMEEncryptionKey(t)
	enabled := config.Boolean(true)
	autoGenerate := config.Boolean(true)
	sloEnabled := config.Boolean(true)
	provider := config.SAMLProviderConfig{
		Name: "workforce", Enabled: &enabled, AutoGenerateCert: &autoGenerate, CertExpiryDays: 3650, SLOEnabled: &sloEnabled,
		IDPSLOURL:      "https://id.example.test/logout",
		IDPMetadataXML: `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://id.example.test"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://id.example.test/sso"/></IDPSSODescriptor></EntityDescriptor>`,
	}
	server.cfg.Server.Auth.SAML.Enabled = config.Boolean(true)
	server.cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{provider}
	info := auth.ExternalSessionInfo{Principal: auth.Principal{ID: 17, Username: "sso-admin", Kind: "admin"}, Source: "saml:workforce", SAMLNameID: "subject-17", SAMLSessionIndex: "index-17", TokenHash: "token-hash"}
	server.auth = samlSLOTestAuthenticator{info: info}
	withProvider := func(r *http.Request) *http.Request {
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("provider", "workforce")
		return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeContext))
	}
	browser := httptest.NewRecorder()
	server.startSAMLSLO(browser, withProvider(httptest.NewRequest(http.MethodGet, "https://mail.example.test/server/auth/saml/workforce/slo", nil)))
	if browser.Code != http.StatusFound || !strings.Contains(browser.Header().Get("Location"), "SAMLRequest=") {
		t.Fatalf("browser SLO start = %d %q", browser.Code, browser.Header().Get("Location"))
	}
	api := httptest.NewRecorder()
	server.startSAMLSLOAPI(api, withProvider(httptest.NewRequest(http.MethodPost, "https://mail.example.test/api/v1/server/auth/saml/workforce/slo", nil)))
	if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), "redirect_url") {
		t.Fatalf("API SLO start = %d %s", api.Code, api.Body.String())
	}
	var tokenRows int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM tokens WHERE token_hash=?`, info.TokenHash).Scan(&tokenRows); err != nil || tokenRows != 0 {
		t.Fatalf("API SLO token rows remaining = %d, %v", tokenRows, err)
	}
	disabled := config.Boolean(false)
	provider.SLOEnabled = &disabled
	server.cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{provider}
	localBrowser := httptest.NewRecorder()
	server.startSAMLSLO(localBrowser, withProvider(httptest.NewRequest(http.MethodGet, "https://mail.example.test/server/auth/saml/workforce/slo", nil)))
	if localBrowser.Code != http.StatusSeeOther || localBrowser.Header().Get("Location") != "/" {
		t.Fatalf("local-only browser logout = %d %q", localBrowser.Code, localBrowser.Header().Get("Location"))
	}
	localAPI := httptest.NewRecorder()
	server.startSAMLSLOAPI(localAPI, withProvider(httptest.NewRequest(http.MethodPost, "https://mail.example.test/api/v1/server/auth/saml/workforce/slo", nil)))
	if localAPI.Code != http.StatusOK || strings.Contains(localAPI.Body.String(), "https://id.example.test") {
		t.Fatalf("local-only API logout = %d %s", localAPI.Code, localAPI.Body.String())
	}
	callback := httptest.NewRecorder()
	server.completeSAMLSLO(callback, withProvider(httptest.NewRequest(http.MethodGet, "https://mail.example.test/server/auth/saml/workforce/slo/callback?RelayState=missing", nil)))
	if callback.Code != http.StatusUnauthorized {
		t.Fatalf("unmatched SLO callback = %d %s", callback.Code, callback.Body.String())
	}
	unsigned := base64.StdEncoding.EncodeToString([]byte(`<LogoutRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol"/>`))
	request := httptest.NewRequest(http.MethodPost, "https://mail.example.test/server/auth/saml/workforce/slo/callback", strings.NewReader(url.Values{"SAMLRequest": {unsigned}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	server.acceptSAMLSLO(response, withProvider(request))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned IdP SLO request = %d %s", response.Code, response.Body.String())
	}
}

func samlSLOTestProvider(t *testing.T, server *Server) config.SAMLProviderConfig {
	t.Helper()
	enabled := config.Boolean(true)
	autoGenerate := config.Boolean(true)
	key, certificate, err := server.samlSigningKey(config.SAMLProviderConfig{Name: "workforce", AutoGenerateCert: &autoGenerate, CertExpiryDays: 3650})
	if err != nil || key == nil || certificate == nil {
		t.Fatalf("create SAML signing key: %v", err)
	}
	metadata := fmt.Sprintf(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://id.example.test"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://id.example.test/sso"/><SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://id.example.test/logout"/></IDPSSODescriptor></EntityDescriptor>`, base64.StdEncoding.EncodeToString(certificate.Raw))
	return config.SAMLProviderConfig{Name: "workforce", Enabled: &enabled, AutoGenerateCert: &autoGenerate, CertExpiryDays: 3650, IDPSLOURL: "https://id.example.test/logout", IDPMetadataXML: metadata}
}

func TestCompleteSAMLSLOAcceptsSignedCorrelatedResponse(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	server.cfg.Server.Security.EncryptionKey = testACMEEncryptionKey(t)
	provider := samlSLOTestProvider(t, server)
	server.cfg.Server.Auth.SAML.Enabled = config.Boolean(true)
	server.cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{provider}
	request := httptest.NewRequest(http.MethodGet, "https://mail.example.test/", nil)
	info := auth.ExternalSessionInfo{Principal: auth.Principal{ID: 17, Username: "sso-admin", Kind: "admin"}, Source: "saml:workforce", SAMLNameID: "subject-17", SAMLSessionIndex: "index-17"}
	_, requestID, relay, err := server.createSAMLSLO(request, provider, info)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := server.samlServiceProvider(request, provider)
	if err != nil {
		t.Fatal(err)
	}
	sp.SignatureMethod = dsig.RSASHA256SignatureMethod
	logoutResponse, err := sp.MakeLogoutResponse(sp.SloURL.String(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	logoutResponse.Issuer.Value = "https://id.example.test"
	logoutResponse.Signature = nil
	if err := sp.SignLogoutResponse(logoutResponse); err != nil {
		t.Fatal(err)
	}
	redirect := logoutResponse.Redirect(relay)
	callbackRequest := httptest.NewRequest(http.MethodGet, "https://mail.example.test/server/auth/saml/workforce/slo/callback?"+redirect.RawQuery, nil)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("provider", "workforce")
	callbackRequest = callbackRequest.WithContext(context.WithValue(callbackRequest.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	server.completeSAMLSLO(response, callbackRequest)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("signed SLO response callback = %d %s", response.Code, response.Body.String())
	}
	var count int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM saml_slo_transactions WHERE relay_state_hash=?`, externalValueHash(relay)).Scan(&count); err != nil || count != 0 {
		t.Fatalf("consumed SLO transactions remaining = %d, %v", count, err)
	}
}

func TestAcceptSAMLSLOValidatesSignedIdPRequestAndTerminatesMatchingSessions(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	server.cfg.Server.Security.EncryptionKey = testACMEEncryptionKey(t)
	provider := samlSLOTestProvider(t, server)
	server.cfg.Server.Auth.SAML.Enabled = config.Boolean(true)
	server.cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{provider}
	if _, err := testServerStore(t, db).Exec(`INSERT INTO admin_sessions(id,admin_id,ip_address,expires_at,source,saml_name_id,saml_session_index) VALUES('slo-admin',7,'127.0.0.1',?,'saml:workforce','subject-17','index-17')`, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	spRequest := httptest.NewRequest(http.MethodGet, "https://mail.example.test/", nil)
	sp, err := server.samlServiceProvider(spRequest, provider)
	if err != nil {
		t.Fatal(err)
	}
	sp.SignatureMethod = dsig.RSASHA256SignatureMethod
	logoutRequest, err := sp.MakeLogoutRequest(sp.SloURL.String(), "subject-17")
	if err != nil {
		t.Fatal(err)
	}
	logoutRequest.Issuer.Value = "https://id.example.test"
	logoutRequest.Destination = sp.SloURL.String()
	logoutRequest.Signature = nil
	if err := sp.SignLogoutRequest(logoutRequest); err != nil {
		t.Fatal(err)
	}
	logoutRequest.SessionIndex = &saml.SessionIndex{Value: "index-17"}
	logoutRequest.Signature = nil
	if err := sp.SignLogoutRequest(logoutRequest); err != nil {
		t.Fatal(err)
	}
	message, err := logoutRequest.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"RelayState": {"idp-relay"}, "SAMLRequest": {base64.StdEncoding.EncodeToString(message)}}
	request := httptest.NewRequest(http.MethodPost, "https://mail.example.test/server/auth/saml/workforce/slo/callback", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("provider", "workforce")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	server.acceptSAMLSLO(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `action="https://id.example.test/logout"`) || !strings.Contains(response.Body.String(), "SAMLResponse") {
		t.Fatalf("signed IdP SLO request = %d %s", response.Code, response.Body.String())
	}
	var sessions int
	if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM admin_sessions WHERE id='slo-admin'`).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("matching admin SAML sessions remaining = %d, %v", sessions, err)
	}
}
