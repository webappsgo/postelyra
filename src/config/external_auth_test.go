package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadNormalizesExternalIdentityProviderSecurityDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := `db:
  driver: sqlite
  name: ':memory:'
server:
  auth:
    oidc:
      enabled: true
      providers:
        - name: corporate
          issuer: https://identity.example.test
          client_id: postelyra
          client_secret: secret
    ldap:
      enabled: true
      providers:
        - name: directory
          server: ldap://localhost:389
          bind_dn: cn=readonly,dc=example,dc=test
          bind_password: secret
          base_dn: dc=example,dc=test
          user_filter: (uid={username})
          tls_mode: none
    saml:
      enabled: true
      providers:
        - name: identity
          idp_metadata_url: https://identity.example.test/metadata
`
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFiles(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	oidc := cfg.Server.Auth.OIDC.Providers[0]
	if oidc.Enabled == nil || !bool(*oidc.Enabled) || oidc.PKCE == nil || !bool(*oidc.PKCE) || oidc.UseState == nil || !bool(*oidc.UseState) || oidc.UseNonce == nil || !bool(*oidc.UseNonce) {
		t.Fatalf("OIDC security defaults = %#v", oidc)
	}
	if oidc.UsernameResolution.Mode != "prompt_on_first_login" || oidc.ClaimsMapping["groups"] != "groups" {
		t.Fatalf("OIDC mapping defaults = %#v", oidc)
	}
	ldap := cfg.Server.Auth.LDAP.Providers[0]
	if ldap.TLSVerify == nil || !bool(*ldap.TLSVerify) || ldap.ConnectTimeout != "5s" || ldap.PageSize != 500 {
		t.Fatalf("LDAP security defaults = %#v", ldap)
	}
	saml := cfg.Server.Auth.SAML.Providers[0]
	if saml.Enabled == nil || !bool(*saml.Enabled) || saml.AutoGenerateCert == nil || !bool(*saml.AutoGenerateCert) || saml.NameIDFormat != "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" {
		t.Fatalf("SAML security defaults = %#v", saml)
	}
}

func TestLoadRejectsUnsafeOrDuplicateExternalIdentityProviders(t *testing.T) {
	for name, providers := range map[string]string{
		"duplicate": `oidc:
      enabled: true
      providers:
        - name: corporate
          issuer: https://id.example.test
          client_id: one
          client_secret: secret
        - name: corporate
          issuer: https://id.example.test
          client_id: two
          client_secret: secret`,
		"remote_plaintext_ldap": `ldap:
      enabled: true
      providers:
        - name: directory
          server: ldap://directory.example.test:389
          tls_mode: none
          bind_dn: cn=reader
          bind_password: secret
          base_dn: dc=example,test
          user_filter: (uid={username})`,
		"reserved_provider_name": `oidc:
      enabled: true
      providers:
        - name: new
          issuer: https://id.example.test
          client_id: mail
          client_secret: secret`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.yml")
			contents := "db:\n  driver: sqlite\n  name: ':memory:'\nserver:\n  auth:\n    " + providers + "\n"
			if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFiles(path)
			if err != nil {
				t.Fatalf("Load invalid external provider configuration: %v", err)
			}
			if len(cfg.Server.Auth.OIDC.Providers) != 0 || len(cfg.Server.Auth.LDAP.Providers) != 0 || len(cfg.Server.Auth.SAML.Providers) != 0 {
				t.Fatalf("invalid external providers were not disabled: %#v", cfg.Server.Auth)
			}
		})
	}
}

func TestSAMLLogoutEndpointRequiresSafeHTTPSURL(t *testing.T) {
	for _, test := range []struct {
		name    string
		url     string
		wantErr bool
	}{
		{name: "https endpoint", url: "https://identity.example.test/slo"},
		{name: "loopback test endpoint", url: "http://127.0.0.1:8443/slo"},
		{name: "remote plaintext endpoint", url: "http://identity.example.test/slo", wantErr: true},
		{name: "credential-bearing endpoint", url: "https://user:password@identity.example.test/slo", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			settings := AuthConfig{}
			settings.SAML.Providers = []SAMLProviderConfig{{Name: "identity", IDPMetadataXML: `<EntityDescriptor/>`, IDPSLOURL: test.url}}
			err := normalizeExternalAuth(&settings)
			if (err != nil) != test.wantErr {
				t.Fatalf("normalizeExternalAuth error = %v, wantErr %t", err, test.wantErr)
			}
		})
	}
}
