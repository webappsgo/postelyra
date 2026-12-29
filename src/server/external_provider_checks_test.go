package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestExternalProviderLiveTestsValidateOIDCAndSAMLMetadata(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q}`, server.URL, server.URL+"/authorize", server.URL+"/token", server.URL+"/keys")
			return
		}
		if r.URL.Path == "/metadata" {
			_, _ = w.Write([]byte(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"><md:IDPSSODescriptor/></md:EntityDescriptor>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	s := &Server{cfg: &config.Config{}}
	s.cfg.Server.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "corp", Issuer: server.URL}}
	s.cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "workforce", IDPMetadataURL: server.URL + "/metadata"}}
	request := httptest.NewRequest(http.MethodPost, "/test", nil)
	result, err := s.testExternalProvider(context.Background(), "oidc", "corp", request)
	if err != nil || result.Provider != "corp" || len(result.Endpoints) != 3 {
		t.Fatalf("OIDC test = %#v, %v", result, err)
	}
	result, err = s.testExternalProvider(context.Background(), "saml", "workforce", request)
	if err != nil || result.Metadata != "valid" {
		t.Fatalf("SAML test = %#v, %v", result, err)
	}
}

func TestExternalProviderTestRejectsInvalidSAMLMetadata(t *testing.T) {
	if err := validateSAMLMetadata([]byte(`<EntityDescriptor/>`)); err == nil {
		t.Fatal("accepted metadata without an IdP descriptor")
	}
}
