package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/webappsgo/postelyra/src/config"
)

type externalProviderTestResult struct {
	Kind       string   `json:"kind"`
	Provider   string   `json:"provider"`
	TLSMode    string   `json:"tls_mode,omitempty"`
	BindResult *bool    `json:"bind_result,omitempty"`
	Username   string   `json:"sample_username,omitempty"`
	Groups     []string `json:"sample_groups,omitempty"`
	Endpoints  []string `json:"discovered_endpoints,omitempty"`
	Metadata   string   `json:"metadata_status,omitempty"`
}

func (s *Server) testExternalProvider(ctx context.Context, kind, name string, r *http.Request) (externalProviderTestResult, error) {
	result := externalProviderTestResult{Kind: kind, Provider: name}
	switch kind {
	case "oidc":
		var provider *config.OIDCProviderConfig
		for index := range s.cfg.Server.Auth.OIDC.Providers {
			if s.cfg.Server.Auth.OIDC.Providers[index].Name == name {
				provider = &s.cfg.Server.Auth.OIDC.Providers[index]
				break
			}
		}
		if provider == nil {
			return result, errors.New("unknown provider")
		}
		var discovery struct {
			Issuer                string `json:"issuer"`
			AuthorizationEndpoint string `json:"authorization_endpoint"`
			TokenEndpoint         string `json:"token_endpoint"`
			JWKSURI               string `json:"jwks_uri"`
		}
		address := strings.TrimRight(provider.Issuer, "/") + "/.well-known/openid-configuration"
		if err := fetchProviderJSON(ctx, address, &discovery); err != nil {
			return result, err
		}
		if discovery.Issuer != provider.Issuer || discovery.AuthorizationEndpoint == "" || discovery.TokenEndpoint == "" || discovery.JWKSURI == "" {
			return result, errors.New("OIDC discovery document is incomplete or has a mismatched issuer")
		}
		result.Endpoints = []string{discovery.AuthorizationEndpoint, discovery.TokenEndpoint, discovery.JWKSURI}
	case "ldap":
		var provider *config.LDAPProviderConfig
		for index := range s.cfg.Server.Auth.LDAP.Providers {
			if s.cfg.Server.Auth.LDAP.Providers[index].Name == name {
				provider = &s.cfg.Server.Auth.LDAP.Providers[index]
				break
			}
		}
		if provider == nil {
			return result, errors.New("unknown provider")
		}
		username, err := externalProviderTestUsername(r)
		if err != nil {
			return result, err
		}
		if username == "" || !strings.Contains(provider.UserFilter, "{username}") {
			return result, errors.New("sample username and a username filter placeholder are required")
		}
		connectTimeout, err := time.ParseDuration(provider.ConnectTimeout)
		if err != nil {
			return result, err
		}
		requestTimeout, err := time.ParseDuration(provider.RequestTimeout)
		if err != nil {
			return result, err
		}
		verifyTLS := provider.TLSVerify == nil || bool(*provider.TLSVerify)
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: ldapServerName(provider.Server), InsecureSkipVerify: !verifyTLS}
		conn, err := ldap.DialURL(provider.Server, ldap.DialWithTLSConfig(tlsConfig), ldap.DialWithDialer(&net.Dialer{Timeout: connectTimeout}))
		if err != nil {
			result.TLSMode = provider.TLSMode
			return result, err
		}
		defer func() { _ = conn.Close() }()
		conn.SetTimeout(requestTimeout)
		if provider.TLSMode == "starttls" {
			if err := conn.StartTLS(tlsConfig); err != nil {
				result.TLSMode = provider.TLSMode
				return result, err
			}
		}
		if err := conn.Bind(provider.BindDN, provider.BindPassword); err != nil {
			result.TLSMode = provider.TLSMode
			return result, err
		}
		bindResult := true
		result.BindResult, result.TLSMode = &bindResult, provider.TLSMode
		filter := strings.ReplaceAll(provider.UserFilter, "{username}", ldap.EscapeFilter(username))
		search := ldap.NewSearchRequest(provider.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 3, int(requestTimeout.Seconds()), false, filter, []string{provider.Attributes["username"], provider.Attributes["groups"]}, nil)
		entries, err := conn.Search(search)
		if err != nil {
			return result, err
		}
		result.Username = username
		if len(entries.Entries) > 0 && provider.Attributes["groups"] != "" {
			result.Groups = entries.Entries[0].GetAttributeValues(provider.Attributes["groups"])
		}
	case "saml":
		var provider *config.SAMLProviderConfig
		for index := range s.cfg.Server.Auth.SAML.Providers {
			if s.cfg.Server.Auth.SAML.Providers[index].Name == name {
				provider = &s.cfg.Server.Auth.SAML.Providers[index]
				break
			}
		}
		if provider == nil {
			return result, errors.New("unknown provider")
		}
		metadata := []byte(provider.IDPMetadataXML)
		if provider.IDPMetadataURL != "" {
			var err error
			metadata, err = fetchProviderDocument(ctx, provider.IDPMetadataURL)
			if err != nil {
				return result, err
			}
		}
		if err := validateSAMLMetadata(metadata); err != nil {
			return result, err
		}
		result.Metadata = "valid"
	default:
		return result, errors.New("unknown provider family")
	}
	return result, nil
}

func externalProviderTestUsername(r *http.Request) (string, error) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var input struct {
			Username string `json:"username"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4097)).Decode(&input); err != nil {
			return "", err
		}
		return strings.TrimSpace(input.Username), nil
	}
	if err := r.ParseForm(); err != nil {
		return "", err
	}
	return strings.TrimSpace(r.FormValue("username")), nil
}

func fetchProviderJSON(ctx context.Context, address string, output any) error {
	data, err := fetchProviderDocument(ctx, address)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, output); err != nil {
		return fmt.Errorf("invalid provider JSON response: %w", err)
	}
	return nil
}

func fetchProviderDocument(ctx context.Context, address string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("provider returned HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 1<<20 {
		return nil, errors.New("provider response exceeds 1 MiB")
	}
	return data, nil
}

func validateSAMLMetadata(data []byte) error {
	decoder := xml.NewDecoder(strings.NewReader(string(data)))
	foundEntity, foundIDP := false, false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("invalid SAML metadata XML: %w", err)
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local == "EntityDescriptor" || start.Name.Local == "EntitiesDescriptor" {
			foundEntity = true
		}
		if start.Name.Local == "IDPSSODescriptor" {
			foundIDP = true
		}
	}
	if !foundEntity || !foundIDP {
		return errors.New("SAML metadata does not contain an identity provider descriptor")
	}
	return nil
}

func ldapServerName(address string) string {
	parsed, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}
