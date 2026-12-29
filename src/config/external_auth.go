package config

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var authProviderNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// validAuthProviderName reserves the path segment used by provider creation pages.
func validAuthProviderName(name string) bool {
	return name != "new" && authProviderNamePattern.MatchString(name)
}

func normalizeExternalAuth(settings *AuthConfig) error {
	if err := normalizeProviderNames("oidc", len(settings.OIDC.Providers), func(index int) (string, *Boolean) {
		return settings.OIDC.Providers[index].Name, settings.OIDC.Providers[index].Enabled
	}, func(index int, enabled *Boolean) { settings.OIDC.Providers[index].Enabled = enabled }); err != nil {
		return err
	}
	for index := range settings.OIDC.Providers {
		provider := &settings.OIDC.Providers[index]
		if strings.TrimSpace(provider.DisplayName) == "" {
			provider.DisplayName = provider.Name
		}
		if err := validateAuthProviderURL(provider.Issuer, true); err != nil {
			return fmt.Errorf("server.auth.oidc.providers.%s.issuer: %w", provider.Name, err)
		}
		if strings.TrimSpace(provider.ClientID) == "" || strings.TrimSpace(provider.ClientSecret) == "" {
			return fmt.Errorf("server.auth.oidc.providers.%s requires client_id and client_secret", provider.Name)
		}
		if len(provider.Scopes) == 0 {
			provider.Scopes = []string{"openid", "profile", "email", "groups"}
		}
		if !containsString(provider.Scopes, "openid") {
			return fmt.Errorf("server.auth.oidc.providers.%s scopes must include openid", provider.Name)
		}
		if err := requireProviderSecurityFlag(provider.Name, "pkce", &provider.PKCE); err != nil {
			return err
		}
		if err := requireProviderSecurityFlag(provider.Name, "use_state", &provider.UseState); err != nil {
			return err
		}
		if err := requireProviderSecurityFlag(provider.Name, "use_nonce", &provider.UseNonce); err != nil {
			return err
		}
		if provider.ClaimsMapping == nil {
			provider.ClaimsMapping = map[string]string{"username": "preferred_username", "email": "email", "name": "name", "groups": "groups"}
		}
		if err := normalizeUsernameResolution(&provider.UsernameResolution); err != nil {
			return fmt.Errorf("server.auth.oidc.providers.%s: %w", provider.Name, err)
		}
		if provider.DiscoveryCacheTTL == "" {
			provider.DiscoveryCacheTTL = "1h"
		}
		if provider.ClockSkew == "" {
			provider.ClockSkew = "2m"
		}
		if provider.TokenRefreshInterval == "" {
			provider.TokenRefreshInterval = "15m"
		}
		if provider.RPInitiatedLogout == nil {
			enabled := Boolean(true)
			provider.RPInitiatedLogout = &enabled
		}
		if provider.RevokeSessionsOnDelete == nil {
			enabled := Boolean(true)
			provider.RevokeSessionsOnDelete = &enabled
		}
		if err := validateDurationSetting(provider.DiscoveryCacheTTL, time.Second, 24*time.Hour); err != nil {
			return fmt.Errorf("server.auth.oidc.providers.%s.discovery_cache_ttl must be between 1s and 24h", provider.Name)
		}
		if err := validateDurationSetting(provider.ClockSkew, 0, 10*time.Minute); err != nil {
			return fmt.Errorf("server.auth.oidc.providers.%s.clock_skew must be between 0 and 10m", provider.Name)
		}
		if provider.TokenRefreshInterval != "0" {
			if err := validateDurationSetting(provider.TokenRefreshInterval, time.Second, 24*time.Hour); err != nil {
				return fmt.Errorf("server.auth.oidc.providers.%s.token_refresh_interval must be 0 or between 1s and 24h", provider.Name)
			}
		}
	}
	if err := normalizeProviderNames("ldap", len(settings.LDAP.Providers), func(index int) (string, *Boolean) {
		return settings.LDAP.Providers[index].Name, settings.LDAP.Providers[index].Enabled
	}, func(index int, enabled *Boolean) { settings.LDAP.Providers[index].Enabled = enabled }); err != nil {
		return err
	}
	for index := range settings.LDAP.Providers {
		provider := &settings.LDAP.Providers[index]
		if strings.TrimSpace(provider.DisplayName) == "" {
			provider.DisplayName = provider.Name
		}
		if provider.TLSMode == "" {
			provider.TLSMode = "starttls"
		}
		if provider.TLSMode != "ldaps" && provider.TLSMode != "starttls" && provider.TLSMode != "none" {
			return fmt.Errorf("server.auth.ldap.providers.%s.tls_mode must be ldaps, starttls, or none", provider.Name)
		}
		if provider.TLSVerify == nil {
			verified := Boolean(true)
			provider.TLSVerify = &verified
		}
		parsed, err := url.Parse(provider.Server)
		if err != nil || (parsed.Scheme != "ldap" && parsed.Scheme != "ldaps") || parsed.Hostname() == "" {
			return fmt.Errorf("server.auth.ldap.providers.%s.server must be an ldap or ldaps URL", provider.Name)
		}
		if provider.TLSMode == "ldaps" && parsed.Scheme != "ldaps" || provider.TLSMode == "starttls" && parsed.Scheme != "ldap" {
			return fmt.Errorf("server.auth.ldap.providers.%s server scheme does not match tls_mode", provider.Name)
		}
		if provider.TLSMode == "none" && !isLoopbackHost(parsed.Hostname()) {
			return fmt.Errorf("server.auth.ldap.providers.%s plaintext LDAP is allowed only for loopback testing", provider.Name)
		}
		if strings.TrimSpace(provider.BindDN) == "" || strings.TrimSpace(provider.BindPassword) == "" || strings.TrimSpace(provider.BaseDN) == "" || strings.TrimSpace(provider.UserFilter) == "" {
			return fmt.Errorf("server.auth.ldap.providers.%s requires bind_dn, bind_password, base_dn, and user_filter", provider.Name)
		}
		if provider.Attributes == nil {
			provider.Attributes = map[string]string{"username": "uid", "email": "mail", "name": "cn", "groups": "memberOf"}
		}
		if err := normalizeUsernameResolution(&provider.UsernameResolution); err != nil {
			return fmt.Errorf("server.auth.ldap.providers.%s: %w", provider.Name, err)
		}
		for name, value := range map[string]*string{"connect_timeout": &provider.ConnectTimeout, "request_timeout": &provider.RequestTimeout, "bind_failure_backoff": &provider.BindFailureBackoff} {
			if *value == "" {
				switch name {
				case "connect_timeout":
					*value = "5s"
				case "request_timeout":
					*value = "10s"
				default:
					*value = "30s"
				}
			}
			if duration, err := time.ParseDuration(*value); err != nil || duration <= 0 || duration > time.Minute {
				return fmt.Errorf("server.auth.ldap.providers.%s.%s must be between 1ns and 1m", provider.Name, name)
			}
		}
		if provider.PageSize == 0 {
			provider.PageSize = 500
		}
		if provider.Pool.MaxConns == 0 {
			provider.Pool.MaxConns = 10
		}
		if provider.Pool.MaxIdle == 0 {
			provider.Pool.MaxIdle = 5
		}
		if provider.Pool.Reconnect == nil {
			enabled := Boolean(true)
			provider.Pool.Reconnect = &enabled
		}
		if provider.PageSize < 1 || provider.PageSize > 10000 || provider.Pool.MaxConns < 0 || provider.Pool.MaxConns > 1000 || provider.Pool.MaxIdle < 0 || provider.Pool.MaxIdle > provider.Pool.MaxConns {
			return fmt.Errorf("server.auth.ldap.providers.%s has invalid pool or page limits", provider.Name)
		}
	}
	if err := normalizeProviderNames("saml", len(settings.SAML.Providers), func(index int) (string, *Boolean) {
		return settings.SAML.Providers[index].Name, settings.SAML.Providers[index].Enabled
	}, func(index int, enabled *Boolean) { settings.SAML.Providers[index].Enabled = enabled }); err != nil {
		return err
	}
	for index := range settings.SAML.Providers {
		provider := &settings.SAML.Providers[index]
		if strings.TrimSpace(provider.DisplayName) == "" {
			provider.DisplayName = provider.Name
		}
		if provider.IDPMetadataURL == "" && strings.TrimSpace(provider.IDPMetadataXML) == "" {
			return fmt.Errorf("server.auth.saml.providers.%s requires idp_metadata_url or idp_metadata_xml", provider.Name)
		}
		if provider.IDPMetadataURL != "" {
			if err := validateAuthProviderURL(provider.IDPMetadataURL, true); err != nil {
				return fmt.Errorf("server.auth.saml.providers.%s.idp_metadata_url: %w", provider.Name, err)
			}
		}
		if provider.IDPSLOURL != "" {
			if err := validateAuthProviderURL(provider.IDPSLOURL, true); err != nil {
				return fmt.Errorf("server.auth.saml.providers.%s.idp_slo_url: %w", provider.Name, err)
			}
		}
		if err := normalizeUsernameResolution(&provider.UsernameResolution); err != nil {
			return fmt.Errorf("server.auth.saml.providers.%s: %w", provider.Name, err)
		}
		if provider.ClockSkew == "" {
			provider.ClockSkew = "2m"
		}
		if provider.NameIDFormat == "" {
			provider.NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
		}
		if provider.AutoGenerateCert == nil {
			enabled := Boolean(true)
			provider.AutoGenerateCert = &enabled
		}
		if provider.CertExpiryDays == 0 {
			provider.CertExpiryDays = 3650
		}
		if provider.CertExpiryDays < 30 || provider.CertExpiryDays > 3650 {
			return fmt.Errorf("server.auth.saml.providers.%s.cert_expiry_days must be between 30 and 3650", provider.Name)
		}
		if !bool(*provider.AutoGenerateCert) && (provider.SPCertPath == "" || provider.SPKeyPath == "") {
			return fmt.Errorf("server.auth.saml.providers.%s requires sp_cert_path and sp_key_path when auto_generate_cert is disabled", provider.Name)
		}
		if provider.SLOEnabled == nil {
			enabled := Boolean(true)
			provider.SLOEnabled = &enabled
		}
		if provider.SPEntityID != "" {
			if err := validateAuthProviderURL(provider.SPEntityID, true); err != nil {
				return fmt.Errorf("server.auth.saml.providers.%s.sp_entity_id: %w", provider.Name, err)
			}
		}
		if provider.ACSURL != "" {
			if err := validateAuthProviderURL(provider.ACSURL, true); err != nil {
				return fmt.Errorf("server.auth.saml.providers.%s.acs_url: %w", provider.Name, err)
			}
		}
		if provider.AttributeMapping == nil {
			provider.AttributeMapping = map[string]string{"username": "urn:oid:0.9.2342.19200300.100.1.1", "email": "urn:oid:0.9.2342.19200300.100.1.3", "name": "urn:oid:2.16.840.1.113730.3.1.241", "groups": "groups"}
		}
	}
	return nil
}

func NormalizeAuthProvider(kind string, provider any, secret string) (any, error) {
	if !validAuthProviderKind(kind) {
		return nil, fmt.Errorf("invalid auth provider kind")
	}
	settings := AuthConfig{}
	switch value := provider.(type) {
	case OIDCProviderConfig:
		if kind != "oidc" {
			return nil, fmt.Errorf("auth provider has the wrong type")
		}
		if secret != "" {
			value.ClientSecret = secret
		}
		if value.ClientSecret == "" {
			value.ClientSecret = "configured-secret"
		}
		settings.OIDC.Providers = []OIDCProviderConfig{value}
	case LDAPProviderConfig:
		if kind != "ldap" {
			return nil, fmt.Errorf("auth provider has the wrong type")
		}
		if secret != "" {
			value.BindPassword = secret
		}
		if value.BindPassword == "" {
			value.BindPassword = "configured-secret"
		}
		settings.LDAP.Providers = []LDAPProviderConfig{value}
	case SAMLProviderConfig:
		if kind != "saml" {
			return nil, fmt.Errorf("auth provider has the wrong type")
		}
		settings.SAML.Providers = []SAMLProviderConfig{value}
	default:
		return nil, fmt.Errorf("auth provider has the wrong type")
	}
	if err := normalizeExternalAuth(&settings); err != nil {
		return nil, err
	}
	switch kind {
	case "oidc":
		value := settings.OIDC.Providers[0]
		value.ClientSecret = ""
		return value, nil
	case "ldap":
		value := settings.LDAP.Providers[0]
		value.BindPassword = ""
		return value, nil
	default:
		return settings.SAML.Providers[0], nil
	}
}

func validateDurationSetting(value string, minimum, maximum time.Duration) error {
	duration, err := time.ParseDuration(value)
	if err != nil || duration < minimum || duration > maximum {
		return fmt.Errorf("duration is outside the allowed range")
	}
	return nil
}

func normalizeProviderNames(kind string, length int, provider func(int) (string, *Boolean), setEnabled func(int, *Boolean)) error {
	seen := make(map[string]struct{}, length)
	for index := 0; index < length; index++ {
		name, enabled := provider(index)
		if !validAuthProviderName(name) {
			return fmt.Errorf("server.auth.%s.providers contains an invalid provider name", kind)
		}
		if _, exists := seen[name]; exists {
			return fmt.Errorf("server.auth.%s.providers contains duplicate provider %q", kind, name)
		}
		seen[name] = struct{}{}
		if enabled == nil {
			value := Boolean(true)
			setEnabled(index, &value)
		}
	}
	return nil
}

func normalizeUsernameResolution(settings *UsernameResolutionConfig) error {
	if settings.Mode == "" {
		settings.Mode = "prompt_on_first_login"
	}
	if settings.Mode != "prompt_on_first_login" && settings.Mode != "reject_if_conflict" {
		return fmt.Errorf("username_resolution.mode must be prompt_on_first_login or reject_if_conflict")
	}
	if settings.AllowCustomOnFirstLogin == nil {
		allowed := Boolean(true)
		settings.AllowCustomOnFirstLogin = &allowed
	}
	return nil
}

func requireProviderSecurityFlag(name, setting string, value **Boolean) error {
	if *value == nil {
		enabled := Boolean(true)
		*value = &enabled
		return nil
	}
	if !bool(**value) {
		return fmt.Errorf("server.auth.oidc.providers.%s.%s must be enabled", name, setting)
	}
	return nil
}

func validateAuthProviderURL(raw string, requireHTTPS bool) error {
	parsed, err := url.ParseRequestURI(raw)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return fmt.Errorf("must be an absolute HTTP(S) URL without credentials or a fragment")
	}
	if parsed.Scheme != "https" && (parsed.Scheme != "http" || !isLoopbackHost(parsed.Hostname())) {
		return fmt.Errorf("must use HTTPS (HTTP is allowed only for loopback testing)")
	}
	if requireHTTPS && parsed.Scheme != "https" && !isLoopbackHost(parsed.Hostname()) {
		return fmt.Errorf("must use HTTPS")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if address := net.ParseIP(host); address != nil {
		return address.IsLoopback()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		if !address.IP.IsLoopback() {
			return false
		}
	}
	return true
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
