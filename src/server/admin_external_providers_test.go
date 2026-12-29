package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestExternalProviderAdminAPIProtectsSecretsAndScopesSingleProvider(t *testing.T) {
	s := newRateLimitAdminTestServer(t)
	enabled := config.Boolean(true)
	s.cfg.Server.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "corp", DisplayName: "Corporate", Enabled: &enabled, Issuer: "https://id.example.test", ClientID: "mail", ClientSecret: "must-not-leak"}}
	base := "/api/v1/server/administration/security/auth/oidc/providers"
	for _, path := range []string{base, base + "/corp"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Authorization", "Bearer adm_test-token")
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || strings.Contains(compactJSONBody(response.Body.Bytes()), "must-not-leak") || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"name":"corp"`) {
			t.Fatalf("GET %s = %d %s", path, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
	request := httptest.NewRequest(http.MethodGet, base+"/missing", nil)
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unknown provider GET = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestExternalProviderSummariesCoverFamiliesAndRedactSecrets(t *testing.T) {
	enabled := config.Boolean(true)
	disabled := config.Boolean(false)
	providers := []struct {
		kind     string
		provider any
		secret   string
	}{
		{"oidc", config.OIDCProviderConfig{Name: "corporate", DisplayName: "Corporate", Enabled: &enabled, Issuer: "https://id.example.test", ClientID: "mail", ClientSecret: "oidc-secret", Scopes: []string{"openid", "email"}, AdminGroups: []string{"mail-admins"}}, "oidc-secret"},
		{"ldap", config.LDAPProviderConfig{Name: "directory", DisplayName: "Directory", Enabled: &disabled, Server: "ldaps://ldap.example.test", BindDN: "cn=service", BindPassword: "ldap-secret", BaseDN: "dc=example,dc=test", TLSMode: "ldaps", AdminGroups: []string{"mail-admins"}}, "ldap-secret"},
		{"saml", config.SAMLProviderConfig{Name: "workforce", DisplayName: "Workforce", Enabled: &enabled, IDPMetadataURL: "https://id.example.test/metadata", SPEntityID: "https://mail.example.test/saml", ACSURL: "https://mail.example.test/acs", AdminGroups: []string{"mail-admins"}}, ""},
	}
	for _, test := range providers {
		t.Run(test.kind, func(t *testing.T) {
			fields := providerSummaryFields(test.provider)
			if len(fields) < 4 || providerDisplayName(test.provider) == configuredProviderName(test.provider) {
				t.Fatalf("provider summary is incomplete: %#v", fields)
			}
			if guidance := providerSetupGuidance(test.kind); len(guidance) < 2 {
				t.Fatalf("provider setup guidance is incomplete: %#v", guidance)
			} else if strings.Contains(strings.Join(guidance, " "), "not active until its login") {
				t.Fatalf("provider setup guidance claims sign-in is unavailable: %#v", guidance)
			}
			encoded, err := json.Marshal(safeProviderConfig(test.provider))
			if err != nil {
				t.Fatal(err)
			}
			if test.secret != "" && strings.Contains(string(encoded), test.secret) {
				t.Fatalf("provider response leaked a secret: %s", encoded)
			}
		})
	}
}

func TestExternalProviderAdminPagesRenderListNewAndDetailRoutes(t *testing.T) {
	server := newRateLimitAdminTestServer(t)
	enabled := config.Boolean(true)
	server.cfg.Server.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "corp", DisplayName: "Corporate", Enabled: &enabled, Issuer: "https://id.example.test", ClientID: "mail", ClientSecret: "must-not-leak"}}
	server.cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "workforce", DisplayName: "Workforce", Enabled: &enabled, IDPMetadataURL: "https://id.example.test/metadata"}}
	base := "/server/administration/security/auth/oidc"
	for _, test := range []struct {
		path string
		want string
	}{
		{base, "Add provider"},
		{base + "/new", "Add a named OIDC identity provider."},
		{base + "/corp", "Edit and test Corporate."},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), test.want) || strings.Contains(compactJSONBody(response.Body.Bytes()), "must-not-leak") {
			t.Errorf("GET %s = %d; missing %q or leaked secret: %s", test.path, response.Code, test.want, compactJSONBody(response.Body.Bytes()))
		}
		if test.path == base+"/new" && (!strings.Contains(compactJSONBody(response.Body.Bytes()), `name="provider_field_issuer"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `name="provider_field_client_secret"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Test group mapping")) {
			t.Errorf("OIDC creation page does not expose provider-specific fields: %s", compactJSONBody(response.Body.Bytes()))
		}
	}
	for _, test := range []struct {
		path string
		want []string
	}{
		{base + "/corp", []string{`action="/server/administration/security/auth/oidc/corp/enabled"`, `action="/server/administration/security/auth/oidc/corp/test"`, `action="/server/administration/security/auth/oidc/corp/remove"`}},
		{"/server/administration/security/auth/saml/workforce", []string{`action="/server/administration/security/auth/saml/workforce/certificate"`}},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, request)
		body := compactJSONBody(response.Body.Bytes())
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", test.path, response.Code, body)
		}
		for _, want := range test.want {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s is missing action %s", test.path, want)
			}
		}
	}
	presetRequest := httptest.NewRequest(http.MethodGet, base+"/new?preset=admin", nil)
	presetRequest.Header.Set("X-Test-Identity", "admin")
	presetRequest.Header.Set("Accept", "text/html")
	presetResponse := httptest.NewRecorder()
	server.router.ServeHTTP(presetResponse, presetRequest)
	if presetResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(presetResponse.Body.Bytes()), "server-admins") || !strings.Contains(compactJSONBody(presetResponse.Body.Bytes()), "role_mapping") {
		t.Fatalf("admin mapping preset did not prefill the reviewable form: %d %s", presetResponse.Code, compactJSONBody(presetResponse.Body.Bytes()))
	}
	unknown := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, base+"/missing", nil)
	request.Header.Set("X-Test-Identity", "admin")
	server.router.ServeHTTP(unknown, request)
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown provider page = %d %s", unknown.Code, compactJSONBody(unknown.Body.Bytes()))
	}
}

func TestEvaluateProviderGroupsKeepsAdminAccessSeparateFromRoleMapping(t *testing.T) {
	provider := config.OIDCProviderConfig{
		AdminGroups: []string{"server-admins"},
		RoleMapping: map[string][]string{"user": {"readers"}, "moderator": {"moderators"}, "admin": {"operators"}},
	}
	admin, role := evaluateProviderGroups(provider, []string{"operators", "moderators"})
	if admin || role != "admin" {
		t.Fatalf("role mapping incorrectly granted server-admin access or chose wrong role: admin=%t role=%q", admin, role)
	}
	admin, role = evaluateProviderGroups(provider, []string{"server-admins", "readers"})
	if !admin || role != "user" {
		t.Fatalf("admin group and regular-user role mapping were not evaluated independently: admin=%t role=%q", admin, role)
	}
	for _, invalid := range []string{`{"not":"a list"}`, "null", `[`} {
		if _, err := parseProviderTestGroups(invalid); err == nil {
			t.Errorf("accepted invalid sample group input %q", invalid)
		}
	}
}

func TestExternalProviderPresetsPrefillUnsavedMappings(t *testing.T) {
	for _, kind := range []string{"oidc", "ldap", "saml"} {
		provider := externalProviderPreset(kind, "admin")
		adminGroups := []string(nil)
		var roleMapping map[string][]string
		switch value := provider.(type) {
		case config.OIDCProviderConfig:
			adminGroups, roleMapping = value.AdminGroups, value.RoleMapping
		case config.LDAPProviderConfig:
			adminGroups, roleMapping = value.AdminGroups, value.RoleMapping
		case config.SAMLProviderConfig:
			adminGroups, roleMapping = value.AdminGroups, value.RoleMapping
		}
		if len(adminGroups) == 0 || len(roleMapping) == 0 {
			t.Fatalf("%s admin preset is incomplete: %#v", kind, provider)
		}
		mappedAdmin := false
		for _, group := range roleMapping["admin"] {
			mappedAdmin = mappedAdmin || group == adminGroups[0]
		}
		if !mappedAdmin {
			t.Errorf("%s preset did not keep Server Admin access and regular-user role mappings consistent", kind)
		}
		for _, role := range []string{"moderator", "user"} {
			rolePreset := externalProviderPreset(kind, role)
			var presetAdminGroups []string
			var presetRoleMapping map[string][]string
			switch value := rolePreset.(type) {
			case config.OIDCProviderConfig:
				presetAdminGroups, presetRoleMapping = value.AdminGroups, value.RoleMapping
			case config.LDAPProviderConfig:
				presetAdminGroups, presetRoleMapping = value.AdminGroups, value.RoleMapping
			case config.SAMLProviderConfig:
				presetAdminGroups, presetRoleMapping = value.AdminGroups, value.RoleMapping
			}
			if len(presetRoleMapping[role]) == 0 || len(presetAdminGroups) != 0 {
				t.Errorf("%s %s preset has invalid role or Server Admin mappings: %#v", kind, role, rolePreset)
			}
		}
	}
	if externalProviderPreset("oidc", "unknown") == nil {
		t.Fatal("unknown preset should leave the base provider form available")
	}
}

func TestExternalProviderGroupMappingPreviewDoesNotSaveProvider(t *testing.T) {
	server := newRateLimitAdminTestServer(t)
	provider := emptyExternalProvider("oidc").(config.OIDCProviderConfig)
	provider.Name = "corp"
	provider.DisplayName = "Corporate"
	provider.Issuer = "https://id.example.test"
	provider.ClientID = "mail"
	provider.ClientSecret = "secret"
	provider.AdminGroups = []string{"server-admins"}
	provider.RoleMapping = map[string][]string{"admin": {"operators"}}
	values := url.Values{"csrf_token": {"csrf"}, "operation": {"test_group_mapping"}, "provider_test_groups": {`["operators","server-admins"]`}}
	for _, field := range providerAdminFormFields("oidc", provider, true) {
		if field.Type == "checkbox" {
			values.Set(field.Name, "0")
			if field.Checked {
				values.Add(field.Name, "true")
			}
		} else {
			values.Set(field.Name, field.Value)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/security/auth/oidc/new", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Regular-user role</dt><dd>admin") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Server Admin access</dt><dd>Yes") {
		t.Fatalf("group-mapping preview = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if len(server.cfg.Server.Auth.OIDC.Providers) != 0 {
		t.Fatal("group-mapping preview persisted the unsaved provider")
	}
}

func TestExternalProviderAdminFormFieldsPreserveSecurityDefaultsAndSecrets(t *testing.T) {
	provider := emptyExternalProvider("oidc").(config.OIDCProviderConfig)
	provider.Name = "corp"
	provider.Issuer = "https://id.example.test"
	provider.ClientID = "mail"
	provider.ClientSecret = ""
	fields := providerAdminFormFields("oidc", provider, false)
	values := url.Values{}
	var secretField adminFormField
	var pkceField adminFormField
	for _, field := range fields {
		if strings.HasSuffix(field.Name, "client_secret") {
			secretField = field
		}
		if strings.HasSuffix(field.Name, "pkce") {
			pkceField = field
		}
		switch field.Type {
		case "checkbox":
			values.Set(field.Name, "0")
			if field.Checked {
				values.Add(field.Name, "true")
			}
		default:
			values.Set(field.Name, field.Value)
		}
	}
	if secretField.Type != "password" || secretField.Value != "" || secretField.Required {
		t.Fatalf("saved client secret field is not write-only: %#v", secretField)
	}
	if pkceField.Type != "checkbox" || !pkceField.Checked {
		t.Fatalf("new OIDC provider did not default to PKCE: %#v", pkceField)
	}
	values.Set("provider_field_client_secret", "new-secret")
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	encoded, err := externalProviderFormJSON("oidc", request)
	if err != nil {
		t.Fatal(err)
	}
	var saved config.OIDCProviderConfig
	if err := json.Unmarshal(encoded, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Name != "corp" || saved.ClientSecret != "new-secret" || saved.PKCE == nil || !bool(*saved.PKCE) || saved.UseState == nil || !bool(*saved.UseState) || saved.UseNonce == nil || !bool(*saved.UseNonce) {
		t.Fatalf("provider form values or safe defaults were not preserved: %#v", saved)
	}
}

func TestExternalProviderConfigHelpersUpsertAndRemoveFamilies(t *testing.T) {
	enabled := config.Boolean(true)
	server := &Server{cfg: &config.Config{}}
	server.cfg.Server.Auth = config.AuthConfig{
		OIDC: config.AuthProviderFamily[config.OIDCProviderConfig]{Providers: []config.OIDCProviderConfig{{Name: "corp", ClientSecret: "old-secret"}}},
		LDAP: config.AuthProviderFamily[config.LDAPProviderConfig]{Providers: []config.LDAPProviderConfig{{Name: "directory", BindPassword: "old-password"}}},
		SAML: config.AuthProviderFamily[config.SAMLProviderConfig]{Providers: []config.SAMLProviderConfig{{Name: "workforce", Enabled: &enabled}}},
	}
	if configuredProviderSecret(server.cfg.Server.Auth, "oidc", "corp") != "old-secret" || configuredProviderSecret(server.cfg.Server.Auth, "ldap", "directory") != "old-password" {
		t.Fatal("configured provider secret lookup failed")
	}
	if configuredProviderSecret(server.cfg.Server.Auth, "saml", "workforce") != "" {
		t.Fatal("SAML provider unexpectedly returned a stored secret")
	}
	for _, test := range []struct {
		kind string
		name string
		want bool
	}{
		{"oidc", "corp", true},
		{"ldap", "directory", true},
		{"saml", "workforce", true},
		{"other", "corp", false},
		{"oidc", "new", false},
		{"oidc", "", false},
	} {
		if got := validExternalProviderSource(test.kind, test.name); got != test.want {
			t.Errorf("validExternalProviderSource(%q, %q) = %t, want %t", test.kind, test.name, got, test.want)
		}
	}
	for _, test := range []struct {
		kind string
		name string
		want bool
	}{
		{"oidc", "corp", true}, {"ldap", "directory", true}, {"saml", "workforce", true}, {"oidc", "missing", false}, {"unknown", "corp", false},
	} {
		if got := providerExists(server.cfg.Server.Auth, test.kind, test.name); got != test.want {
			t.Errorf("providerExists(%q, %q) = %t, want %t", test.kind, test.name, got, test.want)
		}
	}
	applyConfiguredProvider(server, "oidc", config.OIDCProviderConfig{Name: "corp", ClientID: "new-client"}, "new-secret")
	applyConfiguredProvider(server, "ldap", config.LDAPProviderConfig{Name: "directory", Server: "ldaps://new.test"}, "new-password")
	applyConfiguredProvider(server, "saml", config.SAMLProviderConfig{Name: "workforce", ACSURL: "https://mail.test/acs"}, "ignored")
	applyConfiguredProvider(server, "oidc", config.OIDCProviderConfig{Name: "new", ClientID: "another-client"}, "another-secret")
	if len(server.cfg.Server.Auth.OIDC.Providers) != 2 || server.cfg.Server.Auth.OIDC.Providers[0].ClientID != "new-client" || server.cfg.Server.Auth.OIDC.Providers[0].ClientSecret != "new-secret" {
		t.Fatalf("OIDC provider upsert failed: %#v", server.cfg.Server.Auth.OIDC.Providers)
	}
	if server.cfg.Server.Auth.LDAP.Providers[0].Server != "ldaps://new.test" || server.cfg.Server.Auth.LDAP.Providers[0].BindPassword != "new-password" {
		t.Fatalf("LDAP provider upsert failed: %#v", server.cfg.Server.Auth.LDAP.Providers)
	}
	if server.cfg.Server.Auth.SAML.Providers[0].ACSURL != "https://mail.test/acs" {
		t.Fatalf("SAML provider upsert failed: %#v", server.cfg.Server.Auth.SAML.Providers)
	}
	removeConfiguredProvider(server, "oidc", "corp")
	removeConfiguredProvider(server, "ldap", "directory")
	removeConfiguredProvider(server, "saml", "workforce")
	if len(server.cfg.Server.Auth.OIDC.Providers) != 1 || len(server.cfg.Server.Auth.LDAP.Providers) != 0 || len(server.cfg.Server.Auth.SAML.Providers) != 0 {
		t.Fatalf("provider removal failed: OIDC=%#v LDAP=%#v SAML=%#v", server.cfg.Server.Auth.OIDC.Providers, server.cfg.Server.Auth.LDAP.Providers, server.cfg.Server.Auth.SAML.Providers)
	}
}
