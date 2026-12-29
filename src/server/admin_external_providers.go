package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/config"
)

func registerExternalProviderAdminRoutes(registry *api.Registry, s *Server) {
	for _, kind := range []string{"oidc", "ldap", "saml"} {
		root := "/api/{api_version}/server/{admin_path}/security/auth/" + kind + "/providers"
		for _, item := range []struct{ method, suffix, operation string }{
			{http.MethodGet, "", "list" + kind + "Providers"},
			{http.MethodPost, "", "create" + kind + "Provider"},
			{http.MethodGet, "/{provider}", "get" + kind + "Provider"},
			{http.MethodPatch, "/{provider}", "update" + kind + "Provider"},
			{http.MethodDelete, "/{provider}", "delete" + kind + "Provider"},
			{http.MethodPost, "/{provider}/test", "test" + kind + "Provider"},
		} {
			status := http.StatusOK
			if item.method == http.MethodPost && item.suffix == "" {
				status = http.StatusCreated
			}
			request := map[string]any{}
			response := map[string]any{"ok": true, "data": map[string]any{}}
			switch {
			case item.method == http.MethodPost && strings.HasSuffix(item.suffix, "/test"):
				request = map[string]any{"username": "sample directory username (LDAP only)"}
				response = map[string]any{"ok": true, "data": map[string]any{"kind": kind, "provider": "provider name", "metadata_status": "valid (SAML)", "discovered_endpoints": []string{}}}
			case item.method == http.MethodDelete:
				response = map[string]any{"ok": true, "data": map[string]any{"deleted": true}}
			case item.method == http.MethodGet && item.suffix == "":
				response = map[string]any{"ok": true, "data": map[string]any{"providers": []map[string]any{{"name": "stable provider ID", "display_name": "human-readable provider name"}}}}
			case item.method == http.MethodGet:
				response = map[string]any{"ok": true, "data": map[string]any{"provider": map[string]any{"name": "stable provider ID", "display_name": "human-readable provider name"}}}
			default:
				request = map[string]any{"provider": kind + " provider configuration; secrets are write-only"}
				response = map[string]any{"ok": true, "data": map[string]any{"provider": map[string]any{"name": "stable provider ID", "display_name": "human-readable provider name"}}}
			}
			addAPIRoute(registry, api.Route{Method: item.method, Path: root + item.suffix, OperationID: item.operation, Summary: "Manage " + kind + " authentication providers", Auth: "operator", Listed: false, Request: request, Response: response, SuccessStatus: status, Handler: guardedAPIHandler(s.requireAdminAPI, s.externalProviderAdminAPI(kind))})
		}
		if kind == "saml" {
			addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: root + "/{provider}/certificate", OperationID: "updateSAMLProviderCertificate", Summary: "Generate or upload a SAML service-provider certificate", Auth: "operator", Listed: false, Request: map[string]any{"mode": "generate or upload", "certificate": "PEM file for upload", "private_key": "matching PEM file for upload"}, Response: map[string]any{"fingerprint_sha256": "hex", "expires_at": "RFC3339"}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleSAMLProviderCertificateAPI), CookieWrite: true})
		}
	}
}

func (s *Server) handleSAMLProviderCertificateAPI(w http.ResponseWriter, r *http.Request) {
	providerName := chi.URLParam(r, "provider")
	provider, ok := configuredSAMLProvider(s.cfg.Server.Auth.SAML.Providers, providerName)
	if !ok {
		writeProfileAPIError(w, http.StatusNotFound, "The SAML provider was not found.")
		return
	}
	if !blocklistAPICSRFAllowed(s, r) {
		writeProfileAPIError(w, http.StatusForbidden, "A valid CSRF token is required for cookie-authenticated requests.")
		return
	}
	var pair []byte
	var mode string
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		if err := r.ParseMultipartForm(2 << 20); err != nil {
			writeProfileAPIError(w, http.StatusBadRequest, "The certificate upload is invalid or too large.")
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		mode = r.FormValue("mode")
		if mode != "upload" {
			writeProfileAPIError(w, http.StatusUnprocessableEntity, "Set mode to upload when sending certificate files.")
			return
		}
		certificate, certErr := readSAMLUpload(r, "certificate")
		privateKey, keyErr := readSAMLUpload(r, "private_key")
		if certErr != nil || keyErr != nil {
			writeProfileAPIError(w, http.StatusUnprocessableEntity, "Upload a PEM certificate and its matching PEM private key.")
			return
		}
		pair = append(certificate, privateKey...)
	} else {
		var input struct {
			Mode string `json:"mode"`
		}
		if !decodeProfileJSON(w, r, &input) {
			writeProfileAPIError(w, http.StatusBadRequest, "Provide a JSON object with mode set to generate.")
			return
		}
		mode = input.Mode
	}
	if mode == "generate" {
		var err error
		pair, err = generateSAMLSigningPEM(provider)
		if err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "A new SAML certificate could not be generated.")
			return
		}
	} else if mode != "upload" {
		writeProfileAPIError(w, http.StatusUnprocessableEntity, "Mode must be generate or upload.")
		return
	}
	_, certificate, err := parseSAMLPrivateKey(pair)
	if err != nil {
		writeProfileAPIError(w, http.StatusUnprocessableEntity, "The SAML certificate and private key are invalid or do not match.")
		return
	}
	if s.db == nil || !s.db.HasServerStore() || s.cfg.Server.Security.EncryptionKey == "" {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "SAML certificate storage is unavailable.")
		return
	}
	if err := s.storeSAMLSigningPEM(r.Context(), provider.Name, pair); err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The SAML certificate could not be stored.")
		return
	}
	provider.SPCertPath = ""
	provider.SPKeyPath = ""
	autoGenerate := config.Boolean(true)
	provider.AutoGenerateCert = &autoGenerate
	if err := config.UpdateAuthProvider("saml", provider, ""); err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The SAML provider configuration could not be saved.")
		return
	}
	applyConfiguredProvider(s, "saml", provider, "")
	fingerprint := sha256.Sum256(certificate.Raw)
	s.auditRequest(r, "server.saml_certificate_updated", securitySettingsActor(s, r), map[string]any{"provider": provider.Name, "mode": mode, "fingerprint_sha256": hex.EncodeToString(fingerprint[:])})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"fingerprint_sha256": hex.EncodeToString(fingerprint[:]), "expires_at": certificate.NotAfter.UTC().Format(time.RFC3339)}})
}

func (s *Server) handleSAMLProviderCertificatePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		if err := r.ParseMultipartForm(2 << 20); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "The certificate upload is invalid or too large.")
			return
		}
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}
	} else if err := r.ParseForm(); err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "The certificate form is invalid.")
		return
	}
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	r.Header.Set("X-CSRF-Token", r.FormValue("csrf_token"))
	response := httptest.NewRecorder()
	s.handleSAMLProviderCertificateAPI(response, r)
	if response.Code < http.StatusOK || response.Code >= http.StatusMultipleChoices {
		s.writeFailure(w, r, response.Code, "The SAML certificate could not be updated.")
		return
	}
	base := "/server/" + s.cfg.Server.AdminPath + "/security/auth/saml/" + url.PathEscape(chi.URLParam(r, "provider"))
	http.Redirect(w, r, base+"?saved=1", http.StatusSeeOther)
}

func configuredSAMLProvider(providers []config.SAMLProviderConfig, name string) (config.SAMLProviderConfig, bool) {
	for _, provider := range providers {
		if provider.Name == name {
			return provider, true
		}
	}
	return config.SAMLProviderConfig{}, false
}

func readSAMLUpload(r *http.Request, field string) ([]byte, error) {
	file, _, err := r.FormFile(field)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil || len(data) > 1<<20 {
		return nil, errors.New("SAML certificate file exceeds the size limit")
	}
	return data, nil
}

func (s *Server) externalProviderAdminAPI(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "provider")
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/test") {
			result, err := s.testExternalProvider(r.Context(), kind, name, r)
			if err != nil {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, "The provider test failed.")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
			return
		}
		if r.Method == http.MethodDelete {
			if name == "" || !providerExists(s.cfg.Server.Auth, kind, name) {
				writeProfileAPIError(w, http.StatusNotFound, "The authentication provider could not be removed.")
				return
			}
			revoked, err := s.deleteExternalProvider(kind, name)
			if err != nil {
				writeProfileAPIError(w, http.StatusServiceUnavailable, "The authentication provider could not be safely removed.")
				return
			}
			s.auditRequest(r, "server.auth_provider_deleted", securitySettingsActor(s, r), map[string]any{"kind": kind, "provider": name, "sessions_revoked": revoked.Sessions, "tokens_revoked": revoked.Tokens})
			if revoked.Sessions+revoked.Tokens > 0 {
				s.auditRequest(r, kind+".session_revoked", securitySettingsActor(s, r), map[string]any{"provider": name, "session_count": revoked.Sessions, "token_count": revoked.Tokens, "changed_by": securitySettingsActor(s, r)})
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"deleted": true}})
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			providers := safeProviderConfigs(s.cfg.Server.Auth, kind)
			if name != "" {
				filtered := providers[:0]
				for _, provider := range providers {
					if configuredProviderName(provider) == name {
						filtered = append(filtered, provider)
					}
				}
				providers = filtered
				if len(providers) == 0 {
					writeProfileAPIError(w, http.StatusNotFound, "The authentication provider was not found.")
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"provider": providers[0]}})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"providers": providers}})
			return
		}
		secret := ""
		var provider any
		switch kind {
		case "oidc":
			var value config.OIDCProviderConfig
			if !decodeProfileJSON(w, r, &value) {
				writeProfileAPIError(w, http.StatusBadRequest, "Invalid OIDC provider configuration.")
				return
			}
			secret, value.ClientSecret = value.ClientSecret, ""
			provider = value
		case "ldap":
			var value config.LDAPProviderConfig
			if !decodeProfileJSON(w, r, &value) {
				writeProfileAPIError(w, http.StatusBadRequest, "Invalid LDAP provider configuration.")
				return
			}
			secret, value.BindPassword = value.BindPassword, ""
			provider = value
		case "saml":
			var value config.SAMLProviderConfig
			if !decodeProfileJSON(w, r, &value) {
				writeProfileAPIError(w, http.StatusBadRequest, "Invalid SAML provider configuration.")
				return
			}
			provider = value
		}
		if name != "" && configuredProviderName(provider) != name {
			writeProfileAPIError(w, http.StatusBadRequest, "Provider name cannot be changed.")
			return
		}
		if secret == "" {
			secret = configuredProviderSecret(s.cfg.Server.Auth, kind, configuredProviderName(provider))
		}
		if err := config.UpdateAuthProvider(kind, provider, secret); err != nil {
			writeProfileAPIError(w, http.StatusUnprocessableEntity, "Provider configuration is invalid or could not be saved.")
			return
		}
		applyConfiguredProvider(s, kind, provider, secret)
		s.auditRequest(r, "server.auth_provider_saved", securitySettingsActor(s, r), map[string]any{"kind": kind, "provider": configuredProviderName(provider)})
		status := http.StatusOK
		if r.Method == http.MethodPost {
			status = http.StatusCreated
		}
		writeJSON(w, status, map[string]any{"ok": true, "data": map[string]any{"provider": safeProviderConfig(provider)}})
	}
}

func configuredProviderSecret(auth config.AuthConfig, kind, name string) string {
	switch kind {
	case "oidc":
		for _, value := range auth.OIDC.Providers {
			if value.Name == name {
				return value.ClientSecret
			}
		}
	case "ldap":
		for _, value := range auth.LDAP.Providers {
			if value.Name == name {
				return value.BindPassword
			}
		}
	}
	return ""
}

func (s *Server) setExternalProviderEnabled(kind, name, raw string) error {
	var enabled config.Boolean
	switch raw {
	case "0":
		enabled = false
	case "1":
		enabled = true
	default:
		return errors.New("provider enabled must be 0 or 1")
	}
	var provider any
	switch kind {
	case "oidc":
		for _, value := range s.cfg.Server.Auth.OIDC.Providers {
			if value.Name == name {
				value.Enabled = &enabled
				provider = value
				break
			}
		}
	case "ldap":
		for _, value := range s.cfg.Server.Auth.LDAP.Providers {
			if value.Name == name {
				value.Enabled = &enabled
				provider = value
				break
			}
		}
	case "saml":
		for _, value := range s.cfg.Server.Auth.SAML.Providers {
			if value.Name == name {
				value.Enabled = &enabled
				provider = value
				break
			}
		}
	default:
		return errors.New("unknown provider family")
	}
	if provider == nil {
		return errors.New("provider not found")
	}
	secret := configuredProviderSecret(s.cfg.Server.Auth, kind, name)
	if err := config.UpdateAuthProvider(kind, provider, secret); err != nil {
		return err
	}
	applyConfiguredProvider(s, kind, provider, secret)
	return nil
}

func (s *Server) externalProviderAdminPage(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		providerName := chi.URLParam(r, "provider")
		isNewProvider := strings.HasSuffix(r.URL.Path, "/new")
		basePath := r.URL.Path
		for _, action := range []string{"enabled", "test", "remove"} {
			if strings.HasSuffix(basePath, "/"+providerName+"/"+action) {
				basePath = strings.TrimSuffix(basePath, "/"+providerName+"/"+action)
			}
		}
		if providerName != "" {
			basePath = strings.TrimSuffix(basePath, "/"+providerName)
		}
		basePath = strings.TrimSuffix(basePath, "/new")
		message := "Changes apply to new authentication attempts after they are saved. Provider secrets are write-only and are never shown in this page."
		if r.Method == http.MethodPost {
			if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
				s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
				return
			}
			switch {
			case strings.HasSuffix(r.URL.Path, "/enabled"):
				if err := s.setExternalProviderEnabled(kind, providerName, r.FormValue("enabled")); err != nil {
					s.writeFailure(w, r, http.StatusBadRequest, "The provider enabled state could not be saved.")
					return
				}
				s.auditRequest(r, "server.auth_provider_updated", securitySettingsActor(s, r), map[string]any{"kind": kind, "provider": providerName, "field": "enabled"})
				http.Redirect(w, r, basePath+"?saved=1", http.StatusSeeOther)
				return
			case strings.HasSuffix(r.URL.Path, "/test"):
				r.Form.Set("operation", "test_provider")
				r.Form.Set("provider_name", providerName)
			case strings.HasSuffix(r.URL.Path, "/remove"):
				if r.FormValue("confirm") != providerName {
					s.writeFailure(w, r, http.StatusBadRequest, "Type the provider name to confirm removal.")
					return
				}
				r.Form.Set("operation", "delete_provider")
				r.Form.Set("invite_id", providerName)
			}
			if r.FormValue("operation") == "delete_provider" {
				name := r.FormValue("invite_id")
				if !providerExists(s.cfg.Server.Auth, kind, name) {
					s.writeFailure(w, r, http.StatusNotFound, "The provider could not be removed.")
					return
				}
				revoked, err := s.deleteExternalProvider(kind, name)
				if err != nil {
					s.writeFailure(w, r, http.StatusServiceUnavailable, "The provider could not be safely removed. Try again after checking database health.")
					return
				}
				s.auditRequest(r, "server.auth_provider_deleted", securitySettingsActor(s, r), map[string]any{"kind": kind, "provider": name, "sessions_revoked": revoked.Sessions, "tokens_revoked": revoked.Tokens, "source": "admin_page"})
				if revoked.Sessions+revoked.Tokens > 0 {
					s.auditRequest(r, kind+".session_revoked", securitySettingsActor(s, r), map[string]any{"provider": name, "session_count": revoked.Sessions, "token_count": revoked.Tokens, "changed_by": securitySettingsActor(s, r)})
				}
				http.Redirect(w, r, basePath+"?saved=1", http.StatusSeeOther)
				return
			}
			if r.FormValue("operation") == "toggle_family" {
				enabled, err := config.ParseBool(r.FormValue("enabled"), false)
				if err == nil {
					err = config.UpdateAuthProviderFamilyEnabled(kind, enabled)
				}
				if err != nil {
					s.writeFailure(w, r, http.StatusBadRequest, "The provider family setting could not be saved.")
					return
				}
				applyProviderFamilyEnabled(s, kind, enabled)
				s.auditRequest(r, "server.auth_provider_family_updated", securitySettingsActor(s, r), map[string]any{"kind": kind, "enabled": enabled, "source": "admin_page"})
				http.Redirect(w, r, basePath+"?saved=1", http.StatusSeeOther)
				return
			}
			if r.FormValue("operation") == "test_provider" {
				name := r.FormValue("provider_name")
				result, err := s.testExternalProvider(r.Context(), kind, name, r)
				if err != nil {
					s.writeFailure(w, r, http.StatusUnprocessableEntity, "The provider test failed.")
					return
				}
				encoded, _ := json.MarshalIndent(result, "", "  ")
				s.renderAdminPage(w, r, adminPageData{Title: kind + " provider test", Lead: "The provider configuration passed its live test.", SectionTitle: "Test result", Paragraphs: []string{string(encoded)}})
				return
			}
			providerJSON := []byte(r.FormValue("provider_config"))
			if len(providerJSON) == 0 {
				var err error
				providerJSON, err = externalProviderFormJSON(kind, r)
				if err != nil {
					s.writeFailure(w, r, http.StatusBadRequest, "The provider form contains invalid values.")
					return
				}
			}
			var provider any
			secret := ""
			switch kind {
			case "oidc":
				var value config.OIDCProviderConfig
				if json.Unmarshal(providerJSON, &value) == nil {
					secret, value.ClientSecret = value.ClientSecret, ""
					provider = value
				}
			case "ldap":
				var value config.LDAPProviderConfig
				if json.Unmarshal(providerJSON, &value) == nil {
					secret, value.BindPassword = value.BindPassword, ""
					provider = value
				}
			case "saml":
				var value config.SAMLProviderConfig
				if json.Unmarshal(providerJSON, &value) == nil {
					provider = value
				}
			}
			if provider == nil {
				s.writeFailure(w, r, http.StatusBadRequest, "The provider configuration is invalid or could not be saved.")
				return
			}
			if r.FormValue("operation") == "test_group_mapping" {
				groups, err := parseProviderTestGroups(r.FormValue("provider_test_groups"))
				if err != nil {
					s.writeFailure(w, r, http.StatusBadRequest, "Sample groups must be a JSON array of group names.")
					return
				}
				isAdmin, role := evaluateProviderGroups(provider, groups)
				adminAccess := "No"
				if isAdmin {
					adminAccess = "Yes"
				}
				s.renderAdminPage(w, r, adminPageData{Title: "Group mapping test", Lead: "The sample groups were evaluated without saving provider changes.", SectionTitle: "Mapping result", Fields: []pageField{{Label: "Regular-user role", Value: role}, {Label: "Server Admin access", Value: adminAccess}}, Paragraphs: []string{"Sample groups: " + strings.Join(groups, ", ")}})
				return
			}
			if providerName != "" && configuredProviderName(provider) != providerName {
				s.writeFailure(w, r, http.StatusBadRequest, "Provider name cannot be changed on its detail page.")
				return
			}
			if isNewProvider && providerExists(s.cfg.Server.Auth, kind, configuredProviderName(provider)) {
				s.writeFailure(w, r, http.StatusConflict, "A provider with this name already exists. Open it from the provider list to make changes.")
				return
			}
			if secret == "" {
				secret = configuredProviderSecret(s.cfg.Server.Auth, kind, configuredProviderName(provider))
			}
			if err := config.UpdateAuthProvider(kind, provider, secret); err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, "The provider configuration is invalid or could not be saved.")
				return
			}
			applyConfiguredProvider(s, kind, provider, secret)
			s.auditRequest(r, "server.auth_provider_saved", securitySettingsActor(s, r), map[string]any{"kind": kind, "provider": configuredProviderName(provider), "source": "admin_page"})
			http.Redirect(w, r, basePath+"/"+url.PathEscape(configuredProviderName(provider))+"?saved=1", http.StatusSeeOther)
			return
		}
		if r.URL.Query().Get("saved") == "1" {
			message = "Provider configuration was saved."
		}
		providers := safeProviderConfigs(s.cfg.Server.Auth, kind)
		var selectedProvider any
		if providerName != "" {
			for _, provider := range providers {
				if configuredProviderName(provider) == providerName {
					selectedProvider = provider
					break
				}
			}
			if selectedProvider == nil {
				s.writeFailure(w, r, http.StatusNotFound, "The authentication provider was not found.")
				return
			}
		}
		if isNewProvider && selectedProvider == nil {
			selectedProvider = externalProviderPreset(kind, r.URL.Query().Get("preset"))
		}
		cards := make([]pageCard, 0, len(providers))
		for _, item := range providers {
			encoded, _ := json.MarshalIndent(item, "", "  ")
			cards = append(cards, pageCard{ID: configuredProviderName(item), Title: providerDisplayName(item), Body: []string{string(encoded)}, Fields: providerSummaryFields(item), Layout: "provider", URL: basePath + "/" + url.PathEscape(configuredProviderName(item))})
		}
		if providerName != "" && providerName != "new" {
			for _, card := range cards {
				if card.ID == providerName {
					if kind == "saml" {
						for _, provider := range providers {
							if value, ok := provider.(config.SAMLProviderConfig); ok && value.Name == providerName {
								card.Fields = append(card.Fields, s.samlCertificateSummaryFields(r, value)...)
								break
							}
						}
					}
					cards = []pageCard{card}
					break
				}
			}
		}
		familyEnabled := providerFamilyEnabled(s.cfg.Server.Auth, kind)
		booleanOptions := []formOption{{Value: "true", Label: "Enabled", Selected: familyEnabled}, {Value: "false", Label: "Disabled", Selected: !familyEnabled}}
		providerState := "Disabled"
		providerStateClass := "status-warning"
		if familyEnabled {
			providerState = "Enabled"
			providerStateClass = "status-ok"
		}
		providerOptions := make([]formOption, 0, len(providers))
		for _, provider := range providers {
			providerOptions = append(providerOptions, formOption{Value: configuredProviderName(provider), Label: configuredProviderName(provider)})
		}
		var testFields []adminFormField
		if selectedProvider == nil || isNewProvider {
			testFields = append(testFields, adminFormField{Name: "provider_name", Label: "Provider", Options: providerOptions, Required: true})
		}
		if kind == "ldap" {
			testFields = append(testFields, adminFormField{Name: "username", Label: "Sample directory username", Required: true})
		}
		var testForm *adminForm
		if len(providerOptions) > 0 {
			testPath := r.URL.Path
			if selectedProvider != nil && !isNewProvider {
				testPath = basePath + "/" + url.PathEscape(providerName) + "/test"
			}
			testForm = &adminForm{Action: testPath, Submit: "Test provider connection", SubmitName: "operation", SubmitValue: "test_provider", Fields: testFields}
		}
		additionalForms := make([]adminForm, 0, len(providers)+1)
		for _, provider := range providers {
			name := configuredProviderName(provider)
			additionalForms = append(additionalForms, adminForm{Heading: "Remove " + providerDisplayName(provider), Action: basePath + "/" + url.PathEscape(name) + "/remove", Submit: "Remove provider", Fields: []adminFormField{{Name: "confirm", Label: "Type the provider name to confirm removal: " + name, Required: true}}})
		}
		if kind == "saml" && selectedProvider != nil && !isNewProvider {
			additionalForms = append(additionalForms, adminForm{Heading: "SAML service-provider certificate", Action: basePath + "/" + url.PathEscape(providerName) + "/certificate", Submit: "Update certificate", Enctype: "multipart/form-data", Fields: []adminFormField{{Name: "mode", Label: "Certificate action", Options: []formOption{{Value: "generate", Label: "Generate", Selected: true}, {Value: "upload", Label: "Upload"}}}, {Name: "certificate", Label: "X.509 certificate PEM", Type: "file"}, {Name: "private_key", Label: "Matching private-key PEM", Type: "file"}}})
		}
		guidance := providerSetupGuidance(kind)
		if providerName == "" {
			for _, preset := range []struct{ id, label string }{{"admin", "Server Admin groups"}, {"moderator", "Moderator role"}, {"user", "User role"}} {
				cards = append(cards, pageCard{ID: "mapping-preset-" + preset.id, Title: "Load " + preset.label + " preset", Body: []string{"Prefills the unsaved provider form. Review every group value before saving; provider names and directory DNs vary."}, URL: basePath + "/new?preset=" + preset.id})
			}
		}
		listEmpty := "No " + strings.ToUpper(kind) + " providers are configured yet. Add a provider below, test it, then enable sign-in when you are ready."
		if len(providers) > 0 {
			listEmpty = ""
		}
		title := strings.ToUpper(kind) + " providers"
		lead := "Configure and test named " + strings.ToUpper(kind) + " identity providers for Server Admin and regular-user authentication."
		if isNewProvider {
			lead = "Add a named " + strings.ToUpper(kind) + " identity provider."
		} else if selectedProvider != nil {
			lead = "Edit and test " + providerDisplayName(selectedProvider) + "."
		}
		formProvider := selectedProvider
		if formProvider == nil {
			formProvider = emptyExternalProvider(kind)
		}
		providerFields := providerAdminFormFields(kind, formProvider, isNewProvider || providerName == "")
		providerFields = append(providerFields, adminFormField{Name: "provider_test_groups", Label: "Sample groups for mapping test (JSON array)", Type: "textarea", Value: "[]"})
		cards = append(cards, pageCard{ID: "add-provider", Title: "Add provider", URL: basePath + "/new"})
		if selectedProvider != nil && !isNewProvider {
			additionalForms = append(additionalForms, adminForm{Heading: "Provider availability", Action: basePath + "/" + url.PathEscape(providerName) + "/enabled", Submit: "Save provider availability", Fields: []adminFormField{{Name: "enabled", Label: "Provider enabled (0 or 1)", Options: []formOption{{Value: "1", Label: "Enabled"}, {Value: "0", Label: "Disabled"}}}}})
		}
		s.renderAdminPage(w, r, adminPageData{Title: title, Lead: lead, SectionTitle: "Provider overview", Message: message, Paragraphs: guidance, Fields: []pageField{{Label: "Provider family", Value: providerState, StatusClass: providerStateClass}, {Label: "Configured providers", Value: strconv.Itoa(len(providers))}}, ListEmpty: listEmpty, Cards: cards, Form: &adminForm{Action: r.URL.Path, Submit: "Save provider", Fields: providerFields, Actions: []adminFormAction{{Operation: "save_provider", Label: "Save provider"}, {Operation: "test_group_mapping", Label: "Test group mapping"}}}, SecondaryForm: &adminForm{Action: basePath, Submit: "Save sign-in availability", SubmitName: "operation", SubmitValue: "toggle_family", Fields: []adminFormField{{Name: "enabled", Label: "Enable " + strings.ToUpper(kind) + " sign-in", Options: booleanOptions}}}, TertiaryForm: testForm, AdditionalForms: additionalForms})
	}
}

func externalProviderPreset(kind, preset string) any {
	provider := emptyExternalProvider(kind)
	var groups []string
	var role string
	switch preset {
	case "admin":
		role = "admin"
		groups = map[string][]string{
			"oidc": {"admins", "administrators", "server-admins", "app-administrators", "platform-admins", "infra-admins", "ops-admins"},
			"ldap": {"cn=admins,ou=groups,dc=example,dc=com", "cn=administrators,ou=groups,dc=example,dc=com", "cn=server-admins,ou=groups,dc=example,dc=com"},
			"saml": {"admins", "administrators", "server-admins", "app-administrators", "platform-admins"},
		}[kind]
	case "moderator":
		role = "moderator"
		groups = map[string][]string{
			"oidc": {"moderators", "support", "support-staff", "helpdesk", "reviewers"},
			"ldap": {"cn=moderators,ou=groups,dc=example,dc=com", "cn=support,ou=groups,dc=example,dc=com", "cn=helpdesk,ou=groups,dc=example,dc=com"},
			"saml": {"moderators", "support", "support-staff", "helpdesk", "reviewers"},
		}[kind]
	case "user":
		role = "user"
		groups = map[string][]string{
			"oidc": {"users", "user", "members", "member", "employees", "staff", "developers", "engineering"},
			"ldap": {"cn=users,ou=groups,dc=example,dc=com", "cn=members,ou=groups,dc=example,dc=com", "cn=employees,ou=groups,dc=example,dc=com"},
			"saml": {"users", "members", "employees", "staff", "developers", "engineering"},
		}[kind]
	default:
		return provider
	}
	if len(groups) == 0 {
		return provider
	}
	roleMapping := map[string][]string{role: append([]string(nil), groups...)}
	switch value := provider.(type) {
	case config.OIDCProviderConfig:
		value.AdminGroups, value.RoleMapping = nil, roleMapping
		if preset == "admin" {
			value.AdminGroups = append([]string(nil), groups...)
		}
		return value
	case config.LDAPProviderConfig:
		value.AdminGroups, value.RoleMapping = nil, roleMapping
		if preset == "admin" {
			value.AdminGroups = append([]string(nil), groups...)
		}
		return value
	case config.SAMLProviderConfig:
		value.AdminGroups, value.RoleMapping = nil, roleMapping
		if preset == "admin" {
			value.AdminGroups = append([]string(nil), groups...)
		}
		return value
	default:
		return provider
	}
}

func providerDisplayName(provider any) string {
	switch value := provider.(type) {
	case config.OIDCProviderConfig:
		if value.DisplayName != "" {
			return value.DisplayName
		}
	case config.LDAPProviderConfig:
		if value.DisplayName != "" {
			return value.DisplayName
		}
	case config.SAMLProviderConfig:
		if value.DisplayName != "" {
			return value.DisplayName
		}
	}
	return configuredProviderName(provider)
}

func providerSummaryFields(provider any) []pageField {
	fields := []pageField{{Label: "Provider ID", Value: configuredProviderName(provider)}}
	addEnabled := func(enabled *config.Boolean) {
		active := enabled == nil || bool(*enabled)
		label, className := "Enabled", "status-ok"
		if !active {
			label, className = "Disabled", "status-warning"
		}
		fields = append(fields, pageField{Label: "Provider status", Value: label, StatusClass: className})
	}
	addValue := func(label, value string) {
		if value != "" {
			fields = append(fields, pageField{Label: label, Value: value})
		}
	}
	addList := func(label string, values []string) {
		if len(values) > 0 {
			fields = append(fields, pageField{Label: label, Value: strings.Join(values, ", ")})
		}
	}
	switch value := provider.(type) {
	case config.OIDCProviderConfig:
		addEnabled(value.Enabled)
		addValue("Issuer", value.Issuer)
		addValue("Client ID", value.ClientID)
		addList("Requested scopes", value.Scopes)
		addList("Admin groups", value.AdminGroups)
	case config.LDAPProviderConfig:
		addEnabled(value.Enabled)
		addValue("Directory server", value.Server)
		addValue("Base DN", value.BaseDN)
		addValue("Transport security", value.TLSMode)
		addList("Admin groups", value.AdminGroups)
	case config.SAMLProviderConfig:
		addEnabled(value.Enabled)
		addValue("Identity provider metadata", value.IDPMetadataURL)
		addValue("Service provider entity ID", value.SPEntityID)
		addValue("Assertion consumer URL", value.ACSURL)
		addList("Admin groups", value.AdminGroups)
	}
	return fields
}

func providerSetupGuidance(kind string) []string {
	shared := []string{"Use the provider fields documented in AI.md. Keep one JSON object per provider, including its stable name and display_name.", "role_mapping uses role names as keys and external group names as values. admin_groups is a separate list that grants Server Admin access; a regular-user admin role mapping does not grant Server Admin access.", "Automatic account creation is disabled by default. Review auto_register, username_resolution, admin_groups, and role_mapping before enabling sign-in.", "Test the provider configuration before enabling the provider family. Sign-in uses the configured browser and API flow."}
	switch kind {
	case "oidc":
		return append([]string{"OIDC needs an issuer URL, client ID, scopes, and claim mappings. Enter the client secret in the configuration only when setting or rotating it; saved secrets are never displayed."}, shared...)
	case "ldap":
		return append([]string{"LDAP needs a directory server, bind DN, base DN, and user filter. Choose ldaps or StartTLS for production and keep certificate verification enabled."}, shared...)
	case "saml":
		return append([]string{"SAML needs IdP metadata plus the SP entity ID and ACS URL. The SP certificate can be generated automatically; configure the IdP SLO URL and review SLO, signing, and group mappings against your IdP."}, shared...)
	default:
		return shared
	}
}

func (s *Server) samlCertificateSummaryFields(r *http.Request, provider config.SAMLProviderConfig) []pageField {
	_, certificate, err := s.samlSigningKey(provider)
	if err != nil {
		return []pageField{{Label: "SP certificate", Value: "Unavailable; sign-in for this provider is disabled. " + err.Error()}}
	}
	fingerprint := sha256.Sum256(certificate.Raw)
	return []pageField{
		{Label: "SP certificate SHA-256 fingerprint", Value: hex.EncodeToString(fingerprint[:])},
		{Label: "SP certificate expires", Value: s.formatPageTime(r, certificate.NotAfter, false)},
	}
}

func providerFamilyEnabled(auth config.AuthConfig, kind string) bool {
	switch kind {
	case "oidc":
		return bool(auth.OIDC.Enabled)
	case "ldap":
		return bool(auth.LDAP.Enabled)
	case "saml":
		return bool(auth.SAML.Enabled)
	default:
		return false
	}
}

func applyProviderFamilyEnabled(s *Server, kind string, enabled bool) {
	switch kind {
	case "oidc":
		s.cfg.Server.Auth.OIDC.Enabled = config.Boolean(enabled)
	case "ldap":
		s.cfg.Server.Auth.LDAP.Enabled = config.Boolean(enabled)
	case "saml":
		s.cfg.Server.Auth.SAML.Enabled = config.Boolean(enabled)
	}
}

func configuredProviderName(provider any) string {
	switch value := provider.(type) {
	case config.OIDCProviderConfig:
		return value.Name
	case config.LDAPProviderConfig:
		return value.Name
	case config.SAMLProviderConfig:
		return value.Name
	default:
		return ""
	}
}

func emptyExternalProvider(kind string) any {
	allowed := config.Boolean(true)
	switch kind {
	case "oidc":
		return config.OIDCProviderConfig{
			Enabled: &allowed, Scopes: []string{"openid", "profile", "email", "groups"},
			ClaimsMapping:      map[string]string{"username": "preferred_username", "email": "email", "name": "name", "groups": "groups"},
			UsernameResolution: config.UsernameResolutionConfig{Mode: "prompt_on_first_login", AllowCustomOnFirstLogin: &allowed},
			PKCE:               &allowed, UseState: &allowed, UseNonce: &allowed, DiscoveryCacheTTL: "1h",
			ClockSkew: "2m", TokenRefreshInterval: "15m", RPInitiatedLogout: &allowed, RevokeSessionsOnDelete: &allowed,
		}
	case "ldap":
		return config.LDAPProviderConfig{
			Enabled: &allowed, Attributes: map[string]string{"username": "uid", "email": "mail", "name": "cn", "groups": "memberOf"},
			UsernameResolution: config.UsernameResolutionConfig{Mode: "prompt_on_first_login", AllowCustomOnFirstLogin: &allowed},
			TLSMode:            "starttls", TLSVerify: &allowed, ConnectTimeout: "5s", RequestTimeout: "10s",
			Pool: config.LDAPPoolConfig{MaxConns: 10, MaxIdle: 5, Reconnect: &allowed}, PageSize: 500, BindFailureBackoff: "30s",
		}
	case "saml":
		return config.SAMLProviderConfig{
			Enabled: &allowed, UsernameResolution: config.UsernameResolutionConfig{Mode: "prompt_on_first_login", AllowCustomOnFirstLogin: &allowed},
			ClockSkew: "2m", NameIDFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
			AutoGenerateCert: &allowed, CertExpiryDays: 3650, SLOEnabled: &allowed,
			AttributeMapping: map[string]string{"username": "urn:oid:0.9.2342.19200300.100.1.1", "email": "urn:oid:0.9.2342.19200300.100.1.3", "name": "urn:oid:2.16.840.1.113730.3.1.241", "groups": "groups"},
		}
	default:
		return nil
	}
}

func providerAdminFormFields(kind string, provider any, isNew bool) []adminFormField {
	value := reflect.ValueOf(provider)
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return nil
	}
	encoded, _ := json.Marshal(provider)
	var values map[string]json.RawMessage
	_ = json.Unmarshal(encoded, &values)
	typeOf := value.Type()
	fields := make([]adminFormField, 0, typeOf.NumField())
	for index := 0; index < typeOf.NumField(); index++ {
		fieldType := typeOf.Field(index)
		name := strings.Split(fieldType.Tag.Get("json"), ",")[0]
		if name == "" || name == "-" || !fieldType.IsExported() {
			continue
		}
		valueType := fieldType.Type
		if valueType.Kind() == reflect.Pointer {
			valueType = valueType.Elem()
		}
		field := adminFormField{Name: "provider_field_" + name, Label: providerFieldLabel(name)}
		raw := values[name]
		switch valueType.Kind() {
		case reflect.Bool:
			field.Type = "checkbox"
			field.Checked = string(raw) == "true"
		case reflect.String:
			field.Type = "text"
			if name == "client_secret" || name == "bind_password" {
				field.Type = "password"
				if isNew {
					field.Required = true
				} else {
					field.Label += " (leave blank to keep the saved secret)"
				}
			} else if name == "idp_metadata_xml" {
				field.Type = "textarea"
			} else if strings.HasSuffix(name, "_url") || name == "issuer" || name == "server" {
				field.Type = "url"
			}
			_ = json.Unmarshal(raw, &field.Value)
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			field.Type = "number"
			field.Value = string(raw)
		default:
			field.Type = "textarea"
			if len(raw) == 0 {
				field.Value = "null"
			} else {
				var decoded any
				if json.Unmarshal(raw, &decoded) == nil {
					formatted, err := json.MarshalIndent(decoded, "", "  ")
					if err == nil {
						field.Value = string(formatted)
					}
				}
			}
		}
		if name == "name" || name == "issuer" || name == "client_id" || name == "server" || name == "bind_dn" || name == "base_dn" || name == "user_filter" || kind == "saml" && (name == "sp_entity_id" || name == "acs_url") {
			field.Required = true
		}
		fields = append(fields, field)
	}
	return fields
}

func providerFieldLabel(name string) string {
	words := strings.Split(strings.ReplaceAll(name, "_", " "), " ")
	for index, word := range words {
		if word != "" {
			words[index] = strings.ToUpper(word[:1]) + word[1:]
		}
	}
	return strings.Join(words, " ")
}

func externalProviderFormJSON(kind string, r *http.Request) ([]byte, error) {
	provider := emptyExternalProvider(kind)
	value := reflect.ValueOf(provider)
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return nil, fmt.Errorf("unknown provider kind")
	}
	fields := make(map[string]json.RawMessage, value.NumField())
	typeOf := value.Type()
	for index := 0; index < typeOf.NumField(); index++ {
		fieldType := typeOf.Field(index)
		name := strings.Split(fieldType.Tag.Get("json"), ",")[0]
		if name == "" || name == "-" || !fieldType.IsExported() {
			continue
		}
		inputName := "provider_field_" + name
		input := strings.TrimSpace(r.FormValue(inputName))
		targetType := fieldType.Type
		if targetType.Kind() == reflect.Pointer {
			targetType = targetType.Elem()
		}
		var encoded []byte
		var err error
		switch targetType.Kind() {
		case reflect.Bool:
			encoded, err = json.Marshal(formBool(r, inputName))
		case reflect.String:
			encoded, err = json.Marshal(r.FormValue(inputName))
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			if input == "" {
				input = "0"
			}
			var number int64
			number, err = strconv.ParseInt(input, 10, targetType.Bits())
			if err == nil {
				encoded, err = json.Marshal(number)
			}
		default:
			if input == "" {
				input = "null"
			}
			if !json.Valid([]byte(input)) {
				err = fmt.Errorf("invalid JSON field %s", name)
			} else {
				encoded = []byte(input)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("invalid provider field %s: %w", name, err)
		}
		fields[name] = encoded
	}
	return json.Marshal(fields)
}

func parseProviderTestGroups(raw string) ([]string, error) {
	var groups []string
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > 65536 || !strings.HasPrefix(trimmed, "[") || json.Unmarshal([]byte(trimmed), &groups) != nil || len(groups) > 100 {
		return nil, fmt.Errorf("invalid sample groups")
	}
	for index := range groups {
		groups[index] = strings.TrimSpace(groups[index])
		if groups[index] == "" || len(groups[index]) > 256 {
			return nil, fmt.Errorf("invalid sample group")
		}
	}
	return groups, nil
}

func evaluateProviderGroups(provider any, groups []string) (bool, string) {
	var adminGroups []string
	var roleMapping map[string][]string
	switch value := provider.(type) {
	case config.OIDCProviderConfig:
		adminGroups, roleMapping = value.AdminGroups, value.RoleMapping
	case config.LDAPProviderConfig:
		adminGroups, roleMapping = value.AdminGroups, value.RoleMapping
	case config.SAMLProviderConfig:
		adminGroups, roleMapping = value.AdminGroups, value.RoleMapping
	default:
		return false, "user"
	}
	matchedGroups := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		matchedGroups[group] = struct{}{}
	}
	admin := false
	for _, group := range adminGroups {
		if _, exists := matchedGroups[group]; exists {
			admin = true
			break
		}
	}
	role, rank := "user", 1
	for candidate, mappedGroups := range roleMapping {
		candidate = strings.ToLower(strings.TrimSpace(candidate))
		candidateRank := map[string]int{"user": 1, "moderator": 2, "admin": 3}[candidate]
		if candidateRank <= rank {
			continue
		}
		for _, group := range mappedGroups {
			if _, exists := matchedGroups[group]; exists {
				role, rank = candidate, candidateRank
				break
			}
		}
	}
	return admin, role
}

func safeProviderConfigs(auth config.AuthConfig, kind string) []any {
	result := []any{}
	switch kind {
	case "oidc":
		for _, value := range auth.OIDC.Providers {
			result = append(result, safeProviderConfig(value))
		}
	case "ldap":
		for _, value := range auth.LDAP.Providers {
			result = append(result, safeProviderConfig(value))
		}
	case "saml":
		for _, value := range auth.SAML.Providers {
			result = append(result, safeProviderConfig(value))
		}
	}
	return result
}

func providerExists(auth config.AuthConfig, kind, name string) bool {
	for _, provider := range safeProviderConfigs(auth, kind) {
		if configuredProviderName(provider) == name {
			return true
		}
	}
	return false
}

func safeProviderConfig(provider any) any {
	switch value := provider.(type) {
	case config.OIDCProviderConfig:
		value.ClientSecret = ""
		return value
	case config.LDAPProviderConfig:
		value.BindPassword = ""
		return value
	default:
		return provider
	}
}

func applyConfiguredProvider(s *Server, kind string, provider any, secret string) {
	switch kind {
	case "oidc":
		value := provider.(config.OIDCProviderConfig)
		value.ClientSecret = secret
		s.cfg.Server.Auth.OIDC.Providers = upsertProviderConfig(s.cfg.Server.Auth.OIDC.Providers, value, func(item config.OIDCProviderConfig) string { return item.Name })
	case "ldap":
		value := provider.(config.LDAPProviderConfig)
		value.BindPassword = secret
		s.cfg.Server.Auth.LDAP.Providers = upsertProviderConfig(s.cfg.Server.Auth.LDAP.Providers, value, func(item config.LDAPProviderConfig) string { return item.Name })
	case "saml":
		value := provider.(config.SAMLProviderConfig)
		s.cfg.Server.Auth.SAML.Providers = upsertProviderConfig(s.cfg.Server.Auth.SAML.Providers, value, func(item config.SAMLProviderConfig) string { return item.Name })
	}
}

func upsertProviderConfig[T any](items []T, value T, name func(T) string) []T {
	for index := range items {
		if name(items[index]) == name(value) {
			items[index] = value
			return items
		}
	}
	return append(items, value)
}

type revokedExternalCredentials struct {
	Sessions int64
	Tokens   int64
}

func (s *Server) deleteExternalProvider(kind, name string) (revokedExternalCredentials, error) {
	if !validExternalProviderSource(kind, name) || !providerExists(s.cfg.Server.Auth, kind, name) {
		return revokedExternalCredentials{}, errors.New("authentication provider does not exist")
	}
	var revoked revokedExternalCredentials
	if providerRevokesSessionsOnDelete(s.cfg.Server.Auth, kind, name) {
		var err error
		revoked, err = s.revokeExternalProviderSessions(kind + ":" + name)
		if err != nil {
			return revoked, err
		}
	}
	if err := config.DeleteAuthProvider(kind, name); err != nil {
		return revoked, err
	}
	removeConfiguredProvider(s, kind, name)
	return revoked, nil
}

func validExternalProviderSource(kind, name string) bool {
	return (kind == "oidc" || kind == "ldap" || kind == "saml") && len(name) > 0 && len(name) <= 63 && name != "new"
}

func providerRevokesSessionsOnDelete(auth config.AuthConfig, kind, name string) bool {
	if kind != "oidc" {
		return true
	}
	for _, provider := range auth.OIDC.Providers {
		if provider.Name == name {
			return provider.RevokeSessionsOnDelete == nil || bool(*provider.RevokeSessionsOnDelete)
		}
	}
	return true
}

func (s *Server) revokeExternalProviderSessions(source string) (revokedExternalCredentials, error) {
	if s.db == nil || !s.db.HasServerStore() || !s.db.HasUsersStore() {
		return revokedExternalCredentials{}, errors.New("session database is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var revoked revokedExternalCredentials
	for _, target := range []struct {
		exec  func(context.Context, string, ...any) (sql.Result, error)
		table string
	}{{s.db.WriteServerExec, "admin_sessions"}, {s.db.WriteUsersExec, "user_sessions"}} {
		result, err := target.exec(ctx, "DELETE FROM "+target.table+" WHERE source=?", source)
		if err != nil {
			return revoked, fmt.Errorf("revoke external provider sessions: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return revoked, fmt.Errorf("count revoked external provider sessions: %w", err)
		}
		revoked.Sessions += count
	}
	tokenQuery := "DELETE FROM tokens WHERE source=?"
	if s.db.Driver() == "pgx" {
		tokenQuery = "DELETE FROM tokens WHERE source=$1"
	}
	result, err := usersExec(ctx, s.db, tokenQuery, source)
	if err != nil {
		return revoked, fmt.Errorf("revoke external provider tokens: %w", err)
	}
	revoked.Tokens, err = result.RowsAffected()
	if err != nil {
		return revoked, fmt.Errorf("count revoked external provider tokens: %w", err)
	}
	return revoked, nil
}

func removeConfiguredProvider(s *Server, kind, name string) {
	switch kind {
	case "oidc":
		s.cfg.Server.Auth.OIDC.Providers = filterProviderConfig(s.cfg.Server.Auth.OIDC.Providers, name, func(item config.OIDCProviderConfig) string { return item.Name })
	case "ldap":
		s.cfg.Server.Auth.LDAP.Providers = filterProviderConfig(s.cfg.Server.Auth.LDAP.Providers, name, func(item config.LDAPProviderConfig) string { return item.Name })
	case "saml":
		s.cfg.Server.Auth.SAML.Providers = filterProviderConfig(s.cfg.Server.Auth.SAML.Providers, name, func(item config.SAMLProviderConfig) string { return item.Name })
	}
}

func filterProviderConfig[T any](items []T, target string, name func(T) string) []T {
	filtered := items[:0]
	for _, item := range items {
		if name(item) != target {
			filtered = append(filtered, item)
		}
	}
	return filtered
}
