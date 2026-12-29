package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/customdomain"
	"github.com/webappsgo/postelyra/src/logger"
)

func (s *Server) handleAdminSSL(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/ssl/renew") {
			ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
			defer cancel()
			_, source, err := s.forceGlobalCertificateRenewal(ctx)
			if err != nil {
				if source != "app" {
					s.writeFailure(w, r, http.StatusConflict, "The active certificate source is "+source+" and cannot be renewed by Postelyra.")
					return
				}
				domain := s.primaryGlobalACMEDomain()
				errorClass := sslRenewalErrorClass(err)
				s.auditRequest(r, "ssl_renewal_failed", principal.Username, map[string]interface{}{"domain": domain, "error_class": errorClass})
				s.notifySSLRenewalFailure(r.Context(), domain, errorClass)
				s.writeFailure(w, r, http.StatusBadGateway, "Certificate renewal failed ("+errorClass+").")
				return
			}
			s.auditRequest(r, "server.ssl_certificate_renewed", principal.Username, map[string]interface{}{"domain": s.primaryGlobalACMEDomain()})
			http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/ssl?renewed=1", http.StatusSeeOther)
			return
		}
		enabled, enabledErr := config.ParseBool(r.FormValue("enabled"), false)
		staging, stagingErr := config.ParseBool(r.FormValue("staging"), false)
		if enabledErr != nil || stagingErr != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "Choose valid values for the SSL settings.")
			return
		}
		settings := config.LetsEncryptConfig{
			Enabled:     config.Boolean(enabled),
			Email:       strings.TrimSpace(r.FormValue("email")),
			Challenge:   strings.TrimSpace(r.FormValue("challenge")),
			Staging:     config.Boolean(staging),
			Domains:     splitCertificateDomains(r.FormValue("domains")),
			DNSProvider: strings.TrimSpace(r.FormValue("dns_provider")),
		}
		current := s.cfg.Server.SSL.LetsEncryptSettings
		if current != nil {
			settings.DNSCredentials = current.DNSCredentials
		}
		if settings.Challenge == "dns-01" {
			credentials := settings.DNSCredentials
			if credentials == nil && s.cfg.Server.SSL.LetsEncryptSettings != nil {
				var err error
				credentials, err = s.cfg.Server.SSL.LetsEncryptSettings.DecryptedDNSCredentials(s.cfg.Server.Security.EncryptionKey)
				if err != nil {
					s.writeFailure(w, r, http.StatusBadRequest, "Stored DNS credentials could not be decrypted.")
					return
				}
				settings.DNSCredentials = credentials
			}
			if err := customdomain.ValidateDNSProvider(settings.DNSProvider, credentials); err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, err.Error())
				return
			}
		}
		if err := config.UpdateACMESettings(settings); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, err.Error())
			return
		}
		if loaded, err := config.LoadFiles(config.GetConfigPath()); err == nil {
			s.cfg.Server.SSL.LetsEncryptSettings = loaded.Server.SSL.LetsEncryptSettings
			s.setGlobalACMEDomains(config.CertificateDomainsForMode(loaded.Server.SSL.LetsEncryptSettings, loaded.Server.Mode))
		}
		domainsOnly := current != nil && settings.Email == current.Email && settings.Challenge == current.Challenge && settings.Staging == current.Staging && settings.Enabled == current.Enabled && settings.DNSProvider == current.DNSProvider
		if !domainsOnly {
			s.setRestartPending([]string{"SSL/ACME settings changed"})
		}
		s.auditRequest(r, "server.ssl_settings_updated", principal.Username, map[string]interface{}{"challenge": settings.Challenge, "dns_provider": settings.DNSProvider})
		http.Redirect(w, r, r.URL.Path+"?saved=1&restart=1", http.StatusSeeOther)
		return
	}
	status := "Disabled"
	message := "Enable Let's Encrypt and configure certificate domains, a contact email, and an encryption key to issue a panel certificate."
	if bool(s.cfg.Server.SSL.ACMEEnabled()) {
		status = "Configured"
		message = "The server requests and renews certificates for configured certificate domains when a TLS client connects."
		if s.globalACMEErr != nil || s.globalACMESnapshot() == nil {
			status = "Unavailable"
			message = "Let's Encrypt is enabled, but its encrypted cache or certificate domain configuration is unavailable. Check the server configuration and restart."
		}
	}
	if r.URL.Query().Get("saved") == "1" {
		message = "SSL and ACME settings were saved."
		if r.URL.Query().Get("restart") == "1" {
			message = "SSL and ACME settings were saved. Restart the server to apply them."
		}
	}
	if r.URL.Query().Get("renewed") == "1" {
		message = "The certificate was renewed successfully."
	}
	fields := []pageField{
		{Label: "Status", Value: status},
		{Label: "Server FQDN", Value: s.cfg.Server.FQDN},
		{Label: "Certificate domains", Value: strings.Join(config.CertificateDomainsForMode(s.cfg.Server.SSL.LetsEncryptSettings, s.cfg.Server.Mode), ", ")},
		{Label: "Contact email", Value: s.cfg.Server.SSL.ACMEEmail()},
		{Label: "ACME directory", Value: "Let's Encrypt"},
		{Label: "Challenge", Value: s.cfg.Server.SSL.ACMEChallenge()},
		{Label: "DNS provider", Value: "Not configured"},
		{Label: "DNS credentials", Value: "Not configured"},
	}
	if bool(s.cfg.Server.SSL.ACMEStaging()) {
		fields[3].Value = "Let's Encrypt staging"
	}
	if settings := s.cfg.Server.SSL.LetsEncryptSettings; settings != nil {
		if settings.Challenge != "" {
			fields[4].Value = settings.Challenge
		}
		if settings.DNSProvider != "" {
			fields[5].Value = settings.DNSProvider
		}
		if len(settings.DNSCredentials) > 0 {
			variables := make([]string, 0, len(settings.DNSCredentials))
			for name := range settings.DNSCredentials {
				variables = append(variables, name+"=********")
			}
			sort.Strings(variables)
			fields[6].Value = strings.Join(variables, ", ")
		}
	}
	current := s.cfg.Server.SSL.LetsEncryptSettings
	enabledValue, emailValue, challengeValue, stagingValue, providerValue := "false", s.cfg.Server.SSL.ACMEEmail(), s.cfg.Server.SSL.ACMEChallenge(), "false", ""
	if bool(s.cfg.Server.SSL.ACMEEnabled()) {
		enabledValue = "true"
	}
	if bool(s.cfg.Server.SSL.ACMEStaging()) {
		stagingValue = "true"
	}
	if current != nil && current.DNSProvider != "" {
		providerValue = current.DNSProvider
	}
	domainValue := strings.Join(config.CertificateDomainsForMode(current, s.cfg.Server.Mode), ", ")
	providerOptions := make([]formOption, 0, len(customdomain.DNSProviders())+1)
	providerOptions = append(providerOptions, formOption{Value: "", Label: "Select a provider", Selected: providerValue == ""})
	for _, provider := range customdomain.DNSProviders() {
		providerOptions = append(providerOptions, formOption{Value: provider, Label: provider, Selected: strings.EqualFold(provider, providerValue)})
	}
	s.renderPage(w, r, "about", pageData{
		Title: "SSL/TLS", Description: "Panel HTTPS and Let's Encrypt status.",
		Lead:         "The server can obtain certificates for its configured certificate domains using ACME.",
		SectionTitle: "Certificate status", Fields: fields, Paragraphs: []string{message}, Path: r.URL.Path,
		Form: &adminForm{Action: r.URL.Path, Submit: "Save SSL settings", Fields: []adminFormField{
			{Name: "enabled", Label: "Let's Encrypt", Options: []formOption{{Value: "false", Label: "Disabled", Selected: enabledValue == "false"}, {Value: "true", Label: "Enabled", Selected: enabledValue == "true"}}},
			{Name: "email", Label: "Contact email", Value: emailValue, Type: "email"},
			{Name: "domains", Label: "Certificate domains (comma separated)", Value: domainValue, Type: "text", Max: "2048"},
			{Name: "challenge", Label: "Challenge", Options: []formOption{{Value: "http-01", Label: "HTTP-01", Selected: challengeValue == "http-01"}, {Value: "tls-alpn-01", Label: "TLS-ALPN-01", Selected: challengeValue == "tls-alpn-01"}, {Value: "dns-01", Label: "DNS-01", Selected: challengeValue == "dns-01"}}},
			{Name: "staging", Label: "ACME staging", Options: []formOption{{Value: "false", Label: "Production", Selected: stagingValue == "false"}, {Value: "true", Label: "Staging", Selected: stagingValue == "true"}}},
			{Name: "dns_provider", Label: "DNS provider", Options: providerOptions},
		}},
		SecondaryForm: s.dnsCredentialsForm(r.URL.Path + "/dns-credentials"),
		TertiaryForm:  &adminForm{Action: r.URL.Path + "/renew", Submit: "Renew app-managed certificate"},
	})
}

func (s *Server) dnsCredentialsForm(action string) *adminForm {
	fields := []adminFormField{{Name: "current_password", Label: "Current administrator password", Type: "password", Required: true}}
	if settings := s.cfg.Server.SSL.LetsEncryptSettings; settings != nil {
		credentials, err := settings.DecryptedDNSCredentials(s.cfg.Server.Security.EncryptionKey)
		if err == nil {
			names := make([]string, 0, len(credentials))
			for name := range credentials {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				fields = append(fields, adminFormField{Name: name, Label: name, Type: "password", Help: "Leave blank to keep the saved value."})
			}
		}
	}
	fields = append(fields, adminFormField{Name: "clear", Label: "Clear all DNS credentials", Type: "checkbox"})
	return &adminForm{Action: action, Submit: "Save DNS credentials", Fields: fields}
}

func (s *Server) handleAdminDNSCredentials(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	principal, err := s.verifyAdminSensitivePassword(ctx, r, r.FormValue("current_password"))
	if err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "Administrator password confirmation failed.")
		return
	}
	settings := s.cfg.Server.SSL.LetsEncryptSettings
	if settings == nil || settings.DNSProvider == "" {
		s.writeFailure(w, r, http.StatusUnprocessableEntity, "Choose a DNS provider before saving credentials.")
		return
	}
	credentials, err := settings.DecryptedDNSCredentials(s.cfg.Server.Security.EncryptionKey)
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "Saved DNS credentials could not be read.")
		return
	}
	if r.FormValue("clear") == "1" {
		credentials = map[string]string{}
	} else {
		for name, value := range r.Form {
			if name == "csrf_token" || name == "current_password" || name == "clear" || len(value) == 0 || value[0] == "" {
				continue
			}
			if len(value[0]) > 4096 {
				s.writeFailure(w, r, http.StatusUnprocessableEntity, "A DNS credential exceeds 4096 characters.")
				return
			}
			credentials[name] = value[0]
		}
		if err := customdomain.ValidateDNSProvider(settings.DNSProvider, credentials); err != nil {
			s.writeFailure(w, r, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	if err := config.UpdateDNSCredentials(credentials); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "DNS credentials could not be saved.")
		return
	}
	settings.DNSCredentials = credentials
	s.auditRequest(r, "config.updated", principal.Username, map[string]interface{}{"section": "ssl.dns_credentials", "variables": sortedKeys(credentials)})
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/ssl?saved=1", http.StatusSeeOther)
}

func (s *Server) handleAdminDNSCredentialsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "UNAUTHORIZED", "message": "Authentication is required."})
		return
	}
	settings := s.cfg.Server.SSL.LetsEncryptSettings
	provider := ""
	credentials := map[string]string{}
	if settings != nil {
		provider = settings.DNSProvider
		var err error
		credentials, err = settings.DecryptedDNSCredentials(s.cfg.Server.Security.EncryptionKey)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SECRET_UNAVAILABLE", "message": "DNS credentials could not be read."})
			return
		}
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"provider": provider, "variables": credentialStatus(credentials), "validated_at": nil}})
		return
	}
	var patch struct {
		Credentials     map[string]*string `json:"credentials"`
		Clear           bool               `json:"clear"`
		CurrentPassword string             `json:"current_password"`
	}
	if !decodeProfileJSON(w, r, &patch) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "BAD_REQUEST", "message": "The DNS credentials request is invalid."})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	principal, err := s.verifyAdminSensitivePassword(ctx, r, patch.CurrentPassword)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "CONFIRMATION_FAILED", "message": "Administrator password confirmation failed."})
		return
	}
	if provider == "" {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "Choose a DNS provider first."})
		return
	}
	if patch.Clear {
		credentials = map[string]string{}
	} else {
		for name, value := range patch.Credentials {
			if value == nil {
				delete(credentials, name)
			} else if len(*value) > 4096 {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "A DNS credential exceeds 4096 characters."})
				return
			} else {
				credentials[name] = *value
			}
		}
	}
	if len(credentials) > 0 {
		if err := customdomain.ValidateDNSProvider(provider, credentials); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": err.Error()})
			return
		}
	}
	if err := config.UpdateDNSCredentials(credentials); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SAVE_FAILED", "message": "DNS credentials could not be saved."})
		return
	}
	if settings != nil {
		settings.DNSCredentials = credentials
	}
	s.auditRequest(r, "config.updated", principal.Username, map[string]interface{}{"section": "ssl.dns_credentials", "variables": sortedKeys(credentials)})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"saved": true, "variables": credentialStatus(credentials)}})
}

func credentialStatus(credentials map[string]string) []map[string]any {
	names := make([]string, 0, len(credentials))
	for name := range credentials {
		names = append(names, name)
	}
	sort.Strings(names)
	result := make([]map[string]any, 0, len(names))
	for _, name := range names {
		result = append(result, map[string]any{"name": name, "set": true})
	}
	return result
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func (s *Server) handleAdminSSLAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "UNAUTHORIZED", "message": "Authentication is required."})
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": s.adminSSLSettingsView(), "restart_required": s.restartPending()}})
		return
	}
	var patch struct {
		Enabled     *bool     `json:"enabled"`
		Email       *string   `json:"email"`
		Challenge   *string   `json:"challenge"`
		Staging     *bool     `json:"staging"`
		Domains     *[]string `json:"domains"`
		DNSProvider *string   `json:"dns_provider"`
	}
	if !decodeProfileJSON(w, r, &patch) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "BAD_REQUEST", "message": "The SSL settings request is invalid."})
		return
	}
	current := s.cfg.Server.SSL.LetsEncryptSettings
	settings := config.LetsEncryptConfig{Challenge: s.cfg.Server.SSL.ACMEChallenge(), Email: s.cfg.Server.SSL.ACMEEmail(), Enabled: s.cfg.Server.SSL.ACMEEnabled(), Staging: s.cfg.Server.SSL.ACMEStaging()}
	if current != nil {
		settings.DNSProvider = current.DNSProvider
		settings.Domains = append([]string(nil), current.Domains...)
	}
	if patch.Enabled != nil {
		settings.Enabled = config.Boolean(*patch.Enabled)
	}
	if patch.Email != nil {
		settings.Email = *patch.Email
	}
	if patch.Challenge != nil {
		settings.Challenge = *patch.Challenge
	}
	if patch.Staging != nil {
		settings.Staging = config.Boolean(*patch.Staging)
	}
	if patch.DNSProvider != nil {
		settings.DNSProvider = *patch.DNSProvider
	}
	if patch.Domains != nil {
		settings.Domains = append([]string(nil), (*patch.Domains)...)
	}
	if settings.Challenge == "dns-01" {
		if current != nil {
			var err error
			settings.DNSCredentials, err = current.DecryptedDNSCredentials(s.cfg.Server.Security.EncryptionKey)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "Stored DNS credentials could not be decrypted."})
				return
			}
		}
		if err := customdomain.ValidateDNSProvider(settings.DNSProvider, settings.DNSCredentials); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": err.Error()})
			return
		}
	}
	if err := config.UpdateACMESettings(settings); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": err.Error()})
		return
	}
	if loaded, err := config.LoadFiles(config.GetConfigPath()); err == nil {
		s.cfg.Server.SSL.LetsEncryptSettings = loaded.Server.SSL.LetsEncryptSettings
		s.setGlobalACMEDomains(config.CertificateDomainsForMode(loaded.Server.SSL.LetsEncryptSettings, loaded.Server.Mode))
	}
	domainsOnly := current != nil && settings.Email == current.Email && settings.Challenge == current.Challenge && settings.Staging == current.Staging && settings.Enabled == current.Enabled && settings.DNSProvider == current.DNSProvider
	if !domainsOnly {
		s.setRestartPending([]string{"SSL/ACME settings changed"})
	}
	s.auditRequest(r, "server.ssl_settings_updated", principal.Username, map[string]interface{}{"challenge": settings.Challenge, "dns_provider": settings.DNSProvider})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": s.adminSSLSettingsView(), "restart_required": !domainsOnly}})
}

func (s *Server) adminSSLSettingsView() map[string]any {
	settings := s.cfg.Server.SSL.LetsEncryptSettings
	provider := ""
	if settings != nil {
		provider = settings.DNSProvider
	}
	return map[string]any{
		"enabled": bool(s.cfg.Server.SSL.ACMEEnabled()), "email": s.cfg.Server.SSL.ACMEEmail(),
		"challenge": s.cfg.Server.SSL.ACMEChallenge(), "staging": bool(s.cfg.Server.SSL.ACMEStaging()),
		"dns_provider": provider, "domains": config.CertificateDomainsForMode(settings, s.cfg.Server.Mode),
	}
}

func splitCertificateDomains(value string) []string {
	return strings.FieldsFunc(value, func(character rune) bool {
		return character == ',' || character == '\n' || character == '\r'
	})
}

func (s *Server) handleAdminSSLAPIRenew(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "UNAUTHORIZED", "message": "Authentication is required."})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	certificate, source, err := s.forceGlobalCertificateRenewal(ctx)
	if err != nil {
		if source != "app" {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "CONFLICT", "message": "The active certificate source is " + source + " and cannot be renewed by Postelyra."})
			return
		}
		domain := s.primaryGlobalACMEDomain()
		errorClass := sslRenewalErrorClass(err)
		s.auditRequest(r, "ssl_renewal_failed", principal.Username, map[string]interface{}{"domain": domain, "error_class": errorClass})
		s.notifySSLRenewalFailure(r.Context(), domain, errorClass)
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "RENEWAL_FAILED", "error_class": errorClass, "message": "Certificate renewal failed."})
		return
	}
	domain := s.primaryGlobalACMEDomain()
	s.auditRequest(r, "server.ssl_certificate_renewed", principal.Username, map[string]interface{}{"domain": domain})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"renewed": true, "expires_at": certificate.Leaf.NotAfter.UTC()}})
}

func (s *Server) forceGlobalCertificateRenewal(ctx context.Context) (*tls.Certificate, string, error) {
	s.globalTLSMu.RLock()
	source := normalizedGlobalCertificateSource(s.globalTLSCertSource)
	s.globalTLSMu.RUnlock()
	if source != "app" {
		return nil, source, errors.New("active certificate is not app-managed")
	}
	if !bool(s.cfg.Server.SSL.ACMEEnabled()) {
		return nil, source, errors.New("ACME renewal is disabled")
	}
	domain := s.primaryGlobalACMEDomain()
	if domain == "" {
		return nil, source, errors.New("global ACME has no configured certificate domain")
	}
	var certificate *tls.Certificate
	var err error
	if s.cfg.Server.SSL.ACMEChallenge() == "dns-01" {
		ctx = context.WithValue(ctx, forceGlobalDNSRenewalKey{}, true)
		certificate, err = s.globalDNSCertificate(ctx)
	} else {
		manager := s.globalACMESnapshot()
		if manager == nil || manager.Cache == nil {
			return nil, source, errors.New("global ACME renewal is unavailable")
		}
		if err := manager.Cache.Delete(ctx, domain); err != nil {
			return nil, source, errors.New("global ACME cache could not be refreshed")
		}
		if err := manager.Cache.Delete(ctx, domain+"+rsa"); err != nil {
			return nil, source, errors.New("global ACME cache could not be refreshed")
		}
		manager, err = newGlobalACME(s.db, s.cfg.Server.SSL.ACMEEmail(), s.cfg.Server.FQDN, s.cfg.Server.Security.EncryptionKey, bool(s.cfg.Server.SSL.ACMEStaging()), s.globalACMEDomainSnapshot)
		if err != nil {
			return nil, source, err
		}
		s.setGlobalACME(manager)
		result := make(chan struct {
			certificate *tls.Certificate
			err         error
		}, 1)
		go func() {
			value, issueErr := manager.GetCertificate(&tls.ClientHelloInfo{ServerName: domain})
			if issueErr == nil && ctx.Err() == nil {
				issueErr = s.publishGlobalTLSCertificate(value)
			}
			result <- struct {
				certificate *tls.Certificate
				err         error
			}{certificate: value, err: issueErr}
		}()
		select {
		case renewal := <-result:
			certificate, err = renewal.certificate, renewal.err
		case <-ctx.Done():
			return nil, source, ctx.Err()
		}
	}
	if err != nil {
		return nil, source, err
	}
	if certificate == nil || certificate.Leaf == nil {
		return nil, source, errors.New("renewal returned no certificate")
	}
	if s.cfg.Server.SSL.ACMEChallenge() == "dns-01" {
		if err := s.publishGlobalTLSCertificate(certificate); err != nil {
			return nil, source, err
		}
	}
	return certificate, source, nil
}

func normalizedGlobalCertificateSource(source string) string {
	switch source {
	case "managed":
		return "app"
	case "system":
		return "system"
	case "local", "explicit":
		return "user"
	default:
		return "none"
	}
}

func sslRenewalErrorClass(err error) string {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "timeout"
	}
	return "acme_error"
}

func (s *Server) notifySSLRenewalFailure(ctx context.Context, domain, errorClass string) {
	values := map[string]string{"domain": domain, "error": errorClass, "days_until_expiry": "unknown", "next_retry": "manual retry available"}
	if err := s.notifyAdminEmail(ctx, "ssl_renewal_failed", values); err != nil {
		logger.Warn("failed to send SSL renewal failure notification")
	}
	if err := s.notifyAdminsWebUI(ctx, "ssl_renewal_failed", "error", "SSL renewal failed", "A TLS certificate renewal failed. Review the SSL settings and retry.", "/server/"+s.cfg.Server.AdminPath+"/ssl"); err != nil {
		logger.Warn("failed to store SSL renewal failure notification")
	}
}

type forceGlobalDNSRenewalKey struct{}
