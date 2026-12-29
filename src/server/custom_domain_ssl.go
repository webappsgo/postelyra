package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/customdomain"
)

type customDomainSSLRequest struct {
	Challenge   string            `json:"challenge"`
	Provider    string            `json:"provider,omitempty"`
	Credentials map[string]string `json:"credentials,omitempty"`
}

type customDomainCreateRequest struct {
	Domain string `json:"domain"`
}

type customDomainCreateResponse struct {
	Domain       customdomain.Domain         `json:"domain"`
	Verification customDomainDNSVerification `json:"verification"`
}

type customDomainDNSResponse struct {
	Domain       string                      `json:"domain"`
	Verification customDomainDNSVerification `json:"verification"`
}

type customDomainDNSVerification struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (s *Server) handleUserCustomDomainSSL(w http.ResponseWriter, r *http.Request) {
	t := func(key string) string { return i18n.Translate(i18n.LangFromRequest(r), "custom_domain_ssl."+key) }
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "user" || !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, t("unavailable"))
		return
	}
	s.renderOwnedCustomDomainSSL(w, r, "user", principal.ID, "/users/domains")
}

func (s *Server) handleOrgCustomDomainSSL(w http.ResponseWriter, r *http.Request) {
	org, _, ok := s.customDomainOrg(w, r)
	if !ok {
		return
	}
	s.renderOwnedCustomDomainSSL(w, r, "org", org.ID, "/orgs/"+org.Slug+"/domains")
}

func (s *Server) handleUserCustomDomainSSLRenew(w http.ResponseWriter, r *http.Request) {
	t := func(key string) string { return i18n.Translate(i18n.LangFromRequest(r), "custom_domain_ssl."+key) }
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "user" || !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, t("unavailable"))
		return
	}
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, t("csrf"))
		return
	}
	s.renewOwnedCustomDomainSSL(w, r, "user", principal.ID, "/users/domains")
}

func (s *Server) handleOrgCustomDomainSSLRenew(w http.ResponseWriter, r *http.Request) {
	org, _, ok := s.customDomainOrg(w, r)
	if !ok {
		return
	}
	t := func(key string) string { return i18n.Translate(i18n.LangFromRequest(r), "custom_domain_ssl."+key) }
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, t("csrf"))
		return
	}
	s.renewOwnedCustomDomainSSL(w, r, "org", org.ID, "/orgs/"+org.Slug+"/domains")
}

func (s *Server) renewOwnedCustomDomainSSL(w http.ResponseWriter, r *http.Request, ownerType string, ownerID int64, base string) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	item, err := s.domains.IssueCertificate(ctx, ownerType, ownerID, chi.URLParam(r, "domain"))
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	http.Redirect(w, r, base+"/"+item.Name+"/ssl", http.StatusSeeOther)
}

func (s *Server) renderOwnedCustomDomainSSL(w http.ResponseWriter, r *http.Request, ownerType string, ownerID int64, base string) {
	t := func(key string) string { return i18n.Translate(i18n.LangFromRequest(r), "custom_domain_ssl."+key) }
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	name := chi.URLParam(r, "domain")
	item, err := s.domains.Get(ctx, ownerType, ownerID, name)
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, t("csrf"))
			return
		}
		issueContext, issueCancel := context.WithTimeout(r.Context(), 2*time.Minute)
		provider := strings.TrimSpace(r.FormValue("dns_provider"))
		if provider != "" {
			credentials := make(map[string]string)
			if err := json.Unmarshal([]byte(r.FormValue("dns_credentials")), &credentials); err != nil {
				issueCancel()
				s.writeFailure(w, r, http.StatusBadRequest, t("credentials_invalid"))
				return
			}
			item, err = s.domains.ConfigureDNSChallenge(issueContext, ownerType, ownerID, name, provider, credentials)
			if err != nil {
				issueCancel()
				s.writeCustomDomainError(w, r, err)
				return
			}
		}
		item, err = s.domains.IssueCertificate(issueContext, ownerType, ownerID, name)
		issueCancel()
		if err != nil {
			s.writeCustomDomainError(w, r, err)
			return
		}
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	message := t("managed")
	if item.SSLStatus == "active" && item.SSLExpiresAt != nil {
		message = i18n.TranslateFormat(i18n.LangFromRequest(r), "custom_domain_ssl.expires", map[string]string{"time": s.formatPageTime(r, *item.SSLExpiresAt, false)})
	} else if item.SSLError != "" {
		message = t("failed")
	}
	data := pageData{
		ContentTemplate: "custom-domain-ssl-content", Title: t("title") + " " + item.Name, Description: t("description"),
		Lead:   t("lead"),
		Parent: base + "/" + item.Name, ParentLabel: item.Name, SectionTitle: t("status"),
		Fields:     []pageField{{Label: t("status_label"), Value: item.SSLStatus}, {Label: t("challenge"), Value: item.SSLChallenge}},
		Paragraphs: []string{message, t("dns_help")},
		Form: &adminForm{Action: r.URL.Path, Submit: t("submit"), Fields: []adminFormField{
			{Name: "dns_provider", Label: t("provider"), Options: dnsProviderOptions(item.SSLChallenge, t("automatic"))},
			{Name: "dns_credentials", Label: t("credentials"), Type: "textarea"},
		}},
		SecondaryForm: &adminForm{Action: base + "/" + item.Name + "/ssl/renew", Submit: i18n.Translate(i18n.LangFromRequest(r), "custom_domain_admin.force_ssl_renewal")},
	}
	s.renderPage(w, r, "about", data)
}

func (s *Server) handleUserCustomDomainSSLAPI(w http.ResponseWriter, r *http.Request) {
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if principal.Kind != "user" || !s.customDomainsAvailable() {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A user identity is required.", `Bearer error="insufficient_scope"`)
		return
	}
	s.writeOwnedCustomDomainSSLAPI(w, r, "user", principal.ID)
}

func (s *Server) handleOrgCustomDomainSSLAPI(w http.ResponseWriter, r *http.Request) {
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	org, ok := s.apiCustomDomainOrg(w, r, principal)
	if !ok {
		return
	}
	s.writeOwnedCustomDomainSSLAPI(w, r, "org", org.ID)
}

func (s *Server) writeOwnedCustomDomainSSLAPI(w http.ResponseWriter, r *http.Request, ownerType string, ownerID int64) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	name := chi.URLParam(r, "domain")
	var item customdomain.Domain
	var err error
	if r.Method == http.MethodGet {
		item, err = s.domains.Get(ctx, ownerType, ownerID, name)
	} else {
		var request customDomainSSLRequest
		r.Body = http.MaxBytesReader(w, r.Body, 65536)
		if err = decodeStrictJSON(r, &request); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": map[string]string{"code": "INVALID_REQUEST", "message": "The DNS challenge request is invalid."}})
			return
		}
		request.Challenge = strings.ToLower(strings.TrimSpace(request.Challenge))
		request.Provider = strings.TrimSpace(request.Provider)
		switch request.Challenge {
		case "auto":
			if request.Provider != "" || len(request.Credentials) != 0 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": map[string]string{"code": "INVALID_REQUEST", "message": "DNS provider credentials require the dns-01 challenge."}})
				return
			}
		case "http-01", "tls-alpn-01":
			if s.cfg.Server.SSL.ACMEChallenge() != request.Challenge {
				writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": map[string]string{"code": "INVALID_REQUEST", "message": "The requested ACME challenge is not configured on this server."}})
				return
			}
			if request.Provider != "" || len(request.Credentials) != 0 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": map[string]string{"code": "INVALID_REQUEST", "message": "DNS provider credentials require the dns-01 challenge."}})
				return
			}
		case "dns-01":
			if request.Provider == "" || len(request.Credentials) == 0 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": map[string]string{"code": "INVALID_REQUEST", "message": "The dns-01 challenge requires a provider and credentials."}})
				return
			}
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": map[string]string{"code": "INVALID_REQUEST", "message": "The ACME challenge must be auto, http-01, tls-alpn-01, or dns-01."}})
			return
		}
		if request.Challenge == "dns-01" {
			_, err = s.domains.ConfigureDNSChallenge(ctx, ownerType, ownerID, name, request.Provider, request.Credentials)
			if err != nil {
				s.writeCustomDomainAPIError(w, err)
				return
			}
		}
		item, err = s.domains.IssueCertificate(ctx, ownerType, ownerID, name)
	}
	if err != nil {
		s.writeCustomDomainAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": item})
}

func dnsProviderOptions(selected, automaticLabel string) []formOption {
	providers := customdomain.DNSProviders()
	options := make([]formOption, 0, len(providers)+1)
	options = append(options, formOption{Value: "", Label: automaticLabel, Selected: selected != "dns-01"})
	for _, provider := range providers {
		options = append(options, formOption{Value: provider, Label: provider, Selected: strings.EqualFold(provider, selected)})
	}
	return options
}

func (s *Server) handleAdminCustomDomainSSLRenewAPI(w http.ResponseWriter, r *http.Request) {
	if !s.customDomainsAvailable() {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Custom domains are unavailable.", "")
		return
	}
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	item, err := s.domains.IssueCertificateAny(ctx, chi.URLParam(r, "domain"), principal.ID)
	if err != nil {
		s.writeCustomDomainAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": item})
}
