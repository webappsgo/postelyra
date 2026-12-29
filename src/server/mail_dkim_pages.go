package server

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
)

func (s *Server) handleAdminMailDKIM(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	if s.store == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "DKIM storage is not available.")
		return
	}
	domainID, err := parsePositiveID(chi.URLParam(r, "id"))
	orgID, orgErr := parsePositiveID(r.FormValue("org_id"))
	if err != nil || orgErr != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "Choose a valid mail domain and organization.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	domain, err := s.store.GetDomain(ctx, principal, orgID, domainID)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	store, ok := s.store.(DKIMStore)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "DKIM storage is not available.")
		return
	}
	message := queryMessage(r, "created", "The DKIM key was created and its public DNS record is ready.")
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		record, createErr := s.generateMailDKIMKey(ctx, store, domain.ID, r.FormValue("selector"))
		if createErr != nil {
			s.writeStoreError(w, r, createErr)
			return
		}
		s.auditRequest(r, "mail.dkim_key_created", principal.Username, map[string]interface{}{"domain_id": domain.ID, "selector": record.Selector})
		http.Redirect(w, r, r.URL.Path+"?org_id="+strconv.FormatInt(orgID, 10)+"&created=1", http.StatusSeeOther)
		return
	}
	records, recordErr := store.ListMailDNSRecords(ctx, domain.ID, s.cfg.Server.FQDN)
	if recordErr != nil {
		s.writeStoreError(w, r, recordErr)
		return
	}
	fields := []pageField{{Label: "Domain", Value: domain.Domain}}
	for _, record := range records {
		fields = append(fields, pageField{Label: record.Name + " (" + record.Type + ")", Value: record.Value})
	}
	page := adminPageData{Title: "DKIM", Lead: "Generate a signing key and publish the returned public key in DNS. The private key is encrypted at rest and never displayed.", SectionTitle: "Domain signing key", Cards: []pageCard{{ID: "mail-domains", Title: "Mail domains", Body: []string{"Return to the server mail-domain list."}, URL: "/server/" + s.cfg.Server.AdminPath + "/mail/domains"}}, Fields: fields, Message: message, Form: &adminForm{Action: r.URL.Path + "?org_id=" + strconv.FormatInt(orgID, 10), Submit: "Generate DKIM key", Fields: []adminFormField{{Name: "selector", Label: "Selector", Required: true, Value: "mail"}, {Name: "org_id", Type: "hidden", Value: strconv.FormatInt(orgID, 10)}}}}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleOrgMailDomainDNS(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	if s.store == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Domain storage is not available.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := s.store.GetOrganization(ctx, principal, chi.URLParam(r, "slug"))
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	domainID, err := parsePositiveID(chi.URLParam(r, "id"))
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "The mail domain ID is invalid.")
		return
	}
	domain, err := s.store.GetDomain(ctx, principal, org.ID, domainID)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	store, ok := s.store.(DKIMStore)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "DKIM storage is not available.")
		return
	}
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		percentage, parseErr := strconv.Atoi(r.FormValue("percentage"))
		if parseErr != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "The DMARC percentage must be between 0 and 100.")
			return
		}
		if err := store.SaveMailDNSPolicy(ctx, domain.ID, r.FormValue("spf"), r.FormValue("dmarc_policy"), r.FormValue("subdomain_policy"), percentage, r.FormValue("aggregate_address")); err != nil {
			s.writeStoreError(w, r, err)
			return
		}
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	fields := []pageField{{Label: "Domain", Value: domain.Domain}}
	var verificationStatus string
	var verificationExpiry sql.NullInt64
	if s.db != nil && s.db.HasUsersStore() {
		if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT verification_status,verification_expires_at FROM mail_domains WHERE id=? AND org_id=?`), domain.ID, org.ID).Scan(&verificationStatus, &verificationExpiry); err == nil {
			fields = append(fields, pageField{Label: "Ownership verification", Value: verificationStatus})
			if verificationStatus == "pending" && verificationExpiry.Valid && verificationExpiry.Int64 >= time.Now().UTC().Unix() {
				fields = append(fields,
					pageField{Label: "Verification TXT type", Value: "TXT"},
					pageField{Label: "Verification TXT name", Value: "_verify." + domain.Domain},
					pageField{Label: "Verification challenge expires", Value: time.Unix(verificationExpiry.Int64, 0).UTC().Format(time.RFC3339)},
				)
			}
		}
	}
	records, err := store.ListMailDNSRecords(ctx, domain.ID, s.cfg.Server.FQDN)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	for _, record := range records {
		fields = append(fields, pageField{Label: record.Name + " (" + record.Type + ")", Value: record.Value})
	}
	policy, err := store.GetMailDNSPolicy(ctx, domain.ID)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	selected := func(value string, options []string) []formOption {
		result := make([]formOption, 0, len(options))
		for _, option := range options {
			result = append(result, formOption{Value: option, Label: option, Selected: option == value})
		}
		return result
	}
	message := queryMessage(r, "saved", "DNS policy settings were saved.")
	form := &adminForm{Action: r.URL.Path, Submit: "Save DNS policies", Fields: []adminFormField{{Name: "spf", Label: "SPF policy", Value: policy.SPF, Required: true}, {Name: "dmarc_policy", Label: "DMARC policy", Options: selected(policy.DMARCPolicy, []string{"none", "quarantine", "reject"})}, {Name: "subdomain_policy", Label: "DMARC subdomain policy", Options: append([]formOption{{Value: "", Label: "Use domain policy", Selected: policy.SubdomainPolicy == ""}}, selected(policy.SubdomainPolicy, []string{"none", "quarantine", "reject"})...)}, {Name: "percentage", Label: "DMARC percentage", Type: "number", Value: strconv.Itoa(policy.Percentage), Required: true}, {Name: "aggregate_address", Label: "DMARC aggregate report address", Type: "email", Value: policy.AggregateAddress}}}
	page := pageData{Title: "Domain DNS", Description: "DNS data for " + domain.Domain + ".", Lead: "Publish these mail records with your DNS provider. MX is based on the configured server FQDN. SPF defaults to mx -all and DMARC defaults to monitoring mode.", Parent: "/orgs/" + org.Slug + "/mail/domains", ParentLabel: "Mail domains", SectionTitle: "Required mail records", Fields: fields, Message: message, Form: form}
	page.Cards = append(page.Cards, pageCard{ID: "mail-domain-verification", Title: "Domain ownership verification", Body: []string{"Issue a TXT challenge or check the current challenge. Its value is shown once when issued."}, URL: "/orgs/" + org.Slug + "/mail/domains/" + strconv.FormatInt(domain.ID, 10) + "/verify"})
	s.renderPage(w, r, "about", page)
}
