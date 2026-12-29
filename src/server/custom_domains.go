package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/customdomain"
)

func (s *Server) customDomainsAvailable() bool {
	return s.domains != nil
}

func (s *Server) renderInactiveCustomDomainStatus(w http.ResponseWriter, r *http.Request, item customdomain.Domain) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "custom_domain_pages."+key) }
	data := pageData{
		Title: t("inactive_title"), Description: t("inactive_description"), Lead: t("inactive_lead"),
		SectionTitle: t("inactive_section"),
		Fields: []pageField{
			{Label: t("domain"), Value: item.Name},
			{Label: t("status"), Value: item.Status},
			{Label: t("verification"), Value: item.VerificationStatus},
			{Label: t("ssl"), Value: item.SSLStatus},
		},
		Paragraphs: []string{t("inactive_help")},
	}
	s.renderPageStatus(w, r, "about", data, http.StatusServiceUnavailable)
}

func (s *Server) requireCustomDomainsAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.auth == nil {
			writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
			return
		}
		principal, ok := s.apiPrincipalForRequest(r)
		if !ok {
			s.rejectInvalidBearer(w, r)
			return
		}
		if principal.Kind != "user" && principal.Kind != "org" && principal.Kind != "admin" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "An authorized account is required.", `Bearer error="insufficient_scope"`)
			return
		}
		if principal.Scope != "global" && principal.Scope != "read-write" && principal.Scope != "read" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token does not allow custom-domain operations.", `Bearer error="insufficient_scope"`)
			return
		}
		if principal.Scope == "read" && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token allows read-only custom-domain access.", `Bearer error="insufficient_scope"`)
			return
		}
		ctx := context.WithValue(r.Context(), apiPrincipalContextKey{}, principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) handleUserCustomDomains(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "user" {
		s.writeFailure(w, r, http.StatusForbidden, "A user account is required.")
		return
	}
	if !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, "Custom domains are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	items, err := s.domains.List(ctx, "user", principal.ID)
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	lang := i18n.LangFromRequest(r)
	s.renderCustomDomainList(w, r, i18n.Translate(lang, "custom_domain_pages.custom_domains"), "", "", "/users/domains", items)
}

func (s *Server) handleUserCustomDomainAdd(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "user" || !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, "Custom domains are unavailable.")
		return
	}
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		item, _, err := s.domains.Create(ctx, "user", principal.ID, r.FormValue("domain"))
		cancel()
		if err != nil {
			s.writeCustomDomainError(w, r, err)
			return
		}
		http.Redirect(w, r, "/users/domains/"+item.Name, http.StatusSeeOther)
		return
	}
	s.renderCustomDomainAddPage(w, r, "/users", i18n.Translate(i18n.LangFromRequest(r), "custom_domain_pages.account"), "/users/domains")
}

func (s *Server) handleUserCustomDomainDeleteConfirm(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "user" || !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, "Custom domain not found.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	item, err := s.domains.Get(ctx, "user", principal.ID, chi.URLParam(r, "domain"))
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	s.renderCustomDomainDeleteConfirmation(w, r, item, "/users/domains")
}

func (s *Server) handleUserCustomDomain(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "user" || !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, "Custom domain not found.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	name := chi.URLParam(r, "domain")
	item, err := s.domains.Get(ctx, "user", principal.ID, name)
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	s.renderCustomDomainWithVerification(w, r, ctx, "user", principal.ID, item, "/users/domains")
}

func (s *Server) handleUserCustomDomainDNS(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "user" || !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, "Custom domain not found.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	item, err := s.domains.Get(ctx, "user", principal.ID, chi.URLParam(r, "domain"))
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	token, tokenErr := s.domains.VerificationToken(ctx, "user", principal.ID, item.Name)
	if tokenErr != nil && !errors.Is(tokenErr, customdomain.ErrConflict) && !errors.Is(tokenErr, customdomain.ErrExpired) {
		s.writeCustomDomainError(w, r, tokenErr)
		return
	}
	s.renderCustomDomainDNSPage(w, r, item, token, "/users/domains")
}

func (s *Server) handleUserCustomDomainVerify(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "user" || !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, "Custom domain not found.")
		return
	}
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	item, err := s.domains.Verify(ctx, "user", principal.ID, chi.URLParam(r, "domain"))
	if err != nil {
		if item.ID != 0 {
			s.renderCustomDomainPage(w, r, item, "", "/users/domains")
			return
		}
		s.writeCustomDomainError(w, r, err)
		return
	}
	http.Redirect(w, r, "/users/domains/"+item.Name, http.StatusSeeOther)
}

func (s *Server) handleUserCustomDomainDelete(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "user" || !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, "Custom domain not found.")
		return
	}
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	if !s.requireCustomDomainConfirmation(w, r, chi.URLParam(r, "domain")) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.domains.Delete(ctx, "user", principal.ID, chi.URLParam(r, "domain")); err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	http.Redirect(w, r, "/users/domains", http.StatusSeeOther)
}

func (s *Server) handleOrgCustomDomains(w http.ResponseWriter, r *http.Request) {
	org, _, ok := s.customDomainOrg(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	items, err := s.domains.List(ctx, "org", org.ID)
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	lang := i18n.LangFromRequest(r)
	s.renderCustomDomainList(w, r, i18n.Translate(lang, "custom_domain_pages.custom_domains"), "", "", "/orgs/"+org.Slug+"/domains", items)
}

func (s *Server) handleOrgCustomDomainAdd(w http.ResponseWriter, r *http.Request) {
	org, _, ok := s.customDomainOrg(w, r)
	if !ok {
		return
	}
	base := "/orgs/" + org.Slug + "/domains"
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		item, _, err := s.domains.Create(ctx, "org", org.ID, r.FormValue("domain"))
		cancel()
		if err != nil {
			s.writeCustomDomainError(w, r, err)
			return
		}
		http.Redirect(w, r, base+"/"+item.Name, http.StatusSeeOther)
		return
	}
	s.renderCustomDomainAddPage(w, r, "/orgs/"+org.Slug, org.Name, base)
}

func (s *Server) handleOrgCustomDomainDeleteConfirm(w http.ResponseWriter, r *http.Request) {
	org, _, ok := s.customDomainOrg(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	name := chi.URLParam(r, "domain")
	item, err := s.domains.Get(ctx, "org", org.ID, name)
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	s.renderCustomDomainDeleteConfirmation(w, r, item, "/orgs/"+org.Slug+"/domains")
}

func (s *Server) handleOrgCustomDomain(w http.ResponseWriter, r *http.Request) {
	org, _, ok := s.customDomainOrg(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	name := chi.URLParam(r, "domain")
	item, err := s.domains.Get(ctx, "org", org.ID, name)
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	base := "/orgs/" + org.Slug + "/domains"
	s.renderCustomDomainWithVerification(w, r, ctx, "org", org.ID, item, base)
}

func (s *Server) handleOrgCustomDomainDNS(w http.ResponseWriter, r *http.Request) {
	org, _, ok := s.customDomainOrg(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	item, err := s.domains.Get(ctx, "org", org.ID, chi.URLParam(r, "domain"))
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	token, tokenErr := s.domains.VerificationToken(ctx, "org", org.ID, item.Name)
	if tokenErr != nil && !errors.Is(tokenErr, customdomain.ErrConflict) && !errors.Is(tokenErr, customdomain.ErrExpired) {
		s.writeCustomDomainError(w, r, tokenErr)
		return
	}
	s.renderCustomDomainDNSPage(w, r, item, token, "/orgs/"+org.Slug+"/domains")
}

func (s *Server) handleOrgCustomDomainVerify(w http.ResponseWriter, r *http.Request) {
	org, _, ok := s.customDomainOrg(w, r)
	if !ok {
		return
	}
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	item, err := s.domains.Verify(ctx, "org", org.ID, chi.URLParam(r, "domain"))
	if err != nil {
		if item.ID != 0 {
			s.renderCustomDomainPage(w, r, item, "", "/orgs/"+org.Slug+"/domains")
			return
		}
		s.writeCustomDomainError(w, r, err)
		return
	}
	http.Redirect(w, r, "/orgs/"+org.Slug+"/domains/"+item.Name, http.StatusSeeOther)
}

func (s *Server) handleOrgCustomDomainDelete(w http.ResponseWriter, r *http.Request) {
	org, _, ok := s.customDomainOrg(w, r)
	if !ok {
		return
	}
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	if !s.requireCustomDomainConfirmation(w, r, chi.URLParam(r, "domain")) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.domains.Delete(ctx, "org", org.ID, chi.URLParam(r, "domain")); err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	http.Redirect(w, r, "/orgs/"+org.Slug+"/domains", http.StatusSeeOther)
}

func (s *Server) customDomainOrg(w http.ResponseWriter, r *http.Request) (OrganizationView, Principal, bool) {
	principal, ok := s.auth.Authenticate(r)
	if !ok || s.store == nil || !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, "Organization custom domain not found.")
		return OrganizationView{}, Principal{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := s.store.GetOrganization(ctx, principal, chi.URLParam(r, "slug"))
	if err != nil {
		s.writeStoreError(w, r, err)
		return OrganizationView{}, Principal{}, false
	}
	if principal.Kind != "user" || (org.Role != "owner" && org.Role != "admin") {
		s.writeFailure(w, r, http.StatusNotFound, "Organization custom domain not found.")
		return OrganizationView{}, Principal{}, false
	}
	return org, principal, true
}

func (s *Server) renderCustomDomainList(w http.ResponseWriter, r *http.Request, title, parent, parentLabel, base string, items []customdomain.Domain) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "custom_domain_pages."+key) }
	rows := make([][]string, 0, len(items))
	cards := make([]pageCard, 0, len(items))
	for _, item := range items {
		verification := translatedDomainStatus(func(key string) string { return i18n.Translate(lang, "custom_domain_admin."+key) }, item.VerificationStatus)
		ssl := translatedDomainStatus(func(key string) string { return i18n.Translate(lang, "custom_domain_admin."+key) }, item.SSLStatus)
		rows = append(rows, []string{item.Name, verification, ssl})
		cards = append(cards, pageCard{ID: "custom-domain-" + strconv.FormatInt(item.ID, 10), Title: item.Name, Body: []string{t("verification") + ": " + verification, t("ssl") + ": " + ssl}, URL: base + "/" + item.Name})
	}
	cards = append(cards, pageCard{ID: "custom-domain-add", Title: t("add"), Body: []string{t("connect")}, URL: base + "/add"})
	data := pageData{ContentTemplate: "custom-domain-list-content", Title: title, Description: t("description"), Lead: t("lead"), Parent: parent, ParentLabel: parentLabel, SectionTitle: t("custom_domains"), Headers: []string{t("domain"), t("verification"), t("ssl")}, Rows: rows, Cards: cards}
	if len(rows) == 0 {
		data.ListEmpty = t("empty")
	}
	s.renderPage(w, r, "about", data)
}

func (s *Server) renderCustomDomainAddPage(w http.ResponseWriter, r *http.Request, parent, parentLabel, base string) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "custom_domain_pages."+key) }
	data := pageData{ContentTemplate: "custom-domain-add-content", Title: t("add_title"), Description: t("add_description"), Lead: t("add_lead"), Parent: parent, ParentLabel: parentLabel, SectionTitle: t("domain_name"), Form: &adminForm{Action: base + "/add", Submit: t("add"), Fields: []adminFormField{{Name: "domain", Label: t("domain_name"), Type: "text", Required: true}}}}
	s.renderPage(w, r, "about", data)
}

func (s *Server) renderCustomDomainDeleteConfirmation(w http.ResponseWriter, r *http.Request, item customdomain.Domain, base string) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "custom_domain_pages."+key) }
	data := pageData{ContentTemplate: "custom-domain-delete-content", Title: t("remove"), Description: t("remove_description"), Lead: t("remove_lead"), Parent: base + "/" + item.Name, ParentLabel: item.Name, SectionTitle: t("remove_section"), Paragraphs: []string{t("domain") + ": " + item.Name}, Form: &adminForm{Action: base + "/" + item.Name + "/delete", Submit: t("remove"), Fields: []adminFormField{{Name: "confirm", Label: t("confirm_domain"), Required: true}}}}
	s.renderPage(w, r, "about", data)
}

func (s *Server) renderCustomDomainWithVerification(w http.ResponseWriter, r *http.Request, ctx context.Context, ownerType string, ownerID int64, item customdomain.Domain, base string) {
	token, err := s.domains.VerificationToken(ctx, ownerType, ownerID, item.Name)
	if err != nil && !errors.Is(err, customdomain.ErrConflict) && !errors.Is(err, customdomain.ErrExpired) {
		s.writeCustomDomainError(w, r, err)
		return
	}
	s.renderCustomDomainPage(w, r, item, token, base)
}

func (s *Server) renderCustomDomainPage(w http.ResponseWriter, r *http.Request, item customdomain.Domain, token, base string) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "custom_domain_pages."+key) }
	status := func(value string) string {
		return translatedDomainStatus(func(key string) string { return i18n.Translate(lang, "custom_domain_admin."+key) }, value)
	}
	fields := []pageField{{Label: t("domain"), Value: item.Name}, {Label: t("verification"), Value: status(item.VerificationStatus)}, {Label: t("status"), Value: status(item.Status)}, {Label: t("ssl"), Value: status(item.SSLStatus)}}
	if token != "" {
		fields = append(fields, pageField{Label: t("dns_type"), Value: "TXT"}, pageField{Label: t("dns_name"), Value: "_verify." + item.Name}, pageField{Label: t("dns_value"), Value: token, CopyTarget: "custom-domain-verification-record", CopyLabel: t("copy_record"), CopiedLabel: t("record_copied"), CopyFailure: t("record_copy_failed")})
	}
	dnsTitle := i18n.TranslateFormat(lang, "custom_domain_pages.dns_title", map[string]string{"domain": item.Name})
	data := pageData{ContentTemplate: "custom-domain-detail-content", Title: item.Name, Description: t("detail_description"), Lead: t("detail_lead"), Parent: base, ParentLabel: t("custom_domains"), SectionTitle: t("detail_section"), Fields: fields, Cards: []pageCard{{ID: "custom-domain-dns", Title: dnsTitle, Body: []string{t("dns_lead")}, URL: base + "/" + item.Name + "/dns"}, {ID: "custom-domain-ssl", Title: t("ssl_certificate"), Body: []string{t("ssl_view")}, URL: base + "/" + item.Name + "/ssl"}}}
	formFields := []adminFormField{}
	if item.VerificationStatus == "pending" {
		formFields = append(formFields, adminFormField{Name: "operation", Type: "hidden", Value: "verify"})
	}
	if len(formFields) > 0 {
		data.Form = &adminForm{Action: base + "/" + item.Name + "/verify", Submit: t("check"), Fields: formFields}
	}
	data.Cards = append(data.Cards, pageCard{ID: "custom-domain-delete", Title: t("remove"), Body: []string{t("review_remove")}, URL: base + "/" + item.Name + "/delete"})
	s.renderPage(w, r, "about", data)
}

func (s *Server) renderCustomDomainDNSPage(w http.ResponseWriter, r *http.Request, item customdomain.Domain, token, base string) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "custom_domain_pages."+key) }
	status := translatedDomainStatus(func(key string) string { return i18n.Translate(lang, "custom_domain_admin."+key) }, item.VerificationStatus)
	fields := []pageField{{Label: t("domain"), Value: item.Name}, {Label: t("verification"), Value: status}}
	if token != "" {
		fields = append(fields, pageField{Label: t("dns_type"), Value: "TXT"}, pageField{Label: t("dns_name"), Value: "_verify." + item.Name}, pageField{Label: t("dns_value"), Value: token, CopyTarget: "custom-domain-verification-record", CopyLabel: t("copy_record"), CopiedLabel: t("record_copied"), CopyFailure: t("record_copy_failed")})
	}
	data := pageData{ContentTemplate: "custom-domain-dns-content", Title: i18n.TranslateFormat(lang, "custom_domain_pages.dns_title", map[string]string{"domain": item.Name}), Description: t("detail_description"), Lead: t("dns_lead"), Parent: base + "/" + item.Name, ParentLabel: item.Name, SectionTitle: t("detail_section"), Fields: fields}
	if item.VerificationStatus == "pending" {
		data.Form = &adminForm{Action: base + "/" + item.Name + "/verify", Submit: t("check")}
	}
	s.renderPage(w, r, "about", data)
}

func (s *Server) requireCustomDomainConfirmation(w http.ResponseWriter, r *http.Request, name string) bool {
	if r.FormValue("confirm") == name {
		return true
	}
	s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(i18n.LangFromRequest(r), "custom_domain_pages.confirm_invalid"))
	return false
}

func (s *Server) handleAdminCustomDomains(w http.ResponseWriter, r *http.Request) {
	if !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, "Custom domains are unavailable.")
		return
	}
	items, err := s.domains.ListAll(r.Context())
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	base := "/server/" + s.cfg.Server.AdminPath + "/domains"
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "custom_domain_admin."+key) }
	rows := make([][]string, 0, len(items))
	cards := make([]pageCard, 0, len(items))
	for _, item := range items {
		owner := item.OwnerType
		if owner == "user" || owner == "organization" || owner == "org" {
			owner = t("owner_" + owner)
		}
		status := translatedDomainStatus(t, item.Status)
		verification := translatedDomainStatus(t, item.VerificationStatus)
		ssl := translatedDomainStatus(t, item.SSLStatus)
		rows = append(rows, []string{item.Name, owner, strconv.FormatInt(item.OwnerID, 10), status, verification, ssl})
		body := i18n.TranslateFormat(lang, "custom_domain_admin.owner_summary", map[string]string{"owner": owner, "id": strconv.FormatInt(item.OwnerID, 10)})
		body += " · " + i18n.TranslateFormat(lang, "custom_domain_admin.status_summary", map[string]string{"status": status, "verification": verification, "ssl": ssl})
		cards = append(cards, pageCard{ID: "custom-domain-" + strconv.FormatInt(item.ID, 10), Title: item.Name, Body: []string{body}, URL: base + "/" + item.Name})
	}
	data := adminPageData{Title: t("title"), Lead: t("lead"), Path: base, SectionTitle: t("title"), Headers: []string{t("domain"), t("owner_type"), t("owner_id"), t("status"), t("verification"), t("ssl")}, Rows: rows, Cards: cards, ListEmpty: t("empty")}
	s.renderAdminPage(w, r, data)
}

func (s *Server) handleAdminCustomDomain(w http.ResponseWriter, r *http.Request) {
	if !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, "Custom domains are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	item, err := s.domains.GetAny(ctx, chi.URLParam(r, "domain"))
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	audit, err := s.domains.AuditEntries(ctx, item.ID, 100)
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "custom_domain_admin."+key) }
	rows := make([][]string, 0, len(audit))
	for _, event := range audit {
		actor := translateDomainActor(t, event.ActorType)
		if event.ActorID != nil {
			actor += " " + strconv.FormatInt(*event.ActorID, 10)
		}
		rows = append(rows, []string{s.formatPageTime(r, event.CreatedAt, false), translateDomainAction(t, event.Action), actor, event.Details})
	}
	base := "/server/" + s.cfg.Server.AdminPath + "/domains"
	owner := item.OwnerType
	if owner == "user" || owner == "organization" || owner == "org" {
		owner = t("owner_" + owner)
	}
	data := adminPageData{Title: item.Name, Lead: t("detail_lead"), Path: base + "/" + item.Name, SectionTitle: t("detail_section"), Headers: []string{t("time"), t("action"), t("actor"), t("details")}, Rows: rows, ListEmpty: t("audit_empty"), Fields: []pageField{{Label: t("owner"), Value: owner + " " + strconv.FormatInt(item.OwnerID, 10)}, {Label: t("status"), Value: translatedDomainStatus(t, item.Status)}, {Label: t("verification"), Value: translatedDomainStatus(t, item.VerificationStatus)}, {Label: t("ssl"), Value: translatedDomainStatus(t, item.SSLStatus)}}, Form: &adminForm{Action: base + "/" + item.Name + "/suspend", Submit: t("suspend"), Fields: []adminFormField{{Name: "reason", Label: t("suspension_reason"), Options: []formOption{{Value: "abuse", Label: t("reason_abuse")}, {Value: "tos_violation", Label: t("reason_terms")}, {Value: "billing", Label: t("reason_billing")}, {Value: "security", Label: t("reason_security")}, {Value: "admin_request", Label: t("reason_admin")}}}}}, SecondaryForm: &adminForm{Action: base + "/" + item.Name + "/unsuspend", Submit: t("unsuspend")}, TertiaryForm: &adminForm{Action: base + "/" + item.Name + "/delete", Submit: t("force_delete"), Fields: []adminFormField{{Name: "confirm", Label: i18n.Translate(lang, "custom_domain_pages.confirm_domain"), Required: true}}}}
	s.renderAdminPage(w, r, data)
}

func (s *Server) handleAdminCustomDomainAudit(w http.ResponseWriter, r *http.Request) {
	if !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, "Custom domains are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	entries, err := s.domains.AuditAll(ctx, 500)
	if err != nil {
		s.writeCustomDomainError(w, r, err)
		return
	}
	rows := make([][]string, 0, len(entries))
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "custom_domain_admin."+key) }
	for _, entry := range entries {
		actor := translateDomainActor(t, entry.ActorType)
		if entry.ActorID != nil {
			actor += " " + strconv.FormatInt(*entry.ActorID, 10)
		}
		rows = append(rows, []string{s.formatPageTime(r, entry.CreatedAt, false), entry.Domain, translateDomainAction(t, entry.Action), actor, entry.Details})
	}
	base := "/server/" + s.cfg.Server.AdminPath + "/domains"
	data := adminPageData{Title: t("audit_title"), Lead: t("audit_lead"), Path: base + "/audit", SectionTitle: t("recent_events"), Headers: []string{t("time"), t("domain"), t("action"), t("actor"), t("details")}, Rows: rows, ListEmpty: t("audit_empty")}
	s.renderAdminPage(w, r, data)
}

func translatedDomainStatus(translate func(string) string, status string) string {
	key := "status_" + strings.ReplaceAll(status, "-", "_")
	switch status {
	case "active", "pending", "suspended", "failed", "verified", "unverified", "disabled", "not_configured", "unavailable", "requested", "expired":
		return translate(key)
	default:
		return status
	}
}

func translateDomainActor(translate func(string) string, actor string) string {
	switch actor {
	case "admin", "user", "organization", "system":
		return translate("actor_" + actor)
	default:
		return actor
	}
}

func translateDomainAction(translate func(string) string, action string) string {
	switch action {
	case "created", "verified", "suspended", "unsuspended", "deleted", "ssl_renewed", "ssl_failed":
		return translate("event_" + action)
	default:
		return action
	}
}

func (s *Server) handleAdminCustomDomainAction(w http.ResponseWriter, r *http.Request) {
	if !s.customDomainsAvailable() {
		s.writeFailure(w, r, http.StatusNotFound, "Custom domains are unavailable.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "A Server Admin account is required.")
		return
	}
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	action := strings.TrimSuffix(r.URL.Path, "/")
	action = action[strings.LastIndex(action, "/")+1:]
	name := chi.URLParam(r, "domain")
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	switch action {
	case "suspend":
		reason := r.FormValue("reason")
		if !validDomainSuspensionReason(reason) {
			s.writeFailure(w, r, http.StatusBadRequest, "Choose a valid suspension reason.")
			return
		}
		if err := s.domains.SetAdminStatus(ctx, name, "suspended", reason, principal.ID); err != nil {
			s.writeCustomDomainError(w, r, err)
			return
		}
	case "unsuspend":
		if err := s.domains.SetAdminStatus(ctx, name, "active", "", principal.ID); err != nil {
			s.writeCustomDomainError(w, r, err)
			return
		}
	case "delete":
		if !s.requireCustomDomainConfirmation(w, r, name) {
			return
		}
		if err := s.domains.DeleteAny(ctx, name, principal.ID); err != nil {
			s.writeCustomDomainError(w, r, err)
			return
		}
	default:
		s.writeFailure(w, r, http.StatusBadRequest, "Choose a valid custom-domain action.")
		return
	}
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/domains", http.StatusSeeOther)
}

func validDomainSuspensionReason(reason string) bool {
	switch reason {
	case "abuse", "tos_violation", "billing", "security", "admin_request":
		return true
	default:
		return false
	}
}

func (s *Server) handleAdminCustomDomainsAPI(w http.ResponseWriter, r *http.Request) {
	if !s.customDomainsAvailable() {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Custom domains are unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	items, err := s.domains.ListAll(ctx)
	if err != nil {
		s.writeCustomDomainAPIError(w, err)
		return
	}
	page, perPage := 1, 50
	if value, parseErr := strconv.Atoi(r.URL.Query().Get("page")); parseErr == nil && value > 0 {
		page = value
	}
	if value, parseErr := strconv.Atoi(r.URL.Query().Get("per_page")); parseErr == nil && value > 0 {
		perPage = value
	}
	if perPage > 100 {
		perPage = 100
	}
	maxPage := (len(items) + perPage - 1) / perPage
	if maxPage < 1 {
		maxPage = 1
	}
	if page > maxPage {
		page = maxPage
	}
	start := (page - 1) * perPage
	end := start + perPage
	if end > len(items) {
		end = len(items)
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": items[start:end], "pagination": map[string]int{"page": page, "per_page": perPage, "total": len(items)}})
}

func (s *Server) handleAdminCustomDomainAPI(w http.ResponseWriter, r *http.Request) {
	if !s.customDomainsAvailable() {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Custom domains are unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	name := chi.URLParam(r, "domain")
	if r.Method == http.MethodDelete {
		principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
		if err := s.domains.DeleteAny(ctx, name, principal.ID); err != nil {
			s.writeCustomDomainAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]string{"domain": name, "status": "deleted"}})
		return
	}
	item, err := s.domains.GetAny(ctx, name)
	if err != nil {
		s.writeCustomDomainAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": item})
}

func (s *Server) handleAdminCustomDomainSuspendAPI(w http.ResponseWriter, r *http.Request) {
	if !s.customDomainsAvailable() {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Custom domains are unavailable.", "")
		return
	}
	var input struct {
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "A valid suspension reason is required.", "")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) || !validDomainSuspensionReason(input.Reason) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "A valid suspension reason is required.", "")
		return
	}
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.domains.SetAdminStatus(ctx, chi.URLParam(r, "domain"), "suspended", input.Reason, principal.ID); err != nil {
		s.writeCustomDomainAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]string{"domain": chi.URLParam(r, "domain"), "status": "suspended", "reason": input.Reason}})
}

func (s *Server) handleAdminCustomDomainUnsuspendAPI(w http.ResponseWriter, r *http.Request) {
	if !s.customDomainsAvailable() {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Custom domains are unavailable.", "")
		return
	}
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.domains.SetAdminStatus(ctx, chi.URLParam(r, "domain"), "active", "", principal.ID); err != nil {
		s.writeCustomDomainAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]string{"domain": chi.URLParam(r, "domain"), "status": "active"}})
}

func (s *Server) handleUserCustomDomainsAPI(w http.ResponseWriter, r *http.Request) {
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if principal.Kind != "user" || !s.customDomainsAvailable() {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A user identity is required.", `Bearer error="insufficient_scope"`)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		items, err := s.domains.List(ctx, "user", principal.ID)
		if err != nil {
			s.writeCustomDomainAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": items})
		return
	}
	var input struct {
		Domain string `json:"domain"`
	}
	if err := decodeCustomDomainInput(w, r, &input); err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The custom-domain request body is invalid.", "")
		return
	}
	item, token, err := s.domains.Create(ctx, "user", principal.ID, input.Domain)
	if err != nil {
		s.writeCustomDomainAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"success": true, "data": map[string]any{"domain": item, "verification": map[string]string{"type": "TXT", "name": "_verify." + item.Name, "value": token}}})
}

func (s *Server) handleUserCustomDomainAPI(w http.ResponseWriter, r *http.Request) {
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if principal.Kind != "user" || !s.customDomainsAvailable() {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A user identity is required.", `Bearer error="insufficient_scope"`)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	name := chi.URLParam(r, "domain")
	if r.Method == http.MethodDelete {
		if err := s.domains.Delete(ctx, "user", principal.ID, name); err != nil {
			s.writeCustomDomainAPIError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	item, err := s.domains.Get(ctx, "user", principal.ID, name)
	if err != nil {
		s.writeCustomDomainAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": item})
}

func (s *Server) handleUserCustomDomainDNSAPI(w http.ResponseWriter, r *http.Request) {
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	s.writeCustomDomainDNSAPI(w, r, "user", principal.ID)
}

func (s *Server) handleUserCustomDomainVerifyAPI(w http.ResponseWriter, r *http.Request) {
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	s.verifyCustomDomainAPI(w, r, "user", principal.ID)
}

func (s *Server) handleOrgCustomDomainsAPI(w http.ResponseWriter, r *http.Request) {
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	org, ok := s.apiCustomDomainOrg(w, r, principal)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		items, err := s.domains.List(ctx, "org", org.ID)
		if err != nil {
			s.writeCustomDomainAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": items})
		return
	}
	var input struct {
		Domain string `json:"domain"`
	}
	if err := decodeCustomDomainInput(w, r, &input); err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The custom-domain request body is invalid.", "")
		return
	}
	item, token, err := s.domains.Create(ctx, "org", org.ID, input.Domain)
	if err != nil {
		s.writeCustomDomainAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"success": true, "data": map[string]any{"domain": item, "verification": map[string]string{"type": "TXT", "name": "_verify." + item.Name, "value": token}}})
}

func (s *Server) handleOrgCustomDomainAPI(w http.ResponseWriter, r *http.Request) {
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	org, ok := s.apiCustomDomainOrg(w, r, principal)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	name := chi.URLParam(r, "domain")
	if r.Method == http.MethodDelete {
		if err := s.domains.Delete(ctx, "org", org.ID, name); err != nil {
			s.writeCustomDomainAPIError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	item, err := s.domains.Get(ctx, "org", org.ID, name)
	if err != nil {
		s.writeCustomDomainAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": item})
}

func (s *Server) handleOrgCustomDomainDNSAPI(w http.ResponseWriter, r *http.Request) {
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	org, ok := s.apiCustomDomainOrg(w, r, principal)
	if ok {
		s.writeCustomDomainDNSAPI(w, r, "org", org.ID)
	}
}

func (s *Server) handleOrgCustomDomainVerifyAPI(w http.ResponseWriter, r *http.Request) {
	principal, _ := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	org, ok := s.apiCustomDomainOrg(w, r, principal)
	if ok {
		s.verifyCustomDomainAPI(w, r, "org", org.ID)
	}
}

func (s *Server) apiCustomDomainOrg(w http.ResponseWriter, r *http.Request, principal Principal) (OrganizationView, bool) {
	if principal.Kind != "user" {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "An organization owner or admin user identity is required.", `Bearer error="insufficient_scope"`)
		return OrganizationView{}, false
	}
	if s.store == nil || !s.customDomainsAvailable() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization custom-domain storage is unavailable.", "")
		return OrganizationView{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := s.store.GetOrganization(ctx, principal, chi.URLParam(r, "slug"))
	if err != nil {
		if errors.Is(err, ErrResourceNotFound) || errors.Is(err, ErrAccessDenied) {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The organization was not found.", "")
			return OrganizationView{}, false
		}
		s.writeCustomDomainAPIError(w, err)
		return OrganizationView{}, false
	}
	if org.Role != "owner" && org.Role != "admin" {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "Organization owners or admins are required.", `Bearer error="insufficient_scope"`)
		return OrganizationView{}, false
	}
	return org, true
}

func (s *Server) writeCustomDomainDNSAPI(w http.ResponseWriter, r *http.Request, ownerType string, ownerID int64) {
	if !s.customDomainsAvailable() {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Custom domains are unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	name := chi.URLParam(r, "domain")
	item, err := s.domains.Get(ctx, ownerType, ownerID, name)
	if err != nil {
		s.writeCustomDomainAPIError(w, err)
		return
	}
	token, err := s.domains.VerificationToken(ctx, ownerType, ownerID, name)
	if err != nil && !errors.Is(err, customdomain.ErrConflict) {
		s.writeCustomDomainAPIError(w, err)
		return
	}
	data := map[string]any{"domain": item.Name, "verification": map[string]any{"type": "TXT", "name": "_verify." + item.Name, "value": token}}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": data})
}

func (s *Server) verifyCustomDomainAPI(w http.ResponseWriter, r *http.Request, ownerType string, ownerID int64) {
	if !s.customDomainsAvailable() {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Custom domains are unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	item, err := s.domains.Verify(ctx, ownerType, ownerID, chi.URLParam(r, "domain"))
	if err != nil {
		if errors.Is(err, customdomain.ErrExpired) {
			s.writeCustomDomainAPIError(w, err)
			return
		}
		if item.ID != 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"success": false, "data": item, "error": map[string]string{"code": "VERIFICATION_PENDING", "message": "The required TXT record has not been found."}})
			return
		}
		s.writeCustomDomainAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": item})
}

func (s *Server) writeCustomDomainError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, customdomain.ErrInvalid):
		s.writeFailure(w, r, http.StatusBadRequest, "Enter a valid custom domain.")
	case errors.Is(err, customdomain.ErrReserved):
		s.writeFailure(w, r, http.StatusBadRequest, "This custom domain is reserved or blocked.")
	case errors.Is(err, customdomain.ErrDenied):
		s.writeFailure(w, r, http.StatusForbidden, "You cannot manage that custom domain.")
	case errors.Is(err, customdomain.ErrNotFound):
		s.writeFailure(w, r, http.StatusNotFound, "The custom domain was not found or is invalid.")
	case errors.Is(err, customdomain.ErrConflict):
		s.writeFailure(w, r, http.StatusConflict, "The custom domain already exists or is verified.")
	case errors.Is(err, customdomain.ErrLimit):
		s.writeFailure(w, r, http.StatusBadRequest, "The custom-domain limit for this account has been reached.")
	case errors.Is(err, customdomain.ErrExpired):
		s.writeFailure(w, r, http.StatusGone, "The verification token expired. Remove and add the domain to request a new token.")
	case errors.Is(err, customdomain.ErrNotVerified):
		s.writeFailure(w, r, http.StatusConflict, "Verify domain ownership before activating this domain.")
	case errors.Is(err, customdomain.ErrSSLRequired):
		s.writeFailure(w, r, http.StatusConflict, "An active SSL certificate is required before activating this domain.")
	case errors.Is(err, customdomain.ErrSSLUnavailable):
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Automatic certificate issuance is unavailable for this domain.")
	case errors.Is(err, customdomain.ErrDomainUnavailable):
		s.writeFailure(w, r, http.StatusForbidden, "This custom domain is not available for certificate issuance.")
	default:
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The custom-domain request could not be completed.")
	}
}

func (s *Server) writeCustomDomainAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, customdomain.ErrInvalid):
		writeBearerError(w, http.StatusBadRequest, "DOMAIN_INVALID", "The custom-domain format is invalid.", "")
	case errors.Is(err, customdomain.ErrReserved):
		writeBearerError(w, http.StatusBadRequest, "DOMAIN_RESERVED", "The custom domain is reserved or blocked.", "")
	case errors.Is(err, customdomain.ErrDenied):
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "The requested custom domain is not owned by this identity.", `Bearer error="insufficient_scope"`)
	case errors.Is(err, customdomain.ErrNotFound):
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The custom domain was not found or is invalid.", "")
	case errors.Is(err, customdomain.ErrConflict):
		writeBearerError(w, http.StatusConflict, "CONFLICT", "The custom domain already exists or is verified.", "")
	case errors.Is(err, customdomain.ErrLimit):
		writeBearerError(w, http.StatusBadRequest, "DOMAIN_LIMIT", "The custom-domain limit for this account has been reached.", "")
	case errors.Is(err, customdomain.ErrExpired):
		writeBearerError(w, http.StatusGone, "VERIFICATION_EXPIRED", "The verification token expired. Remove and add the domain to request a new token.", "")
	case errors.Is(err, customdomain.ErrNotVerified):
		writeBearerError(w, http.StatusConflict, "DOMAIN_NOT_VERIFIED", "Verify domain ownership before activating this domain.", "")
	case errors.Is(err, customdomain.ErrSSLRequired):
		writeBearerError(w, http.StatusConflict, "SSL_REQUIRED", "An active SSL certificate is required before activating this domain.", "")
	case errors.Is(err, customdomain.ErrSSLUnavailable):
		writeBearerError(w, http.StatusServiceUnavailable, "SSL_ISSUANCE_FAILED", "Automatic certificate issuance is unavailable for this domain.", "")
	case errors.Is(err, customdomain.ErrDomainUnavailable):
		writeBearerError(w, http.StatusForbidden, "DOMAIN_SUSPENDED", "This custom domain is not available for certificate issuance.", `Bearer error="insufficient_scope"`)
	default:
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The custom-domain request could not be completed.", "")
	}
}

func decodeCustomDomainInput(w http.ResponseWriter, r *http.Request, input *struct {
	Domain string `json:"domain"`
}) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(input); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("request body has trailing data")
	}
	if strings.TrimSpace(input.Domain) == "" {
		return errors.New("domain is required")
	}
	return nil
}
