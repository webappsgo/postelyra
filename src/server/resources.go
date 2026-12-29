package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

var domainPattern = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

type apiPrincipalContextKey struct{}

func (s *Server) requireIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.auth == nil {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		setupRequired, err := s.auth.SetupRequired()
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Setup status is unavailable.")
			return
		}
		if setupRequired {
			http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/setup", http.StatusSeeOther)
			return
		}
		principal, ok := s.auth.Authenticate(r)
		if !ok || (principal.Kind != "admin" && principal.Kind != "user") {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireUserFamily(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := s.auth.Authenticate(r)
		if !ok || principal.Kind != "user" {
			http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath, http.StatusSeeOther)
			return
		}
		if domain, hasDomain := CustomDomainFromContext(r.Context()); hasDomain && domain.OwnerType == "user" && domain.OwnerID != principal.ID {
			s.writeFailure(w, r, http.StatusNotFound, "The requested tenant resource was not found.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.auth == nil {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		principal, ok := s.auth.Authenticate(r)
		if !ok {
			if r.Method == http.MethodGet && r.URL.Path == "/server/"+s.cfg.Server.AdminPath {
				if setup, supported := s.auth.(interface{ SetupRequired() (bool, error) }); supported {
					if required, err := setup.SetupRequired(); err == nil && required {
						s.renderSetupWizard(w, r, http.StatusOK, "", SetupResult{}, 0, "", "", "", false)
						return
					}
				}
			}
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		if principal.Kind != "admin" {
			http.Redirect(w, r, "/users", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAdminAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := s.apiPrincipalForRequest(r)
		if !ok {
			s.rejectInvalidBearer(w, r)
			return
		}
		if principal.Kind != "admin" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token cannot access Server Admin resources.", `Bearer error="insufficient_scope"`)
			return
		}
		if (principal.Scope != "global" && principal.Scope != "read-write" && principal.Scope != "read") ||
			(principal.Scope == "read" && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions) {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token does not allow this operation.", `Bearer error="insufficient_scope"`)
			return
		}
		ctx := context.WithValue(r.Context(), apiPrincipalContextKey{}, principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) requireMailAliasAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.auth == nil {
			writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", "Bearer realm=\"postelyra\"")
			return
		}
		principal, ok := s.apiPrincipalForRequest(r)
		if !ok {
			s.rejectInvalidBearer(w, r)
			return
		}
		if principal.Kind != "admin" && principal.Kind != "user" && principal.Kind != "org" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token cannot manage mail aliases.", `Bearer error="insufficient_scope"`)
			return
		}
		if principal.Kind == "org" && principal.OrgID < 1 {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This organization token has no organization scope.", `Bearer error="insufficient_scope"`)
			return
		}
		if principal.Scope != "global" && principal.Scope != "read-write" && principal.Scope != "read" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token does not allow alias operations.", `Bearer error="insufficient_scope"`)
			return
		}
		if r.Method != http.MethodGet && principal.Scope == "read" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token allows read-only alias access.", `Bearer error="insufficient_scope"`)
			return
		}
		if r.Method == http.MethodDelete && principal.Scope != "global" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "Deleting aliases requires a global token.", `Bearer error="insufficient_scope"`)
			return
		}
		ctx := context.WithValue(r.Context(), apiPrincipalContextKey{}, principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func writeBearerError(w http.ResponseWriter, status int, code, message, challenge string) {
	if challenge != "" {
		w.Header().Set("WWW-Authenticate", challenge)
	}
	writeJSON(w, status, map[string]any{"ok": false, "error": code, "message": message})
}

func (s *Server) handleAdminDomains(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if s.store == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Domain storage is not available.")
		return
	}
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		if err := s.applyMailDomainForm(ctx, principal, r.FormValue("org_id"), r); err != nil {
			s.writeStoreError(w, r, err)
			return
		}
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	domains, err := s.store.ListDomains(ctx, principal, 0)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	rows := make([][]string, 0, len(domains))
	for _, domain := range domains {
		rows = append(rows, []string{formatInt(domain.ID), domain.Domain, domain.Description, boolLabel(domain.Active), formatInt(domain.OrgID)})
	}
	page := adminPageData{Title: "Domains", Lead: "Mail domains managed by this server.", SectionTitle: "Mail domains", Headers: []string{"ID", "Domain", "Description", "Status", "Organization ID"}, Rows: rows, Paragraphs: []string{"Manage email aliases for these domains."}}
	page.Cards = []pageCard{{ID: "email-aliases", Title: "Email aliases", Body: []string{"Manage aliases for the domains hosted by this server."}, URL: "/server/" + s.cfg.Server.AdminPath + "/mail/domains/aliases"}}
	for _, domain := range domains {
		page.Cards = append(page.Cards, pageCard{ID: "dkim-" + formatInt(domain.ID), Title: "DKIM: " + domain.Domain, Body: []string{"View DNS data or generate a signing key for this domain."}, URL: "/server/" + s.cfg.Server.AdminPath + "/mail/domains/" + formatInt(domain.ID) + "/dkim?org_id=" + formatInt(domain.OrgID)})
	}
	if len(rows) == 0 {
		page.ListEmpty = "No domains are configured yet."
	}
	page.Form = &adminForm{Action: r.URL.Path, Submit: "Apply domain change", Fields: []adminFormField{{Name: "operation", Label: "Operation", Options: []formOption{{Value: "create", Label: "Create"}, {Value: "update", Label: "Update"}, {Value: "delete", Label: "Delete"}}}, {Name: "org_id", Label: "Organization ID", Required: true, Type: "number"}, {Name: "domain_id", Label: "Domain ID for update or delete", Type: "number"}, {Name: "domain", Label: "Domain name"}, {Name: "description", Label: "Description"}, {Name: "confirm", Label: "Confirm deletion", Options: []formOption{{Value: "no", Label: "No"}, {Value: "yes", Label: "Yes, delete this domain"}}}}}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleAdminAliases(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if s.store == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Alias storage is not available.")
		return
	}
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		orgID, orgErr := parsePositiveID(r.FormValue("org_id"))
		domainID, domainErr := parsePositiveID(r.FormValue("domain_id"))
		source, destination := strings.TrimSpace(r.FormValue("source")), strings.TrimSpace(r.FormValue("destination"))
		if orgErr != nil || domainErr != nil || !validMailAddress(source) || !validMailAddress(destination) {
			s.writeFailure(w, r, http.StatusBadRequest, "Enter an organization, domain, source address, and destination address.")
			return
		}
		if err := s.store.CreateAlias(ctx, principal, orgID, domainID, source, destination); err != nil {
			s.writeStoreError(w, r, err)
			return
		}
		http.Redirect(w, r, r.URL.Path+"?created=1", http.StatusSeeOther)
		return
	}
	aliases, err := s.store.ListAliases(ctx, principal, 0, 0)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	rows := aliasRows(aliases)
	page := adminPageData{Title: "Email aliases", Lead: "Route mail addresses to their configured destinations.", SectionTitle: "Aliases", Headers: []string{"Source", "Destination", "Domain", "Organization"}, Rows: rows, Message: queryMessage(r, "created", "The alias was created.")}
	if len(rows) == 0 {
		page.ListEmpty = "No aliases are configured yet."
	}
	page.Form = &adminForm{Action: r.URL.Path, Submit: "Create alias", Fields: []adminFormField{{Name: "org_id", Label: "Organization ID", Type: "number", Required: true}, {Name: "domain_id", Label: "Domain ID", Type: "number", Required: true}, {Name: "source", Label: "Alias address", Type: "email", Required: true}, {Name: "destination", Label: "Destination address", Type: "email", Required: true}}}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleOrgAliases(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if s.store == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Alias storage is not available.")
		return
	}
	org, err := s.store.GetOrganization(ctx, principal, chi.URLParam(r, "slug"))
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	domains, err := s.store.ListDomains(ctx, principal, org.ID)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		if parseBoundedForm(w, r) != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "The alias form is invalid.")
			return
		}
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		operation := r.FormValue("operation")
		aliasID, aliasErr := parsePositiveID(r.FormValue("alias_id"))
		domainID, domainErr := parsePositiveID(r.FormValue("domain_id"))
		source, destination := strings.TrimSpace(r.FormValue("source")), strings.TrimSpace(r.FormValue("destination"))
		switch operation {
		case "", "create":
			if domainErr != nil || !validMailAddress(source) || !validMailAddress(destination) {
				s.writeFailure(w, r, http.StatusBadRequest, "Choose a domain and enter valid source and destination email addresses.")
				return
			}
			if err := s.store.CreateAlias(ctx, principal, org.ID, domainID, source, destination); err != nil {
				s.writeStoreError(w, r, err)
				return
			}
			http.Redirect(w, r, r.URL.Path+"?created=1", http.StatusSeeOther)
		case "update":
			if aliasErr != nil || domainErr != nil || !validMailAddress(source) || !validMailAddress(destination) {
				s.writeFailure(w, r, http.StatusBadRequest, "Choose an alias and enter valid source and destination email addresses.")
				return
			}
			if err := s.store.UpdateAlias(ctx, principal, org.ID, domainID, aliasID, source, destination); err != nil {
				s.writeStoreError(w, r, err)
				return
			}
			http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		case "delete":
			if aliasErr != nil {
				s.writeFailure(w, r, http.StatusBadRequest, "Choose a valid alias to remove.")
				return
			}
			if err := s.store.DeleteAlias(ctx, principal, org.ID, aliasID); err != nil {
				s.writeStoreError(w, r, err)
				return
			}
			http.Redirect(w, r, r.URL.Path+"?deleted=1", http.StatusSeeOther)
		default:
			s.writeFailure(w, r, http.StatusBadRequest, "Choose create, update, or delete for the alias operation.")
		}
		return
	}
	aliases, err := s.store.ListAliases(ctx, principal, org.ID, 0)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	options := make([]formOption, 0, len(domains))
	for _, domain := range domains {
		options = append(options, formOption{Value: formatInt(domain.ID), Label: domain.Domain})
	}
	rows := make([][]string, 0, len(aliases))
	for _, alias := range aliases {
		rows = append(rows, []string{formatInt(alias.ID), alias.Source, alias.Destination, alias.Domain})
	}
	data := pageData{Title: "Email aliases", Description: "Mail aliases for " + org.Name + ".", Lead: "Route addresses at your domains to local mailboxes or external destinations.", Parent: "/orgs/" + org.Slug, ParentLabel: org.Name, SectionTitle: "Aliases", Headers: []string{"ID", "Source", "Destination", "Domain"}, Rows: rows, Message: queryMessage(r, "created", "The alias was created.")}
	if r.URL.Query().Has("saved") {
		data.Message = "The alias was updated."
	}
	if r.URL.Query().Has("deleted") {
		data.Message = "The alias was removed."
	}
	if len(rows) == 0 {
		data.ListEmpty = "This organization has no aliases yet."
	}
	data.Form = &adminForm{Action: r.URL.Path, Submit: "Apply alias change", Fields: []adminFormField{{Name: "operation", Label: "Operation", Options: []formOption{{Value: "create", Label: "Create"}, {Value: "update", Label: "Update"}, {Value: "delete", Label: "Delete"}}}, {Name: "alias_id", Label: "Alias ID", Type: "number"}, {Name: "domain_id", Label: "Domain", Options: options}, {Name: "source", Label: "Alias address", Type: "email"}, {Name: "destination", Label: "Destination address", Type: "email"}}}
	s.renderPage(w, r, "about", data)
}

func (s *Server) handleMailAliasesAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || (principal.Kind != "admin" && principal.Kind != "user" && principal.Kind != "org") {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "An authorized mail identity is required.", `Bearer error="insufficient_scope"`)
		return
	}
	if principal.Kind == "user" && chi.URLParam(r, "slug") != "" {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "Organization mail aliases require an organization or operator token.", `Bearer error="insufficient_scope"`)
		return
	}
	if s.store == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Alias storage is not available.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	pathOrgID, err := s.organizationIDFromPath(ctx, r, principal)
	if err != nil {
		writeAliasAPIError(w, err)
		return
	}
	switch r.Method {
	case http.MethodGet:
		orgID, err := optionalPositiveID(r.URL.Query().Get("org_id"))
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_ORG_ID", "org_id must be a positive integer.", "")
			return
		}
		orgID, err = mergeOrganizationID(pathOrgID, orgID)
		if err != nil {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "The organization path and request scope do not match.", `Bearer error="insufficient_scope"`)
			return
		}
		domainID, err := optionalPositiveID(r.URL.Query().Get("domain_id"))
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_DOMAIN_ID", "domain_id must be a positive integer.", "")
			return
		}
		if principal.Kind == "user" && orgID < 1 {
			writeBearerError(w, http.StatusBadRequest, "ORG_ID_REQUIRED", "User tokens must select an organization with org_id.", "")
			return
		}
		if principal.Kind == "org" {
			if orgID == 0 {
				orgID = principal.OrgID
			} else if orgID != principal.OrgID {
				writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This organization token is scoped to another organization.", `Bearer error="insufficient_scope"`)
				return
			}
		}
		aliases, err := s.store.ListAliases(ctx, principal, orgID, domainID)
		if err != nil {
			writeAliasAPIError(w, err)
			return
		}
		if aliasID := chi.URLParam(r, "id"); aliasID != "" {
			parsedID, parseErr := parsePositiveID(aliasID)
			if parseErr != nil {
				writeBearerError(w, http.StatusBadRequest, "INVALID_ALIAS_ID", "The alias ID is invalid.", "")
				return
			}
			for _, alias := range aliases {
				if alias.ID == parsedID {
					writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": alias})
					return
				}
			}
			writeAliasAPIError(w, ErrResourceNotFound)
			return
		}
		page, limit, pageErr := aliasListOptions(r)
		if pageErr != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_PAGINATION", "Use a page of at least 1 and a limit from 1 to 100.", "")
			return
		}
		total := len(aliases)
		pages := 0
		if total > 0 {
			pages = (total + limit - 1) / limit
		}
		start := total
		if page <= pages {
			start = (page - 1) * limit
		}
		end := min(start+limit, total)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": aliases[start:end], "pagination": map[string]int{"page": page, "limit": limit, "total": total, "pages": pages}})
	case http.MethodPost, http.MethodPut:
		var input aliasAPIInput
		if err := decodeAliasAPIInput(w, r, &input); err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The alias request body is invalid.", "")
			return
		}
		input.OrgID, err = mergeOrganizationID(pathOrgID, input.OrgID)
		if err != nil {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "The organization path and request scope do not match.", `Bearer error="insufficient_scope"`)
			return
		}
		if input.OrgID == 0 && principal.Kind == "org" {
			input.OrgID = principal.OrgID
		}
		input.Source = strings.TrimSpace(input.Source)
		input.Destination = strings.TrimSpace(input.Destination)
		if input.OrgID < 1 || input.DomainID < 1 || !validMailAddress(input.Source) || !validMailAddress(input.Destination) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_ALIAS", "Organization, domain, source, and destination are required and must be valid.", "")
			return
		}
		if principal.Kind == "org" && input.OrgID != principal.OrgID {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This organization token is scoped to another organization.", `Bearer error="insufficient_scope"`)
			return
		}
		if r.Method == http.MethodPost {
			if err := s.store.CreateAlias(ctx, principal, input.OrgID, input.DomainID, input.Source, input.Destination); err != nil {
				writeAliasAPIError(w, err)
				return
			}
			aliases, err := s.store.ListAliases(ctx, principal, input.OrgID, input.DomainID)
			if err != nil {
				writeAliasAPIError(w, err)
				return
			}
			for _, alias := range aliases {
				if strings.EqualFold(alias.Source, input.Source) {
					writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": alias})
					return
				}
			}
			writeAliasAPIError(w, ErrResourceNotFound)
			return
		}
		aliasID, err := parsePositiveID(chi.URLParam(r, "id"))
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_ALIAS_ID", "The alias ID is invalid.", "")
			return
		}
		if err := s.store.UpdateAlias(ctx, principal, input.OrgID, input.DomainID, aliasID, input.Source, input.Destination); err != nil {
			writeAliasAPIError(w, err)
			return
		}
		aliases, err := s.store.ListAliases(ctx, principal, input.OrgID, input.DomainID)
		if err != nil {
			writeAliasAPIError(w, err)
			return
		}
		for _, alias := range aliases {
			if alias.ID == aliasID {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": alias})
				return
			}
		}
		writeAliasAPIError(w, ErrResourceNotFound)
	case http.MethodDelete:
		aliasID, idErr := parsePositiveID(chi.URLParam(r, "id"))
		orgID, orgErr := optionalPositiveID(r.URL.Query().Get("org_id"))
		if idErr != nil || orgErr != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "A valid alias ID and org_id are required.", "")
			return
		}
		orgID, orgErr = mergeOrganizationID(pathOrgID, orgID)
		if orgErr != nil {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "The organization path and request scope do not match.", `Bearer error="insufficient_scope"`)
			return
		}
		if orgID == 0 && principal.Kind == "org" {
			orgID = principal.OrgID
		}
		if orgID < 1 {
			writeBearerError(w, http.StatusBadRequest, "ORG_ID_REQUIRED", "A valid org_id is required.", "")
			return
		}
		if principal.Kind == "user" && orgID < 1 {
			writeBearerError(w, http.StatusBadRequest, "ORG_ID_REQUIRED", "User tokens must select an organization with org_id.", "")
			return
		}
		if principal.Kind == "org" && orgID != principal.OrgID {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This organization token is scoped to another organization.", `Bearer error="insufficient_scope"`)
			return
		}
		if err := s.store.DeleteAlias(ctx, principal, orgID, aliasID); err != nil {
			writeAliasAPIError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
	}
}

func aliasListOptions(r *http.Request) (page, limit int, err error) {
	page, limit = 1, 50
	query := r.URL.Query()
	if query.Has("offset") {
		return 0, 0, ErrInvalidRequest
	}
	if raw := query.Get("page"); raw != "" {
		page, err = strconv.Atoi(raw)
		if err != nil || page < 1 {
			return 0, 0, ErrInvalidRequest
		}
	}
	if raw := query.Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 100 {
			return 0, 0, ErrInvalidRequest
		}
	}
	return page, limit, nil
}

type aliasAPIInput struct {
	OrgID       int64  `json:"org_id"`
	DomainID    int64  `json:"domain_id"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

func decodeAliasAPIInput(w http.ResponseWriter, r *http.Request, input *aliasAPIInput) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(input); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("request body has trailing data")
	}
	return nil
}

func writeAliasAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrAccessDenied):
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token does not own the requested organization resource.", `Bearer error="insufficient_scope"`)
	case errors.Is(err, ErrResourceNotFound):
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested alias resource was not found.", "")
	case errors.Is(err, ErrResourceConflict):
		writeBearerError(w, http.StatusConflict, "CONFLICT", "The alias conflicts with existing data.", "")
	default:
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "The alias request could not be completed.", "")
	}
}

func optionalPositiveID(value string) (int64, error) {
	if value == "" {
		return 0, nil
	}
	return parsePositiveID(value)
}

func validMailAddress(value string) bool {
	if len(value) == 0 || len(value) > 254 || strings.ContainsAny(value, "\r\n\x00") {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	if err != nil || parsed.Address != value {
		return false
	}
	_, domain, ok := strings.Cut(value, "@")
	return ok && validDomain(domain)
}

func aliasRows(aliases []AliasView) [][]string {
	rows := make([][]string, 0, len(aliases))
	for _, alias := range aliases {
		rows = append(rows, []string{alias.Source, alias.Destination, alias.Domain, formatInt(alias.OrgID)})
	}
	return rows
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	if s.store == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Mailbox storage is not available.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		if err := s.applyManagedMailboxForm(ctx, principal, r); err != nil {
			s.writeStoreError(w, r, err)
			return
		}
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	mailboxes, err := s.store.ListManagedMailboxes(ctx, principal, 0)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	rows := make([][]string, 0, len(mailboxes))
	for _, mailbox := range mailboxes {
		rows = append(rows, []string{mailbox.Email, mailbox.Name, formatInt(mailbox.OrgID), formatInt(mailbox.QuotaMB) + " MB", boolLabel(mailbox.Enabled)})
	}
	page := adminPageData{Title: "Mail users", Lead: "Manage mailbox accounts across organizations.", SectionTitle: "Mailboxes", Headers: []string{"Email address", "Name", "Organization ID", "Quota", "Status"}, Rows: rows, Message: queryMessage(r, "saved", "Mailbox changes were saved."), Form: &adminForm{Action: r.URL.Path, Submit: "Save mailbox", Fields: managedMailboxFormFields(true)}}
	if len(rows) == 0 {
		page.ListEmpty = "No mailboxes are configured yet."
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleAdminOrganizations(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	if s.store == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization storage is not available.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	orgs, err := s.store.ListOrganizations(ctx, principal)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	rows := make([][]string, 0, len(orgs))
	for _, org := range orgs {
		rows = append(rows, []string{org.Name, org.Slug, org.Role, formatInt(int64(org.MemberCount))})
	}
	page := adminPageData{Title: "Organizations", Lead: "Tenant organizations and their mail resources.", SectionTitle: "Organizations", Headers: []string{"Organization", "Slug", "Your role", "Members"}, Rows: rows}
	if len(rows) == 0 {
		page.ListEmpty = "No organizations are configured yet."
	}
	if organizationCreationMode(s.cfg.Server.Orgs.Creation.Mode) != "disabled" {
		page.Cards = append(page.Cards, pageCard{ID: "moderate-organizations", Title: "Organization moderation", Body: []string{"Review organization status and manage organization creation codes."}, URL: "/server/" + s.cfg.Server.AdminPath + "/moderation/orgs"})
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleUserHome(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "user_mailbox."+key) }
	principal, _ := s.auth.Authenticate(r)
	user, err := s.ownMailUser(r, principal)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	s.renderPage(w, r, "about", pageData{Lang: lang, Title: t("title"), Description: t("description"), Lead: t("lead"), SectionTitle: t("mailbox"), Fields: []pageField{{Label: t("email"), Value: user.Email}, {Label: t("quota"), Value: formatBytes(user.QuotaUsed) + " / " + formatBytes(user.Quota)}}, Cards: []pageCard{{ID: "settings", Title: t("settings"), Body: []string{t("settings_help")}, URL: "/users/settings"}, {ID: "security", Title: t("security"), Body: []string{t("security_help")}, URL: "/users/security"}, {ID: "password", Title: t("password"), Body: []string{t("password_help")}, URL: "/users/security/password"}, {ID: "vacation", Title: t("vacation"), Body: []string{t("vacation_help")}, URL: "/users/vacation"}, {ID: "privacy-aliases", Title: t("aliases"), Body: []string{t("aliases_help")}, URL: "/users/aliases"}, {ID: "quota", Title: t("quota"), Body: []string{t("quota_help")}, URL: "/users/quota"}, {ID: "organizations", Title: t("organizations"), Body: []string{t("organizations_help")}, URL: "/orgs"}}})
}

func (s *Server) handleUserSettings(w http.ResponseWriter, r *http.Request) {
	s.handleUserAccountSettings(w, r)
}

func (s *Server) handleUserVacation(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "user_mailbox."+key) }
	principal, _ := s.auth.Authenticate(r)
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		message := strings.TrimSpace(r.FormValue("message"))
		if len(message) > 5000 || strings.ContainsRune(message, 0) {
			s.writeFailure(w, r, http.StatusBadRequest, "Vacation messages must be 5,000 characters or fewer.")
			return
		}
		if s.store == nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Mailbox storage is not available.")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := s.store.UpdateOwnVacation(ctx, principal, message); err != nil {
			s.writeStoreError(w, r, err)
			return
		}
		http.Redirect(w, r, r.URL.Path+"?updated=1", http.StatusSeeOther)
		return
	}
	user, err := s.ownMailUser(r, principal)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	message := ""
	if r.URL.Query().Get("updated") == "1" {
		message = t("vacation_saved")
	}
	s.renderPage(w, r, "preferences", pageData{Lang: lang, Title: t("vacation"), Description: t("vacation_description"), Lead: t("vacation_help"), Parent: "/users", ParentLabel: t("mailbox"), SectionTitle: t("automatic_reply"), Message: message, Form: &adminForm{Action: r.URL.Path, Submit: t("vacation_save"), Fields: []adminFormField{{Name: "message", Label: t("message"), Type: "textarea", Value: user.Vacation}}}})
}

func (s *Server) handleUserQuota(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "user_mailbox."+key) }
	principal, _ := s.auth.Authenticate(r)
	user, err := s.ownMailUser(r, principal)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	s.renderPage(w, r, "about", pageData{Lang: lang, Title: t("quota_title"), Description: t("quota_description"), Lead: t("quota_lead"), Parent: "/users", ParentLabel: t("mailbox"), SectionTitle: t("storage"), Fields: []pageField{{Label: t("mail_used"), Value: formatBytes(user.QuotaUsed)}, {Label: t("quota"), Value: formatBytes(user.Quota)}}})
}

func (s *Server) handleOrgHome(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	if s.store == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization storage is not available.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	isNewPage := strings.TrimSuffix(r.URL.Path, "/") == "/orgs/new"
	creationMode := organizationCreationMode(s.cfg.Server.Orgs.Creation.Mode)
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
			return
		}
		name := strings.TrimSpace(r.FormValue("name"))
		candidate := strings.TrimSpace(r.FormValue("slug"))
		if len(name) < 2 || len(name) > 100 || !validSlug(candidate) {
			s.writeFailure(w, r, http.StatusBadRequest, "Enter an organization name and a URL-safe slug.")
			return
		}
		var err error
		switch {
		case creationMode == "open" && principal.Kind == "user":
			err = s.store.CreateOrganization(ctx, principal, name, candidate)
		case creationMode == "admin_only" && principal.Kind == "admin":
			ownerID, parseErr := strconv.ParseInt(r.FormValue("owner_id"), 10, 64)
			store, ok := s.store.(*SQLPanelStore)
			if parseErr != nil || ownerID < 1 || !ok {
				s.writeFailure(w, r, http.StatusBadRequest, "Select an active regular user as the organization owner.")
				return
			}
			err = store.CreateOrganizationForOwner(ctx, principal, name, candidate, ownerID)
		case creationMode == "invite" && principal.Kind == "user" && strings.TrimSpace(r.FormValue("creation_code")) != "":
			store, ok := s.store.(*SQLPanelStore)
			if !ok {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization storage is not available.")
				return
			}
			err = store.CreateOrganizationWithInvite(ctx, principal, name, candidate, strings.TrimSpace(r.FormValue("creation_code")))
		default:
			s.writeFailure(w, r, http.StatusForbidden, "Organization creation is not available under the configured policy.")
			return
		}
		if err != nil {
			if creationMode == "invite" && errors.Is(err, ErrAccessDenied) {
				s.writeFailure(w, r, http.StatusForbidden, "The organization creation code is invalid or unavailable.")
				return
			}
			s.writeStoreError(w, r, err)
			return
		}
		http.Redirect(w, r, "/orgs/"+candidate, http.StatusSeeOther)
		return
	}
	if isNewPage {
		switch creationMode {
		case "open", "invite":
			if principal.Kind != "user" {
				s.writeFailure(w, r, http.StatusForbidden, "Organization creation is not available under the configured policy.")
				return
			}
		case "admin_only":
			if principal.Kind != "admin" {
				s.writeFailure(w, r, http.StatusForbidden, "Organization creation is not available under the configured policy.")
				return
			}
		default:
			s.writeFailure(w, r, http.StatusForbidden, "Organization creation is not available under the configured policy.")
			return
		}
		fields := []adminFormField{{Name: "name", Label: "Organization name", Required: true, Max: "100"}, {Name: "slug", Label: "URL-safe slug", Required: true, Pattern: `[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?`}}
		switch creationMode {
		case "admin_only":
			fields = append(fields, adminFormField{Name: "owner_id", Label: "Initial owner user ID", Type: "number", Required: true})
		case "invite":
			fields = append(fields, adminFormField{Name: "creation_code", Label: "Organization creation code", Required: true})
		}
		s.renderPage(w, r, "about", pageData{Title: "Create organization", Description: "Create a mail organization.", Lead: "Organizations own mail domains and manage access for their members.", Parent: "/orgs", ParentLabel: "Organizations", SectionTitle: "Organization details", Form: &adminForm{Action: r.URL.Path, Submit: "Create organization", Fields: fields}})
		return
	}
	if slug != "" {
		org, err := s.store.GetOrganization(ctx, principal, slug)
		if err != nil {
			s.writeStoreError(w, r, err)
			return
		}
		url := "/orgs/" + org.Slug
		s.renderPage(w, r, "about", pageData{Title: org.Name, Description: "Organization mail resources.", Lead: "Mail domains and members for this organization.", Parent: "/orgs", ParentLabel: "Organizations", SectionTitle: "Organization", Fields: []pageField{{Label: "Slug", Value: org.Slug}, {Label: "Your role", Value: org.Role}, {Label: "Members", Value: formatInt(int64(org.MemberCount))}}, Cards: []pageCard{{ID: "settings", Title: "Organization settings", Body: []string{"Manage the organization profile and member defaults."}, URL: url + "/settings"}, {ID: "mail-domains", Title: "Mail domains", Body: []string{"Manage the email domains owned by this organization."}, URL: url + "/mail/domains"}, {ID: "trusted-relay-ips", Title: "Trusted relay IPs", Body: []string{"Manage outbound SMTP relay IPs for this organization."}, URL: url + "/mail/relay-ips"}, {ID: "panel-domains", Title: "Custom panel domains", Body: []string{"Verify a domain to serve the panel under your organization's hostname."}, URL: url + "/domains"}, {ID: "aliases", Title: "Email aliases", Body: []string{"Route addresses at your domains to their destinations."}, URL: url + "/aliases"}, {ID: "forwards", Title: "Mail forwarding", Body: []string{"Manage forwarding destinations for organization mailboxes."}, URL: url + "/forwards"}, {ID: "mailboxes", Title: "Mailboxes", Body: []string{"Create and manage organization mailboxes."}, URL: url + "/mailboxes"}, {ID: "members", Title: "Members", Body: []string{"Review organization membership."}, URL: url + "/members"}, {ID: "invitations", Title: "Invitations", Body: []string{"Invite people and manage pending invitations."}, URL: url + "/members/invite"}}})
		return
	}
	orgs, err := s.store.ListOrganizations(ctx, principal)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	cards := make([]pageCard, 0, len(orgs))
	for _, org := range orgs {
		cards = append(cards, pageCard{ID: "org-" + org.Slug, Title: org.Name, Body: []string{"Your role: " + org.Role + " · " + formatInt(int64(org.MemberCount)) + " members"}, URL: "/orgs/" + org.Slug})
	}
	canCreateOrganization := creationMode == "open" && principal.Kind == "user" || creationMode == "admin_only" && principal.Kind == "admin" || creationMode == "invite" && principal.Kind == "user"
	if canCreateOrganization {
		cards = append(cards, pageCard{ID: "create-organization", Title: "Create organization", Body: []string{"Set up a new organization and manage its mail resources."}, URL: "/orgs/new"})
	}
	data := pageData{Title: "Organizations", Description: "Organizations you belong to.", Lead: "Organizations own mail domains and manage access for their members.", SectionTitle: "Your organizations", Cards: cards}
	if len(cards) == 0 {
		data.Paragraphs = []string{"You are not a member of an organization yet."}
	}
	s.renderPage(w, r, "about", data)
}

func (s *Server) handleOrgDomains(w http.ResponseWriter, r *http.Request) {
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
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		if err := s.applyMailDomainForm(ctx, principal, formatInt(org.ID), r); err != nil {
			s.writeStoreError(w, r, err)
			return
		}
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	domains, err := s.store.ListDomains(ctx, principal, org.ID)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	rows := make([][]string, 0, len(domains))
	for _, domain := range domains {
		rows = append(rows, []string{formatInt(domain.ID), domain.Domain, domain.Description, boolLabel(domain.Active)})
	}
	data := pageData{Title: "Domains", Description: "Mail domains for " + org.Name + ".", Lead: "Manage mail domains owned by your organization.", Parent: "/orgs/" + org.Slug, ParentLabel: org.Name, SectionTitle: "Organization domains", Headers: []string{"ID", "Domain", "Description", "Status"}, Rows: rows, Form: &adminForm{Action: r.URL.Path, Submit: "Apply domain change", Fields: []adminFormField{{Name: "operation", Label: "Operation", Options: []formOption{{Value: "create", Label: "Create"}, {Value: "update", Label: "Update"}, {Value: "delete", Label: "Delete"}}}, {Name: "domain_id", Label: "Domain ID for update or delete", Type: "number"}, {Name: "domain", Label: "Domain name"}, {Name: "description", Label: "Description"}, {Name: "confirm", Label: "Confirm deletion", Options: []formOption{{Value: "no", Label: "No"}, {Value: "yes", Label: "Yes, delete this domain"}}}}}}
	for _, domain := range domains {
		data.Cards = append(data.Cards, pageCard{ID: "dns-" + formatInt(domain.ID), Title: "DNS: " + domain.Domain, Body: []string{"View the DKIM record that mail senders use to verify signatures."}, URL: "/orgs/" + org.Slug + "/mail/domains/" + formatInt(domain.ID) + "/dns"})
	}
	if len(rows) == 0 {
		data.ListEmpty = "This organization has no mail domains yet."
	}
	s.renderPage(w, r, "about", data)
}

func (s *Server) handleOrgMembers(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	if s.store == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization storage is not available.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := s.store.GetOrganization(ctx, principal, chi.URLParam(r, "slug"))
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	actorRole := org.Role
	if s.db != nil && s.db.HasUsersStore() {
		if err := usersRow(ctx, s.db, s.sqlPanelQuery(`SELECT role FROM org_members WHERE org_id=? AND user_id=?`), org.ID, principal.ID).Scan(&actorRole); err != nil {
			s.writeFailure(w, r, http.StatusForbidden, "Organization role does not permit member management.")
			return
		}
	}
	if r.Method == http.MethodPost {
		if s.db == nil || !s.db.HasUsersStore() {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization storage is not available.")
			return
		}
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
			return
		}
		if actorRole != "owner" && actorRole != "admin" {
			s.writeFailure(w, r, http.StatusForbidden, "Organization role does not permit member management.")
			return
		}
		userID, err := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
		memberRole := r.FormValue("role")
		if err != nil || userID < 1 || (memberRole != "" && memberRole != "member" && memberRole != "admin") {
			s.writeFailure(w, r, http.StatusBadRequest, "Choose an active user and a valid member role.")
			return
		}
		if memberRole == "" {
			memberRole, err = s.defaultOrgMemberRole(ctx, org.ID, actorRole)
			if err != nil {
				organizationAPIErrorPage(s, w, r, err)
				return
			}
		}
		if actorRole != "owner" && memberRole != "member" {
			s.writeFailure(w, r, http.StatusForbidden, "Organization admins may add members only.")
			return
		}
		active, err := s.activeOrgMemberCandidate(ctx, userID)
		if err != nil {
			organizationAPIErrorPage(s, w, r, err)
			return
		}
		if !active {
			s.writeFailure(w, r, http.StatusNotFound, "Active user not found.")
			return
		}
		_, err = usersExec(ctx, s.db, s.sqlPanelQuery(`INSERT INTO org_members(org_id,user_id,role) VALUES(?,?,?)`), org.ID, userID, memberRole)
		if err != nil {
			if isConflict(err) {
				s.writeFailure(w, r, http.StatusConflict, "This user is already an organization member.")
				return
			}
			organizationAPIErrorPage(s, w, r, err)
			return
		}
		http.Redirect(w, r, r.URL.Path+"?added=1", http.StatusSeeOther)
		return
	}
	members, err := s.store.ListOrganizationMembers(ctx, principal, org.ID)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	rows := make([][]string, 0, len(members))
	for _, member := range members {
		rows = append(rows, []string{member.Username, member.Role, member.JoinedAt})
	}
	data := pageData{Title: "Members", Description: "Members of " + org.Name + ".", Lead: "Organization members can manage the organization's mail domains and mailboxes.", Parent: "/orgs/" + org.Slug, ParentLabel: org.Name, SectionTitle: "Organization members", Headers: []string{"Username", "Role", "Joined"}, Rows: rows, Message: queryMessage(r, "added", "The user was added to the organization.")}
	if s.db != nil && s.db.HasUsersStore() && (actorRole == "owner" || actorRole == "admin") {
		defaultRole, roleErr := s.defaultOrgMemberRole(ctx, org.ID, actorRole)
		if roleErr != nil {
			organizationAPIErrorPage(s, w, r, roleErr)
			return
		}
		options := make([]formOption, 0)
		requireVerified := 0
		if s.emailVerificationRequired() {
			requireVerified = 1
		}
		err := usersRows(ctx, s.db, s.sqlPanelQuery(`SELECT u.id,u.username FROM users u WHERE u.account_status='active' AND u.enabled=1 AND (?=0 OR u.verified=1) AND NOT EXISTS (SELECT 1 FROM org_members m WHERE m.org_id=? AND m.user_id=u.id) ORDER BY u.username`), []any{requireVerified, org.ID}, func(users *sql.Rows) error {
			for users.Next() {
				var id int64
				var username string
				if err := users.Scan(&id, &username); err != nil {
					return err
				}
				options = append(options, formOption{Value: formatInt(id), Label: username})
			}
			return users.Err()
		})
		if err != nil {
			organizationAPIErrorPage(s, w, r, err)
			return
		}
		fields := []adminFormField{{Name: "user_id", Label: "Existing active user", Required: true, Options: options}, {Name: "role", Label: "Role", Options: []formOption{{Value: "member", Label: "Member", Selected: defaultRole == "member"}}}}
		if actorRole == "owner" {
			fields[1].Options = append(fields[1].Options, formOption{Value: "admin", Label: "Admin", Selected: defaultRole == "admin"})
		}
		data.Form = &adminForm{Action: r.URL.Path, Submit: "Add member", Fields: fields}
		data.Cards = []pageCard{{Title: "Email invitation", Body: []string{"Use the separate invitation flow. Membership begins only after the invited user accepts."}, URL: r.URL.Path + "/invite"}}
	}
	if len(rows) == 0 {
		data.ListEmpty = "This organization has no members."
	}
	s.renderPage(w, r, "about", data)
}

func (s *Server) handleOrgMailboxes(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	if s.store == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Mailbox storage is not available.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := s.store.GetOrganization(ctx, principal, chi.URLParam(r, "slug"))
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		if err := s.applyManagedMailboxForm(ctx, principal, r, org.ID); err != nil {
			s.writeStoreError(w, r, err)
			return
		}
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	mailboxes, err := s.store.ListManagedMailboxes(ctx, principal, org.ID)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	rows := make([][]string, 0, len(mailboxes))
	for _, item := range mailboxes {
		rows = append(rows, []string{formatInt(item.ID), item.Email, item.Name, formatInt(item.QuotaMB) + " MB", boolLabel(item.Enabled)})
	}
	domains, err := s.store.ListDomains(ctx, principal, org.ID)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	options := make([]formOption, 0, len(domains))
	for _, domain := range domains {
		options = append(options, formOption{Value: formatInt(domain.ID), Label: domain.Domain})
	}
	fields := []adminFormField{{Name: "operation", Label: "Operation", Options: []formOption{{Value: "create", Label: "Create"}, {Value: "update", Label: "Update"}, {Value: "delete", Label: "Delete"}}}, {Name: "mailbox_id", Label: "Mailbox ID", Type: "number"}, {Name: "domain_id", Label: "Domain", Options: options}, {Name: "email", Label: "Email address", Type: "email"}, {Name: "password", Label: "Password", Type: "password"}, {Name: "name", Label: "Display name"}, {Name: "quota_mb", Label: "Quota (MB)", Type: "number"}, {Name: "enabled", Label: "Enabled", Options: []formOption{{Value: "true", Label: "Yes"}, {Value: "false", Label: "No"}}}}
	data := pageData{Title: "Mailboxes", Description: "Mail accounts for " + org.Name + ".", Lead: "Create, update, or remove mailboxes owned by this organization.", Parent: "/orgs/" + org.Slug, ParentLabel: org.Name, SectionTitle: "Organization mailboxes", Headers: []string{"ID", "Email address", "Name", "Quota", "Status"}, Rows: rows, Message: queryMessage(r, "saved", "Mailbox changes were saved."), Form: &adminForm{Action: r.URL.Path, Submit: "Apply mailbox change", Fields: fields}}
	if len(rows) == 0 {
		data.ListEmpty = "No mailboxes are configured yet."
	}
	s.renderPage(w, r, "about", data)
}

func parseBoundedForm(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	return r.ParseForm()
}

func managedMailboxFormFields(admin bool) []adminFormField {
	fields := []adminFormField{{Name: "operation", Label: "Operation", Options: []formOption{{Value: "create", Label: "Create"}, {Value: "update", Label: "Update"}, {Value: "delete", Label: "Delete"}}}, {Name: "mailbox_id", Label: "Mailbox ID", Type: "number"}}
	if admin {
		fields = append(fields, adminFormField{Name: "org_id", Label: "Organization ID", Type: "number"})
	}
	fields = append(fields, adminFormField{Name: "domain_id", Label: "Domain ID", Type: "number"}, adminFormField{Name: "email", Label: "Email address", Type: "email"}, adminFormField{Name: "password", Label: "Password", Type: "password"}, adminFormField{Name: "name", Label: "Display name"}, adminFormField{Name: "quota_mb", Label: "Quota (MB)", Type: "number"}, adminFormField{Name: "enabled", Label: "Enabled", Options: []formOption{{Value: "true", Label: "Yes"}, {Value: "false", Label: "No"}}})
	return fields
}

func (s *Server) applyManagedMailboxForm(ctx context.Context, principal Principal, r *http.Request, orgScope ...int64) error {
	operation := r.FormValue("operation")
	orgID := int64(0)
	if len(orgScope) > 0 {
		orgID = orgScope[0]
	} else {
		var err error
		orgID, err = parseMailboxFormInt(r.FormValue("org_id"), 1)
		if err != nil {
			return ErrResourceNotFound
		}
	}
	if operation == "delete" {
		id, err := parseMailboxFormInt(r.FormValue("mailbox_id"), 1)
		if err != nil {
			return ErrResourceNotFound
		}
		return s.store.DeleteManagedMailbox(ctx, principal, orgID, id)
	}
	domainID, err := parseMailboxFormInt(r.FormValue("domain_id"), 1)
	if err != nil {
		return ErrResourceNotFound
	}
	quota, err := parseMailboxFormInt(r.FormValue("quota_mb"), 0)
	if err != nil {
		return ErrResourceNotFound
	}
	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")
	name := strings.TrimSpace(r.FormValue("name"))
	enabledRaw := r.FormValue("enabled")
	enabled, enabledErr := config.ParseBool(enabledRaw, false)
	if enabledErr != nil {
		return ErrResourceNotFound
	}
	switch operation {
	case "create":
		if !validManagedMailboxPassword(password) {
			return ErrResourceNotFound
		}
		return s.store.CreateManagedMailbox(ctx, principal, orgID, domainID, email, password, name, quota, enabled)
	case "update":
		id, err := parseMailboxFormInt(r.FormValue("mailbox_id"), 1)
		if err != nil {
			return ErrResourceNotFound
		}
		if password != "" && !validManagedMailboxPassword(password) {
			return ErrResourceNotFound
		}
		return s.store.UpdateManagedMailbox(ctx, principal, orgID, domainID, id, email, password, name, quota, enabled)
	default:
		return ErrResourceNotFound
	}
}

func (s *Server) ownMailUser(r *http.Request, principal Principal) (MailUserView, error) {
	if s.store == nil {
		return MailUserView{}, ErrResourceNotFound
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	return s.store.GetOwnMailUser(ctx, principal)
}

func (s *Server) writeStoreError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidRequest):
		s.writeFailure(w, r, http.StatusBadRequest, "Enter valid values for the requested operation.")
	case errors.Is(err, ErrResourceNotFound), errors.Is(err, ErrAccessDenied):
		s.writeFailure(w, r, http.StatusNotFound, "The requested resource could not be found.")
	case errors.Is(err, ErrResourceConflict):
		s.writeFailure(w, r, http.StatusConflict, "The requested change conflicts with existing data.")
	default:
		s.writeFailure(w, r, http.StatusInternalServerError, "The request could not be completed.")
	}
}

func validDomain(value string) bool { return len(value) <= 253 && domainPattern.MatchString(value) }

func (s *Server) applyMailDomainForm(ctx context.Context, principal Principal, orgIDValue string, r *http.Request) error {
	orgID, err := parsePositiveID(orgIDValue)
	if err != nil {
		return ErrInvalidRequest
	}
	operation := r.FormValue("operation")
	if operation == "" {
		operation = "create"
	}
	switch operation {
	case "create", "update":
		domain := strings.ToLower(strings.TrimSpace(r.FormValue("domain")))
		description := strings.TrimSpace(r.FormValue("description"))
		if !validDomain(domain) || len(description) > 500 {
			return ErrInvalidRequest
		}
		if operation == "create" {
			return s.store.CreateDomain(ctx, principal, orgID, domain, description)
		}
		domainID, parseErr := parsePositiveID(r.FormValue("domain_id"))
		if parseErr != nil {
			return ErrInvalidRequest
		}
		return s.store.UpdateDomain(ctx, principal, orgID, domainID, domain, description)
	case "delete":
		if r.FormValue("confirm") != "yes" {
			return ErrInvalidRequest
		}
		domainID, parseErr := parsePositiveID(r.FormValue("domain_id"))
		if parseErr != nil {
			return ErrInvalidRequest
		}
		return s.store.DeleteDomain(ctx, principal, orgID, domainID)
	default:
		return ErrInvalidRequest
	}
}

func validSlug(value string) bool {
	if len(value) < 2 || len(value) > 39 || value[0] == '-' || value[len(value)-1] == '-' || strings.Contains(value, "--") {
		return false
	}
	if strings.Contains(" admin root system mail postelyra support postmaster abuse security webmaster www api server help privacy terms users orgs ", " "+value+" ") {
		return false
	}
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

func validUsername(value string) bool {
	if len(value) < 3 || len(value) > 32 {
		return false
	}
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' && r != '.' {
			return false
		}
	}
	return true
}

func validAdminUsername(value string) bool {
	return validUsername(value) && !config.IsReservedIdentityName(value)
}

func validEmail(value string) bool {
	if len(value) > 254 {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Address == value
}

func validTimezone(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	_, err := time.LoadLocation(value)
	return err == nil
}

func parsePositiveID(value string) (int64, error) {
	result, err := strconv.ParseInt(value, 10, 64)
	if err != nil || result < 1 {
		return 0, ErrResourceNotFound
	}
	return result, nil
}

func boolLabel(value bool) string {
	if value {
		return "Active"
	}
	return "Disabled"
}

func formatInt(value int64) string {
	if value == 0 {
		return "0"
	}
	var buffer [20]byte
	i := len(buffer)
	for value > 0 {
		i--
		buffer[i] = byte('0' + value%10)
		value /= 10
	}
	return string(buffer[i:])
}

func formatBytes(value int64) string {
	if value <= 0 {
		return "0 B"
	}
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	amount := float64(value)
	unit := 0
	for amount >= 1024 && unit < len(units)-1 {
		amount /= 1024
		unit++
	}
	if unit == 0 {
		return formatInt(value) + " B"
	}
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.1f", amount), "0"), ".") + " " + units[unit]
}

func successQuery(r *http.Request) string {
	return queryMessage(r, "updated", "Your changes have been saved.")
}

func queryMessage(r *http.Request, key, message string) string {
	if r.URL.Query().Get(key) == "1" {
		return message
	}
	return ""
}
