package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

type mailDomainInput struct {
	OrgID       int64  `json:"org_id"`
	Domain      string `json:"domain"`
	Description string `json:"description"`
}

func (s *Server) handleMailDomainsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || (principal.Kind != "admin" && principal.Kind != "user" && principal.Kind != "org") {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "An authorized mail identity is required.", `Bearer error="insufficient_scope"`)
		return
	}
	if principal.Kind == "user" && chi.URLParam(r, "slug") != "" {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "Organization mail domains require an organization or operator token.", `Bearer error="insufficient_scope"`)
		return
	}
	if s.store == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Domain storage is not available.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	pathOrgID, err := s.organizationIDFromPath(ctx, r, principal)
	if err != nil {
		writeMailDomainAPIError(w, err)
		return
	}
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
	if principal.Kind == "org" {
		if orgID > 0 && orgID != principal.OrgID {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This organization token is scoped to another organization.", `Bearer error="insufficient_scope"`)
			return
		}
		orgID = principal.OrgID
	}
	switch r.Method {
	case http.MethodGet:
		if principal.Kind == "user" && orgID == 0 {
			writeBearerError(w, http.StatusBadRequest, "ORG_ID_REQUIRED", "User tokens must select an organization with org_id.", "")
			return
		}
		if id := chi.URLParam(r, "id"); id != "" {
			domainID, parseErr := parsePositiveID(id)
			if parseErr != nil || orgID == 0 {
				writeBearerError(w, http.StatusBadRequest, "INVALID_DOMAIN_ID", "A valid domain ID and org_id are required.", "")
				return
			}
			domain, getErr := s.store.GetDomain(ctx, principal, orgID, domainID)
			if getErr != nil {
				writeMailDomainAPIError(w, getErr)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": domain})
			return
		}
		domains, listErr := s.store.ListDomains(ctx, principal, orgID)
		if listErr != nil {
			writeMailDomainAPIError(w, listErr)
			return
		}
		page, limit, sortBy, descending, optionErr := domainListOptions(r)
		if optionErr != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_PAGINATION", "Use a page of at least 1, a limit from 1 to 100, sort by id or domain, and order asc or desc.", "")
			return
		}
		sort.Slice(domains, func(i, j int) bool {
			comparison := 0
			if sortBy == "domain" {
				comparison = strings.Compare(strings.ToLower(domains[i].Domain), strings.ToLower(domains[j].Domain))
			}
			if comparison == 0 {
				if domains[i].ID < domains[j].ID {
					comparison = -1
				} else if domains[i].ID > domains[j].ID {
					comparison = 1
				}
			}
			if descending {
				return comparison > 0
			}
			return comparison < 0
		})
		total := len(domains)
		pages := 0
		if total > 0 {
			pages = (total + limit - 1) / limit
		}
		start := total
		if page <= pages {
			start = (page - 1) * limit
		}
		end := min(start+limit, total)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": domains[start:end], "pagination": map[string]int{"page": page, "limit": limit, "total": total, "pages": pages}})
	case http.MethodPost, http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var input mailDomainInput
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if decodeErr := decoder.Decode(&input); decodeErr != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The domain request body is invalid.", "")
			return
		}
		var trailing any
		if decodeErr := decoder.Decode(&trailing); !errors.Is(decodeErr, io.EOF) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The domain request body contains trailing data.", "")
			return
		}
		input.OrgID, err = mergeOrganizationID(orgID, input.OrgID)
		if err != nil {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "The organization path and request scope do not match.", `Bearer error="insufficient_scope"`)
			return
		}
		if input.OrgID < 1 || (principal.Kind == "user" && input.OrgID < 1) {
			writeBearerError(w, http.StatusBadRequest, "ORG_ID_REQUIRED", "A valid organization ID is required.", "")
			return
		}
		if orgID > 0 && input.OrgID != orgID {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token is scoped to another organization.", `Bearer error="insufficient_scope"`)
			return
		}
		input.Domain = strings.ToLower(strings.TrimSpace(input.Domain))
		input.Description = strings.TrimSpace(input.Description)
		if !validDomain(input.Domain) || len(input.Description) > 500 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_DOMAIN", "Enter a valid domain and a description of at most 500 characters.", "")
			return
		}
		if r.Method == http.MethodPost {
			if createErr := s.store.CreateDomain(ctx, principal, input.OrgID, input.Domain, input.Description); createErr != nil {
				writeMailDomainAPIError(w, createErr)
				return
			}
			domains, listErr := s.store.ListDomains(ctx, principal, input.OrgID)
			if listErr != nil {
				writeMailDomainAPIError(w, listErr)
				return
			}
			for _, domain := range domains {
				if strings.EqualFold(domain.Domain, input.Domain) {
					writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": domain})
					return
				}
			}
			writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": DomainView{Domain: input.Domain, Description: input.Description, Active: true, OrgID: input.OrgID}})
			return
		}
		domainID, parseErr := parsePositiveID(chi.URLParam(r, "id"))
		if parseErr != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_DOMAIN_ID", "The domain ID is invalid.", "")
			return
		}
		if updateErr := s.store.UpdateDomain(ctx, principal, input.OrgID, domainID, input.Domain, input.Description); updateErr != nil {
			writeMailDomainAPIError(w, updateErr)
			return
		}
		updated, getErr := s.store.GetDomain(ctx, principal, input.OrgID, domainID)
		if getErr != nil {
			writeMailDomainAPIError(w, getErr)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": updated})
	case http.MethodDelete:
		domainID, parseErr := parsePositiveID(chi.URLParam(r, "id"))
		if parseErr != nil || orgID < 1 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "A valid domain ID and org_id are required.", "")
			return
		}
		if deleteErr := s.store.DeleteDomain(ctx, principal, orgID, domainID); deleteErr != nil {
			writeMailDomainAPIError(w, deleteErr)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
	}
}

func domainListOptions(r *http.Request) (page, limit int, sortBy string, descending bool, err error) {
	page, limit, sortBy = 1, 50, "id"
	query := r.URL.Query()
	if query.Has("offset") {
		return 0, 0, "", false, ErrInvalidRequest
	}
	if raw := query.Get("page"); raw != "" {
		page, err = strconv.Atoi(raw)
		if err != nil || page < 1 {
			return 0, 0, "", false, ErrInvalidRequest
		}
	}
	if raw := query.Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 100 {
			return 0, 0, "", false, ErrInvalidRequest
		}
	}
	if raw := query.Get("sort"); raw != "" {
		sortBy = raw
	}
	if sortBy != "id" && sortBy != "domain" {
		return 0, 0, "", false, ErrInvalidRequest
	}
	order := query.Get("order")
	if order == "" {
		order = "asc"
	}
	if order != "asc" && order != "desc" {
		return 0, 0, "", false, ErrInvalidRequest
	}
	return page, limit, sortBy, order == "desc", nil
}

func writeMailDomainAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrAccessDenied):
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token does not own the requested organization resource.", `Bearer error="insufficient_scope"`)
	case errors.Is(err, ErrResourceNotFound):
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested mail domain was not found.", "")
	case errors.Is(err, ErrResourceConflict):
		writeBearerError(w, http.StatusConflict, "CONFLICT", "The domain conflicts with existing data.", "")
	default:
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "The domain request could not be completed.", "")
	}
}
