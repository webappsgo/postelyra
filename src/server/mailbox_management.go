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
)

// requireMailUsersAPI separates mailbox management scopes from browser sessions.
func (s *Server) requireMailUsersAPI(next http.Handler) http.Handler {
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
		if principal.Kind != "admin" && principal.Kind != "user" && principal.Kind != "org" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token cannot manage mailboxes.", `Bearer error="insufficient_scope"`)
			return
		}
		if principal.Kind == "org" && principal.OrgID < 1 {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This organization token has no organization scope.", `Bearer error="insufficient_scope"`)
			return
		}
		if principal.Scope != "global" && principal.Scope != "read-write" && principal.Scope != "read" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token does not allow mailbox operations.", `Bearer error="insufficient_scope"`)
			return
		}
		if r.Method != http.MethodGet && principal.Scope == "read" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token allows read-only mailbox access.", `Bearer error="insufficient_scope"`)
			return
		}
		if r.Method == http.MethodDelete && principal.Scope != "global" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "Deleting mailboxes requires a global token.", `Bearer error="insufficient_scope"`)
			return
		}
		ctx := context.WithValue(r.Context(), apiPrincipalContextKey{}, principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type managedMailboxInput struct {
	OrgID    int64  `json:"org_id"`
	DomainID int64  `json:"domain_id"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Name     string `json:"name"`
	QuotaMB  int64  `json:"quota_mb"`
	Enabled  *bool  `json:"enabled"`
}

func (s *Server) handleMailUsersAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "An authorized mail identity is required.", `Bearer error="insufficient_scope"`)
		return
	}
	if principal.Kind == "user" && chi.URLParam(r, "slug") != "" {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "Organization mailboxes require an organization or operator token.", `Bearer error="insufficient_scope"`)
		return
	}
	if s.store == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mailbox storage is not available.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	pathOrgID, err := s.organizationIDFromPath(ctx, r, principal)
	if err != nil {
		writeManagedMailboxAPIError(w, err)
		return
	}
	mailboxID, itemErr := optionalPathID(chi.URLParam(r, "id"))
	if itemErr != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_MAILBOX_ID", "The mailbox ID is invalid.", "")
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
		orgID, ok = mailboxAPIOrg(w, principal, orgID, true)
		if !ok {
			return
		}
		if mailboxID == 0 {
			items, err := s.store.ListManagedMailboxes(ctx, principal, orgID)
			if err != nil {
				writeManagedMailboxAPIError(w, err)
				return
			}
			page, limit, err := mailboxListOptions(r)
			if err != nil {
				writeBearerError(w, http.StatusBadRequest, "INVALID_PAGINATION", "Use a page of at least 1 and a limit from 1 to 250.", "")
				return
			}
			total := len(items)
			pages := 0
			if total > 0 {
				pages = (total + limit - 1) / limit
			}
			start := total
			if page <= pages {
				start = (page - 1) * limit
			}
			end := min(start+limit, total)
			writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": items[start:end], "pagination": map[string]int{"page": page, "limit": limit, "total": total, "pages": pages}})
			return
		}
		item, err := s.store.GetManagedMailbox(ctx, principal, orgID, mailboxID)
		if err != nil {
			writeManagedMailboxAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": item})
	case http.MethodPost, http.MethodPut:
		if r.Method == http.MethodPost && mailboxID != 0 || r.Method == http.MethodPut && mailboxID == 0 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The mailbox route is invalid for this operation.", "")
			return
		}
		var input managedMailboxInput
		if err := decodeManagedMailboxInput(w, r, &input); err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The mailbox request body is invalid.", "")
			return
		}
		input.OrgID, err = mergeOrganizationID(pathOrgID, input.OrgID)
		if err != nil {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "The organization path and request scope do not match.", `Bearer error="insufficient_scope"`)
			return
		}
		if input.OrgID < 1 || input.DomainID < 1 || !validMailAddress(strings.TrimSpace(input.Email)) || len(input.Password) > 1024 || len(input.Name) > 100 || input.QuotaMB < 0 || input.QuotaMB > 1_000_000 || (r.Method == http.MethodPost && !validManagedMailboxPassword(input.Password)) || (r.Method == http.MethodPut && input.Password != "" && !validManagedMailboxPassword(input.Password)) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_MAILBOX", "Organization, domain, address, password, and quota values must be valid.", "")
			return
		}
		if input.Enabled == nil {
			enabled := true
			input.Enabled = &enabled
		}
		if _, ok := mailboxAPIOrg(w, principal, input.OrgID, false); !ok {
			return
		}
		var err error
		if r.Method == http.MethodPost {
			err = s.store.CreateManagedMailbox(ctx, principal, input.OrgID, input.DomainID, strings.TrimSpace(input.Email), input.Password, strings.TrimSpace(input.Name), input.QuotaMB, *input.Enabled)
		} else {
			err = s.store.UpdateManagedMailbox(ctx, principal, input.OrgID, input.DomainID, mailboxID, strings.TrimSpace(input.Email), input.Password, strings.TrimSpace(input.Name), input.QuotaMB, *input.Enabled)
		}
		if err != nil {
			writeManagedMailboxAPIError(w, err)
			return
		}
		var item ManagedMailboxView
		if r.Method == http.MethodPut {
			item, err = s.store.GetManagedMailbox(ctx, principal, input.OrgID, mailboxID)
		} else {
			var items []ManagedMailboxView
			items, err = s.store.ListManagedMailboxes(ctx, principal, input.OrgID)
			if err == nil {
				for _, candidate := range items {
					if strings.EqualFold(candidate.Email, strings.TrimSpace(input.Email)) {
						item = candidate
						break
					}
				}
			}
		}
		if err != nil {
			writeManagedMailboxAPIError(w, err)
			return
		}
		if item.Email == "" {
			item = ManagedMailboxView{OrgID: input.OrgID, DomainID: input.DomainID, Email: strings.TrimSpace(input.Email), Name: strings.TrimSpace(input.Name), QuotaMB: input.QuotaMB, Enabled: *input.Enabled}
		}
		status := http.StatusOK
		if r.Method == http.MethodPost {
			status = http.StatusCreated
		}
		writeJSON(w, status, map[string]any{"success": true, "data": item})
	case http.MethodDelete:
		if mailboxID == 0 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_MAILBOX_ID", "The mailbox ID is invalid.", "")
			return
		}
		orgID, err := optionalPositiveID(r.URL.Query().Get("org_id"))
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "ORG_ID_REQUIRED", "A valid org_id is required.", "")
			return
		}
		orgID, err = mergeOrganizationID(pathOrgID, orgID)
		if err != nil {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "The organization path and request scope do not match.", `Bearer error="insufficient_scope"`)
			return
		}
		if orgID < 1 {
			writeBearerError(w, http.StatusBadRequest, "ORG_ID_REQUIRED", "A valid org_id is required.", "")
			return
		}
		orgID, ok = mailboxAPIOrg(w, principal, orgID, false)
		if !ok {
			return
		}
		if err := s.store.DeleteManagedMailbox(ctx, principal, orgID, mailboxID); err != nil {
			writeManagedMailboxAPIError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
	}
}

func mailboxListOptions(r *http.Request) (page, limit int, err error) {
	page, limit = 1, 250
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
		if err != nil || limit < 1 || limit > 250 {
			return 0, 0, ErrInvalidRequest
		}
	}
	return page, limit, nil
}

func mailboxAPIOrg(w http.ResponseWriter, principal Principal, orgID int64, optional bool) (int64, bool) {
	if principal.Kind == "user" && orgID < 1 {
		writeBearerError(w, http.StatusBadRequest, "ORG_ID_REQUIRED", "User tokens must select an organization with org_id.", "")
		return 0, false
	}
	if principal.Kind == "org" {
		if orgID == 0 && optional {
			orgID = principal.OrgID
		}
		if orgID != principal.OrgID {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This organization token is scoped to another organization.", `Bearer error="insufficient_scope"`)
			return 0, false
		}
	}
	return orgID, true
}

func optionalPathID(value string) (int64, error) {
	if value == "" {
		return 0, nil
	}
	return parsePositiveID(value)
}

func decodeManagedMailboxInput(w http.ResponseWriter, r *http.Request, input *managedMailboxInput) error {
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

func writeManagedMailboxAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrAccessDenied):
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token does not own the requested organization resource.", `Bearer error="insufficient_scope"`)
	case errors.Is(err, ErrResourceNotFound):
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested mailbox was not found.", "")
	case errors.Is(err, ErrResourceConflict):
		writeBearerError(w, http.StatusConflict, "CONFLICT", "The mailbox conflicts with existing data.", "")
	default:
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "The mailbox request could not be completed.", "")
	}
}

func parseMailboxFormInt(value string, minimum int64) (int64, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || n < minimum {
		return 0, errors.New("invalid integer")
	}
	return n, nil
}

func validManagedMailboxPassword(value string) bool {
	return len(value) >= 8 && len(value) <= 1024 && strings.TrimSpace(value) == value
}
