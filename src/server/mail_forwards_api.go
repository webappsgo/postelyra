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

type forwardAPIInput struct {
	OrgID        int64    `json:"org_id"`
	MailboxID    int64    `json:"mailbox_id"`
	Destinations []string `json:"destinations"`
	KeepLocal    *bool    `json:"keep_local"`
	Enabled      *bool    `json:"enabled"`
}

func (s *Server) requireMailForwardAPI(next http.Handler) http.Handler {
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
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token cannot manage forwarding rules.", `Bearer error="insufficient_scope"`)
			return
		}
		if principal.Kind == "org" && principal.OrgID < 1 {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This organization token has no organization scope.", `Bearer error="insufficient_scope"`)
			return
		}
		if principal.Scope != "global" && principal.Scope != "read-write" && principal.Scope != "read" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token does not allow forwarding operations.", `Bearer error="insufficient_scope"`)
			return
		}
		if r.Method != http.MethodGet && principal.Scope == "read" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token allows read-only forwarding access.", `Bearer error="insufficient_scope"`)
			return
		}
		ctx := context.WithValue(r.Context(), apiPrincipalContextKey{}, principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) handleMailForwardsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "An authorized mail identity is required.", `Bearer error="insufficient_scope"`)
		return
	}
	store, ok := s.store.(ForwardStore)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Forwarding storage is not available.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	forwardID, err := optionalPathID(chi.URLParam(r, "id"))
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_FORWARD_ID", "The forwarding rule ID is invalid.", "")
		return
	}
	switch r.Method {
	case http.MethodGet:
		orgID, err := optionalPositiveID(r.URL.Query().Get("org_id"))
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_ORG_ID", "org_id must be a positive integer.", "")
			return
		}
		if principal.Kind == "user" && orgID == 0 {
			writeBearerError(w, http.StatusBadRequest, "ORG_ID_REQUIRED", "User tokens must select an organization with org_id.", "")
			return
		}
		items, err := store.ListForwards(ctx, principal, orgID)
		if err != nil {
			writeForwardAPIError(w, err)
			return
		}
		page, limit, sortBy, descending, err := forwardListOptions(r)
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_PAGINATION", "Use a page of at least 1, a limit from 1 to 100, sort by id or source, and order asc or desc.", "")
			return
		}
		sort.Slice(items, func(i, j int) bool {
			comparison := 0
			if sortBy == "source" {
				comparison = strings.Compare(strings.ToLower(items[i].Source), strings.ToLower(items[j].Source))
			}
			if comparison == 0 {
				if items[i].ID < items[j].ID {
					comparison = -1
				} else if items[i].ID > items[j].ID {
					comparison = 1
				}
			}
			if descending {
				return comparison > 0
			}
			return comparison < 0
		})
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
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items[start:end], "pagination": map[string]int{"page": page, "limit": limit, "total": total, "pages": pages}})
	case http.MethodPost, http.MethodPut:
		if r.Method == http.MethodPost && forwardID != 0 || r.Method == http.MethodPut && forwardID == 0 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Use the collection route to create and an item route to update.", "")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var input forwardAPIInput
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The forwarding request body is invalid.", "")
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The forwarding request body contains trailing data.", "")
			return
		}
		if principal.Kind == "org" {
			input.OrgID, err = mergeOrganizationID(principal.OrgID, input.OrgID)
		} else {
			input.OrgID, err = mergeOrganizationID(0, input.OrgID)
		}
		if err != nil {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "The organization scope does not match this token.", `Bearer error="insufficient_scope"`)
			return
		}
		if input.OrgID < 1 || input.MailboxID < 1 || len(input.Destinations) == 0 || len(input.Destinations) > 20 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_FORWARD", "Provide an organization, mailbox, and between one and twenty forwarding destinations.", "")
			return
		}
		for index := range input.Destinations {
			input.Destinations[index] = strings.TrimSpace(input.Destinations[index])
		}
		if !validForwardAddresses(input.Destinations) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_FORWARD", "Each destination must be a unique valid email address, with at most twenty destinations.", "")
			return
		}
		if input.KeepLocal == nil {
			value := true
			input.KeepLocal = &value
		}
		if input.Enabled == nil {
			value := true
			input.Enabled = &value
		}
		if r.Method == http.MethodPost {
			err = store.CreateForward(ctx, principal, input.OrgID, input.MailboxID, input.Destinations, *input.KeepLocal, *input.Enabled)
		} else {
			err = store.UpdateForward(ctx, principal, input.OrgID, input.MailboxID, forwardID, input.Destinations, *input.KeepLocal, *input.Enabled)
		}
		if err != nil {
			writeForwardAPIError(w, err)
			return
		}
		status := http.StatusOK
		if r.Method == http.MethodPost {
			status = http.StatusCreated
		}
		items, err := store.ListForwards(ctx, principal, input.OrgID)
		if err != nil {
			writeForwardAPIError(w, err)
			return
		}
		for _, item := range items {
			if r.Method == http.MethodPut && item.ID == forwardID {
				item.MailboxID = input.MailboxID
				item.OrgID = input.OrgID
				item.Destinations = append([]string(nil), input.Destinations...)
				item.KeepLocal = *input.KeepLocal
				item.Enabled = *input.Enabled
				writeJSON(w, status, map[string]any{"ok": true, "data": item})
				return
			}
			if r.Method == http.MethodPost && item.MailboxID == input.MailboxID && item.OrgID == input.OrgID && equalAddressLists(item.Destinations, input.Destinations) {
				writeJSON(w, status, map[string]any{"ok": true, "data": item})
				return
			}
		}
		writeForwardAPIError(w, ErrResourceNotFound)
	case http.MethodDelete:
		if forwardID < 1 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_FORWARD_ID", "A forwarding rule ID is required.", "")
			return
		}
		orgID, err := strconv.ParseInt(r.URL.Query().Get("org_id"), 10, 64)
		if err != nil || orgID < 1 {
			writeBearerError(w, http.StatusBadRequest, "ORG_ID_REQUIRED", "A valid org_id is required.", "")
			return
		}
		if principal.Kind == "org" && orgID != principal.OrgID {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This organization token is scoped to another organization.", `Bearer error="insufficient_scope"`)
			return
		}
		if err := store.DeleteForward(ctx, principal, orgID, forwardID); err != nil {
			writeForwardAPIError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
	}
}

func validForwardAddresses(destinations []string) bool {
	if len(destinations) == 0 || len(destinations) > 20 {
		return false
	}
	seen := make(map[string]struct{}, len(destinations))
	for _, destination := range destinations {
		if !validMailAddress(destination) || strings.ContainsAny(destination, ",\r\n\x00") {
			return false
		}
		key := strings.ToLower(destination)
		if _, exists := seen[key]; exists {
			return false
		}
		seen[key] = struct{}{}
	}
	return true
}

func forwardListOptions(r *http.Request) (page, limit int, sortBy string, descending bool, err error) {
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
	if sortBy != "id" && sortBy != "source" {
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

func equalAddressLists(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if !strings.EqualFold(left[index], right[index]) {
			return false
		}
	}
	return true
}

func writeForwardAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrAccessDenied):
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token does not own the requested organization resource.", `Bearer error="insufficient_scope"`)
	case errors.Is(err, ErrInvalidRequest):
		writeBearerError(w, http.StatusBadRequest, "INVALID_FORWARD", "The forwarding rule contains invalid values.", "")
	case errors.Is(err, ErrResourceNotFound):
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The mailbox or forwarding rule was not found.", "")
	case errors.Is(err, ErrResourceConflict):
		writeBearerError(w, http.StatusConflict, "CONFLICT", "The forwarding rule conflicts with existing data.", "")
	default:
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "The forwarding request could not be completed.", "")
	}
}
