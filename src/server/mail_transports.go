package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/config"
)

type transportAPIInput struct {
	Domain        string `json:"domain"`
	Transport     string `json:"transport"`
	NextHop       string `json:"next_hop"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	ClearPassword bool   `json:"clear_password"`
	Active        *bool  `json:"active"`
}

func (s *Server) handleMailTransportsAPI(w http.ResponseWriter, r *http.Request) {
	store, ok := s.store.(TransportStore)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Transport storage is not available.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	id, err := optionalPathID(chi.URLParam(r, "id"))
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_TRANSPORT_ID", "The transport ID is invalid.", "")
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := store.ListTransports(ctx)
		if err != nil {
			writeTransportAPIError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items})
	case http.MethodPost, http.MethodPut:
		if r.Method == http.MethodPost && id != 0 || r.Method == http.MethodPut && id == 0 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Use the collection route to create and an item route to update.", "")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var input transportAPIInput
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The transport request body is invalid.", "")
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The transport request body contains trailing data.", "")
			return
		}
		input.Domain = strings.ToLower(strings.TrimSpace(input.Domain))
		input.Transport = strings.TrimSpace(input.Transport)
		input.NextHop = strings.TrimSpace(input.NextHop)
		input.Username = strings.TrimSpace(input.Username)
		if !validTransportFields(input.Domain, input.Transport, input.NextHop, input.Username) || len(input.Password) > 4096 || input.ClearPassword && input.Password != "" {
			writeBearerError(w, http.StatusBadRequest, "INVALID_TRANSPORT", "Enter a valid domain, transport, destination, and username.", "")
			return
		}
		if input.Active == nil {
			active := true
			input.Active = &active
		}
		encryptedPassword := ""
		if input.Password != "" {
			if s.cfg == nil || s.cfg.Server.Security.EncryptionKey == "" {
				writeBearerError(w, http.StatusServiceUnavailable, "ENCRYPTION_UNAVAILABLE", "The server encryption key is not configured.", "")
				return
			}
			encryptedPassword, err = config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, input.Password)
			if err != nil {
				writeBearerError(w, http.StatusInternalServerError, "ENCRYPTION_FAILED", "The transport credential could not be protected.", "")
				return
			}
		}
		if r.Method == http.MethodPost {
			err = store.CreateTransport(ctx, input.Domain, input.Transport, input.NextHop, input.Username, encryptedPassword, *input.Active)
		} else {
			err = store.UpdateTransport(ctx, id, input.Domain, input.Transport, input.NextHop, input.Username, encryptedPassword, input.ClearPassword, *input.Active)
		}
		if err != nil {
			writeTransportAPIError(w, err)
			return
		}
		status := http.StatusOK
		if r.Method == http.MethodPost {
			status = http.StatusCreated
		}
		writeJSON(w, status, map[string]any{"ok": true, "data": map[string]any{}})
	case http.MethodDelete:
		if id == 0 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_TRANSPORT_ID", "A transport ID is required.", "")
			return
		}
		if err := store.DeleteTransport(ctx, id); err != nil {
			writeTransportAPIError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
	}
}

func (s *Server) handleAdminMailTransports(w http.ResponseWriter, r *http.Request) {
	store, ok := s.store.(TransportStore)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Transport storage is not available.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		operation := r.FormValue("operation")
		id, idErr := optionalPathID(r.FormValue("transport_id"))
		if idErr != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "Enter a valid transport ID.")
			return
		}
		if operation == "delete" {
			if id == 0 || r.FormValue("confirm_delete") != "yes" {
				s.writeFailure(w, r, http.StatusBadRequest, "Enter a transport ID and type yes to confirm deletion.")
				return
			}
			if err := store.DeleteTransport(ctx, id); err != nil {
				s.writeStoreError(w, r, err)
				return
			}
			http.Redirect(w, r, r.URL.Path+"?deleted=1", http.StatusSeeOther)
			return
		}
		clearPassword, clearErr := config.ParseBool(r.FormValue("clear_password"), false)
		if clearErr != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "Choose a valid value for password removal.")
			return
		}
		input := transportAPIInput{Domain: strings.ToLower(strings.TrimSpace(r.FormValue("domain"))), Transport: strings.TrimSpace(r.FormValue("transport")), NextHop: strings.TrimSpace(r.FormValue("next_hop")), Username: strings.TrimSpace(r.FormValue("username")), Password: r.FormValue("password"), ClearPassword: clearPassword}
		active, validActive := parseForwardBoolean(r.FormValue("active"))
		if !validActive || !validTransportFields(input.Domain, input.Transport, input.NextHop, input.Username) || input.ClearPassword && input.Password != "" || (operation != "create" && operation != "update") || operation == "create" && id != 0 || operation == "update" && id == 0 {
			s.writeFailure(w, r, http.StatusBadRequest, "Enter valid transport values and choose a matching operation.")
			return
		}
		encryptedPassword := ""
		if input.Password != "" {
			if s.cfg == nil || s.cfg.Server.Security.EncryptionKey == "" {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "The server encryption key is not configured.")
				return
			}
			encryptedPassword, idErr = config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, input.Password)
			if idErr != nil {
				s.writeFailure(w, r, http.StatusInternalServerError, "The transport credential could not be protected.")
				return
			}
		}
		if operation == "create" {
			idErr = store.CreateTransport(ctx, input.Domain, input.Transport, input.NextHop, input.Username, encryptedPassword, active)
		} else {
			idErr = store.UpdateTransport(ctx, id, input.Domain, input.Transport, input.NextHop, input.Username, encryptedPassword, input.ClearPassword, active)
		}
		if idErr != nil {
			s.writeStoreError(w, r, idErr)
			return
		}
		key := "created"
		if operation == "update" {
			key = "updated"
		}
		http.Redirect(w, r, r.URL.Path+"?"+key+"=1", http.StatusSeeOther)
		return
	}
	items, err := store.ListTransports(ctx)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	rows := make([][]string, 0, len(items))
	for _, item := range items {
		password := "Not configured"
		if item.PasswordConfigured {
			password = "Configured"
		}
		rows = append(rows, []string{formatInt(item.ID), item.Domain, item.Transport, item.NextHop, item.Username, password, boolLabel(item.Active)})
	}
	page := adminPageData{Title: "Mail transports", Lead: "Manage outbound routing destinations. Relay credentials are encrypted at rest and never displayed.", SectionTitle: "Transport rules", Headers: []string{"ID", "Domain", "Transport", "Next hop", "Username", "Password", "Enabled"}, Rows: rows, Message: queryMessage(r, "created", "The transport was created.") + queryMessage(r, "updated", "The transport was updated.") + queryMessage(r, "deleted", "The transport was deleted."), AdminRoot: "/server/" + s.cfg.Server.AdminPath}
	if len(rows) == 0 {
		page.ListEmpty = "No transport rules are configured."
	}
	page.Form = &adminForm{Action: r.URL.Path, Submit: "Apply transport operation", Fields: []adminFormField{{Name: "operation", Label: "Operation", Options: []formOption{{Value: "create", Label: "Create", Selected: true}, {Value: "update", Label: "Update"}, {Value: "delete", Label: "Delete"}}}, {Name: "transport_id", Label: "Transport ID", Type: "number"}, {Name: "domain", Label: "Domain", Required: true}, {Name: "transport", Label: "Transport protocol", Required: true}, {Name: "next_hop", Label: "Destination", Required: true}, {Name: "username", Label: "Username"}, {Name: "password", Label: "New password", Type: "password"}, {Name: "clear_password", Label: "Clear saved password", Options: []formOption{{Value: "false", Label: "No", Selected: true}, {Value: "true", Label: "Yes"}}}, {Name: "active", Label: "Enabled", Options: []formOption{{Value: "true", Label: "Yes", Selected: true}, {Value: "false", Label: "No"}}}, {Name: "confirm_delete", Label: "Type yes to confirm deletion"}}}
	s.renderAdminPage(w, r, page)
}

func writeTransportAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidRequest):
		writeBearerError(w, http.StatusBadRequest, "INVALID_TRANSPORT", "The transport request contains invalid values.", "")
	case errors.Is(err, ErrResourceNotFound):
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The transport rule was not found.", "")
	case errors.Is(err, ErrResourceConflict):
		writeBearerError(w, http.StatusConflict, "CONFLICT", "A transport rule already exists for that domain.", "")
	default:
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "The transport request could not be completed.", "")
	}
}
