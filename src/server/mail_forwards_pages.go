package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/config"
)

func (s *Server) handleOrgForwards(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	if s.store == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Forwarding storage is not available.")
		return
	}
	store, ok := s.store.(ForwardStore)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Forwarding storage is not available.")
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
		operation := r.FormValue("operation")
		if operation == "delete" {
			id, parseErr := parsePositiveID(r.FormValue("forward_id"))
			if parseErr != nil || r.FormValue("confirm_delete") != "yes" {
				s.writeFailure(w, r, http.StatusBadRequest, "Enter a forwarding rule ID and type yes to confirm deletion.")
				return
			}
			if err := store.DeleteForward(ctx, principal, org.ID, id); err != nil {
				s.writeStoreError(w, r, err)
				return
			}
			http.Redirect(w, r, r.URL.Path+"?deleted=1", http.StatusSeeOther)
			return
		}
		mailboxID, parseErr := parsePositiveID(r.FormValue("mailbox_id"))
		if parseErr != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "Choose a mailbox for this forwarding rule.")
			return
		}
		destinations := parseForwardDestinations(r.FormValue("destinations"))
		keepLocal, validKeepLocal := parseForwardBoolean(r.FormValue("keep_local"))
		enabled, validEnabled := parseForwardBoolean(r.FormValue("enabled"))
		if len(destinations) == 0 || !validKeepLocal || !validEnabled || (operation != "create" && operation != "update") {
			s.writeFailure(w, r, http.StatusBadRequest, "Choose an operation and enter valid destinations and forwarding options.")
			return
		}
		if operation == "create" {
			err = store.CreateForward(ctx, principal, org.ID, mailboxID, destinations, keepLocal, enabled)
		} else {
			id, idErr := parsePositiveID(r.FormValue("forward_id"))
			if idErr != nil {
				s.writeFailure(w, r, http.StatusBadRequest, "Choose a forwarding rule ID to update.")
				return
			}
			err = store.UpdateForward(ctx, principal, org.ID, mailboxID, id, destinations, keepLocal, enabled)
		}
		if err != nil {
			s.writeStoreError(w, r, err)
			return
		}
		redirectKey := "created"
		if operation == "update" {
			redirectKey = "updated"
		}
		http.Redirect(w, r, r.URL.Path+"?"+redirectKey+"=1", http.StatusSeeOther)
		return
	}
	items, err := store.ListForwards(ctx, principal, org.ID)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	mailboxes, err := s.store.ListManagedMailboxes(ctx, principal, org.ID)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	mailboxOptions := make([]formOption, 0, len(mailboxes))
	for _, mailbox := range mailboxes {
		mailboxOptions = append(mailboxOptions, formOption{Value: formatInt(mailbox.ID), Label: mailbox.Email})
	}
	rows := make([][]string, 0, len(items))
	for _, item := range items {
		rows = append(rows, []string{formatInt(item.ID), item.Source, strings.Join(item.Destinations, ", "), yesNoLabel(item.KeepLocal), boolLabel(item.Enabled)})
	}
	data := pageData{Title: "Mail forwarding", Description: "Forwarding rules for " + org.Name + ".", Lead: "Manage organization-owned mailbox destinations and local-copy behavior.", Parent: "/orgs/" + org.Slug, ParentLabel: org.Name, SectionTitle: "Forwarding rules", Headers: []string{"ID", "Mailbox", "Destinations", "Keep local copy", "Enabled"}, Rows: rows, Message: queryMessage(r, "created", "The forwarding rule was created.") + queryMessage(r, "updated", "The forwarding rule was updated.") + queryMessage(r, "deleted", "The forwarding rule was deleted."), Form: &adminForm{Action: r.URL.Path, Submit: "Apply forwarding operation", Fields: []adminFormField{{Name: "operation", Label: "Operation", Options: []formOption{{Value: "create", Label: "Create", Selected: true}, {Value: "update", Label: "Update"}, {Value: "delete", Label: "Delete"}}}, {Name: "forward_id", Label: "Forwarding rule ID", Type: "number"}, {Name: "mailbox_id", Label: "Mailbox", Options: mailboxOptions}, {Name: "destinations", Label: "Destination email addresses (one per line)", Type: "textarea"}, {Name: "keep_local", Label: "Keep local mailbox copy", Options: []formOption{{Value: "true", Label: "Yes", Selected: true}, {Value: "false", Label: "No"}}}, {Name: "enabled", Label: "Enabled", Options: []formOption{{Value: "true", Label: "Yes", Selected: true}, {Value: "false", Label: "No"}}}, {Name: "confirm_delete", Label: "Type yes to confirm deletion"}}}}
	if len(rows) == 0 {
		data.ListEmpty = "This organization has no forwarding rules yet."
	}
	s.renderPage(w, r, "about", data)
}

func yesNoLabel(value bool) string {
	if value {
		return "Yes"
	}
	return "No"
}

func parseForwardDestinations(value string) []string {
	fields := strings.FieldsFunc(value, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' })
	result := make([]string, 0, len(fields))
	for _, field := range fields {
		field = strings.TrimSpace(field)
		if field != "" {
			result = append(result, field)
		}
	}
	return result
}

func parseForwardBoolean(value string) (bool, bool) {
	parsed, err := config.ParseBool(value, false)
	return parsed, err == nil
}
