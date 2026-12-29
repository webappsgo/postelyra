package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

type privacyAliasPageRow struct {
	ID                       int64
	Address, Label           string
	MailboxID, RelayDomainID int64
	Enabled, TrackersRemoved bool
}

func (s *Server) handleUserPrivacyAliases(w http.ResponseWriter, r *http.Request) {
	s.renderUserPrivacyAliases(w, r, 0)
}

func (s *Server) handleUserPrivacyAlias(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(chi.URLParam(r, "id"))
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "That privacy alias was not found.")
		return
	}
	s.renderUserPrivacyAliases(w, r, id)
}

func (s *Server) handleUserPrivacyAliasNew(w http.ResponseWriter, r *http.Request) {
	s.renderUserPrivacyAliases(w, r, -1)
}

func (s *Server) renderUserPrivacyAliases(w http.ResponseWriter, r *http.Request, selected int64) {
	principal, _ := s.auth.Authenticate(r)
	if principal.Kind != "user" || principal.ID < 1 || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Privacy aliases are not available for this account.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	mailboxID, orgID, mailboxAddress := int64(0), int64(0), ""
	if s.store == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Mailbox storage is not available.")
		return
	}
	mailUser, err := s.store.GetOwnMailUser(ctx, principal)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	mailboxAddress = mailUser.Email
	err = usersRow(ctx, s.db, s.db.Bind(`SELECT m.id,m.org_id FROM mail_mailboxes m JOIN mail_domains d ON d.id=m.domain_id WHERE lower(m.local_part || '@' || d.domain)=lower(?) LIMIT 1`), mailboxAddress).Scan(&mailboxID, &orgID)
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "The alias form is too large or invalid.")
			return
		}
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		operation := r.FormValue("operation")
		if selected == -1 && operation == "create" {
			label := strings.TrimSpace(r.FormValue("label"))
			relayID, parseErr := parsePositiveID(r.FormValue("relay_domain_id"))
			if parseErr != nil || len(label) > 120 {
				s.writeFailure(w, r, http.StatusBadRequest, "Choose a relay domain and enter a label of at most 120 characters.")
				return
			}
			var domain string
			if err := usersRow(ctx, s.db, s.db.Bind(`SELECT domain FROM privacy_relay_domains WHERE id=? AND verified=1 AND enabled=1`), relayID).Scan(&domain); err != nil {
				s.writeStoreError(w, r, err)
				return
			}
			var local string
			for attempt := 0; attempt < 5; attempt++ {
				var random [12]byte
				if _, err := rand.Read(random[:]); err != nil {
					s.writeFailure(w, r, http.StatusInternalServerError, "A privacy alias could not be generated.")
					return
				}
				local = "p" + hex.EncodeToString(random[:])
				_, err := usersExec(ctx, s.db, s.db.Bind(`INSERT INTO privacy_aliases(owner_user_id,org_id,mailbox_id,relay_domain_id,address,label,trackers_removed,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,1,1,?,?)`), principal.ID, orgID, mailboxID, relayID, local+"@"+domain, label, time.Now().Unix(), time.Now().Unix())
				if err == nil {
					http.Redirect(w, r, "/users/aliases?created=1", http.StatusSeeOther)
					return
				}
				if !databaseConflict(err) {
					s.writeFailure(w, r, http.StatusInternalServerError, "The privacy alias could not be created.")
					return
				}
			}
			s.writeFailure(w, r, http.StatusConflict, "A unique privacy alias could not be allocated. Try again.")
			return
		}
		if selected > 0 && (operation == "update" || operation == "enable" || operation == "disable" || operation == "delete") {
			switch operation {
			case "update":
				label := strings.TrimSpace(r.FormValue("label"))
				enabled, valid := parseForwardBoolean(r.FormValue("enabled"))
				if len(label) > 120 || !valid {
					s.writeFailure(w, r, http.StatusBadRequest, "Enter a label of at most 120 characters and choose a valid status.")
					return
				}
				err = s.db.UpdatePrivacyAlias(ctx, selected, principal.ID, &label, &enabled, time.Now().UTC())
			case "enable", "disable":
				enabled := operation == "enable"
				err = s.db.UpdatePrivacyAlias(ctx, selected, principal.ID, nil, &enabled, time.Now().UTC())
			case "delete":
				if r.FormValue("confirm_delete") != "yes" {
					s.writeFailure(w, r, http.StatusBadRequest, "Type yes to confirm deleting this alias.")
					return
				}
				err = s.db.DeletePrivacyAlias(ctx, selected, principal.ID)
			}
			if errors.Is(err, sql.ErrNoRows) {
				s.writeFailure(w, r, http.StatusNotFound, "That privacy alias was not found.")
				return
			} else if err != nil {
				s.writeFailure(w, r, http.StatusInternalServerError, "The privacy alias change could not be saved.")
				return
			}
			if operation == "delete" {
				http.Redirect(w, r, "/users/aliases?deleted=1", http.StatusSeeOther)
			} else {
				http.Redirect(w, r, r.URL.Path+"?updated=1", http.StatusSeeOther)
			}
			return
		}
		s.writeFailure(w, r, http.StatusBadRequest, "Choose a supported alias operation.")
		return
	}
	var aliases []privacyAliasPageRow
	err = usersRows(ctx, s.db, s.db.Bind(`SELECT id,address,label,mailbox_id,relay_domain_id,enabled,trackers_removed FROM privacy_aliases WHERE owner_user_id=? ORDER BY created_at DESC,id DESC`), []any{principal.ID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item privacyAliasPageRow
			if err := rows.Scan(&item.ID, &item.Address, &item.Label, &item.MailboxID, &item.RelayDomainID, &item.Enabled, &item.TrackersRemoved); err != nil {
				return err
			}
			aliases = append(aliases, item)
		}
		return rows.Err()
	})
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Privacy aliases could not be loaded.")
		return
	}
	data := pageData{Title: "Privacy aliases", Description: "Manage addresses that protect your mailbox address.", Lead: "Create and control private relay addresses. Tracker removal is enabled for every alias.", Parent: "/users", ParentLabel: "Account", SectionTitle: "Your aliases", Headers: []string{"Address", "Label", "Status", "Tracker removal"}, Message: queryMessage(r, "created", "The privacy alias was created.") + queryMessage(r, "updated", "The privacy alias was updated.") + queryMessage(r, "deleted", "The privacy alias was deleted.")}
	for _, a := range aliases {
		data.Rows = append(data.Rows, []string{a.Address, a.Label, boolLabel(a.Enabled), boolLabel(a.TrackersRemoved)})
		data.Cards = append(data.Cards, pageCard{ID: "privacy-alias-" + formatInt(a.ID), Title: a.Address, Body: []string{a.Label, "Status: " + boolLabel(a.Enabled), "Tracker removal: " + boolLabel(a.TrackersRemoved)}, URL: "/users/aliases/" + formatInt(a.ID)})
	}
	switch selected {
	case 0:
		if len(aliases) == 0 {
			data.ListEmpty = "You have no privacy aliases yet. Create one to protect your mailbox address."
		}
		var domains []formOption
		_ = usersRows(ctx, s.db, s.db.Bind(`SELECT id,domain FROM privacy_relay_domains WHERE verified=1 AND enabled=1 ORDER BY domain`), []any{}, func(rows *sql.Rows) error {
			for rows.Next() {
				var id int64
				var d string
				if err := rows.Scan(&id, &d); err != nil {
					return err
				}
				domains = append(domains, formOption{Value: formatInt(id), Label: d})
			}
			return rows.Err()
		})
		if len(domains) > 0 {
			data.Form = &adminForm{Action: "/users/aliases/new", Submit: "Create privacy alias", Fields: []adminFormField{{Name: "label", Label: "Alias label", Required: true}, {Name: "relay_domain_id", Label: "Relay domain", Required: true, Options: domains}}}
		}
	case -1:
		data.Title = "Create privacy alias"
		data.Parent = "/users/aliases"
		data.ParentLabel = "Privacy aliases"
		data.SectionTitle = "Alias details"
		data.Paragraphs = []string{"Choose a label to recognize this alias and a verified relay domain."}
		var domains []formOption
		_ = usersRows(ctx, s.db, s.db.Bind(`SELECT id,domain FROM privacy_relay_domains WHERE verified=1 AND enabled=1 ORDER BY domain`), nil, func(rows *sql.Rows) error {
			for rows.Next() {
				var id int64
				var d string
				if err := rows.Scan(&id, &d); err != nil {
					return err
				}
				domains = append(domains, formOption{Value: formatInt(id), Label: d})
			}
			return rows.Err()
		})
		if len(domains) == 0 {
			data.ListEmpty = "No verified relay domains are enabled. Contact the server administrator."
		} else {
			data.Form = &adminForm{Action: r.URL.Path, Submit: "Create privacy alias", Fields: []adminFormField{{Name: "operation", Value: "create", Type: "hidden"}, {Name: "label", Label: "Alias label", Required: true}, {Name: "relay_domain_id", Label: "Relay domain", Required: true, Options: domains}}}
		}
	default:
		var a privacyAliasPageRow
		if err := usersRow(ctx, s.db, s.db.Bind(`SELECT id,address,label,mailbox_id,relay_domain_id,enabled,trackers_removed FROM privacy_aliases WHERE id=? AND owner_user_id=?`), selected, principal.ID).Scan(&a.ID, &a.Address, &a.Label, &a.MailboxID, &a.RelayDomainID, &a.Enabled, &a.TrackersRemoved); err != nil {
			s.writeFailure(w, r, http.StatusNotFound, "That privacy alias was not found.")
			return
		}
		data.Title = "Privacy alias details"
		data.Description = "Manage your private relay address."
		data.Parent = "/users/aliases"
		data.ParentLabel = "Privacy aliases"
		data.SectionTitle = "Alias details"
		data.Fields = []pageField{{Label: "Address", Value: a.Address}, {Label: "Tracker removal", Value: boolLabel(a.TrackersRemoved)}, {Label: "Status", Value: boolLabel(a.Enabled)}}
		data.Form = &adminForm{Action: r.URL.Path, Submit: "Save alias", Fields: []adminFormField{{Name: "operation", Value: "update", Type: "hidden"}, {Name: "label", Label: "Alias label", Value: a.Label, Required: true}, {Name: "enabled", Label: "Enabled", Options: []formOption{{Value: "true", Label: "Enabled", Selected: a.Enabled}, {Value: "false", Label: "Disabled", Selected: !a.Enabled}}}}}
		data.SecondaryForm = &adminForm{Action: r.URL.Path, Submit: "Delete alias", SubmitName: "operation", SubmitValue: "delete", Fields: []adminFormField{{Name: "confirm_delete", Label: "Type yes to confirm deletion", Required: true}}}
	}
	s.renderPage(w, r, "about", data)
}

func databaseConflict(err error) bool {
	return err != nil && (strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "duplicate"))
}
