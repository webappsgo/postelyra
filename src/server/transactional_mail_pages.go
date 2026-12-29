package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
)

func (s *Server) handleOrgMailMessagesPage(w http.ResponseWriter, r *http.Request) {
	s.renderOrgMailMessagesPage(w, r, "")
}

func (s *Server) handleOrgMailMessagePage(w http.ResponseWriter, r *http.Request) {
	s.renderOrgMailMessagesPage(w, r, chi.URLParam(r, "id"))
}

func (s *Server) renderOrgMailMessagesPage(w http.ResponseWriter, r *http.Request, messageID string) {
	tr := func(key string) string {
		return i18n.Translate(i18n.LangFromRequest(r), "organization_management.mail."+key)
	}
	principal, _ := s.auth.Authenticate(r)
	if s.store == nil || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, tr("unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := s.store.GetOrganization(ctx, principal, chi.URLParam(r, "slug"))
	if err != nil {
		s.writeStoreError(w, r, err)
		return
	}
	data := pageData{Title: tr("messages_title"), Description: tr("messages_description"), Lead: tr("messages_lead"), Parent: "/orgs/" + org.Slug, ParentLabel: org.Name, SectionTitle: tr("messages_section")}
	if messageID != "" {
		var id, sender, recipient, state, queue string
		var created int64
		err = usersRow(ctx, s.db, s.db.Bind(`SELECT id,sender,recipient,state,queue_id,created_at FROM mail_messages WHERE id=? AND org_id=?`), messageID, org.ID).Scan(&id, &sender, &recipient, &state, &queue, &created)
		if err != nil {
			s.writeFailure(w, r, http.StatusNotFound, tr("message_not_found"))
			return
		}
		data.Title = tr("message_title")
		data.Parent = "/orgs/" + org.Slug + "/mail/messages"
		data.ParentLabel = tr("messages_title")
		data.SectionTitle = tr("message_metadata")
		data.Fields = []pageField{{Label: tr("message_id"), Value: id, StatusClass: "long-string"}, {Label: tr("sender"), Value: sender, StatusClass: "long-string"}, {Label: tr("recipient"), Value: recipient, StatusClass: "long-string"}, {Label: tr("state"), Value: state}, {Label: tr("queue_id"), Value: queue, StatusClass: "long-string"}, {Label: tr("created"), Value: time.Unix(created, 0).UTC().Format(time.RFC3339)}}
		data.Headers = []string{tr("event"), tr("recipient"), tr("response"), tr("occurred")}
		err = usersRows(ctx, s.db, s.db.Bind(`SELECT type,recipient,response,occurred_at FROM mail_delivery_events WHERE org_id=? AND message_id=? ORDER BY occurred_at,event_id`), []any{org.ID, id}, func(rows *sql.Rows) error {
			for rows.Next() {
				var typ, rcpt, response string
				var at int64
				if err := rows.Scan(&typ, &rcpt, &response, &at); err != nil {
					return err
				}
				data.Rows = append(data.Rows, []string{typ, rcpt, response, time.Unix(at, 0).UTC().Format(time.RFC3339)})
			}
			return rows.Err()
		})
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, tr("events_load_failed"))
			return
		}
		if len(data.Rows) == 0 {
			data.ListEmpty = tr("events_empty")
		}
		s.renderPage(w, r, "about", data)
		return
	}
	err = usersRows(ctx, s.db, s.db.Bind(`SELECT id,sender,recipient,state,created_at FROM mail_messages WHERE org_id=? ORDER BY created_at DESC LIMIT 200`), []any{org.ID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var id, sender, recipient, state string
			var created int64
			if err := rows.Scan(&id, &sender, &recipient, &state, &created); err != nil {
				return err
			}
			link := "/orgs/" + url.PathEscape(org.Slug) + "/mail/messages/" + url.PathEscape(id)
			data.Cards = append(data.Cards, pageCard{ID: "mail-message-" + id, Title: id, Fields: []pageField{{Label: tr("sender"), Value: sender, StatusClass: "long-string"}, {Label: tr("recipient"), Value: recipient, StatusClass: "long-string"}, {Label: tr("state"), Value: state}, {Label: tr("created"), Value: time.Unix(created, 0).UTC().Format(time.RFC3339)}}, URL: link})
		}
		return rows.Err()
	})
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, tr("messages_load_failed"))
		return
	}
		if len(data.Cards) == 0 {
		data.ListEmpty = tr("messages_empty")
	}
	s.renderPage(w, r, "about", data)
}

func (s *Server) handleOrgMailWebhooksPage(w http.ResponseWriter, r *http.Request) {
	s.renderOrgMailWebhooksPage(w, r, "")
}
func (s *Server) handleOrgMailWebhookNewPage(w http.ResponseWriter, r *http.Request) {
	s.renderOrgMailWebhooksPage(w, r, "new")
}
func (s *Server) handleOrgMailWebhookPage(w http.ResponseWriter, r *http.Request) {
	s.renderOrgMailWebhooksPage(w, r, chi.URLParam(r, "id"))
}

func (s *Server) renderOrgMailWebhooksPage(w http.ResponseWriter, r *http.Request, webhookID string) {
	tr := func(key string) string {
		return i18n.Translate(i18n.LangFromRequest(r), "organization_management.mail."+key)
	}
	principal, _ := s.auth.Authenticate(r)
	if s.store == nil || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, tr("webhooks_unavailable"))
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
		if err := parseBoundedForm(w, r); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, tr("unavailable_form"))
			return
		}
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, tr("form_expired"))
			return
		}
		if org.Role != "admin" && org.Role != "owner" {
			s.writeFailure(w, r, http.StatusForbidden, tr("admin_only"))
			return
		}
		op := r.FormValue("operation")
		now := time.Now().Unix()
		if webhookID == "new" && op == "create" {
			target := strings.TrimSpace(r.FormValue("url"))
			parsed, parseErr := url.ParseRequestURI(target)
			events := strings.TrimSpace(r.FormValue("event_types"))
			if parseErr != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || len(target) > 2048 || !validWebhookEventList(events) {
				s.writeFailure(w, r, http.StatusBadRequest, tr("invalid_endpoint"))
				return
			}
			var eventList []string
			for _, event := range strings.Split(events, ",") {
				eventList = append(eventList, strings.TrimSpace(event))
			}
			encodedEvents, _ := json.Marshal(eventList)
			secret, genErr := newWebhookSecret()
			if genErr != nil {
				s.writeFailure(w, r, http.StatusInternalServerError, tr("secret_generation"))
				return
			}
			encrypted, encryptErr := s.encryptMailWebhookSecret(secret)
			if encryptErr != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, tr("secret_encryption"))
				return
			}
			_, err = usersExec(ctx, s.db, s.db.Bind(`INSERT INTO mail_event_webhooks(org_id,url,event_types,signing_secret,enabled,created_at,updated_at) VALUES(?,?,?,?,1,?,?)`), org.ID, target, string(encodedEvents), encrypted, now, now)
			if err != nil {
				s.writeFailure(w, r, http.StatusInternalServerError, tr("create_failed"))
				return
			}
			if !s.storeDeliveryView(w, r, "user", principal.ID, r.URL.Path, "created|"+secret) {
				s.writeFailure(w, r, http.StatusServiceUnavailable, tr("secret_encryption"))
				return
			}
			http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
			return
		}
		id, e := parsePositiveID(webhookID)
		if e != nil {
			s.writeFailure(w, r, http.StatusBadRequest, tr("invalid_webhook"))
			return
		}
		var exists int64
		if err := usersRow(ctx, s.db, s.db.Bind(`SELECT id FROM mail_event_webhooks WHERE id=? AND org_id=?`), id, org.ID).Scan(&exists); err != nil {
			s.writeFailure(w, r, http.StatusNotFound, tr("webhook_not_found"))
			return
		}
		switch op {
		case "update":
			target := strings.TrimSpace(r.FormValue("url"))
			parsed, e := url.ParseRequestURI(target)
			events := strings.TrimSpace(r.FormValue("event_types"))
			enabled, valid := parseForwardBoolean(r.FormValue("enabled"))
			if e != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || !validWebhookEventList(events) || !valid {
				s.writeFailure(w, r, http.StatusBadRequest, tr("invalid_update"))
				return
			}
			var eventList []string
			for _, event := range strings.Split(events, ",") {
				eventList = append(eventList, strings.TrimSpace(event))
			}
			encodedEvents, _ := json.Marshal(eventList)
			_, err = usersExec(ctx, s.db, s.db.Bind(`UPDATE mail_event_webhooks SET url=?,event_types=?,enabled=?,updated_at=? WHERE id=? AND org_id=?`), target, string(encodedEvents), enabled, now, id, org.ID)
		case "rotate":
			secret, e := newWebhookSecret()
			if e != nil {
				s.writeFailure(w, r, http.StatusInternalServerError, tr("secret_generation"))
				return
			}
			encrypted, encryptErr := s.encryptMailWebhookSecret(secret)
			if encryptErr != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, tr("secret_encryption"))
				return
			}
			_, err = usersExec(ctx, s.db, s.db.Bind(`UPDATE mail_event_webhooks SET signing_secret=?,updated_at=? WHERE id=? AND org_id=?`), encrypted, now, id, org.ID)
			if err == nil {
				if !s.storeDeliveryView(w, r, "user", principal.ID, r.URL.Path, "rotated|"+secret) {
					s.writeFailure(w, r, http.StatusServiceUnavailable, tr("secret_encryption"))
					return
				}
				http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
				return
			}
		case "delete":
			if r.FormValue("confirm_delete") != "yes" {
				s.writeFailure(w, r, http.StatusBadRequest, tr("confirm_delete_error"))
				return
			}
			_, err = usersExec(ctx, s.db, s.db.Bind(`DELETE FROM mail_event_webhooks WHERE id=? AND org_id=?`), id, org.ID)
		default:
			s.writeFailure(w, r, http.StatusBadRequest, tr("invalid_operation"))
			return
		}
		if err != nil {
			s.writeFailure(w, r, http.StatusInternalServerError, tr("save_failed"))
			return
		}
		http.Redirect(w, r, r.URL.Path+"?updated=1", http.StatusSeeOther)
		return
	}
	if value, ok := s.consumeDeliveryView(w, r, "user", principal.ID, r.URL.Path); ok {
		status, secret, found := strings.Cut(value, "|")
		if found && secret != "" {
			title := tr("secret_created")
			if status == "rotated" {
				title = tr("secret_rotated")
			}
			w.Header().Set("Cache-Control", "no-store")
			s.renderPage(w, r, "about", pageData{Title: title, Description: tr("secret_description"), Lead: tr("secret_lead"), Parent: "/orgs/" + org.Slug + "/mail/webhooks", ParentLabel: tr("webhooks_title"), SectionTitle: tr("secret_section"), OneTimeToken: secret})
			return
		}
	}
	data := pageData{Title: tr("webhooks_title"), Description: tr("webhooks_description"), Lead: tr("webhooks_lead"), Parent: "/orgs/" + org.Slug, ParentLabel: org.Name, SectionTitle: tr("webhooks_section"), Message: queryMessage(r, "updated", tr("webhook_saved"))}
	if webhookID == "" {
		err = usersRows(ctx, s.db, s.db.Bind(`SELECT id,url,event_types,enabled,updated_at FROM mail_event_webhooks WHERE org_id=? ORDER BY id`), []any{org.ID}, func(rows *sql.Rows) error {
			for rows.Next() {
				var id int64
				var target, events string
				var enabled bool
				var updated int64
				if err := rows.Scan(&id, &target, &events, &enabled, &updated); err != nil {
					return err
				}
			statusLabel := tr("disabled")
			if enabled {
				statusLabel = tr("enabled")
			}
			data.Cards = append(data.Cards, pageCard{ID: "event-webhook-" + formatInt(id), Title: tr("webhook_details") + " " + formatInt(id), Fields: []pageField{{Label: tr("endpoint"), Value: target, StatusClass: "long-string"}, {Label: tr("event_types"), Value: events, StatusClass: "long-string"}, {Label: tr("enabled"), Value: statusLabel}, {Label: tr("updated"), Value: time.Unix(updated, 0).UTC().Format(time.RFC3339)}}, URL: "/orgs/" + url.PathEscape(org.Slug) + "/mail/webhooks/" + formatInt(id)})
			}
			return rows.Err()
		})
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, tr("webhooks_load_failed"))
			return
		}
		if len(data.Cards) == 0 {
			data.ListEmpty = tr("webhooks_empty")
		}
		data.Form = &adminForm{Action: "/orgs/" + org.Slug + "/mail/webhooks/new", Submit: tr("add_webhook"), Fields: []adminFormField{{Name: "url", Label: tr("https_endpoint"), Required: true}, {Name: "event_types", Label: tr("event_types_comma"), Required: true}}}
		s.renderPage(w, r, "about", data)
		return
	}
	if webhookID == "new" {
		data.Title = tr("add_webhook")
		data.Parent = "/orgs/" + org.Slug + "/mail/webhooks"
		data.ParentLabel = tr("webhooks_title")
		data.SectionTitle = tr("endpoint_details")
		data.Form = &adminForm{Action: r.URL.Path, Submit: tr("create_webhook"), Fields: []adminFormField{{Name: "operation", Value: "create", Type: "hidden"}, {Name: "url", Label: tr("https_endpoint"), Required: true}, {Name: "event_types", Label: tr("event_types_comma"), Required: true}}}
		s.renderPage(w, r, "about", data)
		return
	}
	id, e := parsePositiveID(webhookID)
	if e != nil {
		s.writeFailure(w, r, http.StatusNotFound, tr("webhook_not_found"))
		return
	}
	var target, events string
	var enabled bool
	var updated int64
	if err := usersRow(ctx, s.db, s.db.Bind(`SELECT url,event_types,enabled,updated_at FROM mail_event_webhooks WHERE id=? AND org_id=?`), id, org.ID).Scan(&target, &events, &enabled, &updated); err != nil {
		s.writeFailure(w, r, http.StatusNotFound, tr("webhook_not_found"))
		return
	}
	data.Title = tr("webhook_details")
	data.Parent = "/orgs/" + org.Slug + "/mail/webhooks"
	data.ParentLabel = tr("webhooks_title")
	data.SectionTitle = tr("endpoint_settings")
	data.Fields = []pageField{{Label: tr("updated"), Value: time.Unix(updated, 0).UTC().Format(time.RFC3339)}}
	data.Form = &adminForm{Action: r.URL.Path, Submit: tr("save_webhook"), Fields: []adminFormField{{Name: "operation", Value: "update", Type: "hidden"}, {Name: "url", Label: tr("https_endpoint"), Value: target, Required: true}, {Name: "event_types", Label: tr("event_types"), Value: events, Required: true}, {Name: "enabled", Label: tr("enabled"), Options: []formOption{{Value: "true", Label: tr("enabled"), Selected: enabled}, {Value: "false", Label: tr("disabled"), Selected: !enabled}}}}}
	data.SecondaryForm = &adminForm{Action: r.URL.Path, Submit: tr("rotate_secret"), SubmitName: "operation", SubmitValue: "rotate"}
	data.TertiaryForm = &adminForm{Action: r.URL.Path, Submit: tr("delete_webhook"), SubmitName: "operation", SubmitValue: "delete", Fields: []adminFormField{{Name: "confirm_delete", Label: tr("confirm_delete"), Required: true}}}
	s.renderPage(w, r, "about", data)
}

func newWebhookSecret() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "plwh_" + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func validWebhookEventList(raw string) bool {
	parts := strings.Split(raw, ",")
	if len(parts) == 0 || len(parts) > 6 {
		return false
	}
	seen := make(map[string]bool, len(parts))
	for _, part := range parts {
		event := strings.TrimSpace(part)
		if !supportedMailWebhookEvents[event] || seen[event] {
			return false
		}
		seen[event] = true
	}
	return true
}
