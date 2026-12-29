package server

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	htmltemplate "html/template"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

func (s *Server) handleAdminEmailTemplatesPage(w http.ResponseWriter, r *http.Request) {
	items, err := listEmailTemplates()
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Email templates are unavailable.")
		return
	}
	root := "/server/" + s.cfg.Server.AdminPath + "/email/templates"
	rows := make([][]string, 0, len(items))
	for _, item := range items {
		state := "Default"
		if item.Custom {
			state = "Custom"
		}
		rows = append(rows, []string{item.Name, item.Subject, state, root + "/" + item.Name})
	}
	s.renderAdminPage(w, r, adminPageData{Title: "Email templates", Lead: "Customize the messages sent by the server.", SectionTitle: "Templates", Headers: []string{"Name", "Subject", "Source", "Edit"}, Rows: rows, ListEmpty: "No templates are available."})
}

func (s *Server) handleAdminEmailTemplatePage(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	item, err := loadEmailTemplate(name)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "Email template is unavailable.")
		return
	}
	message := ""
	statusCode := http.StatusOK
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		item.Subject, item.Body = r.FormValue("subject"), r.FormValue("body")
		if err := saveEmailTemplate(item); err != nil {
			message = err.Error()
			statusCode = http.StatusUnprocessableEntity
		} else {
			s.auditRequest(r, "email.template_updated", "admin", map[string]any{"name": name})
			http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
			return
		}
	}
	if r.URL.Query().Get("saved") == "1" {
		message = "Email template saved."
	} else if r.URL.Query().Get("sent") == "1" {
		message = "Test email sent."
	}
	s.renderAdminEmailTemplateEditor(w, r, item, message, statusCode, nil)
}

func (s *Server) renderAdminEmailTemplateEditor(w http.ResponseWriter, r *http.Request, item emailTemplate, message string, statusCode int, preview *emailTemplate) {
	root := "/server/" + s.cfg.Server.AdminPath + "/email/templates/" + item.Name
	paragraphs := []string{"Available variables: {app_name}, {app_url}, {fqdn}, {recipient_email}, {recipient_username}, {reset_link}, {verify_link}, {expires}, {ip}, {timestamp}, {admin_email}."}
	if item.Custom {
		paragraphs = append(paragraphs, "This template uses a custom file.")
	} else {
		paragraphs = append(paragraphs, "This template currently uses its embedded default.")
	}
	data := adminPageData{
		StatusCode:   statusCode,
		Title:        "Email template: " + item.Name,
		Lead:         "Edit the subject and plain text body.",
		SectionTitle: "Template",
		Paragraphs:   paragraphs,
		Message:      message,
		Form: &adminForm{Action: root, Actions: []adminFormAction{
			{Label: "Save template"},
			{Label: "Preview", Action: root + "/preview"},
		}, Fields: []adminFormField{
			{Name: "subject", Label: "Subject", Value: item.Subject, Required: true},
			{Name: "body", Label: "Plain text body", Value: item.Body, Type: "textarea", Required: true},
		}},
		SecondaryForm: &adminForm{Action: root + "/reset", Submit: "Reset to default", Fields: []adminFormField{{Name: "confirm", Label: "Type the template name to confirm", Required: true}}},
	}
	if s.emailTransportAvailable() {
		data.AdditionalForms = []adminForm{{Heading: "Send test email", Action: root + "/test", Submit: "Send test email", Fields: []adminFormField{
			{Name: "to", Label: "Recipient email", Type: "email", Required: true, Value: s.adminEmailForRequest(r)},
			{Name: "subject", Label: "Unsaved subject (optional)", Value: item.Subject},
			{Name: "body", Label: "Unsaved body (optional)", Type: "textarea", Value: item.Body},
		}}}
	}
	if preview != nil {
		data.PreviewHTML = htmltemplate.HTML("<h3>" + html.EscapeString(preview.Subject) + "</h3><pre>" + html.EscapeString(preview.Body) + "</pre>")
	}
	pageRequest := r.Clone(r.Context())
	pageURL := *r.URL
	pageURL.Path = root
	pageRequest.URL = &pageURL
	s.renderAdminPage(w, pageRequest, data)
}

func (s *Server) handleAdminEmailTemplatePreviewPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
		return
	}
	name := chi.URLParam(r, "name")
	item, err := loadEmailTemplate(name)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "Email template is unavailable.")
		return
	}
	item.Subject, item.Body = r.FormValue("subject"), r.FormValue("body")
	preview, err := previewEmailTemplate(item, s.emailTemplateSampleValues("user@example.com"))
	if err != nil {
		s.renderAdminEmailTemplateEditor(w, r, item, err.Error(), http.StatusUnprocessableEntity, nil)
		return
	}
	s.renderAdminEmailTemplateEditor(w, r, item, "Preview generated. Nothing was saved.", http.StatusOK, &preview)
}

func (s *Server) handleAdminEmailTemplateTestPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
		return
	}
	name := chi.URLParam(r, "name")
	item, err := loadEmailTemplate(name)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "Email template is unavailable.")
		return
	}
	if r.Form.Has("subject") {
		item.Subject = r.FormValue("subject")
	}
	if r.Form.Has("body") {
		item.Body = r.FormValue("body")
	}
	recipient := strings.TrimSpace(r.FormValue("to"))
	if !validEmail(recipient) {
		s.renderAdminEmailTemplateEditor(w, r, item, "Enter a valid recipient address.", http.StatusUnprocessableEntity, nil)
		return
	}
	if !s.emailTransportAvailable() {
		s.renderAdminEmailTemplateEditor(w, r, item, "SMTP is unavailable.", http.StatusServiceUnavailable, nil)
		return
	}
	if _, err := previewEmailTemplate(item, s.emailTemplateSampleValues(recipient)); err != nil {
		s.renderAdminEmailTemplateEditor(w, r, item, err.Error(), http.StatusUnprocessableEntity, nil)
		return
	}
	_, err = s.sendAdminEmailTemplateTest(r.Context(), item, recipient)
	if err != nil {
		s.renderAdminEmailTemplateEditor(w, r, item, "The test email could not be sent.", http.StatusBadGateway, nil)
		return
	}
	s.auditRequest(r, "email.template_test", "admin", map[string]any{"template": name})
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/email/templates/"+name+"?sent=1", http.StatusSeeOther)
}

func (s *Server) handleAdminEmailTemplateResetPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
		return
	}
	name := chi.URLParam(r, "name")
	if r.FormValue("confirm") != name {
		item, err := loadEmailTemplate(name)
		if err != nil {
			s.writeFailure(w, r, http.StatusNotFound, "Email template is unavailable.")
			return
		}
		s.renderAdminEmailTemplateEditor(w, r, item, "Type the template name to confirm the reset.", http.StatusUnprocessableEntity, nil)
		return
	}
	if err := resetEmailTemplate(name); err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "The template could not be reset.")
		return
	}
	s.auditRequest(r, "email.template_reset", "admin", map[string]any{"name": name})
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/email/templates/"+name+"?saved=1", http.StatusSeeOther)
}

func (s *Server) adminEmailForRequest(r *http.Request) string {
	if s.auth == nil {
		return ""
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || s.db == nil {
		return ""
	}
	var address string
	err := usersRow(r.Context(), s.db, s.profileQuery(`SELECT COALESCE(email,'') FROM admins WHERE id=? AND enabled=1`), principal.ID).Scan(&address)
	if err != nil {
		return ""
	}
	return address
}

func (s *Server) emailTemplateSampleValues(recipient string) map[string]string {
	fqdn := ""
	if s.cfg != nil {
		fqdn = s.cfg.Server.FQDN
	}
	baseURL := strings.TrimRight(s.generatedLinkBaseURL(), "/")
	values := emailRuntimeValues(recipient, fqdn, baseURL)
	values["recipient_email"] = recipient
	values["recipient_username"] = "sampleuser"
	values["reset_link"] = baseURL + "/server/auth/reset/sample123"
	values["verify_link"] = baseURL + "/server/auth/verify/sample123"
	values["activation_url"] = baseURL + "/server/auth/activate/sample123"
	values["expires"] = "24 hours"
	values["ip"] = "192.168.1.100"
	values["timestamp"] = time.Now().UTC().Format(time.RFC3339)
	if values["admin_email"] == "" {
		values["admin_email"] = "admin@example.net"
	}
	return values
}

func (s *Server) sendAdminEmailTemplateTest(ctx context.Context, item emailTemplate, recipient string) (string, error) {
	if !s.emailTransportAvailable() {
		return "", errors.New("SMTP is unavailable")
	}
	values := s.emailTemplateSampleValues(recipient)
	if err := validateEmailRuntimeInputs(item.Name, values); err != nil {
		return "", err
	}
	preview, err := previewEmailTemplate(item, values)
	if err != nil {
		return "", err
	}
	if missingEmailLinkOrigin(preview, values) {
		return "", errors.New("email delivery requires a configured public URL origin")
	}
	settings := s.runtimeEmailSettings(s.cfg.Server.Notifications.Email)
	subject := "[TEST] " + preview.Subject
	if err := deliverEmail(ctx, settings, recipient, emailContent{Subject: subject, Body: preview.Body}, s.cfg.Server.FQDN); err != nil {
		return "", err
	}
	return subject, nil
}

func (s *Server) handleAdminEmailTemplatesAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A Server Admin token is required.", "Bearer realm=\"postelyra\"")
		return
	}
	if r.URL.Path == s.apiBasePath()+"/server/"+s.cfg.Server.AdminPath+"/email/templates" {
		items, err := listEmailTemplates()
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Email templates are unavailable.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items})
		return
	}
	name := chi.URLParam(r, "name")
	if strings.HasSuffix(r.URL.Path, "/reset") && r.Method == http.MethodPost {
		if err := resetEmailTemplate(name); err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_TEMPLATE", "The email template could not be reset.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{}})
		return
	}
	if strings.HasSuffix(r.URL.Path, "/preview") && r.Method == http.MethodPost {
		if _, err := loadEmailTemplate(name); err != nil {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The email template was not found.", "")
			return
		}
		var payload struct {
			Subject string            `json:"subject"`
			Body    string            `json:"body"`
			Values  map[string]string `json:"values"`
		}
		if !decodeEmailTemplateJSON(w, r, &payload) {
			return
		}
		values := s.emailTemplateSampleValues("user@example.com")
		for key, value := range payload.Values {
			values[key] = value
		}
		preview, err := previewEmailTemplate(emailTemplate{Name: name, Subject: payload.Subject, Body: payload.Body}, values)
		if err != nil {
			writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_TEMPLATE", err.Error(), "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": preview})
		return
	}
	if strings.HasSuffix(r.URL.Path, "/test") && r.Method == http.MethodPost {
		var payload struct {
			To      string  `json:"to"`
			Subject *string `json:"subject"`
			Body    *string `json:"body"`
		}
		if !decodeEmailTemplateJSON(w, r, &payload) {
			return
		}
		if !validEmail(payload.To) {
			writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_RECIPIENT", "A valid recipient email address is required.", "")
			return
		}
		item, err := loadEmailTemplate(name)
		if err != nil {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The email template was not found.", "")
			return
		}
		if payload.Subject != nil {
			item.Subject = *payload.Subject
		}
		if payload.Body != nil {
			item.Body = *payload.Body
		}
		if !s.emailTransportAvailable() {
			writeBearerError(w, http.StatusServiceUnavailable, "SMTP_UNAVAILABLE", "SMTP is not available.", "")
			return
		}
		if _, err := previewEmailTemplate(item, s.emailTemplateSampleValues(payload.To)); err != nil {
			writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_TEMPLATE", err.Error(), "")
			return
		}
		subject, err := s.sendAdminEmailTemplateTest(r.Context(), item, payload.To)
		if err != nil {
			writeBearerError(w, http.StatusBadGateway, "DELIVERY_FAILED", "The test email could not be delivered.", "")
			return
		}
		s.auditRequest(r, "email.template_test", principal.Username, map[string]any{"template": name})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"sent_to": payload.To, "template": name, "subject": subject}})
		return
	}
	switch r.Method {
	case http.MethodGet:
		item, err := loadEmailTemplate(name)
		if err != nil {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The email template was not found.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
	case http.MethodPut:
		var item emailTemplate
		if !decodeEmailTemplateJSON(w, r, &item) {
			return
		}
		item.Name = name
		if err := saveEmailTemplate(item); err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_TEMPLATE", err.Error(), "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
	}
}

func decodeEmailTemplateJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	if r.Body == nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The email template request is invalid.", "")
		return false
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 64<<10+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The email template request is invalid.", "")
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The email template request is invalid.", "")
		return false
	}
	return true
}
