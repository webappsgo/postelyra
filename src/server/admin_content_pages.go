package server

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/mail"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/common/markdown"
	"github.com/webappsgo/postelyra/src/config"
	"gopkg.in/yaml.v3"
)

const maxAdminContentPageSize = 64 * 1024

type adminContentPage struct {
	name        string
	title       string
	lead        string
	configFile  string
	contentPath []string
	resettable  bool
}

func adminContentPageFor(name string) (adminContentPage, bool) {
	pages := map[string]adminContentPage{
		"about":   {name: "about", title: "About Page", lead: "Extend the built-in About page with sanitized Markdown.", configFile: "branding.yml", contentPath: []string{"server", "branding", "content", "about"}},
		"privacy": {name: "privacy", title: "Privacy Policy", lead: "Extend the built-in privacy policy with sanitized Markdown.", configFile: "branding.yml", contentPath: []string{"server", "branding", "content", "privacy"}, resettable: true},
		"terms":   {name: "terms", title: "Terms of Service", lead: "Override the built-in terms with sanitized Markdown.", configFile: "branding.yml", contentPath: []string{"server", "branding", "content", "terms"}, resettable: true},
		"help":    {name: "help", title: "Help Page", lead: "Edit the Markdown content shown on the public Help page."},
		"contact": {name: "contact", title: "Contact Page", lead: "Configure the public contact form and its general recipient."},
	}
	page, ok := pages[name]
	return page, ok
}

func (s *Server) handleAdminContentPagesIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if _, ok := s.adminContentPagePrincipal(w, r); !ok {
		return
	}
	root := "/server/" + s.cfg.Server.AdminPath + "/pages/"
	cards := []pageCard{
		{ID: "about", Title: "About Page", Body: []string{"Extend the built-in About page with sanitized Markdown."}, URL: root + "about"},
		{ID: "privacy", Title: "Privacy Policy", Body: []string{"Edit the public privacy policy."}, URL: root + "privacy"},
		{ID: "contact", Title: "Contact Page", Body: []string{"Configure the public contact form and recipient."}, URL: root + "contact"},
		{ID: "help", Title: "Help Page", Body: []string{"Edit the Markdown shown on the public Help page."}, URL: root + "help"},
		{ID: "terms", Title: "Terms of Service", Body: []string{"Edit the public terms of service."}, URL: root + "terms"},
	}
	s.renderAdminPage(w, r, adminPageData{
		Title: "Content Pages", Lead: "Manage the public pages and contact form.",
		SectionTitle: "Pages", Cards: cards,
	})
}

func (s *Server) handleAdminContentPage(w http.ResponseWriter, r *http.Request) {
	page, ok := adminContentPageFor(chi.URLParam(r, "page"))
	if !ok {
		s.writeFailure(w, r, http.StatusNotFound, "The requested content page was not found.")
		return
	}
	principal, ok := s.adminContentPagePrincipal(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if page.name == "contact" {
		s.handleAdminContactPage(w, r, page, principal)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		content := r.FormValue("content")
		mcpProjectSection := page.name == "help" && r.Form.Has("mcp")
		if mcpProjectSection {
			content = r.FormValue("mcp")
		}
		if err := validateAdminContentPage(content); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, err.Error())
			return
		}
		var err error
		if mcpProjectSection {
			err = config.UpdateMCPHelp(content)
		} else {
			err = saveAdminContentPage(page, content)
		}
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Content page settings could not be saved.")
			return
		}
		pageName, result := page.name, "?saved=1"
		if mcpProjectSection {
			pageName, result = "help.mcp", "?mcp_saved=1"
		}
		s.auditRequest(r, "server.content_page_updated", principal.Username, map[string]any{"page": pageName, "bytes": len(content)})
		http.Redirect(w, r, r.URL.Path+result, http.StatusSeeOther)
		return
	}
	var content string
	var err error
	if page.name == "help" {
		content = s.cfg.Page.Help.Content
	} else {
		content, err = readAdminContentPage(page)
	}
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Content page settings are unavailable.")
		return
	}
	message := ""
	if page.name == "help" && r.URL.Query().Get("mcp_saved") == "1" {
		message = i18n.Translate(i18n.LangFromRequest(r), "public_pages.mcp_help_admin_saved")
	} else if r.URL.Query().Get("saved") == "1" {
		message = "Content page was saved."
	} else if r.URL.Query().Get("reset") == "1" {
		message = "The built-in page content has been restored."
	}
	s.renderAdminContentPage(w, r, page, content, message, "")
}

func (s *Server) handleAdminContentPagePreview(w http.ResponseWriter, r *http.Request) {
	page, ok := adminContentPageFor(chi.URLParam(r, "page"))
	if !ok {
		s.writeFailure(w, r, http.StatusNotFound, "The requested content page was not found.")
		return
	}
	_, ok = s.adminContentPagePrincipal(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if page.name == "contact" {
		s.writeFailure(w, r, http.StatusNotFound, "The requested content page has no Markdown preview.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
		return
	}
	content := r.FormValue("content")
	if err := validateAdminContentPage(content); err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, err.Error())
		return
	}
	s.renderAdminContentPage(w, r, page, content, "Preview only. Nothing has been saved.", markdown.Render(content))
}

func (s *Server) handleAdminContentPageDelete(w http.ResponseWriter, r *http.Request) {
	page, ok := adminContentPageFor(chi.URLParam(r, "page"))
	if !ok || !page.resettable {
		s.writeFailure(w, r, http.StatusNotFound, "The requested content page was not found.")
		return
	}
	principal, ok := s.adminContentPagePrincipal(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
		return
	}
	if r.FormValue("confirm") != page.name {
		s.writeFailure(w, r, http.StatusBadRequest, "Type the page name to confirm the reset.")
		return
	}
	if err := deleteAdminContentPage(page); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The content page could not be reset.")
		return
	}
	s.auditRequest(r, "server.content_page_reset", principal.Username, map[string]any{"page": page.name})
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/pages/"+page.name+"?reset=1", http.StatusSeeOther)
}

func (s *Server) adminContentPagePrincipal(w http.ResponseWriter, r *http.Request) (Principal, bool) {
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return Principal{}, false
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return Principal{}, false
	}
	return principal, true
}

func (s *Server) renderAdminContentPage(w http.ResponseWriter, r *http.Request, page adminContentPage, content, message string, previewHTML template.HTML) {
	path := "/server/" + s.cfg.Server.AdminPath + "/pages/" + page.name
	lang := i18n.LangFromRequest(r)
	data := adminPageData{
		Title: page.title, Lead: page.lead, SectionTitle: "Page content", Message: message,
		Form:          &adminForm{Action: path, Submit: "Save content", Fields: []adminFormField{{Name: "content", Label: "Markdown content", Value: content, Type: "textarea"}}},
		SecondaryForm: &adminForm{Action: path + "/preview", Submit: "Preview page", Fields: []adminFormField{{Name: "content", Label: "Markdown content to preview", Value: content, Type: "textarea"}}},
	}
	if page.name == "help" {
		data.Title = i18n.Translate(lang, "public_pages.mcp_help_admin_title")
		data.Lead = i18n.Translate(lang, "public_pages.mcp_help_admin_lead")
		data.SectionTitle = i18n.Translate(lang, "public_pages.mcp_help_admin_content_heading")
		data.Form = &adminForm{
			Heading: i18n.Translate(lang, "public_pages.mcp_help_admin_content_heading"),
			Action:  path, Submit: i18n.Translate(lang, "public_pages.mcp_help_admin_save"),
			Fields: []adminFormField{{Name: "content", Label: i18n.Translate(lang, "public_pages.mcp_help_admin_content_label"), Value: content, Type: "textarea", Help: i18n.Translate(lang, "public_pages.mcp_help_admin_content_help")}},
		}
		data.SecondaryForm = &adminForm{
			Heading: i18n.Translate(lang, "public_pages.mcp_help_admin_preview_heading"),
			Action:  path + "/preview", Submit: i18n.Translate(lang, "public_pages.mcp_help_admin_preview"),
			Fields: []adminFormField{{Name: "content", Label: i18n.Translate(lang, "public_pages.mcp_help_admin_content_label"), Value: content, Type: "textarea"}},
		}
		data.TertiaryForm = &adminForm{
			Heading: i18n.Translate(lang, "public_pages.mcp_help_admin_project_heading"),
			Action:  path, Submit: i18n.Translate(lang, "public_pages.mcp_help_admin_save"),
			Fields: []adminFormField{{Name: "mcp", Label: i18n.Translate(lang, "public_pages.mcp_help_admin_project_label"), Value: s.cfg.Page.Help.MCP, Type: "textarea", Help: i18n.Translate(lang, "public_pages.mcp_help_admin_project_help")}},
		}
	}
	if page.resettable {
		data.TertiaryForm = &adminForm{Action: path + "/delete", Submit: "Reset to default", Fields: []adminFormField{{Name: "confirm", Label: "Type " + page.name + " to confirm", Required: true, Pattern: page.name}}}
	}
	if previewHTML != "" {
		data.PreviewHTML = previewHTML
	}
	s.renderAdminPage(w, r, data)
}

func validateAdminContentPage(content string) error {
	if len(content) > maxAdminContentPageSize {
		return errors.New("page content must be 64 KiB or smaller")
	}
	if strings.ContainsRune(content, '\x00') {
		return errors.New("page content contains an invalid character")
	}
	return nil
}

func readAdminContentPage(page adminContentPage) (string, error) {
	if page.name == "contact" {
		return "", nil
	}
	if page.name == "help" {
		return config.Get().Page.Help.Content, nil
	}
	path, err := adminContentConfigPath(page.configFile)
	if err != nil {
		return "", err
	}
	data, err := readAdminHelpConfig(path)
	if err != nil || len(data) == 0 {
		return "", err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return "", fmt.Errorf("parse content page settings: %w", err)
	}
	value := adminContentPathNode(adminHelpRoot(&document), page.contentPath)
	if value == nil {
		return "", nil
	}
	if value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
		return "", errors.New("page content must be a YAML string")
	}
	return value.Value, nil
}

func saveAdminContentPage(page adminContentPage, content string) error {
	if err := validateAdminContentPage(content); err != nil {
		return err
	}
	if page.name == "help" {
		return config.UpdateHelpPageContent(content)
	}
	return updateAdminContentConfig(page.configFile, page.contentPath, &content)
}

func deleteAdminContentPage(page adminContentPage) error {
	return updateAdminContentConfig(page.configFile, page.contentPath, nil)
}

func adminContentConfigPath(file string) (string, error) {
	configPath := config.GetConfigPath()
	if configPath == "" || filepath.Base(file) != file || !strings.HasSuffix(file, ".yml") {
		return "", errors.New("configuration path is not initialized")
	}
	return filepath.Join(filepath.Dir(configPath), "server.d", file), nil
}

func updateAdminContentConfig(file string, path []string, content *string) error {
	adminHelpConfigMu.Lock()
	defer adminHelpConfigMu.Unlock()
	configPath, err := adminContentConfigPath(file)
	if err != nil {
		return err
	}
	data, err := readAdminHelpConfig(configPath)
	if err != nil {
		return err
	}
	var document yaml.Node
	if len(data) == 0 {
		document = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	} else if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse content page settings: %w", err)
	}
	root := adminHelpRoot(&document)
	if root == nil || root.Kind != yaml.MappingNode {
		return errors.New("content settings root must be a YAML mapping")
	}
	parent := root
	for _, key := range path[:len(path)-1] {
		parent = adminHelpEnsureMapping(parent, key)
		if parent.Kind != yaml.MappingNode {
			return errors.New("content settings must use YAML mappings")
		}
	}
	key := path[len(path)-1]
	if content == nil {
		adminContentRemoveMapping(parent, key)
	} else {
		value := adminHelpMappingValue(parent, key)
		if value == nil {
			value = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: *content, Style: yaml.LiteralStyle}
			parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
		} else if value.Kind != yaml.ScalarNode {
			return errors.New("content setting must be a YAML scalar")
		} else {
			value.Tag = "!!str"
			value.Value = *content
			value.Style = yaml.LiteralStyle
		}
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode content page settings: %w", err)
	}
	return writeAdminHelpConfig(configPath, encoded)
}

func adminContentPathNode(root *yaml.Node, path []string) *yaml.Node {
	value := root
	for _, key := range path {
		value = adminHelpMappingValue(value, key)
		if value == nil {
			return nil
		}
	}
	return value
}

func adminContentRemoveMapping(mapping *yaml.Node, key string) {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
			return
		}
	}
}

func (s *Server) handleAdminContactPage(w http.ResponseWriter, r *http.Request, page adminContentPage, principal Principal) {
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		if r.FormValue("operation") == "test" {
			s.sendAdminContactTest(w, r)
			return
		}
		if err := s.saveAdminContactSettings(r); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.auditRequest(r, "server.contact_page_updated", principal.Username, map[string]any{"enabled": s.contactEnabled()})
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = "Contact page settings were saved."
	} else if r.URL.Query().Get("tested") == "1" {
		message = "A contact form test message was sent."
	}
	captcha := s.cfg.Server.Pages.Contact.Captcha
	if captcha == "" {
		captcha = "simple"
	}
	data := adminPageData{
		Title: page.title, Lead: page.lead, SectionTitle: "Contact form settings", Message: message,
		Form: &adminForm{Action: r.URL.Path, Submit: "Save contact settings", Fields: []adminFormField{
			{Name: "enabled", Label: "Enable contact form", Type: "checkbox", Checked: s.contactEnabled()},
			{Name: "recipient_email", Label: "General recipient email", Type: "email", Value: s.cfg.Server.Contact.General.Email},
			{Name: "captcha", Label: "Captcha type", Value: captcha, Options: []formOption{{Value: "simple", Label: "simple", Selected: captcha == "simple"}, {Value: "recaptcha", Label: "recaptcha", Selected: captcha == "recaptcha"}, {Value: "hcaptcha", Label: "hcaptcha", Selected: captcha == "hcaptcha"}}},
			{Name: "success_message", Label: "Success message", Type: "textarea", Value: s.cfg.Server.Pages.Contact.SuccessMessage},
		}},
		SecondaryForm: &adminForm{Action: r.URL.Path, Submit: "Send test message", SubmitName: "operation", SubmitValue: "test"},
		Paragraphs:    []string{"An empty general recipient email uses the configured administrator contact. This page never edits abuse, security, or DPO contact addresses."},
	}
	s.renderAdminPage(w, r, data)
}

func (s *Server) saveAdminContactSettings(r *http.Request) error {
	enabled := false
	if len(r.PostForm["enabled"]) == 0 {
		return errors.New("contact form enabled value is invalid")
	}
	for _, raw := range r.PostForm["enabled"] {
		parsed, err := config.ParseBool(raw, false)
		if err != nil {
			return errors.New("contact form enabled value is invalid")
		}
		enabled = enabled || bool(parsed)
	}
	captcha := strings.ToLower(strings.TrimSpace(r.FormValue("captcha")))
	if captcha != "simple" && captcha != "recaptcha" && captcha != "hcaptcha" {
		return errors.New("captcha type must be recaptcha, hcaptcha, or simple")
	}
	recipient := strings.TrimSpace(r.FormValue("recipient_email"))
	if recipient != "" {
		address, parseErr := mail.ParseAddress(recipient)
		if parseErr != nil || address.Address != recipient || len(recipient) > 254 {
			return errors.New("general recipient email is invalid")
		}
	}
	successMessage := strings.TrimSpace(r.FormValue("success_message"))
	if len(successMessage) > 1000 || strings.ContainsRune(successMessage, '\x00') {
		return errors.New("contact success message must be 1000 characters or smaller")
	}
	values := []adminContactConfigValue{
		{[]string{"server", "pages", "contact", "enabled"}, fmt.Sprint(enabled), true},
		{[]string{"server", "pages", "contact", "captcha"}, captcha, false},
		{[]string{"server", "pages", "contact", "success_message"}, successMessage, false},
		{[]string{"server", "contact", "general", "email"}, recipient, false},
	}
	adminHelpConfigMu.Lock()
	defer adminHelpConfigMu.Unlock()
	if err := updateAdminContactConfigLocked(values); err != nil {
		return err
	}
	enabledValue := config.Boolean(enabled)
	s.cfg.Server.Pages.Contact.Enabled = &enabledValue
	s.cfg.Server.Pages.Contact.Captcha = captcha
	s.cfg.Server.Pages.Contact.SuccessMessage = successMessage
	s.cfg.Server.Contact.General.Email = recipient
	return nil
}

type adminContactConfigValue struct {
	path  []string
	value string
	bool  bool
}

func updateAdminContactConfigLocked(values []adminContactConfigValue) error {
	configPath, err := adminContentConfigPath("pages.yml")
	if err != nil {
		return err
	}
	data, err := readAdminHelpConfig(configPath)
	if err != nil {
		return err
	}
	var document yaml.Node
	if len(data) == 0 {
		document = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	} else if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse contact page settings: %w", err)
	}
	root := adminHelpRoot(&document)
	if root == nil || root.Kind != yaml.MappingNode {
		return errors.New("contact settings root must be a YAML mapping")
	}
	for _, setting := range values {
		parent := root
		for _, key := range setting.path[:len(setting.path)-1] {
			parent = adminHelpEnsureMapping(parent, key)
			if parent.Kind != yaml.MappingNode {
				return errors.New("contact settings must use YAML mappings")
			}
		}
		key := setting.path[len(setting.path)-1]
		value := adminHelpMappingValue(parent, key)
		if value == nil {
			value = &yaml.Node{Kind: yaml.ScalarNode}
			parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
		} else if value.Kind != yaml.ScalarNode {
			return errors.New("contact setting must be a YAML scalar")
		}
		value.Tag = "!!str"
		if setting.bool {
			value.Tag = "!!bool"
		}
		value.Value = setting.value
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	return writeAdminHelpConfig(configPath, encoded)
}

func (s *Server) sendAdminContactTest(w http.ResponseWriter, r *http.Request) {
	recipient := strings.TrimSpace(s.cfg.Server.Contact.General.Email)
	if recipient == "" {
		recipient = strings.TrimSpace(s.cfg.Server.Contact.Admin.Email)
	}
	if address, err := mail.ParseAddress(recipient); err != nil || address.Address != recipient {
		s.writeFailure(w, r, http.StatusBadRequest, "Configure a valid contact recipient before sending a test message.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	if err := s.sendAdminTestEmail(ctx, s.cfg.Server.Notifications.Email, recipient, s.cfg.Server.FQDN); err != nil {
		s.writeFailure(w, r, http.StatusBadGateway, "The contact form test message could not be sent. Check SMTP settings and the contact recipient.")
		return
	}
	http.Redirect(w, r, r.URL.Path+"?tested=1", http.StatusSeeOther)
}
