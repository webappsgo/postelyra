package server

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/microcosm-cc/bluemonday"
	"github.com/webappsgo/postelyra/src/config"
	"gopkg.in/yaml.v3"
)

const maxAnnouncementCount = 32
const maxAnnouncementFieldBytes = 4096
const maxFooterHTMLBytes = 64 * 1024

var announcementIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type siteAnnouncement struct {
	ID          string `yaml:"id" json:"id"`
	Type        string `yaml:"type" json:"type"`
	Title       string `yaml:"title" json:"title"`
	Message     string `yaml:"message" json:"message"`
	Start       string `yaml:"start" json:"start"`
	End         string `yaml:"end" json:"end"`
	Dismissible bool   `yaml:"dismissible" json:"dismissible"`
}

type siteAnnouncements struct {
	Enabled  bool               `yaml:"enabled" json:"enabled"`
	Messages []siteAnnouncement `yaml:"messages" json:"messages"`
}

func (s *Server) handleAdminAnnouncementsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return
	}
	settings, err := readSiteAnnouncements()
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Announcement settings are unavailable.")
		return
	}
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		if r.FormValue("operation") == "save-enabled" {
			settings.Enabled = formBool(r, "enabled")
		}
		switch r.FormValue("operation") {
		case "add":
			entry := siteAnnouncement{
				ID: strings.TrimSpace(r.FormValue("id")), Type: strings.TrimSpace(r.FormValue("type")),
				Title: strings.TrimSpace(r.FormValue("title")), Message: strings.TrimSpace(r.FormValue("message")),
				Start: strings.TrimSpace(r.FormValue("start")), End: strings.TrimSpace(r.FormValue("end")),
				Dismissible: formBool(r, "dismissible"),
			}
			if err := validateSiteAnnouncement(entry, settings.Messages); err != nil {
				s.writeFailure(w, r, http.StatusUnprocessableEntity, err.Error())
				return
			}
			if len(settings.Messages) >= maxAnnouncementCount {
				s.writeFailure(w, r, http.StatusUnprocessableEntity, "At most 32 announcements may be active at once.")
				return
			}
			settings.Messages = append(settings.Messages, entry)
		case "delete":
			id := strings.TrimSpace(r.FormValue("delete_id"))
			filtered := make([]siteAnnouncement, 0, len(settings.Messages))
			for _, item := range settings.Messages {
				if item.ID != id {
					filtered = append(filtered, item)
				}
			}
			if len(filtered) == len(settings.Messages) {
				s.writeFailure(w, r, http.StatusNotFound, "The selected announcement was not found.")
				return
			}
			settings.Messages = filtered
		case "save-enabled":
		case "":
			s.writeFailure(w, r, http.StatusBadRequest, "Choose an announcement action.")
			return
		default:
			s.writeFailure(w, r, http.StatusBadRequest, "The announcement action is invalid.")
			return
		}
		if err := writeSiteAnnouncements(settings); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Announcement settings could not be saved.")
			return
		}
		s.auditRequest(r, "config.updated", principal.Username, map[string]any{"keys": []string{"web.announcements.enabled", "web.announcements.messages"}})
		settings, err = readSiteAnnouncements()
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Announcement settings were saved but could not be reloaded.")
			return
		}
		message = "Announcement settings were saved."
	}
	s.renderAdminPage(w, r, announcementsPageData(r, settings, message))
}

func announcementsPageData(r *http.Request, settings siteAnnouncements, message string) adminPageData {
	entries := append([]siteAnnouncement(nil), settings.Messages...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	rows := make([][]string, 0, len(entries))
	options := make([]formOption, 0, len(entries))
	for _, entry := range entries {
		rows = append(rows, []string{entry.ID, entry.Type, entry.Title, entry.Start, entry.End, boolLabel(entry.Dismissible)})
		options = append(options, formOption{Value: entry.ID, Label: entry.ID})
	}
	return adminPageData{
		Title: "Announcements", Lead: "Manage the announcement banners shown to visitors.",
		SectionTitle: "Announcement list", Message: message,
		Headers: []string{"ID", "Type", "Title", "Start", "End", "Dismissible"}, Rows: rows,
		ListEmpty:  "No announcements have been added.",
		Paragraphs: []string{"A visitor dismissal remains in effect while an announcement keeps the same ID."},
		Form: &adminForm{Action: r.URL.Path, Submit: "Add announcement", Fields: []adminFormField{
			{Name: "id", Label: "Announcement ID", Required: true, Max: "64", Pattern: "[A-Za-z0-9_-]{1,64}"},
			{Name: "type", Label: "Type", Options: orderedOptions("info", "warning", "info", "error", "success")},
			{Name: "title", Label: "Title", Required: true, Max: "160"},
			{Name: "message", Label: "Message", Type: "textarea", Required: true, Max: "4096"},
			{Name: "start", Label: "Start date and time (RFC3339)", Type: "text", Max: "64"},
			{Name: "end", Label: "End date and time (RFC3339)", Type: "text", Max: "64"},
			{Name: "dismissible", Label: "Allow visitors to dismiss", Type: "checkbox", Checked: true},
		}, Actions: []adminFormAction{{Operation: "add", Label: "Add announcement"}}},
		SecondaryForm: &adminForm{Action: r.URL.Path, Submit: "Delete selected announcement", Fields: []adminFormField{
			{Name: "delete_id", Label: "Announcement to delete", Required: true, Options: options},
		}, Actions: []adminFormAction{{Operation: "delete", Label: "Delete selected announcement"}}},
		TertiaryForm: &adminForm{Action: r.URL.Path, Submit: "Save enabled setting", Fields: []adminFormField{
			{Name: "enabled", Label: "Enable announcements", Type: "checkbox", Checked: settings.Enabled},
		}, Actions: []adminFormAction{{Operation: "save-enabled", Label: "Save enabled setting"}}},
	}
}

func activeSiteAnnouncements(r *http.Request) []siteAnnouncement {
	settings, err := readSiteAnnouncements()
	if err != nil || !settings.Enabled {
		return nil
	}
	dismissed := map[string]struct{}{}
	if cookie, err := r.Cookie("dismissed_announcements"); err == nil {
		for _, id := range strings.Split(cookie.Value, ",") {
			if announcementIDPattern.MatchString(id) {
				dismissed[id] = struct{}{}
			}
		}
	}
	now := time.Now().UTC()
	active := make([]siteAnnouncement, 0, len(settings.Messages))
	for _, item := range settings.Messages {
		if _, ok := dismissed[item.ID]; ok {
			continue
		}
		start, startErr := time.Parse(time.RFC3339, item.Start)
		end, endErr := time.Parse(time.RFC3339, item.End)
		if item.Start != "" && (startErr != nil || now.Before(start)) {
			continue
		}
		if item.End != "" && (endErr != nil || !now.Before(end)) {
			continue
		}
		active = append(active, item)
	}
	return active
}

func (s *Server) handleAnnouncementDismiss(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
		return
	}
	id := r.FormValue("id")
	settings, err := readSiteAnnouncements()
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Announcement settings are unavailable.")
		return
	}
	valid := false
	configuredIDs := make(map[string]struct{}, len(settings.Messages))
	for _, item := range settings.Messages {
		configuredIDs[item.ID] = struct{}{}
		if item.ID == id && item.Dismissible {
			valid = true
			break
		}
	}
	if !settings.Enabled || !valid {
		s.writeFailure(w, r, http.StatusBadRequest, "The announcement cannot be dismissed.")
		return
	}
	ids := []string{}
	seen := make(map[string]struct{}, len(settings.Messages))
	if cookie, err := r.Cookie("dismissed_announcements"); err == nil {
		for _, existing := range strings.Split(cookie.Value, ",") {
			_, configured := configuredIDs[existing]
			_, duplicate := seen[existing]
			if configured && !duplicate && existing != id {
				ids = append(ids, existing)
				seen[existing] = struct{}{}
			}
		}
	}
	ids = append(ids, id)
	http.SetCookie(w, &http.Cookie{Name: "dismissed_announcements", Value: strings.Join(ids, ","), Path: "/", MaxAge: 31536000, HttpOnly: true, Secure: s.secureRequest(r), SameSite: http.SameSiteLaxMode})
	redirect := "/"
	if ref := r.Referer(); ref != "" {
		if parsed, err := url.Parse(ref); err == nil && parsed.IsAbs() && strings.EqualFold(parsed.Host, r.Host) && parsed.User == nil {
			redirect = parsed.RequestURI()
		}
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

func validateSiteAnnouncement(entry siteAnnouncement, existing []siteAnnouncement) error {
	if !announcementIDPattern.MatchString(entry.ID) {
		return errors.New("announcement ID must use 1–64 letters, digits, underscores, or hyphens")
	}
	for _, prior := range existing {
		if prior.ID == entry.ID {
			return errors.New("announcement IDs must be unique")
		}
	}
	switch entry.Type {
	case "warning", "info", "error", "success":
	default:
		return errors.New("announcement type must be warning, info, error, or success")
	}
	if entry.Title == "" || len(entry.Title) > 160 || entry.Message == "" || len(entry.Message) > maxAnnouncementFieldBytes {
		return errors.New("announcement title and message are required and must fit their field limits")
	}
	if strings.ContainsAny(entry.Title+entry.Message, "\x00") {
		return errors.New("announcement text contains an invalid character")
	}
	var start, end time.Time
	var err error
	if entry.Start != "" {
		start, err = parseAnnouncementTime(entry.Start)
		if err != nil {
			return errors.New("announcement start must be an ISO 8601 UTC date-time")
		}
	}
	if entry.End != "" {
		end, err = parseAnnouncementTime(entry.End)
		if err != nil {
			return errors.New("announcement end must be an ISO 8601 UTC date-time")
		}
	}
	if !start.IsZero() && !end.IsZero() && !end.After(start) {
		return errors.New("announcement end must be after its start")
	}
	return nil
}

func parseAnnouncementTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, err
	}
	_, offset := parsed.Zone()
	if offset != 0 {
		return time.Time{}, errors.New("announcement time must use UTC")
	}
	return parsed.UTC(), nil
}

func (s *Server) handleAdminFooterPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return
	}
	content, err := readBrandingFooter()
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Footer settings are unavailable.")
		return
	}
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		content = r.FormValue("html")
		if len(content) > maxFooterHTMLBytes {
			s.writeFailure(w, r, http.StatusUnprocessableEntity, "Custom footer HTML must be 64 KiB or smaller.")
			return
		}
		switch r.FormValue("operation") {
		case "preview":
			message = "Preview updated. The saved footer has not changed."
		case "save", "":
			if err := writeBrandingFooter(content); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "Footer settings could not be saved.")
				return
			}
			s.auditRequest(r, "config.updated", principal.Username, map[string]any{"keys": []string{"server.branding.content.footer"}})
			message = "Footer settings were saved."
		default:
			s.writeFailure(w, r, http.StatusBadRequest, "The footer action is invalid.")
			return
		}
	}
	s.renderFooterPreviewPage(w, r, content, sanitizeFooterHTML(content), message)
}

func (s *Server) renderFooterPreviewPage(w http.ResponseWriter, r *http.Request, source, sanitized, message string) {
	markerBytes := make([]byte, 18)
	if _, err := rand.Read(markerBytes); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The footer preview could not be created.")
		return
	}
	marker := "postelyra-footer-preview-" + base64.RawURLEncoding.EncodeToString(markerBytes)
	data := adminPageData{
		Title: "Footer", Lead: "Edit the custom HTML shown above the application footer.",
		SectionTitle: "Sanitized preview", Message: message,
		Headers: []string{"Sanitized HTML"}, Rows: [][]string{{sanitized}}, ListEmpty: "The branding block is empty.",
		Form:  &adminForm{Action: r.URL.Path, Submit: "Save footer", Fields: []adminFormField{{Name: "html", Label: "Custom branding HTML", Type: "textarea", Value: source, Max: "65536"}}, Actions: []adminFormAction{{Operation: "preview", Label: "Preview without saving"}, {Operation: "save", Label: "Save footer"}}},
		Cards: []pageCard{{ID: "rendered-footer-preview", Title: "Rendered preview", Body: []string{marker}}},
	}
	if clientType(r) != "html" {
		s.renderAdminPage(w, r, data)
		return
	}
	buffer := httptest.NewRecorder()
	s.renderAdminPage(buffer, r, data)
	body := bytes.Replace(buffer.Body.Bytes(), []byte("<p>"+marker+"</p>"), []byte(sanitized), 1)
	if bytes.Equal(body, buffer.Body.Bytes()) {
		s.writeFailure(w, r, http.StatusInternalServerError, "The footer preview could not be rendered.")
		return
	}
	for key, values := range buffer.Header() {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(buffer.Code)
	writeResponse(w, body)
}

func sanitizeFooterHTML(source string) string {
	if strings.TrimSpace(source) == "" {
		return ""
	}
	policy := bluemonday.NewPolicy()
	policy.AllowElements("p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li")
	policy.AllowAttrs("href", "title", "target", "rel").OnElements("a")
	policy.RequireNoReferrerOnLinks(true)
	policy.AllowAttrs("src", "alt", "title", "width", "height").OnElements("img")
	policy.AllowURLSchemes("https")
	policy.AllowRelativeURLs(true)
	policy.AllowAttrs("class", "id").Globally()
	return policy.Sanitize(source)
}

func siteContentConfigPath(name string) (string, error) {
	configPath := config.GetConfigPath()
	if configPath == "" {
		return "", errors.New("configuration path is not initialized")
	}
	if name != "web.yml" && name != "branding.yml" {
		return "", errors.New("unsupported site configuration file")
	}
	return filepath.Join(filepath.Dir(configPath), "server.d", name), nil
}

func readSiteAnnouncements() (siteAnnouncements, error) {
	path, err := siteContentConfigPath("web.yml")
	if err != nil {
		return siteAnnouncements{}, err
	}
	document, err := readSiteConfigDocument(path)
	if err != nil {
		return siteAnnouncements{}, err
	}
	root := adminHelpRoot(&document)
	web := adminHelpMappingValue(root, "web")
	announcements := adminHelpMappingValue(web, "announcements")
	if announcements == nil {
		return siteAnnouncements{Messages: []siteAnnouncement{}}, nil
	}
	if announcements.Kind != yaml.MappingNode {
		return siteAnnouncements{}, errors.New("web.announcements must be a mapping")
	}
	var result siteAnnouncements
	if err := announcements.Decode(&result); err != nil {
		return siteAnnouncements{}, errors.New("web.announcements is invalid")
	}
	if result.Messages == nil {
		result.Messages = []siteAnnouncement{}
	}
	if len(result.Messages) > maxAnnouncementCount {
		return siteAnnouncements{}, errors.New("web.announcements contains too many messages")
	}
	for index, entry := range result.Messages {
		if err := validateSiteAnnouncement(entry, result.Messages[:index]); err != nil {
			return siteAnnouncements{}, errors.New("web.announcements contains an invalid message")
		}
	}
	return result, nil
}

func writeSiteAnnouncements(value siteAnnouncements) error {
	if len(value.Messages) > maxAnnouncementCount {
		return errors.New("web.announcements contains too many messages")
	}
	for index, entry := range value.Messages {
		if err := validateSiteAnnouncement(entry, value.Messages[:index]); err != nil {
			return err
		}
	}
	encoded, err := yaml.Marshal(value)
	if err != nil {
		return errors.New("encode announcement settings")
	}
	var valueNode yaml.Node
	if err := yaml.Unmarshal(encoded, &valueNode); err != nil || len(valueNode.Content) != 1 {
		return errors.New("encode announcement settings")
	}
	path, err := siteContentConfigPath("web.yml")
	if err != nil {
		return err
	}
	return updateSiteConfigDocument(path, func(root *yaml.Node) error {
		web := adminHelpEnsureMapping(root, "web")
		if web.Kind != yaml.MappingNode {
			return errors.New("web settings must be a mapping")
		}
		setSiteConfigValue(web, "announcements", valueNode.Content[0])
		return nil
	})
}

func readBrandingFooter() (string, error) {
	path, err := siteContentConfigPath("branding.yml")
	if err != nil {
		return "", err
	}
	document, err := readSiteConfigDocument(path)
	if err != nil {
		return "", err
	}
	root := adminHelpRoot(&document)
	branding := adminHelpMappingValue(adminHelpMappingValue(root, "server"), "branding")
	content := adminHelpMappingValue(branding, "content")
	footer := adminHelpMappingValue(content, "footer")
	if footer == nil {
		return "", nil
	}
	if footer.Kind != yaml.ScalarNode || footer.Tag != "!!str" {
		return "", errors.New("server.branding.content.footer must be a string")
	}
	return footer.Value, nil
}

func readBrandingHeader() (string, error) {
	path, err := siteContentConfigPath("branding.yml")
	if err != nil {
		return "", err
	}
	document, err := readSiteConfigDocument(path)
	if err != nil {
		return "", err
	}
	root := adminHelpRoot(&document)
	branding := adminHelpMappingValue(adminHelpMappingValue(root, "server"), "branding")
	content := adminHelpMappingValue(branding, "content")
	header := adminHelpMappingValue(content, "header")
	if header == nil {
		return "", nil
	}
	if header.Kind != yaml.ScalarNode || header.Tag != "!!str" {
		return "", errors.New("server.branding.content.header must be a string")
	}
	if len(header.Value) > 256*1024 {
		return "", errors.New("server.branding.content.header exceeds 256 KiB")
	}
	return header.Value, nil
}

func writeBrandingFooter(value string) error {
	if len(value) > maxFooterHTMLBytes {
		return errors.New("server.branding.content.footer is too large")
	}
	path, err := siteContentConfigPath("branding.yml")
	if err != nil {
		return err
	}
	return updateSiteConfigDocument(path, func(root *yaml.Node) error {
		server := adminHelpEnsureMapping(root, "server")
		branding := adminHelpEnsureMapping(server, "branding")
		content := adminHelpEnsureMapping(branding, "content")
		setSiteConfigValue(content, "footer", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value, Style: yaml.LiteralStyle})
		return nil
	})
}

func readSiteConfigDocument(path string) (yaml.Node, error) {
	data, err := readAdminHelpConfig(path)
	if err != nil {
		return yaml.Node{}, err
	}
	if len(data) == 0 {
		return yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}, nil
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || adminHelpRoot(&document) == nil || adminHelpRoot(&document).Kind != yaml.MappingNode {
		return yaml.Node{}, errors.New("site settings document is invalid")
	}
	return document, nil
}

func updateSiteConfigDocument(path string, change func(*yaml.Node) error) error {
	adminHelpConfigMu.Lock()
	defer adminHelpConfigMu.Unlock()
	document, err := readSiteConfigDocument(path)
	if err != nil {
		return err
	}
	root := adminHelpRoot(&document)
	if err := change(root); err != nil {
		return err
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return errors.New("encode site settings")
	}
	return writeAdminHelpConfig(path, encoded)
}

func setSiteConfigValue(mapping *yaml.Node, key string, value *yaml.Node) {
	if existing := adminHelpMappingValue(mapping, key); existing != nil {
		*existing = *value
		return
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}
