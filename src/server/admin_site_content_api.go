package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/common/markdown"
	"github.com/webappsgo/postelyra/src/config"
)

const siteContentAPIBase = "/api/{api_version}/server/{admin_path}"

func registerAdminSiteContentAPIRoutes(registry *api.Registry, s *Server) {
	routes := []struct {
		method, path, id, summary string
	}{
		{http.MethodGet, siteContentAPIBase + "/announcements", "getAdminAnnouncements", "Get site announcements"},
		{http.MethodPatch, siteContentAPIBase + "/announcements", "updateAdminAnnouncements", "Replace site announcements"},
		{http.MethodGet, siteContentAPIBase + "/footer", "getAdminFooter", "Get custom footer HTML and sanitized preview"},
		{http.MethodPatch, siteContentAPIBase + "/footer", "updateAdminFooter", "Update custom footer HTML"},
		{http.MethodGet, siteContentAPIBase + "/pages", "getAdminSitePages", "Get all public page settings"},
		{http.MethodGet, siteContentAPIBase + "/pages/{page}", "getAdminSitePage", "Get one public page setting"},
		{http.MethodPatch, siteContentAPIBase + "/pages/{page}", "updateAdminSitePage", "Update one public page setting"},
		{http.MethodDelete, siteContentAPIBase + "/pages/{page}", "resetAdminSitePage", "Reset a public page to its default"},
		{http.MethodPost, siteContentAPIBase + "/pages/{page}/preview", "previewAdminSitePage", "Render a public page content preview"},
	}
	for _, route := range routes {
		addAPIRoute(registry, api.Route{
			Method: route.method, Path: route.path, OperationID: route.id, Summary: route.summary,
			Auth: "operator", Listed: false, Request: map[string]any{}, Response: map[string]any{},
			Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminSiteContentAPI),
		})
	}
}

func (s *Server) handleAdminSiteContentAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		siteContentAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A Server Admin token is required.")
		return
	}
	if r.Method != http.MethodGet && !siteContentAPICSRFAllowed(s, r) {
		siteContentAPIError(w, http.StatusForbidden, "FORBIDDEN", "A valid CSRF token is required for cookie-authenticated requests.")
		return
	}
	base := s.apiBasePath() + "/server/" + s.cfg.Server.AdminPath
	path := strings.TrimSuffix(r.URL.Path, "/")
	switch {
	case path == base+"/announcements" && r.Method == http.MethodGet:
		s.getAdminAnnouncementsAPI(w)
	case path == base+"/announcements" && r.Method == http.MethodPatch:
		s.patchAdminAnnouncementsAPI(w, r, principal)
	case path == base+"/footer" && r.Method == http.MethodGet:
		s.getAdminFooterAPI(w)
	case path == base+"/footer" && r.Method == http.MethodPatch:
		s.patchAdminFooterAPI(w, r, principal)
	case path == base+"/pages" && r.Method == http.MethodGet:
		s.getAdminSitePagesAPI(w)
	case strings.HasPrefix(path, base+"/pages/") && strings.HasSuffix(path, "/preview") && r.Method == http.MethodPost:
		s.previewAdminSitePageAPI(w, r)
	case strings.HasPrefix(path, base+"/pages/") && r.Method == http.MethodDelete:
		s.deleteAdminSitePageAPI(w, r, principal)
	case strings.HasPrefix(path, base+"/pages/") && r.Method == http.MethodGet:
		s.getAdminSitePageAPI(w, r)
	case strings.HasPrefix(path, base+"/pages/") && r.Method == http.MethodPatch:
		s.patchAdminSitePageAPI(w, r, principal)
	default:
		w.Header().Set("Allow", "GET, PATCH, POST, DELETE")
		siteContentAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func (s *Server) getAdminAnnouncementsAPI(w http.ResponseWriter) {
	settings, err := readSiteAnnouncements()
	if err != nil {
		siteContentAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Announcement settings are unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"web": map[string]any{"announcements": settings}}})
}

func (s *Server) patchAdminAnnouncementsAPI(w http.ResponseWriter, r *http.Request, principal Principal) {
	var input struct {
		Web struct {
			Announcements *struct {
				Enabled  *bool               `json:"enabled"`
				Messages *[]siteAnnouncement `json:"messages"`
			} `json:"announcements"`
		} `json:"web"`
	}
	if err := decodeSiteContentJSON(w, r, &input); err != nil {
		status := http.StatusBadRequest
		var typeError *json.UnmarshalTypeError
		if errors.As(err, &typeError) {
			status = http.StatusUnprocessableEntity
		}
		siteContentAPIError(w, status, "INVALID_ANNOUNCEMENTS", "The announcement request body is invalid.")
		return
	}
	if input.Web.Announcements == nil || input.Web.Announcements.Enabled == nil || input.Web.Announcements.Messages == nil || len(*input.Web.Announcements.Messages) > maxAnnouncementCount {
		siteContentAPIError(w, http.StatusUnprocessableEntity, "INVALID_ANNOUNCEMENTS", "Provide a valid announcement list of at most 32 messages.")
		return
	}
	settings := siteAnnouncements{Enabled: *input.Web.Announcements.Enabled, Messages: *input.Web.Announcements.Messages}
	if err := writeSiteAnnouncements(settings); err != nil {
		siteContentAPIError(w, http.StatusUnprocessableEntity, "INVALID_ANNOUNCEMENTS", err.Error())
		return
	}
	s.auditRequest(r, "config.updated", principal.Username, map[string]any{"keys": []string{"web.announcements"}})
	s.getAdminAnnouncementsAPI(w)
}

func (s *Server) getAdminFooterAPI(w http.ResponseWriter) {
	value, err := readBrandingFooter()
	if err != nil {
		siteContentAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Footer settings are unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, newFooterAPIResponse(value))
}

func (s *Server) patchAdminFooterAPI(w http.ResponseWriter, r *http.Request, principal Principal) {
	var input map[string]json.RawMessage
	if err := decodeSiteContentJSON(w, r, &input); err != nil || input == nil {
		siteContentAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide a JSON object containing html.")
		return
	}
	for key := range input {
		if key != "html" {
			siteContentAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The footer request contains an unknown field.")
			return
		}
	}
	raw, exists := input["html"]
	var value string
	if !exists || json.Unmarshal(raw, &value) != nil {
		siteContentAPIError(w, http.StatusUnprocessableEntity, "INVALID_FOOTER", "The html field must be a string.")
		return
	}
	if len(value) > maxFooterHTMLBytes {
		siteContentAPIError(w, http.StatusUnprocessableEntity, "INVALID_FOOTER", "Custom footer HTML must be 64 KiB or smaller.")
		return
	}
	if err := writeBrandingFooter(value); err != nil {
		siteContentAPIError(w, http.StatusServiceUnavailable, "SAVE_FAILED", "Footer settings could not be saved.")
		return
	}
	s.auditRequest(r, "config.updated", principal.Username, map[string]any{"keys": []string{"server.branding.content.footer"}})
	s.getAdminFooterAPI(w)
}

type footerAPIResponse struct {
	OK   bool `json:"ok"`
	Data struct {
		HTML    string `json:"html"`
		Preview string `json:"preview"`
	} `json:"data"`
}

func newFooterAPIResponse(value string) footerAPIResponse {
	var response footerAPIResponse
	response.OK = true
	response.Data.HTML = value
	response.Data.Preview = sanitizeFooterHTML(value)
	return response
}

func (s *Server) getAdminSitePagesAPI(w http.ResponseWriter) {
	pages := make(map[string]any, 5)
	for _, name := range []string{"about", "privacy", "contact", "help", "terms"} {
		value, err := s.adminSitePageAPIValue(name)
		if err != nil {
			siteContentAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Page settings are unavailable.")
			return
		}
		pages[name] = value
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"pages": pages}})
}

func (s *Server) getAdminSitePageAPI(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "page")
	if name == "" {
		name = lastSitePagePathSegment(r.URL.Path)
	}
	value, err := s.adminSitePageAPIValue(name)
	if err != nil {
		if errors.Is(err, errUnknownSitePage) {
			siteContentAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested page was not found.")
		} else {
			siteContentAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Page settings are unavailable.")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": value})
}

func (s *Server) adminSitePageAPIValue(name string) (any, error) {
	if name == "contact" {
		captcha := s.cfg.Server.Pages.Contact.Captcha
		if captcha == "" {
			captcha = "simple"
		}
		return map[string]any{
			"enabled": s.contactEnabled(), "recipient_email": s.cfg.Server.Contact.General.Email,
			"captcha": captcha, "success_message": s.cfg.Server.Pages.Contact.SuccessMessage,
		}, nil
	}
	if name == "help" {
		return map[string]string{"content": s.cfg.Page.Help.Content, "mcp": s.cfg.Page.Help.MCP}, nil
	}
	page, ok := adminContentPageFor(name)
	if !ok {
		return nil, errUnknownSitePage
	}
	content, err := readAdminContentPage(page)
	if err != nil {
		return nil, err
	}
	return map[string]string{"content": content}, nil
}

var errUnknownSitePage = errors.New("unknown site page")

func (s *Server) patchAdminSitePageAPI(w http.ResponseWriter, r *http.Request, principal Principal) {
	name := chi.URLParam(r, "page")
	if name == "" {
		name = lastSitePagePathSegment(r.URL.Path)
	}
	if name == "contact" {
		s.patchAdminContactPageAPI(w, r, principal)
		return
	}
	page, ok := adminContentPageFor(name)
	if !ok || name == "contact" {
		siteContentAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested page was not found.")
		return
	}
	var input map[string]json.RawMessage
	if err := decodeSiteContentJSON(w, r, &input); err != nil || input == nil {
		siteContentAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide a JSON object containing page content.")
		return
	}
	var content, mcp *string
	for key, raw := range input {
		value := new(string)
		if (key != "content" && (key != "mcp" || name != "help")) || !jsonStringValue(raw) || json.Unmarshal(raw, value) != nil {
			siteContentAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The page request contains an unknown field or a non-string value.")
			return
		}
		if key == "content" {
			content = value
		} else {
			mcp = value
		}
	}
	if content == nil && mcp == nil {
		siteContentAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide page content as a string.")
		return
	}
	for _, value := range []*string{content, mcp} {
		if value == nil {
			continue
		}
		if err := validateAdminContentPage(*value); err != nil {
			siteContentAPIError(w, http.StatusUnprocessableEntity, "INVALID_CONTENT", err.Error())
			return
		}
	}
	var saveErr error
	if name == "help" {
		switch {
		case content != nil && mcp != nil:
			saveErr = config.UpdateHelpPageConfig(*content, mcp)
		case content != nil:
			saveErr = config.UpdateHelpPageContent(*content)
		case mcp != nil:
			saveErr = config.UpdateMCPHelp(*mcp)
		}
	} else {
		saveErr = saveAdminContentPage(page, *content)
	}
	if saveErr != nil {
		siteContentAPIError(w, http.StatusServiceUnavailable, "SAVE_FAILED", "Page content could not be saved.")
		return
	}
	keys := []string{"page." + name + ".content"}
	if mcp != nil {
		keys = []string{"page.help.mcp"}
	}
	if content != nil && mcp != nil {
		keys = []string{"page.help.content", "page.help.mcp"}
	}
	bytesUpdated := 0
	if content != nil {
		bytesUpdated += len(*content)
	}
	if mcp != nil {
		bytesUpdated += len(*mcp)
	}
	s.auditRequest(r, "server.content_page_updated", principal.Username, map[string]any{"page": name, "keys": keys, "bytes": bytesUpdated})
	response := map[string]string{}
	if content != nil {
		response["content"] = *content
	}
	if mcp != nil {
		response["mcp"] = *mcp
	}
	if name == "help" {
		if content == nil {
			response["content"] = s.cfg.Page.Help.Content
		}
		if mcp == nil {
			response["mcp"] = s.cfg.Page.Help.MCP
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": response})
}

func (s *Server) patchAdminContactPageAPI(w http.ResponseWriter, r *http.Request, principal Principal) {
	var input map[string]json.RawMessage
	if err := decodeSiteContentJSON(w, r, &input); err != nil || input == nil {
		siteContentAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The contact page request body is invalid.")
		return
	}
	var enabled *bool
	var captcha, successMessage, recipient *string
	for key, raw := range input {
		switch key {
		case "enabled":
			var value bool
			if string(raw) != "true" && string(raw) != "false" || json.Unmarshal(raw, &value) != nil {
				siteContentAPIError(w, http.StatusUnprocessableEntity, "INVALID_CONTACT", "enabled must be a boolean.")
				return
			}
			enabled = &value
		case "captcha":
			captcha = new(string)
			if !jsonStringValue(raw) || json.Unmarshal(raw, captcha) != nil || (*captcha != "simple" && *captcha != "recaptcha" && *captcha != "hcaptcha") {
				siteContentAPIError(w, http.StatusUnprocessableEntity, "INVALID_CONTACT", "captcha must be simple, recaptcha, or hcaptcha.")
				return
			}
		case "success_message":
			successMessage = new(string)
			if !jsonStringValue(raw) || json.Unmarshal(raw, successMessage) != nil || len(*successMessage) > 1000 || strings.ContainsRune(*successMessage, '\x00') {
				siteContentAPIError(w, http.StatusUnprocessableEntity, "INVALID_CONTACT", "success_message must be a string of at most 1000 characters.")
				return
			}
		case "recipient_email":
			recipient = new(string)
			if !jsonStringValue(raw) || json.Unmarshal(raw, recipient) != nil {
				siteContentAPIError(w, http.StatusUnprocessableEntity, "INVALID_CONTACT", "recipient_email must be a string.")
				return
			}
			*recipient = strings.TrimSpace(*recipient)
			if *recipient != "" {
				address, err := mail.ParseAddress(*recipient)
				if err != nil || address.Address != *recipient || len(*recipient) > 254 {
					siteContentAPIError(w, http.StatusUnprocessableEntity, "INVALID_CONTACT", "recipient_email must be a valid email address.")
					return
				}
			}
		default:
			siteContentAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The contact page request contains an unknown field.")
			return
		}
	}
	if len(input) == 0 {
		siteContentAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide at least one contact setting to update.")
		return
	}
	values := make([]adminContactConfigValue, 0, 4)
	if enabled != nil {
		values = append(values, adminContactConfigValue{path: []string{"server", "pages", "contact", "enabled"}, value: boolString(*enabled), bool: true})
	}
	if captcha != nil {
		values = append(values, adminContactConfigValue{path: []string{"server", "pages", "contact", "captcha"}, value: *captcha})
	}
	if successMessage != nil {
		values = append(values, adminContactConfigValue{path: []string{"server", "pages", "contact", "success_message"}, value: *successMessage})
	}
	if recipient != nil {
		values = append(values, adminContactConfigValue{path: []string{"server", "contact", "general", "email"}, value: *recipient})
	}
	adminHelpConfigMu.Lock()
	err := updateAdminContactConfigLocked(values)
	adminHelpConfigMu.Unlock()
	if err != nil {
		siteContentAPIError(w, http.StatusServiceUnavailable, "SAVE_FAILED", "Contact page settings could not be saved.")
		return
	}
	if enabled != nil {
		value := config.Boolean(*enabled)
		s.cfg.Server.Pages.Contact.Enabled = &value
	}
	if captcha != nil {
		s.cfg.Server.Pages.Contact.Captcha = *captcha
	}
	if successMessage != nil {
		s.cfg.Server.Pages.Contact.SuccessMessage = *successMessage
	}
	if recipient != nil {
		s.cfg.Server.Contact.General.Email = *recipient
	}
	s.auditRequest(r, "server.contact_page_updated", principal.Username, map[string]any{"fields": len(values)})
	s.getAdminSitePageAPI(w, r)
}

func jsonStringValue(raw json.RawMessage) bool {
	return len(strings.TrimSpace(string(raw))) > 0 && strings.TrimSpace(string(raw))[0] == '"'
}

func (s *Server) deleteAdminSitePageAPI(w http.ResponseWriter, r *http.Request, principal Principal) {
	name := chi.URLParam(r, "page")
	if name == "" {
		name = lastSitePagePathSegment(r.URL.Path)
	}
	page, ok := adminContentPageFor(name)
	if !ok || name == "contact" {
		siteContentAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested page cannot be reset.")
		return
	}
	if err := deleteAdminContentPage(page); err != nil {
		siteContentAPIError(w, http.StatusServiceUnavailable, "SAVE_FAILED", "Page content could not be reset.")
		return
	}
	s.auditRequest(r, "server.content_page_reset", principal.Username, map[string]any{"page": name})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"page": name, "state": "default"}})
}

func (s *Server) previewAdminSitePageAPI(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "page")
	if name == "" {
		name = lastSitePagePathSegment(strings.TrimSuffix(r.URL.Path, "/preview"))
	}
	if _, ok := adminContentPageFor(name); !ok || name == "contact" {
		siteContentAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested page has no content preview.")
		return
	}
	var input struct {
		Content *string `json:"content"`
	}
	if err := decodeSiteContentJSON(w, r, &input); err != nil || input.Content == nil {
		siteContentAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide page content as a string.")
		return
	}
	if err := validateAdminContentPage(*input.Content); err != nil {
		siteContentAPIError(w, http.StatusUnprocessableEntity, "INVALID_CONTENT", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"content": *input.Content, "html": string(markdown.Render(*input.Content))}})
}

func decodeSiteContentJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxFooterHTMLBytes+4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func siteContentAPICSRFAllowed(s *Server, r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		return true
	}
	return s.validCSRF(r, r.Header.Get("X-CSRF-Token"))
}

func siteContentAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": code, "message": message})
}

func lastSitePagePathSegment(path string) string {
	path = strings.TrimSuffix(path, "/")
	if index := strings.LastIndexByte(path, '/'); index >= 0 {
		return path[index+1:]
	}
	return path
}
