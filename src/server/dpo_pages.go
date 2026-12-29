package server

import (
	"html"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

type dpoAPIResponse struct {
	Name       string  `json:"name"`
	Email      string  `json:"email"`
	PrivacyURL *string `json:"privacy_url"`
}

func (s *Server) handleServerRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/server/about", http.StatusMovedPermanently)
}

func (s *Server) handleDPOPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	name, email := s.dpoContact()
	var content strings.Builder
	content.WriteString(`<section class="section-card" aria-labelledby="dpo-contact-heading"><h2 id="dpo-contact-heading">`)
	content.WriteString(html.EscapeString(i18n.Translate(lang, "public_pages.dpo_section")))
	content.WriteString(`</h2>`)
	if name != "" {
		content.WriteString(`<p><strong>` + html.EscapeString(i18n.Translate(lang, "public_pages.dpo_name")) + `:</strong> ` + html.EscapeString(name) + `</p>`)
	}
	if email != "" {
		mailURL := (&url.URL{Scheme: "mailto", Opaque: email}).String()
		content.WriteString(`<p><strong>` + html.EscapeString(i18n.Translate(lang, "public_pages.dpo_email")) + `:</strong> <a href="` + html.EscapeString(mailURL) + `">` + html.EscapeString(email) + `</a></p>`)
	} else {
		content.WriteString(`<p><a href="/server/security">` + html.EscapeString(i18n.Translate(lang, "public_pages.dpo_security")) + `</a></p>`)
	}
	content.WriteString(`<p><a href="/server/privacy">` + html.EscapeString(i18n.Translate(lang, "public_pages.dpo_privacy")) + `</a></p></section>`)
	s.renderPage(w, r, "about", pageData{
		Title:       i18n.Translate(lang, "public_pages.dpo_title"),
		Description: i18n.Translate(lang, "public_pages.dpo_description"),
		Lead:        i18n.Translate(lang, "public_pages.dpo_lead"),
		SafeHTML:    template.HTML(content.String()),
	})
}

func (s *Server) handleDPOAPI(w http.ResponseWriter, r *http.Request) {
	name, email := s.dpoContact()
	response := dpoAPIResponse{Name: name, Email: email}
	if privacyURL := s.BuildURL(r, "/server/privacy"); isAbsoluteURL(privacyURL) {
		response.PrivacyURL = &privacyURL
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) dpoContact() (string, string) {
	if s == nil || s.cfg == nil {
		return "", ""
	}
	name := strings.TrimSpace(s.cfg.Server.Contact.DPO.Name)
	email := strings.TrimSpace(s.cfg.Server.Contact.DPO.Email)
	if email == "" {
		email = strings.TrimSpace(s.cfg.Server.Contact.General.Email)
	}
	return name, email
}

func isAbsoluteURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.IsAbs() && parsed.Host != "" && (parsed.Scheme == "http" || parsed.Scheme == "https")
}
