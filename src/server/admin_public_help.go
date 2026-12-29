package server

import (
	"net/http"
	"strings"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

func (s *Server) handlePublicHelpAPI(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	content := strings.TrimSpace(s.cfg.Page.Help.Content)
	if content == "" {
		content = i18n.Translate(lang, "public_pages.help_default")
	}
	pages := make([]map[string]string, 0)
	for _, page := range registeredHelpPages(s.cfg) {
		pages = append(pages, map[string]string{
			"title": i18n.Translate(lang, page.TitleKey),
			"path":  page.Path,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"title": i18n.Translate(lang, "public_pages.help_title"), "content": content, "format": "markdown",
		"pages": pages,
	}})
}
