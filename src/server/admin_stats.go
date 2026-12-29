package server

import (
	"net/http"
	"strconv"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

func (s *Server) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	stats := s.requestStatsSnapshot()
	fields := []pageField{
		{Label: i18n.Translate(lang, "server_admin.stats.requests_total"), Value: strconv.FormatInt(stats.RequestsTotal, 10)},
		{Label: i18n.Translate(lang, "server_admin.stats.requests_24h"), Value: strconv.FormatInt(stats.Requests24h, 10)},
		{Label: i18n.Translate(lang, "server_admin.stats.active_connections"), Value: strconv.Itoa(stats.ActiveConns)},
	}
	s.renderAdminPage(w, r, adminPageData{
		Title:        i18n.Translate(lang, "server_admin.stats.title"),
		Lead:         i18n.Translate(lang, "server_admin.stats.lead"),
		SectionTitle: i18n.Translate(lang, "server_admin.stats.section"),
		Fields:       fields,
	})
}

func (s *Server) handleAdminStatsAPI(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": s.requestStatsSnapshot()})
}
