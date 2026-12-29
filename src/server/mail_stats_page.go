package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

func (s *Server) handleAdminMailStats(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	period := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("period")))
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "errors.forbidden"))
			return
		}
		period = strings.TrimSpace(strings.ToLower(r.FormValue("period")))
		if _, _, err := requestedMailStatsPeriod(period, time.Now().UTC()); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
			return
		}
		query := r.URL.Query()
		query.Set("lang", lang)
		query.Set("period", period)
		http.Redirect(w, r, r.URL.Path+"?"+query.Encode(), http.StatusSeeOther)
		return
	}
	period, since, periodErr := requestedMailStatsPeriod(period, time.Now().UTC())
	if periodErr != nil {
		s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
		return
	}
	translations := func(key string) string { return i18n.Translate(lang, "server_admin.mail_stats."+key) }
	if s.db == nil || !s.db.HasUsersStore() || s.mailQueue == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, translations("unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	stats, err := s.readMailStats(ctx, since)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, translations("unavailable"))
		return
	}
	queue, err := s.mailQueue.List(ctx)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, translations("unavailable"))
		return
	}
	fields := []pageField{
		{Label: translations("period"), Value: period},
		{Label: translations("sent"), Value: i18n.FormatInteger(stats.SentCount, lang)},
		{Label: translations("received"), Value: i18n.FormatInteger(stats.ReceivedCount, lang)},
		{Label: translations("delivered"), Value: i18n.FormatInteger(stats.DeliveredCount, lang)},
		{Label: translations("rejected"), Value: i18n.FormatInteger(stats.RejectedCount, lang)},
		{Label: translations("bounced"), Value: i18n.FormatInteger(stats.BouncedCount, lang)},
		{Label: translations("deferred"), Value: i18n.FormatInteger(stats.DeferredCount, lang)},
		{Label: translations("spam"), Value: i18n.FormatInteger(stats.SpamCount, lang)},
		{Label: translations("virus"), Value: i18n.FormatInteger(stats.VirusCount, lang)},
		{Label: translations("bytes"), Value: i18n.FormatInteger(stats.TotalSizeBytes, lang)},
		{Label: translations("queue_size"), Value: i18n.FormatInteger(int64(len(queue)), lang)},
	}
	s.renderAdminPage(w, r, adminPageData{
		Title: translations("title"), Lead: translations("lead"), SectionTitle: translations("section"),
		Fields: fields,
		Form: &adminForm{Action: r.URL.Path, Submit: translations("apply_period"), Fields: []adminFormField{
			{Name: "period", Label: translations("period"), Required: true, Options: []formOption{
				{Value: "24h", Label: "24h", Selected: period == "24h"},
				{Value: "7d", Label: "7d", Selected: period == "7d"},
				{Value: "30d", Label: "30d", Selected: period == "30d"},
			}},
		}},
	})
}
