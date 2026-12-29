package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

func (s *Server) handleAdminMaintenance(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "server_admin.maintenance_page."+key) }
	status := t("normal")
	statusClass := "status-ok"
	database := t("unavailable")
	databaseClass := "status-error"
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	probeErr := s.updateCriticalComponentState(ctx, false)
	if probeErr == nil {
		database = t("operational")
		databaseClass = "status-ok"
	}
	maintenance := s.maintenanceSnapshot()
	paragraphs := []string{t("retry_guidance"), t("checks_guidance")}
	if maintenance.Exhausted && strings.Contains(maintenance.Reason, "database") && (s.cfg == nil || strings.TrimSpace(s.cfg.Server.Contact.Admin.Email) == "") {
		paragraphs = append(paragraphs, t("exhausted_no_contact_email"))
	}
	if maintenance.Reason != "" {
		status = i18n.TranslateFormat(lang, "server_admin.maintenance_page.failure", map[string]string{"message": maintenance.Message})
		statusClass = "status-error"
	}
	s.renderAdminPage(w, r, adminPageData{
		Title:        t("title"),
		Lead:         t("lead"),
		SectionTitle: t("section"),
		Fields: []pageField{
			{Label: t("mode"), Value: status, StatusClass: statusClass},
			{Label: t("database"), Value: database, StatusClass: databaseClass},
			{Label: t("recovery"), Value: maintenanceRecoverySummary(maintenance, s.cfg, lang)},
		},
		Paragraphs: paragraphs,
	})
}

func maintenanceRecoverySummary(state maintenanceState, cfg *config.Config, lang string) string {
	translate := func(key string, values map[string]string) string {
		return i18n.TranslateFormat(lang, "server_admin.maintenance_page."+key, values)
	}
	if state.Exhausted {
		return translate("exhausted", map[string]string{"attempts": fmt.Sprint(state.Attempts)})
	}
	if cfg != nil && cfg.Server.Maintenance.SelfHealing.MaxAttempts > 0 {
		return translate("limited", map[string]string{"interval": maintenanceRetryInterval(cfg).String(), "attempts": fmt.Sprint(state.Attempts), "maximum": fmt.Sprint(cfg.Server.Maintenance.SelfHealing.MaxAttempts)})
	}
	return translate("unlimited", map[string]string{"interval": maintenanceRetryInterval(cfg).String(), "attempts": fmt.Sprint(state.Attempts)})
}
