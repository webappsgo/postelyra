package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

type metricsAdminPageSettings struct {
	Enabled                bool
	RootAliasesEnabled     bool
	IncludeSystem          bool
	IncludeRuntime         bool
	AllowUnauthenticated   bool
	PrometheusTokenPresent bool
	GrafanaTokenPresent    bool
}

type metricsAdminPageUpdate struct {
	Enabled              bool
	RootAliasesEnabled   bool
	IncludeSystem        bool
	IncludeRuntime       bool
	AllowUnauthenticated bool
	PrometheusToken      string
	RotatePrometheus     bool
	GrafanaToken         string
	RotateGrafana        bool
}

type metricsAdminSettingsLoader func(context.Context) (metricsAdminPageSettings, error)
type metricsAdminSettingsUpdater func(context.Context, metricsAdminPageUpdate) error

func (s *Server) adminMetricsSettingsHandler(load metricsAdminSettingsLoader, save metricsAdminSettingsUpdater) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		lang := i18n.LangFromRequest(r)
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			s.writeFailure(w, r, http.StatusMethodNotAllowed, i18n.Translate(lang, "server_admin.metrics.method_not_allowed"))
			return
		}
		if s.auth == nil {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "server_admin.metrics.unavailable"))
			return
		}
		principal, ok := s.auth.Authenticate(r)
		if !ok || principal.Kind != "admin" {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "server_admin.metrics.unavailable"))
			return
		}
		if load == nil || save == nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.metrics.unavailable"))
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		settings, err := load(ctx)
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.metrics.load_failed"))
			return
		}
		message := ""
		if r.Method == http.MethodPost {
			if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
				s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "server_admin.metrics.csrf"))
				return
			}
			updated := settings
			fields := []struct {
				name string
				dest *bool
			}{
				{name: "enabled", dest: &updated.Enabled},
				{name: "root_aliases_enabled", dest: &updated.RootAliasesEnabled},
				{name: "include_system", dest: &updated.IncludeSystem},
				{name: "include_runtime", dest: &updated.IncludeRuntime},
				{name: "allow_unauthenticated", dest: &updated.AllowUnauthenticated},
			}
			for _, field := range fields {
				value, parseErr := config.ParseBool(r.FormValue(field.name), *field.dest)
				if parseErr != nil {
					s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "server_admin.metrics.invalid_boolean"))
					return
				}
				*field.dest = value
			}
			prometheusToken := strings.TrimSpace(r.FormValue("prometheus_token"))
			grafanaToken := strings.TrimSpace(r.FormValue("grafana_token"))
			requestUpdate := metricsAdminPageUpdate{
				Enabled: updated.Enabled, RootAliasesEnabled: updated.RootAliasesEnabled,
				IncludeSystem: updated.IncludeSystem, IncludeRuntime: updated.IncludeRuntime,
				AllowUnauthenticated: updated.AllowUnauthenticated,
				PrometheusToken:      prometheusToken, RotatePrometheus: prometheusToken == "",
				GrafanaToken: grafanaToken, RotateGrafana: grafanaToken == "",
			}
			if prometheusToken == "xxxxx" {
				requestUpdate.PrometheusToken = ""
				requestUpdate.RotatePrometheus = false
			}
			if grafanaToken == "xxxxx" {
				requestUpdate.GrafanaToken = ""
				requestUpdate.RotateGrafana = false
			}
			if err := save(ctx, requestUpdate); err != nil {
				message = i18n.Translate(lang, "server_admin.metrics.save_failed")
				s.renderMetricsSettingsPage(w, r, settings, message)
				return
			}
			s.auditRequest(r, "metrics.configuration_updated", principal.Username, map[string]any{
				"enabled": updated.Enabled, "root_aliases": updated.RootAliasesEnabled,
				"include_system": updated.IncludeSystem, "include_runtime": updated.IncludeRuntime,
				"allow_unauthenticated":    updated.AllowUnauthenticated,
				"prometheus_token_rotated": requestUpdate.RotatePrometheus, "grafana_token_rotated": requestUpdate.RotateGrafana,
			})
			http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
			return
		}
		if r.URL.Query().Get("saved") == "1" {
			message = i18n.Translate(lang, "server_admin.metrics.saved")
		}
		s.renderMetricsSettingsPage(w, r, settings, message)
	}
}

func (s *Server) renderMetricsSettingsPage(w http.ResponseWriter, r *http.Request, settings metricsAdminPageSettings, message string) {
	lang := i18n.LangFromRequest(r)
	prometheusURL := "/server/metrics"
	if settings.RootAliasesEnabled {
		prometheusURL = "/metrics"
	}
	fields := []adminFormField{
		{Name: "enabled", Label: i18n.Translate(lang, "server_admin.metrics.enabled"), Value: boolFormValue(settings.Enabled), Options: orderedBoolOptions(settings.Enabled)},
		{Name: "root_aliases_enabled", Label: i18n.Translate(lang, "server_admin.metrics.root_aliases"), Value: boolFormValue(settings.RootAliasesEnabled), Options: orderedBoolOptions(settings.RootAliasesEnabled)},
		{Name: "include_system", Label: i18n.Translate(lang, "server_admin.metrics.include_system"), Value: boolFormValue(settings.IncludeSystem), Options: orderedBoolOptions(settings.IncludeSystem)},
		{Name: "include_runtime", Label: i18n.Translate(lang, "server_admin.metrics.include_runtime"), Value: boolFormValue(settings.IncludeRuntime), Options: orderedBoolOptions(settings.IncludeRuntime)},
		{Name: "prometheus_token", Label: i18n.Translate(lang, "server_admin.metrics.prometheus_token"), Type: "text", Value: maskedMetricsToken(settings.PrometheusTokenPresent)},
		{Name: "grafana_token", Label: i18n.Translate(lang, "server_admin.metrics.grafana_token"), Type: "text", Value: maskedMetricsToken(settings.GrafanaTokenPresent)},
		{Name: "allow_unauthenticated", Label: i18n.Translate(lang, "server_admin.metrics.allow_unauthenticated"), Value: boolFormValue(settings.AllowUnauthenticated), Options: orderedBoolOptions(settings.AllowUnauthenticated)},
	}
	s.renderAdminPage(w, r, adminPageData{
		Title:        i18n.Translate(lang, "server_admin.metrics.title"),
		Lead:         i18n.Translate(lang, "server_admin.metrics.lead"),
		SectionTitle: i18n.Translate(lang, "server_admin.metrics.settings"),
		Paragraphs: []string{
			i18n.Translate(lang, "server_admin.metrics.token_help"),
			i18n.Translate(lang, "server_admin.metrics.unauthenticated_warning"),
		},
		Fields:  []pageField{{Label: i18n.Translate(lang, "server_admin.metrics.prometheus_url"), Value: prometheusURL}},
		Message: message,
		Form:    &adminForm{Action: r.URL.Path, Submit: i18n.Translate(lang, "server_admin.metrics.save"), Fields: fields},
	})
}

func maskedMetricsToken(configured bool) string {
	if !configured {
		return ""
	}
	return "xxxxx"
}

func boolFormValue(value bool) string {
	if value {
		return "true"
	}
	return "false"
}
