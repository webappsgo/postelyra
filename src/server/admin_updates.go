package server

import (
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

type persistedUpdateCheck struct {
	channel, current, latest string
	available                bool
	checkedAt                time.Time
}

func (s *Server) handleAdminUpdatesPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "server_admin.updates."+key) }
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, t("method_not_allowed"))
		return
	}
	principal, ok := s.authenticateAdminPage(w, r, lang, t("unavailable"))
	if !ok {
		return
	}
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, t("csrf"))
			return
		}
		autoInstall, err := config.ParseBool(r.FormValue("auto_install"), bool(s.cfg.Server.Update.AutoInstall))
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, t("invalid_settings"))
			return
		}
		deferDays, err := strconv.Atoi(strings.TrimSpace(r.FormValue("defer_days")))
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, t("invalid_settings"))
			return
		}
		settings := config.UpdateSettings{
			Branch: r.FormValue("branch"), AutoInstall: autoInstall, DeferDays: deferDays,
			CLIMinVersion: r.FormValue("cli_min_version"), AgentMinVersion: r.FormValue("agent_min_version"),
		}
		if err := s.updateAdminUpdateSettings(settings, principal, r); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, t("invalid_settings"))
			return
		}
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	fields := []pageField{
		{Label: t("channel"), Value: s.cfg.Server.Update.Branch},
		{Label: t("auto_install"), Value: t("disabled")},
		{Label: t("defer_days"), Value: "0"},
		{Label: t("cli_min_version"), Value: emptyVersion(s.cfg.Server.Update.CLIMinVersion, t("none"))},
		{Label: t("agent_min_version"), Value: emptyVersion(s.cfg.Server.Update.AgentMinVersion, t("none"))},
	}
	if bool(s.cfg.Server.Update.AutoInstall) {
		fields[1].Value = t("enabled")
	}
	fields[2].Value = formatUpdateDeferDays(s.cfg.Server.Update.DeferDays)
	result, _ := s.readPersistedUpdateCheckContext(r.Context())
	state := t("unknown")
	latest := t("unknown")
	checked := t("never")
	if result != nil {
		latest = result.latest
		checked = s.formatPageTime(r, result.checkedAt, false)
		age := time.Since(result.checkedAt)
		if age >= 0 && age <= 48*time.Hour && result.current == currentBuild.Version {
			if result.available {
				state = t("available")
			} else {
				state = t("current")
			}
		}
	}
	fields = append(fields,
		pageField{Label: t("current_version"), Value: currentBuild.Version},
		pageField{Label: t("result"), Value: state},
		pageField{Label: t("latest_version"), Value: latest},
		pageField{Label: t("last_successful_check"), Value: checked},
	)
	rows := [][]string{}
	if s.scheduler != nil {
		if task, err := s.scheduler.TaskStatus("update_check"); err == nil {
			last := t("never")
			if !task.LastRun.IsZero() {
				last = s.formatPageTime(r, task.LastRun, false)
			}
			status := t("task_waiting")
			switch task.LastStatus {
			case "success":
				status = t("task_success")
			case "failed":
				status = t("task_failed")
			}
			if task.Running {
				status = t("task_running")
			}
			rows = append(rows, []string{task.Schedule, last, status, s.formatUpdateTime(r, task.NextRun, t("never"))})
		}
	}
	if r.URL.Query().Get("saved") == "1" {
		message = t("saved")
	} else if r.URL.Query().Get("checked") == "1" {
		message = t("check_complete")
	} else if r.URL.Query().Get("staged") == "1" {
		message = t("staged")
	} else if r.URL.Query().Get("dismissed") == "1" {
		message = t("dismissed")
	} else if r.URL.Query().Get("restart") == "1" {
		message = t("restart_requested")
	}
	settings := currentUpdateSettings(s.cfg)
	s.renderAdminPage(w, r, adminPageData{
		Title: t("title"), Lead: t("lead"), SectionTitle: t("section"), Fields: fields,
		Headers: []string{t("schedule"), t("last_attempt"), t("task_status"), t("next_attempt")},
		Rows:    rows, ListEmpty: t("not_scheduled"), Message: message,
		Form:           &adminForm{Action: r.URL.Path, Submit: t("save"), Fields: updateSettingsFormFields(settings, lang)},
		SecondaryForm:  &adminForm{Action: r.URL.Path + "/check", Submit: t("check_now")},
		TertiaryForm:   &adminForm{Action: r.URL.Path + "/apply", Submit: t("apply"), Fields: []adminFormField{{Name: "confirm", Label: t("confirm_apply"), Required: true}}},
		QuaternaryForm: &adminForm{Action: r.URL.Path + "/restart", Submit: t("restart"), Fields: []adminFormField{{Name: "confirm", Label: t("confirm_restart"), Required: true}}},
	})
}

func currentUpdateSettings(cfg *config.Config) config.UpdateSettings {
	return config.UpdateSettings{Branch: cfg.Server.Update.Branch, AutoInstall: bool(cfg.Server.Update.AutoInstall), DeferDays: cfg.Server.Update.DeferDays, CLIMinVersion: cfg.Server.Update.CLIMinVersion, AgentMinVersion: cfg.Server.Update.AgentMinVersion}
}

func updateSettingsFormFields(settings config.UpdateSettings, lang string) []adminFormField {
	t := func(key string) string { return i18n.Translate(lang, "server_admin.updates."+key) }
	return []adminFormField{
		{Name: "branch", Label: t("channel"), Value: settings.Branch, Options: orderedOptions(settings.Branch, "stable", "beta", "devel")},
		{Name: "auto_install", Label: t("auto_install"), Value: boolFormValue(settings.AutoInstall), Options: orderedBoolOptions(settings.AutoInstall)},
		{Name: "defer_days", Label: t("defer_days"), Type: "number", Value: strconv.Itoa(settings.DeferDays), Min: "0", Max: "365", Required: true},
		{Name: "cli_min_version", Label: t("cli_min_version"), Value: settings.CLIMinVersion, Max: "64"},
		{Name: "agent_min_version", Label: t("agent_min_version"), Value: settings.AgentMinVersion, Max: "64"},
	}
}

func (s *Server) handleAdminUpdatesAction(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "server_admin.updates."+key) }
	principal, ok := s.authenticateAdminPage(w, r, lang, t("unavailable"))
	if !ok {
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, t("csrf"))
		return
	}
	switch filepath.Base(r.URL.Path) {
	case "check":
		if _, err := s.checkAdminUpdates(r.Context()); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, t("check_failed"))
			return
		}
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/check")+"?checked=1", http.StatusSeeOther)
	case "apply":
		if r.FormValue("confirm") != "UPDATE" {
			s.writeFailure(w, r, http.StatusBadRequest, t("confirm_apply"))
			return
		}
		if err := s.applyAdminUpdate(r.Context()); err != nil {
			status := http.StatusServiceUnavailable
			if strings.Contains(err.Error(), "NOT_ELEVATED") || strings.Contains(err.Error(), "UPDATE_NOT_AVAILABLE") {
				status = http.StatusConflict
			}
			s.writeFailure(w, r, status, t("apply_failed"))
			return
		}
		s.auditRequest(r, "update.staged", principal.Username, map[string]any{"version": "selected"})
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/apply")+"?staged=1", http.StatusSeeOther)
	case "dismiss":
		if err := s.dismissAdminUpdate(r.Context(), principal.ID, strings.TrimSpace(r.FormValue("version"))); err != nil {
			s.writeFailure(w, r, http.StatusConflict, t("dismiss_failed"))
			return
		}
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/dismiss")+"?dismissed=1", http.StatusSeeOther)
	default:
		s.writeFailure(w, r, http.StatusNotFound, t("unavailable"))
	}
}

func (s *Server) handleAdminRestartPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "server_admin.updates."+key) }
	principal, ok := s.authenticateAdminPage(w, r, lang, t("unavailable"))
	if !ok {
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, t("csrf"))
		return
	}
	if r.FormValue("confirm") != "RESTART" {
		s.writeFailure(w, r, http.StatusBadRequest, t("confirm_restart"))
		return
	}
	if !HasServiceSupervisor() {
		s.writeFailure(w, r, http.StatusConflict, "No service manager is available to restart the server.")
		return
	}
	s.auditRequest(r, "server.restart_requested", principal.Username, map[string]any{"source": "admin_updates_page"})
	s.RequestServiceRestart()
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/updates?restart=1", http.StatusSeeOther)
}

func (s *Server) authenticateAdminPage(w http.ResponseWriter, r *http.Request, _ string, unavailable string) (Principal, bool) {
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusForbidden, unavailable)
		return Principal{}, false
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, unavailable)
		return Principal{}, false
	}
	return principal, true
}

func emptyVersion(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func formatUpdateDeferDays(days int) string {
	return strconv.Itoa(days)
}

func (s *Server) formatUpdateTime(r *http.Request, value time.Time, fallback string) string {
	if value.IsZero() {
		return fallback
	}
	return s.formatPageTime(r, value, false)
}
