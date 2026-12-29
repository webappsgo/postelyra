package server

import (
	"net/http"
	"strconv"

	"github.com/webappsgo/postelyra/src/config"
)

func (s *Server) handleAdminBackupRetention(w http.ResponseWriter, r *http.Request) {
	configPath := config.GetConfigPath()
	if configPath == "" {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The server configuration path is unavailable.")
		return
	}
	if r.Method != http.MethodPost {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "Backup retention settings could not be read.")
		return
	}
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	parseCount := func(name string) (int, bool) {
		value, err := strconv.Atoi(r.FormValue(name))
		return value, err == nil
	}
	maxBackups, okMax := parseCount("max_backups")
	weekly, okWeekly := parseCount("keep_weekly")
	monthly, okMonthly := parseCount("keep_monthly")
	yearly, okYearly := parseCount("keep_yearly")
	hourly := formBool(r, "hourly_enabled")
	dailyEnabled := formBool(r, "enabled")
	schedule := r.FormValue("schedule")
	patch := adminBackupSettingsPatch{Enabled: &dailyEnabled, Schedule: &schedule, MaxTotalSize: stringPointer(r.FormValue("max_total_size"))}
	if okMax {
		patch.MaxBackups = &maxBackups
	}
	if okWeekly {
		patch.KeepWeekly = &weekly
	}
	if okMonthly {
		patch.KeepMonthly = &monthly
	}
	if okYearly {
		patch.KeepYearly = &yearly
	}
	patch.HourlyEnabled = &hourly
	if !okMax || !okWeekly || !okMonthly || !okYearly || !validBackupSettingsPatch(patch) {
		s.writeFailure(w, r, http.StatusBadRequest, "Backup retention values are outside their supported ranges.")
		return
	}
	if s.scheduler == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The scheduler is unavailable.")
		return
	}
	settings, err := updateAdminBackupSettings(configPath, patch)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Backup retention settings could not be saved.")
		return
	}
	if err := s.scheduler.UpdateTask("backup_daily", settings.Schedule, &settings.Enabled); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Daily backup scheduling could not be updated.")
		return
	}
	if err := s.scheduler.UpdateTask("backup_hourly", "", &settings.HourlyEnabled); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Hourly backup scheduling could not be updated.")
		return
	}
	principal, _ := requestPrincipal(s, r)
	s.auditRequest(r, "backup.settings_updated", principal.Username, map[string]any{"hourly_enabled": settings.HourlyEnabled})
	http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
}

func stringPointer(value string) *string { return &value }
