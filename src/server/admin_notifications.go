package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func (s *Server) saveNotificationPolicy(settings config.NotificationPolicyConfig, actor string) error {
	if settings.SSLExpiringDays != 7 && settings.SSLExpiringDays != 3 && settings.SSLExpiringDays != 1 {
		return errors.New("SSL expiration notification days must be 7, 3, or 1")
	}
	if !s.clusterConfigMode() {
		return config.UpdateNotificationPolicy(settings)
	}
	candidate, err := cloneConfig(s.cfg)
	if err != nil {
		return err
	}
	candidate.Server.Notifications.Policy = settings
	return s.persistClusterConfigSnapshot(context.Background(), candidate, actor)
}

func (s *Server) saveNotificationRetention(days int, actor string) error {
	if days < 1 || days > 3650 {
		return errors.New("notification retention days must be between 1 and 3650")
	}
	if !s.clusterConfigMode() {
		return config.UpdateNotificationRetention(days)
	}
	candidate, err := cloneConfig(s.cfg)
	if err != nil {
		return err
	}
	candidate.Server.Notify.RetentionDays = days
	return s.persistClusterConfigSnapshot(context.Background(), candidate, actor)
}

func (s *Server) notificationPolicyAllows(event string) bool {
	policy := s.cfg.Server.Notifications.Policy
	switch event {
	case "backup_complete":
		return bool(policy.BackupSuccess)
	case "backup_failed":
		return bool(policy.BackupFailure)
	case "ssl_expiring":
		return bool(policy.SSLExpiring)
	case "ssl_renewal_failed":
		return bool(policy.SSLRenewalFailure)
	case "security_alert":
		return bool(policy.SecurityAlerts)
	case "update_available":
		return bool(policy.UpdateAvailable)
	default:
		return true
	}
}

func (s *Server) webUINotificationPolicyAllows(event string) bool {
	return event == "update_available" || s.notificationPolicyAllows(event)
}

func (s *Server) handleAdminNotificationsPolicyPage(w http.ResponseWriter, r *http.Request) {
	settings := s.cfg.Server.Notifications.Policy
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		emailSettings := s.cfg.Server.Notifications.Email
		if emailSettings.Events == nil {
			emailSettings.Events = make(map[string]config.Boolean)
		}
		for _, event := range adminNotificationEmailEvents() {
			emailSettings.Events[event] = config.Boolean(formBool(r, "notify.email.events_"+event))
		}
		settings.BackupSuccess = emailSettings.Events["backup_complete"]
		settings.BackupFailure = emailSettings.Events["backup_failed"]
		settings.SSLExpiring = emailSettings.Events["ssl_expiring"]
		settings.SSLRenewalFailure = emailSettings.Events["ssl_renewal_failed"]
		settings.SecurityAlerts = emailSettings.Events["security_alert"]
		settings.UpdateAvailable = emailSettings.Events["update_available"]
		days, daysErr := strconv.Atoi(r.FormValue("notify.email.ssl_expiring_days"))
		if daysErr != nil || (days != 7 && days != 3 && days != 1) {
			message = "SSL expiration notification days must be 7, 3, or 1."
		} else {
			settings.SSLExpiringDays = days
		}
		retentionDays, retentionErr := strconv.Atoi(r.FormValue("notify.retention_days"))
		if retentionErr != nil || retentionDays < 1 || retentionDays > 3650 {
			message = "Notification retention days must be a number between 1 and 3650."
		}
		webUI := s.cfg.Server.Notifications.WebUI
		webUI.Position = r.FormValue("notify.webui.position")
		webUI.Duration, retentionErr = strconv.Atoi(r.FormValue("notify.webui.duration"))
		if retentionErr != nil || webUI.Duration < 0 || webUI.Duration > 3600 {
			message = "Notification duration must be between 0 and 3600 seconds."
		}
		webUI.WarningDuration, retentionErr = strconv.Atoi(r.FormValue("notify.webui.warning_duration"))
		if retentionErr != nil || webUI.WarningDuration < 0 || webUI.WarningDuration > 3600 {
			message = "Warning duration must be between 0 and 3600 seconds."
		}
		operational := s.cfg.Server.Notify
		databaseEnabled := config.Boolean(formBool(r, "notify.database_error.enabled"))
		diskEnabled := config.Boolean(formBool(r, "notify.disk_low.enabled"))
		operational.DatabaseError.Enabled = &databaseEnabled
		operational.DiskLow.Enabled = &diskEnabled
		operational.DatabaseError.Failures, retentionErr = strconv.Atoi(r.FormValue("notify.database_error.failures"))
		if retentionErr != nil || operational.DatabaseError.Failures < 1 || operational.DatabaseError.Failures > 1000 {
			message = "Database failure count must be between 1 and 1000."
		}
		operational.DiskLow.ThresholdPercent, retentionErr = strconv.Atoi(r.FormValue("notify.disk_low.threshold_percent"))
		if retentionErr != nil || operational.DiskLow.ThresholdPercent < 1 || operational.DiskLow.ThresholdPercent > 100 {
			message = "Disk threshold must be between 1 and 100 percent."
		}
		operational.DatabaseError.Repeat = r.FormValue("notify.database_error.repeat")
		operational.DiskLow.Repeat = r.FormValue("notify.disk_low.repeat")
		if !validNotificationRepeat(operational.DatabaseError.Repeat) || !validNotificationRepeat(operational.DiskLow.Repeat) {
			message = "Notification repeat intervals must be between 1 minute and 365 days."
		}
		if webUI.Position != "top-right" && webUI.Position != "top-left" && webUI.Position != "bottom-right" && webUI.Position != "bottom-left" {
			message = "Notification position is invalid."
		}
		if message == "" {
			actor := authenticatedAdmin(s, r)
			if err := s.saveNotificationPolicy(settings, actor); err != nil {
				message = err.Error()
			} else if err := config.UpdateNotificationEmailEvents(emailSettings.Events); err != nil {
				message = err.Error()
			} else if err := config.UpdateNotificationWebUI(webUI); err != nil {
				message = err.Error()
			} else if err := config.UpdateOperationalNotifications(operational); err != nil {
				message = err.Error()
			} else if err := s.saveNotificationRetention(retentionDays, actor); err != nil {
				message = err.Error()
			} else {
				s.cfg.Server.Notifications.Policy = settings
				s.cfg.Server.Notifications.Email = emailSettings
				s.cfg.Server.Notifications.WebUI = webUI
				s.cfg.Server.Notify.RetentionDays = retentionDays
				s.cfg.Server.Notify.DatabaseError = operational.DatabaseError
				s.cfg.Server.Notify.DiskLow = operational.DiskLow
				if s.scheduler != nil {
					s.scheduler.SetNotificationSettings(s.cfg.Server.Notify)
				}
				s.auditRequest(r, "server.notification_policy_updated", authenticatedAdmin(s, r), map[string]any{"ssl_expiring_days": settings.SSLExpiringDays})
				message = "Notification settings saved."
			}
		}
	}
	fields := adminNotificationPageFields(s)
	s.renderAdminPage(w, r, adminPageData{Title: "Notifications", Lead: "Configure server-wide administrative notification defaults.", SectionTitle: "Notification policy", Message: message, Form: &adminForm{Action: r.URL.Path, Submit: "Save notification settings", Fields: fields}})
}

func (s *Server) handleAdminNotificationsPolicyAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "Authentication is required.")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.adminNotificationSettings()})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	var patch map[string]json.RawMessage
	if !decodeProfileJSON(w, r, &patch) || len(patch) == 0 {
		writeProfileAPIError(w, http.StatusUnprocessableEntity, "A non-empty flat notifications settings object is required.")
		return
	}
	settings := s.cfg.Server.Notifications.Policy
	emailSettings := s.cfg.Server.Notifications.Email
	if emailSettings.Events == nil {
		emailSettings.Events = make(map[string]config.Boolean)
	}
	retentionDays := s.cfg.Server.Notify.RetentionDays
	webUI := s.cfg.Server.Notifications.WebUI
	operational := s.cfg.Server.Notify
	operationalChanged := false
	for key, raw := range patch {
		switch key {
		case "notify.email.ssl_expiring_days":
			var days int
			if json.Unmarshal(raw, &days) != nil || (days != 7 && days != 3 && days != 1) {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, key+" must be 7, 3, or 1.")
				return
			}
			settings.SSLExpiringDays = days
		case "notify.retention_days":
			if json.Unmarshal(raw, &retentionDays) != nil || retentionDays < 1 || retentionDays > 3650 {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, key+" must be between 1 and 3650.")
				return
			}
		case "notify.webui.position":
			if json.Unmarshal(raw, &webUI.Position) != nil || (webUI.Position != "top-right" && webUI.Position != "top-left" && webUI.Position != "bottom-right" && webUI.Position != "bottom-left") {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, key+" is invalid.")
				return
			}
		case "notify.webui.duration", "notify.webui.warning_duration":
			var duration int
			if json.Unmarshal(raw, &duration) != nil || duration < 0 || duration > 3600 {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, key+" must be between 0 and 3600.")
				return
			}
			if key == "notify.webui.duration" {
				webUI.Duration = duration
			} else {
				webUI.WarningDuration = duration
			}
		case "notify.database_error.enabled", "notify.disk_low.enabled":
			var enabled bool
			if json.Unmarshal(raw, &enabled) != nil {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, key+" must be a boolean.")
				return
			}
			value := config.Boolean(enabled)
			if key == "notify.database_error.enabled" {
				operational.DatabaseError.Enabled = &value
			} else {
				operational.DiskLow.Enabled = &value
			}
			operationalChanged = true
		case "notify.database_error.failures":
			var failures int
			if json.Unmarshal(raw, &failures) != nil || failures < 1 || failures > 1000 {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, key+" must be between 1 and 1000.")
				return
			}
			operational.DatabaseError.Failures = failures
			operationalChanged = true
		case "notify.database_error.repeat", "notify.disk_low.repeat":
			var repeat string
			if json.Unmarshal(raw, &repeat) != nil || !validNotificationRepeat(repeat) {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, key+" must be between 1 minute and 365 days.")
				return
			}
			if key == "notify.database_error.repeat" {
				operational.DatabaseError.Repeat = repeat
			} else {
				operational.DiskLow.Repeat = repeat
			}
			operationalChanged = true
		case "notify.disk_low.threshold_percent":
			var threshold int
			if json.Unmarshal(raw, &threshold) != nil || threshold < 1 || threshold > 100 {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, key+" must be between 1 and 100.")
				return
			}
			operational.DiskLow.ThresholdPercent = threshold
			operationalChanged = true
		default:
			if len(key) < len("notify.email.events_") || key[:len("notify.email.events_")] != "notify.email.events_" {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, "Unknown notifications setting: "+key)
				return
			}
			event := key[len("notify.email.events_"):]
			if !adminNotificationEmailEvent(event) {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, "Unknown notifications setting: "+key)
				return
			}
			var enabled bool
			if json.Unmarshal(raw, &enabled) != nil {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, key+" must be a boolean.")
				return
			}
			emailSettings.Events[event] = config.Boolean(enabled)
			switch event {
			case "backup_complete":
				settings.BackupSuccess = config.Boolean(enabled)
			case "backup_failed":
				settings.BackupFailure = config.Boolean(enabled)
			case "ssl_expiring":
				settings.SSLExpiring = config.Boolean(enabled)
			case "ssl_renewal_failed":
				settings.SSLRenewalFailure = config.Boolean(enabled)
			case "security_alert":
				settings.SecurityAlerts = config.Boolean(enabled)
			case "update_available":
				settings.UpdateAvailable = config.Boolean(enabled)
			}
		}
	}
	if err := s.saveNotificationPolicy(settings, principal.Username); err != nil {
		writeProfileAPIError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if len(emailSettings.Events) > 0 {
		if err := config.UpdateNotificationEmailEvents(emailSettings.Events); err != nil {
			writeProfileAPIError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.cfg.Server.Notifications.Email = emailSettings
	}
	if webUI != s.cfg.Server.Notifications.WebUI {
		if err := config.UpdateNotificationWebUI(webUI); err != nil {
			writeProfileAPIError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.cfg.Server.Notifications.WebUI = webUI
	}
	if operationalChanged {
		if err := config.UpdateOperationalNotifications(operational); err != nil {
			writeProfileAPIError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.cfg.Server.Notify.DatabaseError = operational.DatabaseError
		s.cfg.Server.Notify.DiskLow = operational.DiskLow
		if s.scheduler != nil {
			s.scheduler.SetNotificationSettings(s.cfg.Server.Notify)
		}
	}
	if retentionDays != s.cfg.Server.Notify.RetentionDays {
		if err := s.saveNotificationRetention(retentionDays, principal.Username); err != nil {
			writeProfileAPIError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.cfg.Server.Notify.RetentionDays = retentionDays
	}
	s.cfg.Server.Notifications.Policy = settings
	s.auditRequest(r, "server.notification_policy_updated", principal.Username, map[string]any{"keys": len(patch)})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.adminNotificationSettings()})
}

func validNotificationRepeat(value string) bool {
	duration, err := time.ParseDuration(value)
	return err == nil && duration >= time.Minute && duration <= 365*24*time.Hour
}

func adminNotificationEmailEvent(event string) bool {
	for _, candidate := range adminNotificationEmailEvents() {
		if event == candidate {
			return true
		}
	}
	return false
}

func adminNotificationEmailEvents() []string {
	return []string{"startup", "shutdown", "backup_complete", "backup_failed", "ssl_expiring", "ssl_renewed", "ssl_renewal_failed", "login_alert", "security_alert", "scheduler_error", "password_changed", "token_regenerated", "update_available", "update_installed", "update_failed", "update_staged", "welcome"}
}

func adminNotificationPageFields(s *Server) []adminFormField {
	settings := s.adminNotificationSettings()
	labels := map[string]string{
		"startup": "Application started", "shutdown": "Application stopped", "backup_complete": "Backup completed", "backup_failed": "Backup failed", "ssl_expiring": "SSL certificate expiring", "ssl_renewed": "SSL certificate renewed", "ssl_renewal_failed": "SSL renewal failed", "login_alert": "New login detected", "security_alert": "Security event", "scheduler_error": "Scheduled task failed", "password_changed": "Password changed", "token_regenerated": "API token regenerated", "update_available": "Update available", "update_installed": "Update installed", "update_failed": "Update failed", "update_staged": "Update staged", "welcome": "Welcome email",
	}
	fields := make([]adminFormField, 0, 29)
	for _, event := range adminNotificationEmailEvents() {
		key := "notify.email.events_" + event
		fields = append(fields, adminFormField{Name: key, Label: "Email: " + labels[event], Type: "checkbox", Checked: settings[key].(bool)})
	}
	fields = append(fields,
		adminFormField{Name: "notify.email.ssl_expiring_days", Label: "Email SSL expiry reminders at or below", Type: "select", Required: true, Options: []formOption{{Value: "7", Label: "7 days", Selected: settings["notify.email.ssl_expiring_days"] == 7}, {Value: "3", Label: "3 days", Selected: settings["notify.email.ssl_expiring_days"] == 3}, {Value: "1", Label: "1 day", Selected: settings["notify.email.ssl_expiring_days"] == 1}}},
		adminFormField{Name: "notify.retention_days", Label: "Notification retention days", Type: "number", Value: strconv.Itoa(settings["notify.retention_days"].(int)), Min: "1", Max: "3650", Required: true},
		adminFormField{Name: "notify.webui.position", Label: "Toast position", Type: "select", Value: settings["notify.webui.position"].(string), Options: orderedOptions(settings["notify.webui.position"].(string), "top-right", "top-left", "bottom-right", "bottom-left")},
		adminFormField{Name: "notify.webui.duration", Label: "Toast duration in seconds (0 = manual)", Type: "number", Value: strconv.Itoa(settings["notify.webui.duration"].(int)), Min: "0", Max: "3600"},
		adminFormField{Name: "notify.webui.warning_duration", Label: "Warning toast duration in seconds (0 = manual)", Type: "number", Value: strconv.Itoa(settings["notify.webui.warning_duration"].(int)), Min: "0", Max: "3600"},
		adminFormField{Name: "notify.database_error.enabled", Label: "Database connection notifications", Type: "checkbox", Checked: settings["notify.database_error.enabled"].(bool)},
		adminFormField{Name: "notify.database_error.failures", Label: "Database failures before notification", Type: "number", Value: strconv.Itoa(settings["notify.database_error.failures"].(int)), Min: "1", Max: "1000"},
		adminFormField{Name: "notify.database_error.repeat", Label: "Database notification repeat interval", Value: settings["notify.database_error.repeat"].(string)},
		adminFormField{Name: "notify.disk_low.enabled", Label: "Low disk space notifications", Type: "checkbox", Checked: settings["notify.disk_low.enabled"].(bool)},
		adminFormField{Name: "notify.disk_low.threshold_percent", Label: "Disk usage threshold percent", Type: "number", Value: strconv.Itoa(settings["notify.disk_low.threshold_percent"].(int)), Min: "1", Max: "100"},
		adminFormField{Name: "notify.disk_low.repeat", Label: "Disk notification repeat interval", Value: settings["notify.disk_low.repeat"].(string)},
	)
	return fields
}

func (s *Server) adminNotificationSettings() map[string]any {
	policy := s.cfg.Server.Notifications.Policy
	settings := s.cfg.Server.Notifications.Email
	values := map[string]any{
		"notify.email.events_startup":            emailEventEnabled(settings, "startup", false),
		"notify.email.events_shutdown":           emailEventEnabled(settings, "shutdown", false),
		"notify.email.events_backup_complete":    bool(policy.BackupSuccess),
		"notify.email.events_backup_failed":      bool(policy.BackupFailure),
		"notify.email.events_ssl_expiring":       bool(policy.SSLExpiring),
		"notify.email.events_ssl_renewed":        emailEventEnabled(settings, "ssl_renewed", false),
		"notify.email.events_ssl_renewal_failed": bool(policy.SSLRenewalFailure),
		"notify.email.events_login_alert":        emailEventEnabled(settings, "login_alert", true),
		"notify.email.events_security_alert":     bool(policy.SecurityAlerts),
		"notify.email.events_scheduler_error":    emailEventEnabled(settings, "scheduler_error", true),
		"notify.email.events_password_changed":   emailEventEnabled(settings, "password_changed", true),
		"notify.email.events_token_regenerated":  emailEventEnabled(settings, "token_regenerated", true),
		"notify.email.events_update_available":   bool(policy.UpdateAvailable),
		"notify.email.events_update_installed":   emailEventEnabled(settings, "update_installed", true),
		"notify.email.events_update_failed":      emailEventEnabled(settings, "update_failed", true),
		"notify.email.events_update_staged":      emailEventEnabled(settings, "update_staged", true),
		"notify.email.events_welcome":            emailEventEnabled(settings, "welcome", true),
		"notify.email.ssl_expiring_days":         policy.SSLExpiringDays,
		"notify.retention_days":                  s.cfg.Server.Notify.RetentionDays,
		"notify.webui.position":                  s.cfg.Server.Notifications.WebUI.Position,
		"notify.webui.duration":                  s.cfg.Server.Notifications.WebUI.Duration,
		"notify.webui.warning_duration":          s.cfg.Server.Notifications.WebUI.WarningDuration,
		"notify.database_error.enabled":          notificationSettingEnabled(s.cfg.Server.Notify.DatabaseError.Enabled),
		"notify.database_error.failures":         s.cfg.Server.Notify.DatabaseError.Failures,
		"notify.database_error.repeat":           s.cfg.Server.Notify.DatabaseError.Repeat,
		"notify.disk_low.enabled":                notificationSettingEnabled(s.cfg.Server.Notify.DiskLow.Enabled),
		"notify.disk_low.threshold_percent":      s.cfg.Server.Notify.DiskLow.ThresholdPercent,
		"notify.disk_low.repeat":                 s.cfg.Server.Notify.DiskLow.Repeat,
	}
	return values
}

func notificationSettingEnabled(value *config.Boolean) bool {
	return value != nil && bool(*value)
}

func authenticatedAdmin(s *Server, r *http.Request) string {
	principal, _ := s.auth.Authenticate(r)
	if principal.Kind == "admin" {
		return principal.Username
	}
	return "admin"
}
