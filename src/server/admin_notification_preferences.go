package server

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

type notificationPreferences struct {
	WebUI map[string]bool `json:"webui"`
	Email map[string]bool `json:"email"`
}

type adminNotificationPreferenceDocument struct {
	Notifications notificationPreferences `json:"notifications"`
	Required      []string               `json:"required"`
}

type adminNotificationPreferenceAPIRequest struct {
	Notifications *notificationPreferences `json:"notifications"`
}

type adminNotificationPreferenceAPIResponse struct {
	OK   bool                               `json:"ok"`
	Data adminNotificationPreferenceDocument `json:"data"`
}

type adminNotificationRow struct {
	Event string
	Title string
	Email bool
	Locked bool
}

var adminNotificationRows = []adminNotificationRow{
	{Event: "backup_complete", Title: "Backup completed", Email: true},
	{Event: "backup_failed", Title: "Backup failed", Email: true},
	{Event: "login_alert", Title: "Administrator login", Email: true, Locked: true},
	{Event: "admin_logout", Title: "Administrator logout", Email: false},
	{Event: "password_changed", Title: "Password changed", Email: true, Locked: true},
	{Event: "token_regenerated", Title: "API token regenerated", Email: true},
	{Event: "2fa_enabled", Title: "Two-factor authentication enabled", Email: true, Locked: true},
	{Event: "2fa_disabled", Title: "Two-factor authentication disabled", Email: true, Locked: true},
	{Event: "recovery_key_used", Title: "Recovery key used", Email: true, Locked: true},
	{Event: "recovery_keys_low", Title: "Recovery keys running low", Email: true, Locked: true},
	{Event: "security_alert", Title: "Security alert", Email: true},
	{Event: "update_available", Title: "Update available", Email: true},
	{Event: "update_failed", Title: "Update failed", Email: true},
	{Event: "update_staged", Title: "Update staged", Email: true},
	{Event: "update_installed", Title: "Update installed", Email: true},
	{Event: "maintenance_entered", Title: "Maintenance started", Email: true},
	{Event: "maintenance_recovered", Title: "Maintenance recovered", Email: true},
	{Event: "database_error", Title: "Database connection problem", Email: true},
	{Event: "database_recovered", Title: "Database connection recovered", Email: true},
	{Event: "disk_low", Title: "Disk space low", Email: true},
	{Event: "tor_vanity_ready", Title: "Tor vanity address ready", Email: false},
}

func notificationPreferenceEvents() []string {
	events := make([]string, 0, len(adminNotificationRows))
	for _, row := range adminNotificationRows {
		events = append(events, row.Event)
	}
	return events
}

func (p notificationPreferences) withDefaults(defaults notificationPreferences) notificationPreferences {
	if p.WebUI == nil {
		p.WebUI = make(map[string]bool)
	}
	if p.Email == nil {
		p.Email = make(map[string]bool)
	}
	for event, enabled := range defaults.WebUI {
		if _, ok := p.WebUI[event]; !ok {
			p.WebUI[event] = enabled
		}
	}
	for event, enabled := range defaults.Email {
		if enabled {
			p.Email[event] = true
		} else if _, ok := p.Email[event]; !ok {
			p.Email[event] = enabled
		}
	}
	for _, row := range adminNotificationRows {
		if row.Locked {
			p.WebUI[row.Event] = true
			if row.Email {
				p.Email[row.Event] = true
			}
		}
	}
	return p
}

func (s *Server) defaultNotificationPreferences() notificationPreferences {
	preferences := notificationPreferences{WebUI: make(map[string]bool), Email: make(map[string]bool)}
	for _, row := range adminNotificationRows {
		preferences.WebUI[row.Event] = row.Locked || row.Event != "backup_complete" && row.Event != "tor_vanity_ready" && row.Event != "admin_logout"
		preferences.Email[row.Event] = row.Locked || row.Email && defaultEmailEventEnabled(row.Event)
	}
	return preferences
}

func (s *Server) loadNotificationPreferences(ctx context.Context, adminID int64) (notificationPreferences, error) {
	var encoded string
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COALESCE(notifications,'{}') FROM admin_preferences WHERE admin_id=?`), adminID).Scan(&encoded); err != nil {
		return notificationPreferences{}, err
	}
	var preferences notificationPreferences
	if err := json.Unmarshal([]byte(encoded), &preferences); err != nil {
		return notificationPreferences{}, err
	}
	return preferences.withDefaults(s.defaultNotificationPreferences()), nil
}

func (s *Server) saveNotificationPreferences(ctx context.Context, adminID int64, preferences notificationPreferences) error {
	stored := notificationPreferences{WebUI: make(map[string]bool), Email: make(map[string]bool)}
	for event, enabled := range preferences.WebUI {
		if !adminNotificationEventLocked(event) {
			stored.WebUI[event] = enabled
		}
	}
	for event, enabled := range preferences.Email {
		if !adminNotificationEventLocked(event) {
			stored.Email[event] = enabled
		}
	}
	encoded, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	_, err = usersExec(ctx, s.db, s.profileQuery(`UPDATE admin_preferences SET notifications=?,updated_at=? WHERE admin_id=?`), string(encoded), time.Now().UTC().Unix(), adminID)
	return err
}

func adminNotificationEventLocked(event string) bool {
	for _, row := range adminNotificationRows {
		if row.Event == event {
			return row.Locked
		}
	}
	return false
}

func adminNotificationRequiredEvents() []string {
	events := make([]string, 0)
	for _, row := range adminNotificationRows {
		if row.Locked {
			events = append(events, row.Event)
		}
	}
	return events
}

func (s *Server) notificationPreferencePage(w http.ResponseWriter, r *http.Request, adminID int64) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	preferences, err := s.loadNotificationPreferences(ctx, adminID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Notification preferences are unavailable.")
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
			return
		}
		operation := r.FormValue("operation")
		switch operation {
		case "mark-all-read":
			_, err = usersExec(ctx, s.db, s.profileQuery(`UPDATE admin_notifications SET is_read=TRUE WHERE admin_id=?`), adminID)
		case "clear-all":
			_, err = usersExec(ctx, s.db, s.profileQuery(`DELETE FROM admin_notifications WHERE admin_id=?`), adminID)
		default:
			err = nil
		}
		if operation != "" && operation != "mark-all-read" && operation != "clear-all" {
			s.writeFailure(w, r, http.StatusBadRequest, "Unknown notification action.")
			return
		}
		if operation == "mark-all-read" || operation == "clear-all" {
			if err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "Notifications could not be updated.")
				return
			}
			http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
			return
		}
		for _, row := range adminNotificationRows {
			preferences.WebUI[row.Event] = row.Locked || formBool(r, "webui_"+row.Event) || formBool(r, "webui."+row.Event)
			preferences.Email[row.Event] = row.Locked || formBool(r, "email_"+row.Event) || formBool(r, "email."+row.Event)
		}
		if err := s.saveNotificationPreferences(ctx, adminID, preferences); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Notification preferences could not be saved.")
			return
		}
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	fields := make([]adminFormField, 0, len(adminNotificationRows)*2)
	for _, row := range adminNotificationRows {
		fields = append(fields,
			adminFormField{Name: "webui_" + row.Event, Label: row.Title + " in the WebUI", Type: "checkbox", Checked: preferences.WebUI[row.Event], Disabled: row.Locked},
			adminFormField{Name: "email_" + row.Event, Label: row.Title + " by email", Type: "checkbox", Checked: preferences.Email[row.Event], Disabled: row.Locked},
		)
	}
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = "Notification preferences saved."
	}
	items, err := s.listAdminNotifications(ctx, adminID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Notifications are unavailable.")
		return
	}
	var unread int
	for _, item := range items {
		if !item.Read {
			unread++
		}
	}
	data := adminPageData{Title: "Notification preferences", Lead: "Choose which administrative events appear in the WebUI or arrive by email.", SectionTitle: "Event delivery", Message: message, Path: r.URL.Path, ShowNotificationCenter: true, AdminNotifications: items, UnreadNotificationCount: unread, UnreadNotificationLabel: unreadNotificationLabel(i18n.LangFromRequest(r), unread), Form: &adminForm{Action: r.URL.Path, Submit: "Save notification preferences", Fields: fields}}
	s.renderAdminPage(w, r, data)
}
