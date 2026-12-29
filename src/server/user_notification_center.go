package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

type userNotificationRecord struct {
	ID           string    `json:"id"`
	Type         string    `json:"type"`
	Title        string    `json:"title"`
	Message      string    `json:"message"`
	Link         string    `json:"link"`
	Read         bool      `json:"read"`
	CreatedAt    time.Time `json:"created_at"`
	CreatedAtISO string    `json:"created_at_iso"`
	RelativeTime string    `json:"relative_time"`
}

var userNotificationEvents = map[string]bool{
	"profile_updated": true, "password_changed": true,
	"2fa_enabled": true, "2fa_disabled": true, "login_alert": true,
	"session_expired": true, "account_suspended": true,
	"api_token_created": true, "api_token_revoked": true,
	"password_reset_required": true, "recovery_key_used": true, "recovery_keys_low": true,
}

type userNotificationPreferences struct {
	WebUI map[string]bool `json:"webui"`
	Email map[string]bool `json:"email"`
}

type userNotificationPreferenceDocument struct {
	Notifications userNotificationPreferences `json:"notifications"`
	Required      []string                    `json:"required"`
}

type userNotificationPreferenceAPIRequest struct {
	Notifications *userNotificationPreferences `json:"notifications"`
}

type userNotificationPreferenceRow struct {
	Event  string
	Label  string
	Email  bool
	Locked bool
}

var userNotificationPreferenceRows = []userNotificationPreferenceRow{
	{Event: "login_alert", Label: "Login from a new IP or device", Email: true, Locked: true},
	{Event: "password_changed", Label: "Password changed", Email: true, Locked: true},
	{Event: "two_factor_changed", Label: "Two-factor authentication enabled or disabled", Email: true, Locked: true},
	{Event: "api_token_created", Label: "API token created"},
	{Event: "api_token_revoked", Label: "API token revoked"},
	{Event: "recovery_key_used", Label: "Recovery key used", Email: true, Locked: true},
	{Event: "profile_updated", Label: "Profile updated"},
	{Event: "session_expired", Label: "Session expired"},
	{Event: "account_suspended", Label: "Account suspended"},
	{Event: "password_reset_required", Label: "Password reset required"},
	{Event: "recovery_keys_low", Label: "Recovery keys running low", Email: true, Locked: true},
}

func (s *Server) defaultUserNotificationPreferences() userNotificationPreferences {
	preferences := userNotificationPreferences{WebUI: make(map[string]bool), Email: make(map[string]bool)}
	for _, row := range userNotificationPreferenceRows {
		preferences.WebUI[row.Event] = true
		if row.Locked && row.Email {
			preferences.Email[row.Event] = true
			continue
		}
		if row.Email {
			if templateName, ok := userNotificationEmailTemplate(row.Event); ok {
				if row.Event == "api_token_created" || row.Event == "api_token_revoked" {
					preferences.Email[row.Event] = false
					continue
				}
				settings := config.NotificationEmailConfig{}
				if s.cfg != nil {
					settings = s.cfg.Server.Notifications.Email
				}
				preferences.Email[row.Event] = emailEventEnabled(settings, templateName, defaultEmailEventEnabled(templateName))
			}
		}
	}
	return preferences
}

func (s *Server) createUserNotification(ctx context.Context, userID int64, event, kind, title, message, link string, request ...*http.Request) error {
	if s.db == nil || !s.db.HasUsersStore() || userID < 1 {
		return errors.New("user notification storage is unavailable")
	}
	if !userNotificationEvents[event] || !validAdminNotificationType(kind) || strings.TrimSpace(title) == "" || len([]rune(title)) > 200 || strings.TrimSpace(message) == "" || len([]rune(message)) > 2000 || !validAdminNotificationLink(link) {
		return errors.New("user notification fields are invalid")
	}
	if err := s.ensureUserPreferences(ctx, userID); err != nil {
		return err
	}
	preferences, err := s.loadUserNotificationPreferences(ctx, userID)
	if err != nil {
		return err
	}
	var failures []error
	preferenceEvent := userNotificationPreferenceKey(event)
	if enabled, exists := preferences.WebUI[preferenceEvent]; !exists || enabled {
		var randomID [16]byte
		if _, err := rand.Read(randomID[:]); err != nil {
			return fmt.Errorf("generate notification ID: %w", err)
		}
		id := "notif_" + hex.EncodeToString(randomID[:])
		now := time.Now().UTC()
		if _, err := usersExec(ctx, s.db, s.profileQuery(`INSERT INTO user_notifications(id,user_id,type,title,message,link,is_read,created_at) VALUES(?,?,?,?,?,?,?,?)`), id, userID, kind, strings.TrimSpace(title), strings.TrimSpace(message), link, false, now.Unix()); err != nil {
			failures = append(failures, fmt.Errorf("save user notification: %w", err))
		} else {
			if s.notificationHub != nil {
				s.notificationHub.publish("user:" + strconv.FormatInt(userID, 10))
			}
			if err := s.pruneUserNotifications(ctx, userID, now); err != nil {
				failures = append(failures, err)
			}
		}
	}
	if enabled, exists := preferences.Email[preferenceEvent]; exists && enabled {
		if err := s.sendUserNotificationEmail(ctx, userID, event, title, message, request...); err != nil {
			failures = append(failures, fmt.Errorf("send user notification email: %w", err))
		}
	}
	return errors.Join(failures...)
}

func userNotificationEmailTemplate(event string) (string, bool) {
	switch event {
	case "login_alert", "password_changed", "2fa_enabled", "2fa_disabled", "token_regenerated":
		return event, true
	case "recovery_key_used", "recovery_keys_low":
		return event, true
	case "token_revoked":
		return "security_alert", true
	default:
		return "", false
	}
}

func userNotificationPreferenceKey(event string) string {
	switch event {
	case "2fa_enabled", "2fa_disabled":
		return "two_factor_changed"
	default:
		return event
	}
}

func (s *Server) sendUserNotificationEmail(ctx context.Context, userID int64, event, title, message string, request ...*http.Request) error {
	if s.cfg == nil || !s.emailTransportAvailable() {
		return nil
	}
	templateName, supported := userNotificationEmailTemplate(event)
	if !supported {
		return nil
	}
	if s.db == nil || !s.db.HasUsersStore() {
		return errors.New("user email recipient is unavailable")
	}
	var username, accountEmail, notificationEmail string
	var accountVerified, notificationVerified int
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT username,email,COALESCE(notification_email,''),verified,notification_email_verified FROM users WHERE id=? AND enabled=1 AND email IS NOT NULL AND email<>''`), userID).Scan(&username, &accountEmail, &notificationEmail, &accountVerified, &notificationVerified)
	if err != nil {
		return err
	}
	if accountVerified == 0 {
		return nil
	}
	recipient := accountEmail
	if !userNotificationEmailUsesAccount(event) && notificationVerified != 0 && notificationEmail != "" {
		recipient = notificationEmail
	}
	settings := s.cfg.Server.Notifications.Email
	values := map[string]string{
		"recipient_email":    recipient,
		"recipient_username": username,
		"timestamp":          time.Now().UTC().Format(time.RFC3339),
		"time":               time.Now().UTC().Format(time.RFC3339),
		"event":              strings.TrimSpace(title) + ": " + strings.TrimSpace(message),
		"profile_url":        "/users/settings",
		"ip":                 "Unknown",
		"location":           "Unknown",
		"device":             "Unknown",
		"method":             "account activity",
		"admin_email":        "your server administrator",
		"keys_remaining":     "0",
		"regeneration_link":  strings.TrimRight(s.generatedLinkBaseURL(), "/") + "/users/security/2fa",
	}
	if event == "recovery_key_used" || event == "recovery_keys_low" {
		for _, field := range strings.Fields(message) {
			count, err := strconv.Atoi(strings.Trim(field, ".,:;"))
			if err == nil && count >= 0 {
				values["keys_remaining"] = strconv.Itoa(count)
				break
			}
		}
		path := "/users/security/2fa"
		if len(request) > 0 && request[0] != nil {
			values["regeneration_link"] = s.BuildURL(request[0], path)
		} else {
			values["regeneration_link"] = strings.TrimRight(s.generatedLinkBaseURL(), "/") + path
		}
	}
	return s.sendTemplatedEmail(ctx, settings, templateName, recipient, values, s.cfg.Server.FQDN)
}

func userNotificationEmailUsesAccount(event string) bool {
	switch event {
	case "login_alert", "password_changed", "2fa_enabled", "2fa_disabled", "token_regenerated", "token_revoked", "recovery_key_used", "recovery_keys_low":
		return true
	default:
		return false
	}
}

func (s *Server) pruneUserNotifications(ctx context.Context, userID int64, now time.Time) error {
	if _, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM user_notifications WHERE user_id=? AND created_at<?`), userID, now.Add(-s.notificationRetention()).Unix()); err != nil {
		return fmt.Errorf("remove expired user notifications: %w", err)
	}
	query := `SELECT id FROM user_notifications WHERE user_id=? ORDER BY created_at DESC,id DESC LIMIT 100 OFFSET 100`
	if s.db.Driver() == "mysql" {
		query = `SELECT id FROM user_notifications WHERE user_id=? ORDER BY created_at DESC,id DESC LIMIT 18446744073709551615 OFFSET 100`
	}
	var expired []string
	err := usersRows(ctx, s.db, s.profileQuery(query), []any{userID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			expired = append(expired, id)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, id := range expired {
		if _, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM user_notifications WHERE user_id=? AND id=?`), userID, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) listUserNotifications(ctx context.Context, userID int64) ([]userNotificationRecord, error) {
	if s.db == nil || !s.db.HasUsersStore() || userID < 1 {
		return nil, errors.New("user notification storage is unavailable")
	}
	if err := s.pruneUserNotifications(ctx, userID, time.Now().UTC()); err != nil {
		return nil, err
	}
	items := make([]userNotificationRecord, 0)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,type,title,message,link,is_read,created_at FROM user_notifications WHERE user_id=? ORDER BY created_at DESC,id DESC LIMIT 100`), []any{userID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item userNotificationRecord
			var read bool
			var created int64
			if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Message, &item.Link, &read, &created); err != nil {
				return err
			}
			item.Read = read
			item.CreatedAt = time.Unix(created, 0).UTC()
			item.CreatedAtISO = item.CreatedAt.Format(time.RFC3339)
			item.RelativeTime = relativeNotificationTime(time.Now().UTC(), item.CreatedAt)
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (s *Server) listUserNotificationAPIPage(ctx context.Context, userID int64, page, limit int, unread bool) ([]userNotificationRecord, int, error) {
	if s.db == nil || !s.db.HasUsersStore() || userID < 1 || page < 1 || page > 1_000_000 || limit < 1 || limit > 250 {
		return nil, 0, errors.New("user notification storage is unavailable")
	}
	if err := s.pruneUserNotifications(ctx, userID, time.Now().UTC()); err != nil {
		return nil, 0, err
	}
	where := `user_id=?`
	args := []any{userID}
	if unread {
		where += ` AND is_read=FALSE`
	}
	var total int
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM user_notifications WHERE `+where), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	items := make([]userNotificationRecord, 0, min(limit, total))
	args = append(args, limit, (page-1)*limit)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,type,title,message,link,is_read,created_at FROM user_notifications WHERE `+where+` ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?`), args, func(rows *sql.Rows) error {
		for rows.Next() {
			var item userNotificationRecord
			var read bool
			var created int64
			if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Message, &item.Link, &read, &created); err != nil {
				return err
			}
			item.Read = read
			item.CreatedAt = time.Unix(created, 0).UTC()
			item.CreatedAtISO = item.CreatedAt.Format(time.RFC3339)
			item.RelativeTime = relativeNotificationTime(time.Now().UTC(), item.CreatedAt)
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, total, err
}

func (s *Server) handleUserNotifications(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusForbidden, userNotificationText(lang, "errors.unavailable"))
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "user" || principal.ID < 1 {
		s.writeFailure(w, r, http.StatusForbidden, userNotificationText(lang, "errors.unavailable"))
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, userNotificationText(lang, "errors.storage"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, userNotificationText(lang, "errors.csrf"))
			return
		}
		switch r.FormValue("operation") {
		case "mark-all-read":
			if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE user_notifications SET is_read=TRUE WHERE user_id=?`), principal.ID); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, userNotificationText(lang, "errors.update"))
				return
			}
			if s.notificationHub != nil {
				s.notificationHub.publish("user:" + strconv.FormatInt(principal.ID, 10))
			}
			s.auditRequest(r, "user.notifications_marked_read", principal.Username, map[string]interface{}{"user_id": principal.ID})
			http.Redirect(w, r, r.URL.Path+"?center=read", http.StatusSeeOther)
			return
		case "clear-all":
			if _, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM user_notifications WHERE user_id=?`), principal.ID); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, userNotificationText(lang, "errors.clear"))
				return
			}
			if s.notificationHub != nil {
				s.notificationHub.publish("user:" + strconv.FormatInt(principal.ID, 10))
			}
			s.auditRequest(r, "user.notifications_cleared", principal.Username, map[string]interface{}{"user_id": principal.ID})
			http.Redirect(w, r, r.URL.Path+"?center=cleared", http.StatusSeeOther)
			return
		default:
			s.writeFailure(w, r, http.StatusBadRequest, userNotificationText(lang, "errors.action"))
			return
		}
	}
	items, err := s.listUserNotifications(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, userNotificationText(lang, "errors.unavailable"))
		return
	}
	message := ""
	if r.URL.Query().Get("center") == "read" {
		message = userNotificationText(lang, "center.all_read")
	} else if r.URL.Query().Get("center") == "cleared" {
		message = userNotificationText(lang, "center.cleared")
	}
	items = localizeUserNotifications(items, lang, time.Now().UTC())
	s.renderPage(w, r, "about", pageData{Title: userNotificationText(lang, "center.title"), Lead: userNotificationText(lang, "center.lead"), SectionTitle: userNotificationText(lang, "center.section"), Message: message, UserNotifications: items, ShowUserNotificationCenter: true})
}

func (s *Server) handleUserNotificationRead(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusForbidden, userNotificationText(lang, "errors.unavailable"))
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "user" || principal.ID < 1 {
		s.writeFailure(w, r, http.StatusForbidden, userNotificationText(lang, "errors.unavailable"))
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, userNotificationText(lang, "errors.storage"))
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, userNotificationText(lang, "errors.csrf"))
		return
	}
	id := chi.URLParam(r, "notification_id")
	if !strings.HasPrefix(id, "notif_") || len(id) != len("notif_")+32 {
		s.writeFailure(w, r, http.StatusNotFound, userNotificationText(lang, "errors.not_found"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE user_notifications SET is_read=TRUE WHERE id=? AND user_id=?`), id, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, userNotificationText(lang, "errors.update_one"))
		return
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		s.writeFailure(w, r, http.StatusNotFound, userNotificationText(lang, "errors.not_found"))
		return
	}
	if s.notificationHub != nil {
		s.notificationHub.publish("user:" + strconv.FormatInt(principal.ID, 10))
	}
	s.auditRequest(r, "user.notification_read", principal.Username, map[string]interface{}{"notification_id": id})
	http.Redirect(w, r, "/users/notifications?center=read", http.StatusSeeOther)
}

func (s *Server) ensureUserPreferences(ctx context.Context, userID int64) error {
	query := `INSERT INTO user_preferences(user_id) VALUES(?) ON CONFLICT(user_id) DO NOTHING`
	if s.db.Driver() == "mysql" {
		query = `INSERT INTO user_preferences(user_id) VALUES(?) ON DUPLICATE KEY UPDATE user_id=VALUES(user_id)`
	}
	_, err := usersExec(ctx, s.db, s.profileQuery(query), userID)
	return err
}

func (s *Server) loadUserNotificationPreferences(ctx context.Context, userID int64) (userNotificationPreferences, error) {
	var encoded string
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT notifications FROM user_preferences WHERE user_id=?`), userID).Scan(&encoded); err != nil {
		return userNotificationPreferences{}, err
	}
	preferences := userNotificationPreferences{}
	if encoded != "" {
		if err := json.Unmarshal([]byte(encoded), &preferences); err != nil {
			return userNotificationPreferences{}, fmt.Errorf("decode user notification preferences: %w", err)
		}
	}
	defaults := s.defaultUserNotificationPreferences()
	for event, enabled := range preferences.WebUI {
		if _, ok := defaults.WebUI[event]; ok {
			defaults.WebUI[event] = enabled
		}
	}
	for event, enabled := range preferences.Email {
		if _, ok := defaults.Email[event]; ok {
			defaults.Email[event] = enabled
		}
	}
	for _, row := range userNotificationPreferenceRows {
		if row.Locked {
			defaults.WebUI[row.Event] = true
			if row.Email {
				defaults.Email[row.Event] = true
			}
		}
	}
	return defaults, nil
}

func (s *Server) saveUserNotificationPreferences(ctx context.Context, userID int64, preferences userNotificationPreferences) error {
	defaults := s.defaultUserNotificationPreferences()
	for _, row := range userNotificationPreferenceRows {
		if row.Locked {
			preferences.WebUI[row.Event] = true
			if row.Email {
				preferences.Email[row.Event] = true
			}
		}
	}
	for event, enabled := range preferences.WebUI {
		if _, ok := defaults.WebUI[event]; !ok {
			delete(preferences.WebUI, event)
			continue
		}
		defaults.WebUI[event] = enabled
	}
	for event, enabled := range preferences.Email {
		if _, ok := defaults.Email[event]; !ok {
			delete(preferences.Email, event)
			continue
		}
		defaults.Email[event] = enabled
	}
	encoded, err := json.Marshal(userNotificationPreferences{WebUI: defaults.WebUI, Email: defaults.Email})
	if err != nil {
		return err
	}
	_, err = usersExec(ctx, s.db, s.profileQuery(`UPDATE user_preferences SET notifications=?,updated_at=? WHERE user_id=?`), string(encoded), time.Now().UTC().Unix(), userID)
	return err
}

func (s *Server) handleUserNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, userNotificationText(lang, "errors.preferences_unavailable"))
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, userNotificationText(lang, "errors.storage"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.ensureUserPreferences(ctx, principal.ID); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, userNotificationText(lang, "errors.preferences_unavailable"))
		return
	}
	preferences, err := s.loadUserNotificationPreferences(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, userNotificationText(lang, "errors.preferences_unavailable"))
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, userNotificationText(lang, "errors.csrf"))
			return
		}
		for _, row := range userNotificationPreferenceRows {
			if row.Locked {
				continue
			}
			webui, parseErr := config.ParseBool(r.FormValue("webui_"+row.Event), preferences.WebUI[row.Event])
			if parseErr != nil {
				s.writeFailure(w, r, http.StatusBadRequest, userNotificationText(lang, "errors.invalid_preferences"))
				return
			}
			preferences.WebUI[row.Event] = webui
			if row.Email {
				email, parseErr := config.ParseBool(r.FormValue("email_"+row.Event), preferences.Email[row.Event])
				if parseErr != nil {
					s.writeFailure(w, r, http.StatusBadRequest, userNotificationText(lang, "errors.invalid_preferences"))
					return
				}
				preferences.Email[row.Event] = email
			}
		}
		if err := s.saveUserNotificationPreferences(ctx, principal.ID, preferences); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, userNotificationText(lang, "errors.preferences_update"))
			return
		}
		s.auditRequest(r, "user.notification_preferences_updated", principal.Username, map[string]interface{}{"user_id": principal.ID})
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	fields := make([]adminFormField, 0, len(userNotificationPreferenceRows)*2)
	for _, row := range userNotificationPreferenceRows {
		label := userNotificationText(lang, "preferences.events."+row.Event)
		if label == "user_notifications.preferences.events."+row.Event {
			label = row.Label
		}
		if row.Locked {
			required := " (" + userNotificationText(lang, "preferences.required") + ")"
			fields = append(fields, adminFormField{Name: "webui_" + row.Event, Label: label + " — " + userNotificationText(lang, "preferences.webui") + required, Options: localizedPreferenceOptions(lang, true)})
			if row.Email {
				fields = append(fields, adminFormField{Name: "email_" + row.Event, Label: label + " — " + userNotificationText(lang, "preferences.email") + required, Options: localizedPreferenceOptions(lang, true)})
			}
			continue
		}
		fields = append(fields, adminFormField{Name: "webui_" + row.Event, Label: label + " — " + userNotificationText(lang, "preferences.webui"), Options: localizedPreferenceOptions(lang, preferences.WebUI[row.Event])})
		if row.Email {
			fields = append(fields, adminFormField{Name: "email_" + row.Event, Label: label + " — " + userNotificationText(lang, "preferences.email"), Options: localizedPreferenceOptions(lang, preferences.Email[row.Event])})
		}
	}
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = userNotificationText(lang, "preferences.saved")
	}
	s.renderPage(w, r, "preferences", pageData{Title: userNotificationText(lang, "preferences.title"), Lead: userNotificationText(lang, "preferences.lead"), Parent: "/users", ParentLabel: userNotificationText(lang, "preferences.parent"), SectionTitle: userNotificationText(lang, "preferences.title"), Message: message, Form: &adminForm{Action: r.URL.Path, Submit: userNotificationText(lang, "preferences.save"), Fields: fields}})
}

func userNotificationText(lang, key string) string {
	return i18n.Translate(lang, "user_notifications."+key)
}

func localizedPreferenceOptions(lang string, selected bool) []formOption {
	return []formOption{
		{Value: "true", Label: i18n.Translate(lang, "common.enabled"), Selected: selected},
		{Value: "false", Label: i18n.Translate(lang, "common.disabled"), Selected: !selected},
	}
}

func localizeUserNotifications(items []userNotificationRecord, lang string, now time.Time) []userNotificationRecord {
	for index := range items {
		item := &items[index]
		key := userNotificationEventKey(item.Title)
		if key != "" {
			item.Title = userNotificationText(lang, "events."+key+".title")
			if key != "recovery_key_used" && key != "recovery_keys_low" {
				messageKey := "events." + key + ".message"
				if key == "email_verified" && strings.Contains(strings.ToLower(item.Message), "notification") {
					messageKey = "events.email_notification_verified.message"
				}
				item.Message = userNotificationText(lang, messageKey)
			}
		}
		if item.Type != "" {
			item.Type = userNotificationText(lang, "types."+item.Type)
		}
		item.RelativeTime = localizedNotificationTime(lang, now, item.CreatedAt)
	}
	return items
}

func userNotificationEventKey(title string) string {
	switch strings.ToLower(strings.TrimSpace(title)) {
	case "profile updated":
		return "profile_updated"
	case "password changed":
		return "password_changed"
	case "email verified":
		return "email_verified"
	case "two-factor authentication enabled":
		return "2fa_enabled"
	case "two-factor authentication disabled":
		return "2fa_disabled"
	case "new sign-in detected", "new login":
		return "login_alert"
	case "session expired":
		return "session_expired"
	case "api token created":
		return "api_token_created"
	case "api token regenerated":
		return "token_regenerated"
	case "api token revoked":
		return "api_token_revoked"
	case "account suspended":
		return "account_suspended"
	case "password reset required":
		return "password_reset_required"
	case "recovery key used":
		return "recovery_key_used"
	case "recovery keys running low":
		return "recovery_keys_low"
	default:
		return ""
	}
}

func localizedNotificationTime(lang string, now, created time.Time) string {
	elapsed := now.Sub(created)
	if elapsed < time.Minute {
		return userNotificationText(lang, "relative.now")
	}
	if elapsed < time.Hour {
		return i18n.TranslateFormat(lang, "user_notifications.relative.minutes", map[string]string{"count": fmt.Sprint(int(elapsed / time.Minute))})
	}
	if elapsed < 24*time.Hour {
		return i18n.TranslateFormat(lang, "user_notifications.relative.hours", map[string]string{"count": fmt.Sprint(int(elapsed / time.Hour))})
	}
	days := int(elapsed / (24 * time.Hour))
	if days == 1 {
		return userNotificationText(lang, "relative.yesterday")
	}
	return i18n.TranslateFormat(lang, "user_notifications.relative.days", map[string]string{"count": fmt.Sprint(days)})
}

func (s *Server) currentUserPrincipal(r *http.Request) (Principal, bool) {
	if s.auth == nil {
		return Principal{}, false
	}
	principal, ok := s.auth.Authenticate(r)
	return principal, ok && principal.Kind == "user" && principal.ID > 0
}
