package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
	"github.com/webappsgo/postelyra/src/publicip"
)

type adminEmailPatch struct {
	SMTP struct {
		Host     *string `json:"host"`
		Port     *int    `json:"port"`
		Username *string `json:"username"`
		Password *string `json:"password"`
		TLS      *string `json:"tls"`
	} `json:"smtp"`
	From struct {
		Name  *string `json:"name"`
		Email *string `json:"email"`
	} `json:"from"`
	Events map[string]bool `json:"events"`
}

type adminEmailView struct {
	Enabled bool `json:"enabled"`
	SMTP    struct {
		Host               string `json:"host"`
		Port               int    `json:"port"`
		Username           string `json:"username"`
		PasswordConfigured bool   `json:"password_configured"`
		TLS                string `json:"tls"`
	} `json:"smtp"`
	From   config.NotificationFromConfig `json:"from"`
	Events map[string]bool               `json:"events"`
}

func (s *Server) adminEmailSettings() adminEmailView {
	settings := s.cfg.Server.Notifications.Email
	view := adminEmailView{Enabled: s.emailTransportAvailable(), From: settings.From, Events: make(map[string]bool)}
	for _, event := range emailPreferenceEvents() {
		view.Events[event] = emailEventEnabled(settings, event, defaultEmailEventEnabled(event))
	}
	view.SMTP.Host = settings.SMTP.Host
	view.SMTP.Port = settings.SMTP.Port
	view.SMTP.Username = settings.SMTP.Username
	view.SMTP.PasswordConfigured = settings.SMTP.Password != ""
	view.SMTP.TLS = settings.SMTP.TLS
	return view
}

func (s *Server) handleAdminEmailPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return
	}
	message := ""
	settings := s.cfg.Server.Notifications.Email
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		if r.URL.Path == "/server/"+s.cfg.Server.AdminPath+"/email/test" || r.FormValue("operation") == "test" {
			recipient := strings.TrimSpace(r.FormValue("to"))
			ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
			err := s.sendAdminTestEmail(ctx, settings, recipient, s.cfg.Server.FQDN)
			cancel()
			if err != nil {
				message = "The test email could not be sent. Check the SMTP settings and recipient."
				s.renderAdminEmailPage(w, r, settings, message, http.StatusBadGateway)
				return
			} else {
				message = "A test email was sent."
			}
			s.renderAdminEmailPage(w, r, settings, message)
			return
		}
		settings.SMTP.Host = r.FormValue("host")
		port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "SMTP port must be a number.")
			return
		}
		settings.SMTP.Port = port
		settings.SMTP.Username = r.FormValue("username")
		settings.SMTP.TLS = r.FormValue("tls")
		settings.From.Name = r.FormValue("from_name")
		settings.From.Email = r.FormValue("from_email")
		if settings.Events == nil {
			settings.Events = make(map[string]config.Boolean)
		}
		for _, event := range emailPreferenceEvents() {
			enabled, parseErr := config.ParseBool(r.FormValue("event_"+event), emailEventEnabled(settings, event, defaultEmailEventEnabled(event)))
			if parseErr != nil {
				s.writeFailure(w, r, http.StatusBadRequest, "The "+emailEventLabel(event)+" notification setting is invalid.")
				return
			}
			settings.Events[event] = config.Boolean(enabled)
		}
		var password *string
		clearPassword, clearErr := config.ParseBool(r.FormValue("clear_password"), false)
		if clearErr != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "The password removal setting is invalid.")
			return
		}
		if clearPassword {
			empty := ""
			password = &empty
		} else if candidate := r.FormValue("password"); candidate != "" {
			password = &candidate
		}
		if err := config.UpdateNotificationEmail(settings, password); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.cfg.Server.Notifications.Email = settings
		if password != nil {
			s.cfg.Server.Notifications.Email.SMTP.Password = *password
		}
		if strings.TrimSpace(settings.SMTP.Host) == "" {
			s.autodetectSMTP()
		} else if err := s.refreshSMTPStatus(settings); err != nil {
			logger.Warn("saved SMTP configuration is not ready; email notifications are disabled")
		}
		s.auditRequest(r, "config.smtp_updated", principal.Username, map[string]any{"host": settings.SMTP.Host, "port": settings.SMTP.Port, "tls": settings.SMTP.TLS})
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	if r.URL.Query().Get("saved") == "1" {
		message = "Email settings were saved."
	}
	s.renderAdminEmailPage(w, r, settings, message)
}

func (s *Server) renderAdminEmailPage(w http.ResponseWriter, r *http.Request, settings config.NotificationEmailConfig, message string, statusCodes ...int) {
	view := s.adminEmailSettings()
	fields := []adminFormField{
		{Name: "host", Label: "SMTP host (blank uses autodetection)", Value: settings.SMTP.Host},
		{Name: "port", Label: "SMTP port", Value: strconv.Itoa(settings.SMTP.Port), Type: "number", Required: true},
		{Name: "username", Label: "SMTP username", Value: settings.SMTP.Username},
		{Name: "password", Label: "SMTP password (blank preserves saved password)", Type: "password"},
		{Name: "clear_password", Label: "Clear saved SMTP password", Options: orderedBoolOptions(false)},
		{Name: "tls", Label: "TLS mode", Value: settings.SMTP.TLS, Options: orderedOptions(settings.SMTP.TLS, "auto", "starttls", "tls", "none")},
		{Name: "from_name", Label: "Sender name", Value: settings.From.Name},
		{Name: "from_email", Label: "Sender email", Value: settings.From.Email, Type: "email"},
	}
	for _, event := range emailPreferenceEvents() {
		enabled := emailEventEnabled(settings, event, defaultEmailEventEnabled(event))
		fields = append(fields, adminFormField{Name: "event_" + event, Label: "Email: " + emailEventLabel(event), Value: fmt.Sprint(enabled), Options: orderedBoolOptions(enabled)})
	}
	paragraphs := []string{"SMTP settings are stored in server.d/notifications.yml. The password is stored in secrets.yml and is never returned by the API."}
	if view.Enabled {
		paragraphs = append(paragraphs, "SMTP passed its readiness check. Outbound email notifications are enabled.")
	} else {
		paragraphs = append(paragraphs, "SMTP is unavailable or not configured. Outbound email notifications are disabled.")
	}
	if view.SMTP.PasswordConfigured {
		paragraphs = append(paragraphs, "An SMTP password is saved.")
	}
	statusCode := http.StatusOK
	if len(statusCodes) > 0 {
		statusCode = statusCodes[0]
	}
	pagePath := "/server/" + s.cfg.Server.AdminPath + "/email"
	pageRequest := r.Clone(r.Context())
	pageURL := *r.URL
	pageURL.Path = pagePath
	pageRequest.URL = &pageURL
	s.renderAdminPage(w, pageRequest, adminPageData{
		StatusCode: statusCode,
		Title:      "Email", Lead: "Configure outbound notification email.", SectionTitle: "SMTP settings", Paragraphs: paragraphs, Message: message,
		Form:          &adminForm{Action: pagePath, Submit: "Save email settings", Fields: fields},
		SecondaryForm: &adminForm{Action: pagePath + "/test", Submit: "Send test email", Fields: []adminFormField{{Name: "to", Label: "Test recipient", Type: "email", Required: true}}},
		Cards:         []pageCard{{Title: "Email templates", Body: []string{"Edit and preview the messages sent by the server."}, URL: "/server/" + s.cfg.Server.AdminPath + "/email/templates"}},
	})
}

func (s *Server) handleAdminEmailAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "A Server Admin token is required.")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"settings": s.adminEmailSettings()}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	var patch adminEmailPatch
	if !decodeProfileJSON(w, r, &patch) {
		return
	}
	if patch.SMTP.Host == nil && patch.SMTP.Port == nil && patch.SMTP.Username == nil && patch.SMTP.Password == nil && patch.SMTP.TLS == nil && patch.From.Name == nil && patch.From.Email == nil && len(patch.Events) == 0 {
		writeProfileAPIError(w, http.StatusBadRequest, "The email settings request is empty.")
		return
	}
	settings := s.cfg.Server.Notifications.Email
	if len(patch.Events) != 0 {
		if settings.Events == nil {
			settings.Events = make(map[string]config.Boolean)
		}
		for name, enabled := range patch.Events {
			if !isEmailPreferenceEvent(name) {
				writeProfileAPIError(w, http.StatusBadRequest, "The email event is not supported.")
				return
			}
			settings.Events[name] = config.Boolean(enabled)
		}
	}
	if patch.SMTP.Host != nil {
		settings.SMTP.Host = *patch.SMTP.Host
	}
	if patch.SMTP.Port != nil {
		settings.SMTP.Port = *patch.SMTP.Port
	}
	if patch.SMTP.Username != nil {
		settings.SMTP.Username = *patch.SMTP.Username
	}
	if patch.SMTP.TLS != nil {
		settings.SMTP.TLS = *patch.SMTP.TLS
	}
	if patch.From.Name != nil {
		settings.From.Name = *patch.From.Name
	}
	if patch.From.Email != nil {
		settings.From.Email = *patch.From.Email
	}
	if err := config.UpdateNotificationEmail(settings, patch.SMTP.Password); err != nil {
		writeProfileAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.cfg.Server.Notifications.Email = settings
	if strings.TrimSpace(settings.SMTP.Host) == "" {
		s.autodetectSMTP()
	} else if err := s.refreshSMTPStatus(settings); err != nil {
		logger.Warn("saved SMTP configuration is not ready; email notifications are disabled")
	}
	if patch.SMTP.Password != nil {
		s.cfg.Server.Notifications.Email.SMTP.Password = *patch.SMTP.Password
	}
	s.auditRequest(r, "config.smtp_updated", principal.Username, map[string]any{"host": settings.SMTP.Host, "port": settings.SMTP.Port, "tls": settings.SMTP.TLS})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"settings": s.adminEmailSettings()}})
}

func isEmailPreferenceEvent(name string) bool {
	for _, event := range emailPreferenceEvents() {
		if name == event {
			return true
		}
	}
	return false
}

func emailEventLabel(name string) string {
	return strings.NewReplacer("_", " ", "ssl", "SSL", "2fa", "two-factor").Replace(name)
}

func (s *Server) handleAdminEmailTestAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "A Server Admin token is required.")
		return
	}
	var request struct {
		To string `json:"to"`
	}
	if !decodeProfileJSON(w, r, &request) {
		writeProfileAPIError(w, http.StatusBadRequest, "The test email request is invalid.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	if err := s.sendAdminTestEmail(ctx, s.cfg.Server.Notifications.Email, request.To, s.cfg.Server.FQDN); err != nil {
		writeProfileAPIError(w, http.StatusBadGateway, "The test email could not be sent. Check the SMTP settings and recipient.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]string{"message": "A test email was sent."}})
}

func (s *Server) sendAdminTestEmail(ctx context.Context, settings config.NotificationEmailConfig, recipient, fqdn string) error {
	if !s.emailTransportAvailable() {
		return fmt.Errorf("SMTP transport is unavailable")
	}
	return s.sendTemplatedEmail(ctx, settings, "test", recipient, map[string]string{"recipient_email": recipient}, fqdn)
}

func (s *Server) notifyAdminEmail(ctx context.Context, event string, values map[string]string) error {
	if !s.notificationPolicyAllows(event) {
		return nil
	}
	if !s.emailTransportAvailable() {
		return nil
	}
	notifyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if s.db == nil || !s.db.HasUsersStore() {
		return fmt.Errorf("admin notification recipients are unavailable")
	}
	if values == nil {
		values = make(map[string]string)
	}
	if values["timestamp"] == "" {
		values["timestamp"] = time.Now().UTC().Format(time.RFC3339)
	}
	adminIDs := make([]int64, 0)
	err := usersRows(notifyCtx, s.db, s.profileQuery(`SELECT id FROM admins WHERE enabled=1 AND email IS NOT NULL AND email<>'' ORDER BY is_primary DESC,id`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var adminID int64
			if err := rows.Scan(&adminID); err != nil {
				return err
			}
			adminIDs = append(adminIDs, adminID)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	var failures []error
	for _, adminID := range adminIDs {
		if err := s.notifyAdminEmailToGeneral(notifyCtx, adminID, event, values); err != nil {
			failures = append(failures, fmt.Errorf("admin %d email: %w", adminID, err))
		}
	}
	return errors.Join(failures...)
}

func (s *Server) notifyAdminsWebUI(ctx context.Context, event, kind, title, message, link string) error {
	if !s.webUINotificationPolicyAllows(event) {
		return nil
	}
	if s.db == nil || !s.db.HasUsersStore() {
		return fmt.Errorf("admin notification recipients are unavailable")
	}
	notifyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var adminIDs []int64
	err := usersRows(notifyCtx, s.db, s.profileQuery(`SELECT id FROM admins WHERE enabled=1 ORDER BY is_primary DESC,id`), nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var adminID int64
			if err := rows.Scan(&adminID); err != nil {
				return err
			}
			adminIDs = append(adminIDs, adminID)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	var failures []error
	for _, adminID := range adminIDs {
		if err := s.createAdminNotification(notifyCtx, adminID, event, kind, title, message, link); err != nil {
			failures = append(failures, fmt.Errorf("admin %d WebUI notification: %w", adminID, err))
		}
	}
	return errors.Join(failures...)
}

func (s *Server) handleOperationalSchedulerNotification(ctx context.Context, event string, values map[string]string) error {
	title, message, kind := "", "", "warning"
	switch event {
	case "database_error":
		title, kind = "Database connection problem", "error"
		message = "The database connection is failing. Since " + values["since"] + ". Error: " + values["error"]
	case "database_recovered":
		title, kind = "Database connection recovered", "success"
		message = "The database connection recovered after " + values["duration"] + ". Replayed writes: " + values["replayed"] + "; conflicts: " + values["conflicts"] + "."
	case "disk_low":
		title = "Disk space low"
		message = values["path"] + " is " + values["used_percent"] + "% used; " + values["free"] + " free. Threshold: " + values["threshold_percent"] + "%."
	default:
		return fmt.Errorf("unknown operational notification event")
	}
	if len([]rune(message)) > 2000 {
		message = string([]rune(message)[:2000])
	}
	var failures []error
	link := "/server/" + s.cfg.Server.AdminPath + "/notifications"
	if err := s.notifyAdminsWebUI(ctx, event, kind, title, message, link); err != nil {
		failures = append(failures, fmt.Errorf("WebUI delivery: %w", err))
	}
	if err := s.notifyAdminEmail(ctx, event, values); err != nil {
		failures = append(failures, fmt.Errorf("email delivery: %w", err))
	}
	return errors.Join(failures...)
}

func (s *Server) notifyMaintenanceExhausted(ctx context.Context, attempts int) error {
	if s.cfg == nil || strings.TrimSpace(s.cfg.Server.Contact.Admin.Email) == "" {
		return fmt.Errorf("contact.admin.email is not configured for maintenance exhaustion notification")
	}
	settings := s.cfg.Server.Notifications.Email
	if !s.emailTransportAvailable() {
		return nil
	}
	recipient := strings.TrimSpace(s.cfg.Server.Contact.Admin.Email)
	values := map[string]string{
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"error":     fmt.Sprintf("Self-healing stopped after %d failed attempts; remove the cause and restart the service.", attempts),
	}
	return s.sendTemplatedEmail(ctx, settings, "database_error", recipient, values, s.cfg.Server.FQDN)
}

func (s *Server) notifyMaintenanceState(ctx context.Context, event, cause, duration string) error {
	if s.cfg == nil {
		return fmt.Errorf("maintenance notification configuration is unavailable")
	}
	settings := s.cfg.Server.Notifications.Email
	if !s.emailTransportAvailable() || !emailEventEnabled(settings, event, defaultEmailEventEnabled(event)) {
		return nil
	}
	if s.db == nil || !s.db.HasUsersStore() {
		return fmt.Errorf("maintenance notification recipient is unavailable")
	}
	var recipient string
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT email FROM admins WHERE enabled=1 AND email_verified=1 AND email IS NOT NULL AND email<>'' ORDER BY is_primary DESC,id LIMIT 1`)).Scan(&recipient); err != nil {
		return fmt.Errorf("maintenance notification recipient is unavailable: %w", err)
	}
	return s.sendTemplatedEmail(ctx, settings, event, recipient, map[string]string{
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"cause":     cause,
		"duration":  duration,
	}, s.cfg.Server.FQDN)
}

func (s *Server) notifyAdminEmailTo(ctx context.Context, adminID int64, event string, values map[string]string) error {
	return s.notifyAdminEmailToChannel(ctx, adminID, event, values, false)
}

func (s *Server) notifyAdminEmailToGeneral(ctx context.Context, adminID int64, event string, values map[string]string) error {
	return s.notifyAdminEmailToChannel(ctx, adminID, event, values, true)
}

func (s *Server) notifyAdminEmailToChannel(ctx context.Context, adminID int64, event string, values map[string]string, general bool) error {
	if !s.notificationPolicyAllows(event) {
		return nil
	}
	settings := s.cfg.Server.Notifications.Email
	if !s.emailTransportAvailable() {
		return nil
	}
	if s.db == nil || !s.db.HasUsersStore() {
		return fmt.Errorf("admin notification recipients are unavailable")
	}
	var recipient, encoded string
	var accountVerified int
	query := `SELECT a.email,a.email_verified,COALESCE(p.notifications,'{}') FROM admins a LEFT JOIN admin_preferences p ON p.admin_id=a.id WHERE a.id=? AND a.enabled=1 AND a.email IS NOT NULL AND a.email<>''`
	if general {
		query = `SELECT COALESCE(NULLIF(CASE WHEN a.notification_email_verified=1 THEN a.notification_email ELSE '' END,''),a.email),a.email_verified,COALESCE(p.notifications,'{}') FROM admins a LEFT JOIN admin_preferences p ON p.admin_id=a.id WHERE a.id=? AND a.enabled=1 AND a.email IS NOT NULL AND a.email<>''`
	}
	err := usersRow(ctx, s.db, s.profileQuery(query), adminID).Scan(&recipient, &accountVerified, &encoded)
	if err != nil {
		return err
	}
	if accountVerified == 0 {
		return nil
	}
	var preferences notificationPreferences
	if err := json.Unmarshal([]byte(encoded), &preferences); err != nil {
		return fmt.Errorf("admin notification preferences: %w", err)
	}
	if !preferences.withDefaults(s.defaultNotificationPreferences()).Email[event] {
		return nil
	}
	valuesCopy := make(map[string]string, len(values)+2)
	for key, value := range values {
		valuesCopy[key] = value
	}
	valuesCopy["admin_email"] = recipient
	if valuesCopy["timestamp"] == "" {
		valuesCopy["timestamp"] = time.Now().UTC().Format(time.RFC3339)
	}
	return s.sendTemplatedEmail(ctx, settings, event, recipient, valuesCopy, s.cfg.Server.FQDN)
}

func detectLocalSMTP(ctx context.Context, preferredPort int, hosts []string) (string, int, error) {
	ports := []int{25, 465, 587}
	if preferredPort == 25 || preferredPort == 465 || preferredPort == 587 {
		ports = []int{preferredPort, 25, 465, 587}
	}
	seenHosts := make(map[string]bool)
	seenPorts := make(map[int]bool)
	for _, host := range hosts {
		if host == "" || seenHosts[host] {
			continue
		}
		seenHosts[host] = true
		for _, port := range ports {
			if seenPorts[port] {
				continue
			}
			seenPorts[port] = true
			probeCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			err := probeSMTP(probeCtx, config.NotificationEmailConfig{SMTP: config.NotificationSMTPConfig{Host: host, Port: port, TLS: "auto"}})
			cancel()
			if err == nil {
				return host, port, nil
			}
		}
		seenPorts = make(map[int]bool)
	}
	return "", 0, fmt.Errorf("no local SMTP service was detected")
}

func detectDefaultGateway(ctx context.Context) string {
	commandName := "ip"
	args := []string{"route", "show", "default"}
	if runtime.GOOS == "freebsd" {
		commandName = "route"
		args = []string{"-n", "get", "default"}
	}
	probeCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	output, err := exec.CommandContext(probeCtx, commandName, args...).Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(output))
	for index, field := range fields {
		if (field == "via" || field == "gateway:") && index+1 < len(fields) {
			address := net.ParseIP(strings.Trim(fields[index+1], ","))
			if address != nil {
				return address.String()
			}
		}
	}
	return ""
}

func (s *Server) autodetectSMTP() {
	settings := s.cfg.Server.Notifications.Email
	if settings.SMTP.Host != "" {
		if err := s.refreshSMTPStatus(settings); err != nil {
			logger.Warn("configured SMTP server is unavailable; email notifications are disabled until the next startup")
		}
		return
	}
	s.clearDetectedSMTP()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	hosts := []string{"127.0.0.1", "172.17.0.1"}
	if gateway := detectDefaultGateway(ctx); gateway != "" {
		hosts = append(hosts, gateway)
	}
	hosts = append(hosts, configuredDomains()...)
	if manager, managerErr := publicip.NewManager(s.db); managerErr == nil {
		if snapshot, snapshotErr := manager.Snapshot(ctx); snapshotErr == nil && snapshot.IPv4 != "" {
			hosts = append(hosts, snapshot.IPv4)
		}
	}
	host, port, err := detectLocalSMTP(ctx, settings.SMTP.Port, hosts)
	cancel()
	if err != nil {
		s.setEmailTransportAvailable(false)
		return
	}
	settings.SMTP.Host = host
	settings.SMTP.Port = port
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	err = probeSMTP(probeCtx, settings)
	probeCancel()
	if err != nil {
		s.setEmailTransportAvailable(false)
		logger.Warn("detected SMTP server failed its readiness check; email notifications are disabled")
		return
	}
	s.setDetectedSMTP(host, port)
	s.setEmailTransportAvailable(true)
	logger.Info("detected SMTP server " + net.JoinHostPort(host, strconv.Itoa(port)))
}

func (s *Server) refreshSMTPStatus(settings config.NotificationEmailConfig) error {
	s.clearDetectedSMTP()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	err := probeSMTP(ctx, settings)
	cancel()
	s.setEmailTransportAvailable(err == nil)
	return err
}
