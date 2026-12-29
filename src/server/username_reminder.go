package server

import (
	"context"
	"database/sql"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/logger"
)

const usernameReminderMessage = "If an account matches that email address, a username reminder will be sent."

func (s *Server) handleUsernameForgot(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padAuthResponse(started)
	message := ""
	status := http.StatusOK
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			message, status = "The form expired. Reload the page and try again.", http.StatusForbidden
		} else if !s.emailTransportAvailable() {
			message, status = "Username reminders require SMTP configuration.", http.StatusServiceUnavailable
		} else if !s.allowAccountRecovery(w, r, "username reminder") {
			return
		} else if err := s.sendUsernameReminder(r.Context(), r, r.FormValue("email")); err != nil {
			logger.Warn("username reminder request could not be completed")
			message, status = "The request could not be completed. Try again later.", http.StatusServiceUnavailable
		} else {
			message = usernameReminderMessage
		}
	}
	s.renderPasswordRecovery(w, r, "username", message, "", status)
}

func (s *Server) handleUsernameForgotAPI(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	defer padAuthResponse(started)
	if !s.allowAccountRecovery(w, r, "username reminder") {
		return
	}
	var input struct {
		Email string `json:"email"`
	}
	if !decodeProfileJSON(w, r, &input) || len(input.Email) > 254 {
		writeProfileAPIError(w, http.StatusBadRequest, "Enter a valid email address.")
		return
	}
	if s.emailTransportAvailable() {
		if err := s.sendUsernameReminder(r.Context(), r, input.Email); err != nil {
			logger.Warn("username reminder API request could not be completed")
		}
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"success": true, "message": usernameReminderMessage})
}

func (s *Server) sendUsernameReminder(ctx context.Context, r *http.Request, email string) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return sql.ErrConnDone
	}
	address, err := mail.ParseAddress(strings.TrimSpace(email))
	if err != nil || address.Address != strings.TrimSpace(email) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var usernames []string
	err = usersRows(ctx, s.db, s.profileQuery(`SELECT username FROM admins WHERE enabled=1 AND lower(email)=lower(?) UNION ALL SELECT username FROM users WHERE enabled=1 AND verified=1 AND lower(email)=lower(?) ORDER BY username LIMIT 50`), []any{address.Address, address.Address}, func(rows *sql.Rows) error {
		for rows.Next() {
			var username string
			if err := rows.Scan(&username); err != nil {
				return err
			}
			usernames = append(usernames, username)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	if len(usernames) == 0 {
		return nil
	}
	values := map[string]string{
		"recipient_username": strings.Join(usernames, ", "),
		"login_url":          s.buildURL(r, "/server/auth/login"),
	}
	if err := s.sendTemplatedEmail(ctx, s.cfg.Server.Notifications.Email, "username_reminder", address.Address, values, s.cfg.Server.FQDN); err != nil {
		logger.Warn("username reminder email delivery failed")
	}
	return nil
}
