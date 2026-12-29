package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

func (s *Server) handleUserPasswordPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "user_password."+key) }
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, "A regular-user account is required.")
		return
	}
	message := ""
	if r.URL.Query().Get("updated") == "1" {
		message = translate("updated")
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		newPassword := r.FormValue("new_password")
		if newPassword != r.FormValue("confirm_password") {
			s.writeFailure(w, r, http.StatusBadRequest, "The new passwords do not match.")
			return
		}
		if err := s.changeUserAccountPassword(r.Context(), r, principal, r.FormValue("current_password"), newPassword); err != nil {
			status := http.StatusBadRequest
			switch err {
			case errPasswordStorageUnavailable, errSessionRevocationUnavailable:
				status = http.StatusServiceUnavailable
			case errCurrentPasswordInvalid:
				status = http.StatusUnauthorized
			}
			s.writeFailure(w, r, status, err.Error())
			return
		}
		s.afterUserPasswordChange(r.Context(), r, principal.ID, principal.Username)
		setClearSiteDataHeader(w)
		http.Redirect(w, r, r.URL.Path+"?updated=1", http.StatusSeeOther)
		return
	}
	s.renderPage(w, r, "preferences", pageData{Lang: lang, Title: translate("title"), Description: translate("description"), Lead: translate("lead"), Parent: "/users/security", ParentLabel: i18n.Translate(lang, "user_security.title"), SectionTitle: translate("section"), Message: message, Form: &adminForm{Action: r.URL.Path, Submit: translate("submit"), Fields: []adminFormField{{Name: "current_password", Label: translate("current"), Type: "password", Required: true}, {Name: "new_password", Label: translate("new"), Type: "password", Required: true}, {Name: "confirm_password", Label: translate("confirm"), Type: "password", Required: true}}}})
}

func (s *Server) handleUserPasswordAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "user" {
		writeProfileAPIError(w, http.StatusForbidden, "A regular-user account is required.")
		return
	}
	var input struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decodeProfileJSON(w, r, &input) {
		writeProfileAPIError(w, http.StatusBadRequest, "The password request is invalid.")
		return
	}
	if err := s.changeUserAccountPassword(r.Context(), r, principal, input.CurrentPassword, input.NewPassword); err != nil {
		status := http.StatusBadRequest
		switch err {
		case errPasswordStorageUnavailable, errSessionRevocationUnavailable:
			status = http.StatusServiceUnavailable
		case errCurrentPasswordInvalid:
			status = http.StatusUnauthorized
		}
		writeProfileAPIError(w, status, err.Error())
		return
	}
	s.afterUserPasswordChange(r.Context(), r, principal.ID, principal.Username)
	setClearSiteDataHeader(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"changed": true}})
}

func (s *Server) changeUserAccountPassword(ctx context.Context, r *http.Request, principal Principal, currentPassword, newPassword string) error {
	userID := principal.ID
	if userID <= 0 || currentPassword == "" {
		return errors.New("enter your current password")
	}
	if err := config.ValidatePassword(newPassword, s.cfg.Server.Security.Password); err != nil {
		return err
	}
	if s.db == nil || !s.db.HasUsersStore() {
		return errPasswordStorageUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		query := s.profileQuery(`SELECT password FROM users WHERE id=?`)
		if s.db.Driver() == "mysql" || s.db.Driver() == "pgx" {
			query += " FOR UPDATE"
		}
		var oldHash string
		if err := tx.QueryRowContext(ctx, query, userID).Scan(&oldHash); err != nil {
			return errPasswordStorageUnavailable
		}
		valid, err := auth.VerifyPassword(oldHash, currentPassword)
		if err != nil || !valid {
			return errCurrentPasswordInvalid
		}
		if same, err := auth.VerifyPassword(oldHash, newPassword); err == nil && same {
			return errPasswordRecentlyUsed
		}
		used, err := auth.PasswordWasUsedTx(ctx, tx, s.db, "user", userID, newPassword, s.cfg.Server.Security.Password.HistoryCount)
		if err != nil {
			return errPasswordStorageUnavailable
		}
		if used {
			return errPasswordRecentlyUsed
		}
		newHash, err := auth.HashPassword(newPassword)
		if err != nil {
			return errPasswordStorageUnavailable
		}
		now := time.Now().UTC()
		if err := auth.RecordPasswordHistory(ctx, tx, s.db, "user", userID, oldHash, s.cfg.Server.Security.Password.HistoryCount, now); err != nil {
			return errPasswordStorageUnavailable
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE users SET password=?,password_changed_at=?,temporary_password=0,updated_at=? WHERE id=?`), newHash, now.Unix(), now.Unix(), userID); err != nil {
			return errPasswordStorageUnavailable
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errPasswordStorageUnavailable) || errors.Is(err, errCurrentPasswordInvalid) || errors.Is(err, errPasswordRecentlyUsed) {
			return err
		}
		return errPasswordStorageUnavailable
	}
	revoker, ok := s.auth.(interface {
		RevokeOtherSessions(context.Context, *http.Request, Principal) error
	})
	if ok && revoker.RevokeOtherSessions(ctx, r, principal) != nil {
		return errSessionRevocationUnavailable
	}
	return nil
}

func (s *Server) afterUserPasswordChange(ctx context.Context, request *http.Request, userID int64, username string) {
	s.auditRequest(request, "user.password_changed", username, map[string]any{"account_id": userID})
	if err := s.createUserNotification(ctx, userID, "password_changed", "security", "Password changed", "Your account password was changed.", "/users/security/password"); err != nil {
		return
	}
}

var (
	errPasswordStorageUnavailable   = passwordChangeError("Password storage is unavailable.")
	errCurrentPasswordInvalid       = passwordChangeError("The current password is incorrect.")
	errPasswordRecentlyUsed         = passwordChangeError("Password was used recently.")
	errSessionRevocationUnavailable = passwordChangeError("The password changed, but other sessions could not be revoked. Reauthenticate and contact an administrator if the problem continues.")
)

type passwordChangeError string

func (err passwordChangeError) Error() string { return string(err) }
