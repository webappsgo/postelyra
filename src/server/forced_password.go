package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

type forcedPasswordCompleter interface {
	CompleteRequiredPasswordChange(http.ResponseWriter, *http.Request, Principal) error
}

func (s *Server) handleRequiredPasswordChangePage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "forced_password."+key) }
	principal, ok := s.auth.Authenticate(r)
	if !ok || !principal.MustChangePassword {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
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
		if err := s.changeRequiredPassword(r.Context(), principal, newPassword); err != nil {
			s.writeFailure(w, r, forcedPasswordStatus(err), err.Error())
			return
		}
		completer, ok := s.auth.(forcedPasswordCompleter)
		if !ok || completer.CompleteRequiredPasswordChange(w, r, principal) != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "The restricted session could not be rotated. Sign in again to continue.")
			return
		}
		destination := "/users"
		if principal.Kind == "admin" {
			destination = "/server/" + s.cfg.Server.AdminPath
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	s.renderPage(w, r, "preferences", pageData{Lang: lang, Title: translate("title"), Description: translate("description"), Lead: translate("lead"), SectionTitle: translate("section"), Form: &adminForm{Action: r.URL.Path, Submit: translate("submit"), Fields: []adminFormField{{Name: "new_password", Label: translate("new"), Type: "password", Required: true}, {Name: "confirm_password", Label: translate("confirm"), Type: "password", Required: true}}}})
}

func (s *Server) handleRequiredPasswordChangeAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || !principal.MustChangePassword {
		writeBearerError(w, http.StatusUnauthorized, "PASSWORD_CHANGE_REQUIRED", "A restricted password-change token is required.", "Bearer")
		return
	}
	var input struct {
		NewPassword string `json:"new_password"`
	}
	if !decodeProfileJSON(w, r, &input) {
		writeProfileAPIError(w, http.StatusBadRequest, "The password request is invalid.")
		return
	}
	if err := s.changeRequiredPassword(r.Context(), principal, input.NewPassword); err != nil {
		writeProfileAPIError(w, forcedPasswordStatus(err), err.Error())
		return
	}
	completer, ok := s.auth.(forcedPasswordCompleter)
	if !ok || completer.CompleteRequiredPasswordChange(w, r, principal) != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The restricted token could not be updated.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"changed": true})
}

func (s *Server) changeRequiredPassword(ctx context.Context, principal Principal, newPassword string) error {
	if !principal.MustChangePassword || principal.ID <= 0 || (principal.Kind != "admin" && principal.Kind != "user") {
		return errors.New("a restricted account is required")
	}
	if err := config.ValidatePassword(newPassword, s.cfg.Server.Security.Password); err != nil {
		return err
	}
	if s.db == nil || !s.db.HasUsersStore() {
		return errPasswordStorageUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	table := "admins"
	if principal.Kind == "user" {
		table = "users"
	}
	query := s.profileQuery(`SELECT password FROM ` + table + ` WHERE id=?`)
	if s.db.Driver() == "mysql" || s.db.Driver() == "pgx" {
		query += " FOR UPDATE"
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var oldHash string
		if err := tx.QueryRowContext(ctx, query, principal.ID).Scan(&oldHash); err != nil {
			return errPasswordStorageUnavailable
		}
		if same, err := auth.VerifyPassword(oldHash, newPassword); err == nil && same {
			return errPasswordRecentlyUsed
		}
		used, err := auth.PasswordWasUsedTx(ctx, tx, s.db, principal.Kind, principal.ID, newPassword, s.cfg.Server.Security.Password.HistoryCount)
		if err != nil {
			return errPasswordStorageUnavailable
		}
		if used {
			return errPasswordRecentlyUsed
		}
		hash, err := auth.HashPassword(newPassword)
		if err != nil {
			return errPasswordStorageUnavailable
		}
		now := time.Now().UTC()
		if err := auth.RecordPasswordHistory(ctx, tx, s.db, principal.Kind, principal.ID, oldHash, s.cfg.Server.Security.Password.HistoryCount, now); err != nil {
			return errPasswordStorageUnavailable
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE `+table+` SET password=?,password_changed_at=?,temporary_password=0,updated_at=? WHERE id=?`), hash, now.Unix(), now.Unix(), principal.ID); err != nil {
			return errPasswordStorageUnavailable
		}
		return nil
	})
}

func forcedPasswordStatus(err error) int {
	if err == errPasswordStorageUnavailable {
		return http.StatusServiceUnavailable
	}
	if err == errPasswordRecentlyUsed || strings.Contains(err.Error(), "password must") {
		return http.StatusUnprocessableEntity
	}
	return http.StatusBadRequest
}
