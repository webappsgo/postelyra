package server

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

func (s *Server) handleAdminProfilePage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.adminSelfPrincipal(w, r)
	if !ok {
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin profile storage is unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var username, email string
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT username,COALESCE(email,'') FROM admins WHERE id=?`), principal.ID).Scan(&username, &email); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin profile is unavailable.")
		return
	}
	var publicKey string
	keyErr := usersRow(ctx, s.db, s.profileQuery(`SELECT public_key FROM admin_security_keys WHERE admin_id=?`), principal.ID).Scan(&publicKey)
	if keyErr != nil && keyErr != sql.ErrNoRows {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin profile is unavailable.")
		return
	}
	var tokenPrefix, tokenLast4 string
	tokenErr := usersRow(ctx, s.db, s.profileQuery(`SELECT token_prefix,token_last4 FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile'`), principal.ID).Scan(&tokenPrefix, &tokenLast4)
	if tokenErr != nil && tokenErr != sql.ErrNoRows {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin profile token status is unavailable.")
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		updatedUsername := strings.TrimSpace(r.FormValue("username"))
		if !validUsername(updatedUsername) {
			s.writeFailure(w, r, http.StatusBadRequest, "Enter a valid username.")
			return
		}
		if config.IsReservedIdentityName(updatedUsername) {
			s.writeFailure(w, r, http.StatusConflict, "That username is already in use.")
			return
		}
		updatedKey := strings.TrimSpace(r.FormValue("security_public_key"))
		if len([]rune(updatedKey)) > 16384 {
			s.writeFailure(w, r, http.StatusBadRequest, "The OpenPGP public key exceeds 16,384 characters.")
			return
		}
		if updatedKey != "" {
			entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader([]byte(updatedKey)))
			if err != nil || len(entities) != 1 {
				s.writeFailure(w, r, http.StatusBadRequest, "Enter one valid armored OpenPGP public key.")
				return
			}
			if _, ok := entities[0].EncryptionKey(time.Now().UTC()); !ok {
				s.writeFailure(w, r, http.StatusBadRequest, "The OpenPGP key has no active encryption key.")
				return
			}
		}
		result, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE admins SET username=?,updated_at=? WHERE id=?`), updatedUsername, time.Now().UTC().Unix(), principal.ID)
		if err != nil {
			if isConflict(err) {
				s.writeFailure(w, r, http.StatusConflict, "That username is already in use.")
				return
			}
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin profile could not be updated.")
			return
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin profile could not be updated.")
			return
		}
		if updatedKey == "" {
			_, err = usersExec(ctx, s.db, s.profileQuery(`DELETE FROM admin_security_keys WHERE admin_id=?`), principal.ID)
		} else {
			query := `INSERT INTO admin_security_keys(admin_id,public_key,updated_at) VALUES(?,?,?) ON CONFLICT(admin_id) DO UPDATE SET public_key=excluded.public_key,updated_at=excluded.updated_at`
			if strings.EqualFold(s.cfg.Server.Database.Driver, "mysql") {
				query = `INSERT INTO admin_security_keys(admin_id,public_key,updated_at) VALUES(?,?,?) ON DUPLICATE KEY UPDATE public_key=VALUES(public_key),updated_at=VALUES(updated_at)`
			}
			_, err = usersExec(ctx, s.db, query, principal.ID, updatedKey, time.Now().UTC().Unix())
		}
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin profile could not be updated.")
			return
		}
		s.auditRequest(r, "admin.profile_updated", principal.Username, map[string]interface{}{"username": updatedUsername, "security_public_key_configured": updatedKey != ""})
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/"+url.PathEscape(updatedUsername)+"/profile?saved=1", http.StatusSeeOther)
		return
	}
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = "Your profile was updated."
	} else if r.URL.Query().Get("password_changed") == "1" {
		message = i18n.Translate(i18n.LangFromRequest(r), "site.profile_password.changed")
	}
	lang := i18n.LangFromRequest(r)
	profilePath := "/server/" + s.cfg.Server.AdminPath + "/" + url.PathEscape(username) + "/profile"
	profileTokenPath := profilePath + "/token"
	challengePath := profilePath + "/security/reauthenticate/passkey/challenge"
	tokenStatus := "No profile token has been created."
	if tokenPrefix != "" {
		tokenStatus = maskedToken(tokenPrefix, tokenLast4)
	}
	page := adminPageData{
		Title: "Admin profile", Lead: "Manage your Server Admin account details and optional OpenPGP key for encrypted security reports.", SectionTitle: "Profile", Message: message,
		Fields: []pageField{{Label: "Email", Value: email}},
		Form:   &adminForm{Action: r.URL.Path, Submit: "Save profile", Fields: []adminFormField{{Name: "username", Label: "Username", Value: username, Required: true}, {Name: "security_public_key", Label: "OpenPGP public key for security reports (optional)", Type: "textarea", Value: publicKey}}},
		SecondaryForm: &adminForm{Heading: i18n.Translate(lang, "site.profile_password.section"), Action: r.URL.Path + "/password", Submit: i18n.Translate(lang, "site.profile_password.submit"), Fields: []adminFormField{
			{Name: "current_password", Label: i18n.Translate(lang, "site.profile_password.current_password"), Type: "password", Required: true},
			{Name: "new_password", Label: i18n.Translate(lang, "site.profile_password.new_password"), Type: "password", Required: true},
			{Name: "confirm_password", Label: i18n.Translate(lang, "site.profile_password.confirm_password"), Type: "password", Required: true},
		}},
		Cards: []pageCard{{ID: "admin-profile-token", Title: "Profile API token", Fields: []pageField{{Label: "Status", Value: tokenStatus}}}},
		AdditionalForms: []adminForm{
			{Heading: "Create or regenerate profile token", Action: profileTokenPath, Submit: "Create or regenerate", PasskeyChallengeURL: challengePath, Fields: profileTokenReauthenticationFields()},
			{Heading: "Use an existing admin token", Action: profileTokenPath + "/existing", Submit: "Adopt existing token", PasskeyChallengeURL: challengePath, Fields: append([]adminFormField{{Name: "existing_token", Label: "Existing admin token", Type: "password", Required: true}}, profileTokenReauthenticationFields()...)},
		},
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleAdminPreferencesPage(w http.ResponseWriter, r *http.Request) {
	s.handleAdminPreferencePage(w, r, false)
}

func (s *Server) handleAdminNotificationsPage(w http.ResponseWriter, r *http.Request) {
	s.handleAdminPreferencePage(w, r, true)
}

func (s *Server) handleAdminPreferencePage(w http.ResponseWriter, r *http.Request, notifications bool) {
	principal, ok := s.adminSelfPrincipal(w, r)
	if !ok {
		return
	}
	if notifications {
		if s.db == nil || !s.db.HasUsersStore() {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin preferences storage is unavailable.")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := s.ensureAdminPreferences(ctx, principal.ID); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin preferences are unavailable.")
			return
		}
		s.notificationPreferencePage(w, r, principal.ID)
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin preferences storage is unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.ensureAdminPreferences(ctx, principal.ID); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin preferences are unavailable.")
		return
	}
	preferences, err := s.loadAdminPreferences(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin preferences are unavailable.")
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		{
			preferences.Theme = r.FormValue("theme")
			preferences.FontSize = r.FormValue("font_size")
			preferences.DateFormat = r.FormValue("date_format")
			preferences.TimeFormat = r.FormValue("time_format")
			preferences.ReduceMotion, err = parseFormBoolean(r, "reduce_motion", preferences.ReduceMotion)
		}
		if err != nil || !validAdminPreferences(preferences) {
			s.writeFailure(w, r, http.StatusBadRequest, "One or more preference values are invalid.")
			return
		}
		if err := s.saveAdminPreferences(ctx, principal.ID, preferences); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin preferences could not be updated.")
			return
		}
		s.auditRequest(r, "admin.preferences_updated", principal.Username, map[string]interface{}{"section": "preferences"})
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = "Your settings were saved."
	}
	data := adminPageData{Message: message}
	{
		data.Title = "Preferences"
		data.Lead = "Set the appearance and formatting used in your Server Admin account."
		data.SectionTitle = "Display preferences"
		data.Form = &adminForm{Action: r.URL.Path, Submit: "Save preferences", Fields: []adminFormField{
			{Name: "theme", Label: "Theme", Options: selectedOptions(preferences.Theme, "dark", "light", "auto")},
			{Name: "font_size", Label: "Font size", Options: selectedOptions(preferences.FontSize, "small", "medium", "large")},
			{Name: "reduce_motion", Label: "Reduce motion", Options: preferenceBooleanOptions(preferences.ReduceMotion)},
			{Name: "date_format", Label: "Date format", Options: selectedOptions(preferences.DateFormat, "auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY")},
			{Name: "time_format", Label: "Time format", Options: selectedOptions(preferences.TimeFormat, "auto", "12h", "24h")},
		}}
	}
	s.renderAdminPage(w, r, data)
}

func (s *Server) adminSelfPrincipal(w http.ResponseWriter, r *http.Request) (Principal, bool) {
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return Principal{}, false
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" || principal.ID < 1 {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return Principal{}, false
	}
	if chi.URLParam(r, "admin_username") != principal.Username {
		s.writeFailure(w, r, http.StatusNotFound, "This page is unavailable.")
		return Principal{}, false
	}
	return principal, true
}

func (s *Server) ensureAdminPreferences(ctx context.Context, adminID int64) error {
	query := `INSERT INTO admin_preferences (admin_id) VALUES (?) ON CONFLICT(admin_id) DO NOTHING`
	if s.db.Driver() == "mysql" {
		query = `INSERT INTO admin_preferences (admin_id) VALUES (?) ON DUPLICATE KEY UPDATE admin_id=VALUES(admin_id)`
	}
	_, err := usersExec(ctx, s.db, s.profileQuery(query), adminID)
	return err
}

func (s *Server) loadAdminPreferences(ctx context.Context, adminID int64) (adminPreferences, error) {
	var preferences adminPreferences
	var reduce int
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT theme,font_size,reduce_motion,date_format,time_format FROM admin_preferences WHERE admin_id=?`), adminID).Scan(&preferences.Theme, &preferences.FontSize, &reduce, &preferences.DateFormat, &preferences.TimeFormat)
	preferences.ReduceMotion = reduce != 0
	return preferences, err
}

func (s *Server) saveAdminPreferences(ctx context.Context, adminID int64, preferences adminPreferences) error {
	_, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE admin_preferences SET theme=?,font_size=?,reduce_motion=?,date_format=?,time_format=?,updated_at=? WHERE admin_id=?`), preferences.Theme, preferences.FontSize, boolInt(preferences.ReduceMotion), preferences.DateFormat, preferences.TimeFormat, time.Now().UTC().Unix(), adminID)
	return err
}

func parseFormBoolean(r *http.Request, key string, fallback bool) (bool, error) {
	return config.ParseBool(r.FormValue(key), fallback)
}

func preferenceBooleanOptions(value bool) []formOption {
	return []formOption{{Value: "true", Label: "Enabled", Selected: value}, {Value: "false", Label: "Disabled", Selected: !value}}
}

func selectedOptions(selected string, choices ...string) []formOption {
	options := make([]formOption, 0, len(choices))
	for _, choice := range choices {
		options = append(options, formOption{Value: choice, Label: choice, Selected: choice == selected})
	}
	return options
}
