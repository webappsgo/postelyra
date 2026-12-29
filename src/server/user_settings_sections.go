package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/common/i18n"
)

type userPrivacySettings struct {
	Visibility    string `json:"visibility"`
	ShowEmail     bool   `json:"show_email"`
	ShowActivity  bool   `json:"show_activity"`
	ShowOrgs      bool   `json:"show_orgs"`
	Searchable    bool   `json:"searchable"`
	OrgVisibility bool   `json:"org_visibility"`
}

type userAppearanceSettings struct {
	Theme        string `json:"theme"`
	FontSize     string `json:"font_size"`
	DateFormat   string `json:"date_format"`
	TimeFormat   string `json:"time_format"`
	ReduceMotion bool   `json:"reduce_motion"`
}

func (s *Server) registerUserSettingsSectionRoutes(registry *api.Registry) {
	s.router.Group(func(r chi.Router) {
		r.Use(s.requireIdentity)
		r.Use(s.requireUserFamily)
		r.Get("/users/settings/privacy", s.handleUserSettingsSectionPage)
		r.Post("/users/settings/privacy", s.handleUserSettingsSectionPage)
		r.Get("/users/settings/appearance", s.handleUserSettingsSectionPage)
		r.Post("/users/settings/appearance", s.handleUserSettingsSectionPage)
	})
	for _, section := range []struct {
		path string
		name string
		data any
	}{
		{"privacy", "Privacy", userPrivacySettings{}},
		{"appearance", "Appearance", userAppearanceSettings{}},
	} {
		path := "/api/{api_version}/users/settings/" + section.path
		addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: path, OperationID: "getUser" + section.name + "Settings", Summary: "Get the authenticated user's " + section.path + " settings", Auth: "token", Listed: true, Response: section.data, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserSettingsSectionAPI)})
		addAPIRoute(registry, api.Route{Method: http.MethodPatch, Path: path, OperationID: "updateUser" + section.name + "Settings", Summary: "Update the authenticated user's " + section.path + " settings", Auth: "token", Listed: true, Request: section.data, Response: section.data, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserSettingsSectionAPI)})
	}
}

func (s *Server) handleUserSettingsSectionPage(w http.ResponseWriter, r *http.Request) {
	t := func(key string) string { return i18n.Translate(i18n.LangFromRequest(r), "user_settings."+key) }
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, "Account settings are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.ensureUserPreferences(ctx, principal.ID); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Account settings are unavailable.")
		return
	}
	section := "privacy"
	if strings.HasSuffix(r.URL.Path, "/appearance") {
		section = "appearance"
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		if section == "privacy" {
			settings, err := s.loadUserPrivacySettings(ctx, principal.ID)
			if err == nil {
				settings.Visibility = r.FormValue("visibility")
				settings.ShowEmail = formBool(r, "show_email")
				settings.ShowActivity = formBool(r, "show_activity")
				settings.ShowOrgs = formBool(r, "show_orgs")
				settings.Searchable = formBool(r, "searchable")
				settings.OrgVisibility = formBool(r, "org_visibility")
				err = validateUserPrivacySettings(settings)
			}
			if err == nil {
				err = s.saveUserPrivacySettings(ctx, principal.ID, settings)
			}
			if err != nil {
				s.writeFailure(w, r, http.StatusUnprocessableEntity, "One or more privacy settings are invalid.")
				return
			}
		} else {
			settings, err := s.loadUserAppearanceSettings(ctx, principal.ID)
			if err == nil {
				settings.Theme = r.FormValue("theme")
				settings.FontSize = r.FormValue("font_size")
				settings.DateFormat = r.FormValue("date_format")
				settings.TimeFormat = r.FormValue("time_format")
				settings.ReduceMotion = formBool(r, "reduce_motion")
				err = validateUserAppearanceSettings(settings)
			}
			if err == nil {
				err = s.saveUserAppearanceSettings(ctx, principal.ID, settings)
			}
			if err != nil {
				s.writeFailure(w, r, http.StatusUnprocessableEntity, "One or more appearance settings are invalid.")
				return
			}
		}
		http.Redirect(w, r, r.URL.Path+"?updated=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if section == "privacy" {
		settings, err := s.loadUserPrivacySettings(ctx, principal.ID)
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Privacy settings are unavailable.")
			return
		}
		s.renderPage(w, r, "preferences", pageData{Title: t("privacy_title"), Lead: t("privacy_lead"), SectionTitle: t("privacy_section"), Message: queryMessage(r, "updated", t("privacy_save")), Cards: []pageCard{{ID: "profile-visibility", Title: t("profile_visibility"), Body: []string{t("private_override")}}}, Form: &adminForm{Action: r.URL.Path, Submit: t("privacy_save"), Fields: privacySettingsFields(t, settings)}})
		return
	}
	settings, err := s.loadUserAppearanceSettings(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Appearance settings are unavailable.")
		return
	}
	s.renderPage(w, r, "preferences", pageData{Title: t("appearance_title"), Lead: t("appearance_lead"), SectionTitle: t("appearance_section"), Message: queryMessage(r, "updated", t("appearance_save")), Form: &adminForm{Action: r.URL.Path, Submit: t("appearance_save"), Fields: appearanceSettingsFields(t, settings)}})
}

func privacySettingsFields(t func(string) string, settings userPrivacySettings) []adminFormField {
	return []adminFormField{{Name: "visibility", Label: t("profile_visibility"), Options: []formOption{{Value: "public", Label: t("public"), Selected: settings.Visibility == "public"}, {Value: "private", Label: t("private"), Selected: settings.Visibility == "private"}}}, {Name: "show_email", Label: t("show_email"), Type: "checkbox", Checked: settings.ShowEmail, Value: "true"}, {Name: "show_activity", Label: t("show_activity"), Type: "checkbox", Checked: settings.ShowActivity, Value: "true"}, {Name: "show_orgs", Label: t("show_orgs"), Type: "checkbox", Checked: settings.ShowOrgs, Value: "true"}, {Name: "searchable", Label: t("searchable"), Type: "checkbox", Checked: settings.Searchable, Value: "true"}, {Name: "org_visibility", Label: t("org_visibility"), Type: "checkbox", Checked: settings.OrgVisibility, Value: "true"}}
}

func appearanceSettingsFields(t func(string) string, settings userAppearanceSettings) []adminFormField {
	return []adminFormField{{Name: "theme", Label: t("theme"), Options: []formOption{{Value: "dark", Label: t("dark"), Selected: settings.Theme == "dark"}, {Value: "light", Label: t("light"), Selected: settings.Theme == "light"}, {Value: "auto", Label: t("auto"), Selected: settings.Theme == "auto"}}}, {Name: "font_size", Label: t("font_size"), Options: []formOption{{Value: "small", Label: t("small"), Selected: settings.FontSize == "small"}, {Value: "medium", Label: t("medium"), Selected: settings.FontSize == "medium"}, {Value: "large", Label: t("large"), Selected: settings.FontSize == "large"}}}, {Name: "date_format", Label: t("date_format"), Options: selectedOptions(settings.DateFormat, "auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY")}, {Name: "time_format", Label: t("time_format"), Options: selectedOptions(settings.TimeFormat, "auto", "12h", "24h")}, {Name: "reduce_motion", Label: t("reduce_motion"), Type: "checkbox", Checked: settings.ReduceMotion, Value: "true"}}
}

func (s *Server) handleUserSettingsSectionAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "user" || principal.ID < 1 {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A regular-user token is required.", `Bearer error="insufficient_scope"`)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.ensureUserPreferences(ctx, principal.ID); err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Account settings are unavailable.")
		return
	}
	appearance := strings.HasSuffix(r.URL.Path, "/appearance")
	if appearance {
		settings, err := s.loadUserAppearanceSettings(ctx, principal.ID)
		if err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Appearance settings are unavailable.")
			return
		}
		if r.Method == http.MethodPatch {
			var patch struct {
				Theme        *string `json:"theme"`
				FontSize     *string `json:"font_size"`
				DateFormat   *string `json:"date_format"`
				TimeFormat   *string `json:"time_format"`
				ReduceMotion *bool   `json:"reduce_motion"`
			}
			if !decodeProfileJSON(w, r, &patch) {
				writeProfileAPIError(w, http.StatusBadRequest, "The appearance settings request is invalid.")
				return
			}
			if patch.Theme != nil {
				settings.Theme = *patch.Theme
			}
			if patch.FontSize != nil {
				settings.FontSize = *patch.FontSize
			}
			if patch.DateFormat != nil {
				settings.DateFormat = *patch.DateFormat
			}
			if patch.TimeFormat != nil {
				settings.TimeFormat = *patch.TimeFormat
			}
			if patch.ReduceMotion != nil {
				settings.ReduceMotion = *patch.ReduceMotion
			}
			if patch.Theme == nil && patch.FontSize == nil && patch.DateFormat == nil && patch.TimeFormat == nil && patch.ReduceMotion == nil || validateUserAppearanceSettings(settings) != nil {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, "One or more appearance settings are invalid.")
				return
			}
			if err := s.saveUserAppearanceSettings(ctx, principal.ID, settings); err != nil {
				writeProfileAPIError(w, http.StatusServiceUnavailable, "Appearance settings could not be saved.")
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": settings})
		return
	}
	settings, err := s.loadUserPrivacySettings(ctx, principal.ID)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Privacy settings are unavailable.")
		return
	}
	if r.Method == http.MethodPatch {
		var patch struct {
			Visibility    *string `json:"visibility"`
			ShowEmail     *bool   `json:"show_email"`
			ShowActivity  *bool   `json:"show_activity"`
			ShowOrgs      *bool   `json:"show_orgs"`
			Searchable    *bool   `json:"searchable"`
			OrgVisibility *bool   `json:"org_visibility"`
		}
		if !decodeProfileJSON(w, r, &patch) {
			writeProfileAPIError(w, http.StatusBadRequest, "The privacy settings request is invalid.")
			return
		}
		if patch.Visibility != nil {
			settings.Visibility = *patch.Visibility
		}
		if patch.ShowEmail != nil {
			settings.ShowEmail = *patch.ShowEmail
		}
		if patch.ShowActivity != nil {
			settings.ShowActivity = *patch.ShowActivity
		}
		if patch.ShowOrgs != nil {
			settings.ShowOrgs = *patch.ShowOrgs
		}
		if patch.Searchable != nil {
			settings.Searchable = *patch.Searchable
		}
		if patch.OrgVisibility != nil {
			settings.OrgVisibility = *patch.OrgVisibility
		}
		if patch.Visibility == nil && patch.ShowEmail == nil && patch.ShowActivity == nil && patch.ShowOrgs == nil && patch.Searchable == nil && patch.OrgVisibility == nil || validateUserPrivacySettings(settings) != nil {
			writeProfileAPIError(w, http.StatusUnprocessableEntity, "One or more privacy settings are invalid.")
			return
		}
		if err := s.saveUserPrivacySettings(ctx, principal.ID, settings); err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Privacy settings could not be saved.")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": settings})
}

func (s *Server) loadUserPrivacySettings(ctx context.Context, userID int64) (userPrivacySettings, error) {
	var settings userPrivacySettings
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT u.visibility,u.org_visibility,p.show_email,p.show_activity,p.show_orgs,p.searchable FROM users u JOIN user_preferences p ON p.user_id=u.id WHERE u.id=? AND u.enabled=1`), userID).Scan(&settings.Visibility, &settings.OrgVisibility, &settings.ShowEmail, &settings.ShowActivity, &settings.ShowOrgs, &settings.Searchable)
	return settings, err
}

func (s *Server) saveUserPrivacySettings(ctx context.Context, userID int64, settings userPrivacySettings) error {
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE users SET visibility=?,org_visibility=?,updated_at=? WHERE id=? AND enabled=1`), settings.Visibility, settings.OrgVisibility, time.Now().UTC().Unix(), userID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE user_preferences SET show_email=?,show_activity=?,show_orgs=?,searchable=?,updated_at=? WHERE user_id=?`), settings.ShowEmail, settings.ShowActivity, settings.ShowOrgs, settings.Searchable, time.Now().UTC().Unix(), userID)
		return err
	})
}

func validateUserPrivacySettings(settings userPrivacySettings) error {
	if settings.Visibility != "public" && settings.Visibility != "private" {
		return errors.New("invalid profile visibility")
	}
	return nil
}

func (s *Server) loadUserAppearanceSettings(ctx context.Context, userID int64) (userAppearanceSettings, error) {
	var settings userAppearanceSettings
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT theme,font_size,date_format,time_format,reduce_motion FROM user_preferences WHERE user_id=?`), userID).Scan(&settings.Theme, &settings.FontSize, &settings.DateFormat, &settings.TimeFormat, &settings.ReduceMotion)
	return settings, err
}

func (s *Server) saveUserAppearanceSettings(ctx context.Context, userID int64, settings userAppearanceSettings) error {
	_, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE user_preferences SET theme=?,font_size=?,date_format=?,time_format=?,reduce_motion=?,updated_at=? WHERE user_id=?`), settings.Theme, settings.FontSize, settings.DateFormat, settings.TimeFormat, settings.ReduceMotion, time.Now().UTC().Unix(), userID)
	return err
}

func validateUserAppearanceSettings(settings userAppearanceSettings) error {
	if settings.Theme != "dark" && settings.Theme != "light" && settings.Theme != "auto" {
		return errors.New("invalid theme")
	}
	if settings.FontSize != "small" && settings.FontSize != "medium" && settings.FontSize != "large" {
		return errors.New("invalid font size")
	}
	if settings.DateFormat != "auto" && settings.DateFormat != "YYYY-MM-DD" && settings.DateFormat != "MM/DD/YYYY" && settings.DateFormat != "DD/MM/YYYY" {
		return errors.New("invalid date format")
	}
	if settings.TimeFormat != "auto" && settings.TimeFormat != "12h" && settings.TimeFormat != "24h" {
		return errors.New("invalid time format")
	}
	return nil
}
