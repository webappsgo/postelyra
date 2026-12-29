package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/logger"
)

type userAccountSettings struct {
	DisplayName string  `json:"display_name"`
	Bio         string  `json:"bio"`
	Location    string  `json:"location"`
	Website     string  `json:"website"`
	Timezone    *string `json:"timezone"`
}

func (s *Server) handleUserAccountSettings(w http.ResponseWriter, r *http.Request) {
	t := func(key string) string { return i18n.Translate(i18n.LangFromRequest(r), "user_settings."+key) }
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, t("unavailable"))
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, t("unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.ensureUserPreferences(ctx, principal.ID); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, t("unavailable"))
		return
	}
	settings, err := s.loadUserAccountSettings(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, t("unavailable"))
		return
	}
	if r.Method == http.MethodGet {
		fields := []adminFormField{
			{Name: "display_name", Label: t("display_name"), Value: settings.DisplayName, Max: "80"},
			{Name: "bio", Label: t("bio"), Type: "textarea", Value: settings.Bio, Max: "500"},
			{Name: "location", Label: t("location"), Value: settings.Location, Max: "100"},
			{Name: "website", Label: t("website"), Type: "url", Value: settings.Website, Max: "2048"},
			{Name: "timezone", Label: t("timezone"), Value: optionalString(settings.Timezone), Max: "64"},
		}
		s.renderPage(w, r, "preferences", pageData{Title: t("title"), Description: t("description"), Lead: t("lead"), Parent: "/users", ParentLabel: t("title"), SectionTitle: t("title"), Message: successQuery(r), Cards: []pageCard{{ID: "privacy-settings", Title: "Privacy settings", URL: "/users/settings/privacy"}, {ID: "appearance-settings", Title: "Appearance settings", URL: "/users/settings/appearance"}}, Form: &adminForm{Action: r.URL.Path, Submit: t("save"), Fields: fields}})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(i18n.LangFromRequest(r), "errors.forbidden"))
		return
	}
	updated := userAccountSettings{DisplayName: strings.TrimSpace(r.FormValue("display_name")), Bio: strings.TrimSpace(r.FormValue("bio")), Location: strings.TrimSpace(r.FormValue("location")), Website: strings.TrimSpace(r.FormValue("website")), Timezone: optionalStringPointer(strings.TrimSpace(r.FormValue("timezone")))}
	if err := validateUserAccountSettings(updated); err != nil {
		s.writeFailure(w, r, http.StatusUnprocessableEntity, t("invalid"))
		return
	}
	if err := s.saveUserAccountSettings(ctx, principal.ID, updated); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, t("save_failed"))
		return
	}
	if err := s.createUserNotification(ctx, principal.ID, "profile_updated", "success", "Profile updated", "Your account settings were updated.", "/users/settings"); err != nil {
		logger.Warn("account settings notification could not be stored")
	}
	s.auditRequest(r, "user.profile_updated", principal.Username, map[string]any{"user_id": principal.ID})
	http.Redirect(w, r, r.URL.Path+"?updated=1", http.StatusSeeOther)
}

func (s *Server) handleUserAccountSettingsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "user" || principal.ID < 1 {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A regular-user token is required.", `Bearer error="insufficient_scope"`)
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Account settings are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.ensureUserPreferences(ctx, principal.ID); err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Account settings are unavailable.")
		return
	}
	if r.Method == http.MethodGet {
		settings, err := s.loadUserAccountSettings(ctx, principal.ID)
		if err != nil {
			writeProfileAPIError(w, http.StatusServiceUnavailable, "Account settings are unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
		return
	}
	var patch struct {
		DisplayName *string         `json:"display_name"`
		Bio         *string         `json:"bio"`
		Location    *string         `json:"location"`
		Website     *string         `json:"website"`
		Timezone    json.RawMessage `json:"timezone"`
	}
	if !decodeProfileJSON(w, r, &patch) {
		writeProfileAPIError(w, http.StatusBadRequest, "The account settings request is invalid.")
		return
	}
	settings, err := s.loadUserAccountSettings(ctx, principal.ID)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Account settings are unavailable.")
		return
	}
	changed := false
	for _, field := range []struct {
		value  *string
		target *string
	}{{patch.DisplayName, &settings.DisplayName}, {patch.Bio, &settings.Bio}, {patch.Location, &settings.Location}, {patch.Website, &settings.Website}} {
		if field.value != nil {
			*field.target = *field.value
			changed = true
		}
	}
	if patch.Timezone != nil {
		changed = true
		if string(patch.Timezone) == "null" {
			settings.Timezone = nil
		} else {
			var timezone string
			if err := json.Unmarshal(patch.Timezone, &timezone); err != nil {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, "Timezone must be an IANA name or null.")
				return
			}
			settings.Timezone = optionalStringPointer(strings.TrimSpace(timezone))
		}
	}
	if !changed {
		writeProfileAPIError(w, http.StatusUnprocessableEntity, "Provide at least one account setting to update.")
		return
	}
	settings.DisplayName = strings.TrimSpace(settings.DisplayName)
	settings.Bio = strings.TrimSpace(settings.Bio)
	settings.Location = strings.TrimSpace(settings.Location)
	settings.Website = strings.TrimSpace(settings.Website)
	if settings.Timezone != nil {
		*settings.Timezone = strings.TrimSpace(*settings.Timezone)
	}
	if err := validateUserAccountSettings(settings); err != nil {
		writeProfileAPIError(w, http.StatusUnprocessableEntity, "One or more account settings are invalid.")
		return
	}
	if err := s.saveUserAccountSettings(ctx, principal.ID, settings); err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "Account settings could not be saved.")
		return
	}
	s.auditRequest(r, "user.profile_updated", principal.Username, map[string]any{"user_id": principal.ID, "source": "api"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
}

func (s *Server) loadUserAccountSettings(ctx context.Context, userID int64) (userAccountSettings, error) {
	var settings userAccountSettings
	var timezone sql.NullString
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT COALESCE(display_name,''),COALESCE(bio,''),COALESCE(location,''),COALESCE(website,''),timezone FROM users WHERE id=? AND enabled=1`), userID).Scan(&settings.DisplayName, &settings.Bio, &settings.Location, &settings.Website, &timezone)
	if err == nil && timezone.Valid {
		settings.Timezone = &timezone.String
	}
	return settings, err
}

func (s *Server) saveUserAccountSettings(ctx context.Context, userID int64, settings userAccountSettings) error {
	_, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE users SET display_name=?,bio=?,location=?,website=?,timezone=?,updated_at=? WHERE id=? AND enabled=1`), settings.DisplayName, settings.Bio, settings.Location, settings.Website, settings.Timezone, time.Now().UTC().Unix(), userID)
	return err
}

func validateUserAccountSettings(settings userAccountSettings) error {
	if len([]rune(settings.DisplayName)) > 80 || len([]rune(settings.Bio)) > 500 || len([]rune(settings.Location)) > 100 || len([]rune(settings.Website)) > 2048 {
		return errors.New("account settings exceed their limits")
	}
	if settings.Timezone != nil && *settings.Timezone != "" && !validTimezone(*settings.Timezone) {
		return errors.New("timezone must be an IANA time zone")
	}
	if settings.Website != "" {
		parsed, err := url.ParseRequestURI(settings.Website)
		if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || parsed.Scheme != "https" && parsed.Scheme != "http" {
			return errors.New("website must be an absolute HTTP or HTTPS URL")
		}
	}
	return nil
}

func optionalStringPointer(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func optionalString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
