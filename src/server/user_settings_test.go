package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestUserAccountSettingsPageAndAPIPersistProfileAndDisplayPreferences(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Users.Enabled = config.Boolean(true)
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "user-settings.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(id,username,email,password,verified) VALUES(7,'panel-user','user@example.test','unused',1)`); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	page := httptest.NewRequest(http.MethodGet, "/users/settings", nil)
	page.Header.Set("X-Test-Identity", "user")
	page.Header.Set("Accept", "text/html")
	pageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || strings.Contains(pageResponse.Body.String(), "name=\"date_format\"") || !strings.Contains(pageResponse.Body.String(), "/users/settings/appearance") {
		t.Fatalf("account settings page = %d %s", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}
	form := url.Values{"csrf_token": {"csrf"}, "display_name": {"Mail User"}, "bio": {"A profile"}, "location": {"New York"}, "website": {"https://example.test/profile"}, "timezone": {"Europe/Paris"}}
	post := httptest.NewRequest(http.MethodPost, "/users/settings", strings.NewReader(form.Encode()))
	post.Header.Set("X-Test-Identity", "user")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postResponse := httptest.NewRecorder()
	s.router.ServeHTTP(postResponse, post)
	if postResponse.Code != http.StatusSeeOther || postResponse.Header().Get("Location") != "/users/settings?updated=1" {
		t.Fatalf("save account settings = %d %s", postResponse.Code, compactJSONBody(postResponse.Body.Bytes()))
	}
	var displayName, bio, location, website, timezone, dateFormat, timeFormat string
	if err := testUsersStore(t, db).QueryRow(`SELECT u.display_name,u.bio,u.location,u.website,u.timezone,p.date_format,p.time_format FROM users u JOIN user_preferences p ON p.user_id=u.id WHERE u.id=7`).Scan(&displayName, &bio, &location, &website, &timezone, &dateFormat, &timeFormat); err != nil {
		t.Fatal(err)
	}
	if displayName != "Mail User" || bio != "A profile" || location != "New York" || website != "https://example.test/profile" || timezone != "Europe/Paris" || dateFormat != "auto" || timeFormat != "auto" {
		t.Fatalf("saved user settings = %q %q %q %q %q %q %q", displayName, bio, location, website, timezone, dateFormat, timeFormat)
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/users/settings", nil)
	apiRequest.Header.Set("Authorization", "Bearer usr_rw-token")
	apiResponse := httptest.NewRecorder()
	s.router.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), `"timezone":"Europe/Paris"`) || strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), `"date_format"`) {
		t.Fatalf("read account settings API = %d %s", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()))
	}
	patchRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings", strings.NewReader(`{"timezone":"Not/A_Timezone"}`))
	patchRequest.Header.Set("Authorization", "Bearer usr_rw-token")
	patchRequest.Header.Set("Content-Type", "application/json")
	patchResponse := httptest.NewRecorder()
	s.router.ServeHTTP(patchResponse, patchRequest)
	if patchResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid timezone patch = %d %s", patchResponse.Code, compactJSONBody(patchResponse.Body.Bytes()))
	}
	nullTimezone := httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings", strings.NewReader(`{"timezone":null}`))
	nullTimezone.Header.Set("Authorization", "Bearer usr_rw-token")
	nullTimezone.Header.Set("Content-Type", "application/json")
	nullTimezoneResponse := httptest.NewRecorder()
	s.router.ServeHTTP(nullTimezoneResponse, nullTimezone)
	if nullTimezoneResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(nullTimezoneResponse.Body.Bytes()), `"timezone":null`) {
		t.Fatalf("clear timezone = %d %s", nullTimezoneResponse.Code, compactJSONBody(nullTimezoneResponse.Body.Bytes()))
	}
	unknownRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings", strings.NewReader(`{"date_format":"DD/MM/YYYY"}`))
	unknownRequest.Header.Set("Authorization", "Bearer usr_rw-token")
	unknownRequest.Header.Set("Content-Type", "application/json")
	unknownResponse := httptest.NewRecorder()
	s.router.ServeHTTP(unknownResponse, unknownRequest)
	if unknownResponse.Code != http.StatusBadRequest {
		t.Fatalf("appearance field on account settings API = %d %s", unknownResponse.Code, compactJSONBody(unknownResponse.Body.Bytes()))
	}
}

func TestUserPrivacyAndAppearanceSettingsAreSeparateResources(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Users.Enabled = config.Boolean(true)
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "user-settings-sections.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(id,username,email,password,verified) VALUES(7,'panel-user','user@example.test','unused',1)`); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	for _, path := range []string{"/users/settings/privacy", "/users/settings/appearance"} {
		page := httptest.NewRequest(http.MethodGet, path, nil)
		page.Header.Set("X-Test-Identity", "user")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, page)
		if response.Code != http.StatusOK {
			t.Fatalf("settings page %s = %d %s", path, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
	privacy := httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings/privacy", strings.NewReader(`{"visibility":"private","show_email":true}`))
	privacy.Header.Set("Authorization", "Bearer usr_rw-token")
	privacy.Header.Set("Content-Type", "application/json")
	privacyResponse := httptest.NewRecorder()
	s.router.ServeHTTP(privacyResponse, privacy)
	if privacyResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(privacyResponse.Body.Bytes()), `"visibility":"private"`) {
		t.Fatalf("privacy settings patch = %d %s", privacyResponse.Code, compactJSONBody(privacyResponse.Body.Bytes()))
	}
	privacyForm := url.Values{"csrf_token": {"csrf"}, "visibility": {"public"}, "show_email": {"true"}, "show_activity": {"true"}, "show_orgs": {"true"}, "searchable": {"true"}, "org_visibility": {"true"}}
	privacyPagePost := httptest.NewRequest(http.MethodPost, "/users/settings/privacy", strings.NewReader(privacyForm.Encode()))
	privacyPagePost.Header.Set("X-Test-Identity", "user")
	privacyPagePost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	privacyPageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(privacyPageResponse, privacyPagePost)
	if privacyPageResponse.Code != http.StatusSeeOther {
		t.Fatalf("privacy form submit = %d %s", privacyPageResponse.Code, compactJSONBody(privacyPageResponse.Body.Bytes()))
	}
	appearance := httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings/appearance", strings.NewReader(`{"date_format":"DD/MM/YYYY","theme":"light","reduce_motion":true}`))
	appearance.Header.Set("Authorization", "Bearer usr_rw-token")
	appearance.Header.Set("Content-Type", "application/json")
	appearanceResponse := httptest.NewRecorder()
	s.router.ServeHTTP(appearanceResponse, appearance)
	if appearanceResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(appearanceResponse.Body.Bytes()), `"date_format":"DD/MM/YYYY"`) {
		t.Fatalf("appearance settings patch = %d %s", appearanceResponse.Code, compactJSONBody(appearanceResponse.Body.Bytes()))
	}
	appearanceForm := url.Values{"csrf_token": {"csrf"}, "theme": {"dark"}, "font_size": {"large"}, "date_format": {"MM/DD/YYYY"}, "time_format": {"12h"}, "reduce_motion": {"true"}}
	appearancePagePost := httptest.NewRequest(http.MethodPost, "/users/settings/appearance", strings.NewReader(appearanceForm.Encode()))
	appearancePagePost.Header.Set("X-Test-Identity", "user")
	appearancePagePost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	appearancePageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(appearancePageResponse, appearancePagePost)
	if appearancePageResponse.Code != http.StatusSeeOther {
		t.Fatalf("appearance form submit = %d %s", appearancePageResponse.Code, compactJSONBody(appearancePageResponse.Body.Bytes()))
	}
	var visibility string
	var showEmail int
	var theme, dateFormat string
	var reduceMotion int
	if err := testUsersStore(t, db).QueryRow(`SELECT visibility,show_email FROM users JOIN user_preferences ON users.id=user_preferences.user_id WHERE users.id=7`).Scan(&visibility, &showEmail); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT theme,date_format,reduce_motion FROM user_preferences WHERE user_id=7`).Scan(&theme, &dateFormat, &reduceMotion); err != nil {
		t.Fatal(err)
	}
	if visibility != "public" || showEmail != 1 || theme != "dark" || dateFormat != "MM/DD/YYYY" || reduceMotion != 1 {
		t.Fatalf("separate settings were not persisted: %s %d %s %s %d", visibility, showEmail, theme, dateFormat, reduceMotion)
	}
}
