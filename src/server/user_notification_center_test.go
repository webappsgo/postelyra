package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestUserNotificationCenterPersistsAndProtectsActions(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	ctx := context.Background()
	if err := s.createUserNotification(ctx, 7, "profile_updated", "success", "Profile updated", "Your profile was updated.", "/users/settings"); err != nil {
		t.Fatalf("create user notification: %v", err)
	}
	preferences, err := s.loadUserNotificationPreferences(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"api_token_created", "api_token_revoked"} {
		if !preferences.WebUI[event] || preferences.Email[event] {
			t.Errorf("optional token notification defaults for %q = WebUI:%t Email:%t", event, preferences.WebUI[event], preferences.Email[event])
		}
	}
	request := func(method, path string, fields url.Values) *httptest.ResponseRecorder {
		var body strings.Reader
		if fields != nil {
			body = *strings.NewReader(fields.Encode())
		}
		httpRequest := httptest.NewRequest(method, path, &body)
		httpRequest.Header.Set("X-Test-Identity", "user")
		httpRequest.Header.Set("Accept", "text/html")
		if method == http.MethodPost {
			httpRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, httpRequest)
		return response
	}
	centerPath := "/users/notifications"
	page := request(http.MethodGet, centerPath, nil)
	if page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), "Profile updated") || !strings.Contains(compactJSONBody(page.Body.Bytes()), `aria-label="Notifications, 1 unread"`) {
		t.Fatalf("user notification page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	if response := request(http.MethodPost, centerPath, url.Values{"csrf_token": {"bad"}, "operation": {"mark-all-read"}}); response.Code != http.StatusForbidden {
		t.Fatalf("mark all with invalid CSRF = %d", response.Code)
	}
	var id string
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM user_notifications WHERE user_id=7`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	readPath := centerPath + "/" + id + "/read"
	if response := request(http.MethodPost, readPath, url.Values{"csrf_token": {"csrf"}}); response.Code != http.StatusSeeOther {
		t.Fatalf("mark one read = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var read bool
	if err := testUsersStore(t, db).QueryRow(`SELECT is_read FROM user_notifications WHERE id=? AND user_id=7`, id).Scan(&read); err != nil || !read {
		t.Fatalf("user notification read state = %t, error %v", read, err)
	}
	if response := request(http.MethodPost, centerPath, url.Values{"csrf_token": {"csrf"}, "operation": {"clear-all"}}); response.Code != http.StatusSeeOther {
		t.Fatalf("clear all = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var count int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id=7`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("user notifications after clear = %d, error %v", count, err)
	}
	preferencesPath := "/users/settings/notifications"
	if response := request(http.MethodGet, preferencesPath, nil); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Notification preferences") {
		t.Fatalf("GET user notification preferences = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodPost, preferencesPath, url.Values{"csrf_token": {"csrf"}, "webui_profile_updated": {"false"}, "webui_login_alert": {"false"}, "email_login_alert": {"false"}}); response.Code != http.StatusSeeOther {
		t.Fatalf("update user notification preferences = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	preferences, err = s.loadUserNotificationPreferences(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	if preferences.WebUI["profile_updated"] || !preferences.WebUI["login_alert"] || !preferences.Email["login_alert"] {
		t.Fatalf("user notification preferences = %#v", preferences)
	}
	if err := s.createUserNotification(ctx, 7, "profile_updated", "success", "Profile updated", "Your profile was updated.", "/users/settings"); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id=7`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("disabled profile notification count = %d, error %v", count, err)
	}
	if err := s.createUserNotification(ctx, 7, "login_alert", "security", "New login", "A new login was detected.", "/users/settings"); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id=7`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("required login notification count = %d, error %v", count, err)
	}
	if err := s.createUserNotification(ctx, 7, "profile_updated", "success", "Profile updated", "Your profile was updated.", "//example.test"); err == nil {
		t.Fatal("accepted an external notification link")
	}
}

func TestUserNotificationCenterUsesConfiguredRetention(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Notify.RetentionDays = 1
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, item := range []struct {
		id        string
		createdAt time.Time
	}{{"expired", now.Add(-48 * time.Hour)}, {"retained", now}} {
		if _, err := testUsersStore(t, db).Exec(`INSERT INTO user_notifications(id,user_id,type,title,message,link,is_read,created_at) VALUES(?,7,'info',?,'Notice','',FALSE,?)`, item.id, item.id, item.createdAt.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	items, err := s.listUserNotifications(context.Background(), 7)
	if err != nil || len(items) != 1 || items[0].ID != "retained" {
		t.Fatalf("user notifications after configured retention = %#v, error %v", items, err)
	}
}

func TestUserNotificationPreferencesKeepSecurityEventsRequired(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	request := func(method string, values url.Values) *httptest.ResponseRecorder {
		var body strings.Reader
		if values != nil {
			body = *strings.NewReader(values.Encode())
		}
		httpRequest := httptest.NewRequest(method, "/users/settings/notifications", &body)
		httpRequest.Header.Set("X-Test-Identity", "user")
		httpRequest.Header.Set("Accept", "text/html")
		if method == http.MethodPost {
			httpRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, httpRequest)
		return response
	}
	if response := request(http.MethodGet, nil); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Login from a new IP or device — WebUI (required)") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Login from a new IP or device — Email (required)") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Two-factor authentication enabled or disabled — WebUI (required)") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Two-factor authentication enabled or disabled — Email (required)") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Recovery key used — WebUI (required)") {
		t.Fatalf("user notification preferences page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response := request(http.MethodPost, url.Values{
		"csrf_token":              {"csrf"},
		"webui_profile_updated":   {"false"},
		"webui_login_alert":       {"false"},
		"email_login_alert":       {"false"},
		"webui_recovery_key_used": {"false"},
		"webui_session_expired":   {"false"},
	})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("save user notification preferences = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	preferences, err := s.loadUserNotificationPreferences(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	if preferences.WebUI["profile_updated"] || !preferences.WebUI["login_alert"] || !preferences.Email["login_alert"] || !preferences.WebUI["two_factor_changed"] || !preferences.Email["two_factor_changed"] || !preferences.WebUI["recovery_key_used"] || !preferences.Email["recovery_key_used"] || preferences.WebUI["session_expired"] {
		t.Fatalf("saved user notification preferences = %#v", preferences)
	}
	if _, exists := preferences.WebUI["2fa_enabled"]; exists {
		t.Fatal("2FA enabled was persisted separately from the required two_factor_changed preference")
	}
	if _, exists := preferences.WebUI["2fa_disabled"]; exists {
		t.Fatal("2FA disabled was persisted separately from the required two_factor_changed preference")
	}
	if _, exists := preferences.WebUI["email_verified"]; exists {
		t.Fatal("email verification was exposed as a user notification preference")
	}
}

func TestTwoFactorNotificationsShareTheRequiredPreferenceKey(t *testing.T) {
	if enabled, disabled := userNotificationPreferenceKey("2fa_enabled"), userNotificationPreferenceKey("2fa_disabled"); enabled != "two_factor_changed" || disabled != enabled {
		t.Fatalf("two-factor preference keys = %q and %q, want shared two_factor_changed key", enabled, disabled)
	}
	server := &Server{}
	preferences := server.defaultUserNotificationPreferences()
	if !preferences.WebUI["two_factor_changed"] || !preferences.Email["two_factor_changed"] {
		t.Fatalf("two-factor preference defaults = %#v, want both required channels enabled", preferences)
	}
	if _, exists := preferences.WebUI["2fa_enabled"]; exists {
		t.Fatal("separate 2FA enabled preference was exposed")
	}
	if _, exists := preferences.WebUI["2fa_disabled"]; exists {
		t.Fatal("separate 2FA disabled preference was exposed")
	}
}

func TestUserNotificationEmailUsesSecurityTemplatesAndRecipients(t *testing.T) {
	for event, wantTemplate := range map[string]string{
		"login_alert": "login_alert", "password_changed": "password_changed", "2fa_enabled": "2fa_enabled",
		"2fa_disabled": "2fa_disabled", "token_regenerated": "token_regenerated", "token_revoked": "security_alert",
		"recovery_key_used": "recovery_key_used", "recovery_keys_low": "recovery_keys_low",
	} {
		got, ok := userNotificationEmailTemplate(event)
		if !ok || got != wantTemplate {
			t.Errorf("email template for %q = %q, %t; want %q", event, got, ok, wantTemplate)
		}
	}
	for _, event := range []string{"login_alert", "password_changed", "2fa_enabled", "2fa_disabled", "token_regenerated", "token_revoked", "recovery_key_used", "recovery_keys_low"} {
		if !userNotificationEmailUsesAccount(event) {
			t.Errorf("security event %q does not use the account email", event)
		}
	}
	for _, event := range []string{"api_token_created", "api_token_revoked"} {
		if _, ok := userNotificationEmailTemplate(event); ok {
			t.Errorf("WebUI-only event %q has an email template", event)
		}
	}
	if userNotificationEmailUsesAccount("backup_failed") {
		t.Fatal("general event uses the security account email")
	}
	if _, ok := userNotificationEmailTemplate("email_verified"); ok {
		t.Fatal("WebUI-only email verification event has an email template")
	}
}

func TestUserNotificationEventsAndTimesAreLocalized(t *testing.T) {
	cases := []struct {
		title string
		key   string
	}{
		{"Profile updated", "profile_updated"},
		{"Password changed", "password_changed"},
		{"Email verified", "email_verified"},
		{"Two-factor authentication enabled", "2fa_enabled"},
		{"Two-factor authentication disabled", "2fa_disabled"},
		{"New sign-in detected", "login_alert"},
		{"New login", "login_alert"},
		{"Session expired", "session_expired"},
		{"API token created", "api_token_created"},
		{"API token regenerated", "token_regenerated"},
		{"API token revoked", "api_token_revoked"},
		{"Account suspended", "account_suspended"},
		{"Password reset required", "password_reset_required"},
		{"Recovery key used", "recovery_key_used"},
		{"Recovery keys running low", "recovery_keys_low"},
	}
	for _, testCase := range cases {
		if got := userNotificationEventKey(testCase.title); got != testCase.key {
			t.Errorf("userNotificationEventKey(%q) = %q, want %q", testCase.title, got, testCase.key)
		}
	}
	if got := userNotificationEventKey("unknown event"); got != "" {
		t.Fatalf("unknown event key = %q, want empty", got)
	}

	now := time.Date(2026, time.January, 5, 12, 0, 0, 0, time.UTC)
	items := []userNotificationRecord{
		{Title: "Profile updated", Message: "Your profile was updated.", Type: "success", CreatedAt: now},
		{Title: "Email verified", Message: "Your notification email address was verified.", Type: "security", CreatedAt: now.Add(-30 * time.Minute)},
		{Title: "Recovery keys running low", Message: "Only 3 recovery keys remain. Generate a replacement set.", Type: "security", CreatedAt: now},
		{Title: "Custom event", Message: "Custom message", Type: "warning", CreatedAt: now.Add(-2 * time.Hour)},
	}
	got := localizeUserNotifications(items, "es", now)
	for _, lang := range []string{"en", "es", "fr", "de", "it", "ar"} {
		localized := localizeUserNotifications([]userNotificationRecord{{Title: "Recovery keys running low", Message: "Only 3 recovery keys remain. Generate a replacement set.", Type: "security", CreatedAt: now}}, lang, now)
		if !strings.Contains(localized[0].Message, "3") {
			t.Errorf("localized recovery notification for %s lost remaining-key count: %q", lang, localized[0].Message)
		}
	}
	if got[0].Title != "Perfil actualizado" || got[0].Message != "Tu perfil se actualizó." || got[0].Type != "Éxito" || got[0].RelativeTime != "ahora mismo" {
		t.Fatalf("localized profile notification = %#v", got[0])
	}
	if got[1].Message != "Se verificó tu correo para notificaciones." || got[1].RelativeTime != "hace 30 minutos" {
		t.Fatalf("localized notification email verification = %#v", got[1])
	}
	if got[2].Title != "Quedan pocas claves de recuperación" || !strings.Contains(got[2].Message, "3") || got[2].Type != "Seguridad" {
		t.Fatalf("localized recovery-key notification = %#v", got[2])
	}
	if got[3].Title != "Custom event" || got[3].Message != "Custom message" || got[3].Type != "Advertencia" || got[3].RelativeTime != "hace 2 horas" {
		t.Fatalf("localized custom notification = %#v", got[3])
	}
	if got := localizedNotificationTime("es", now, now.Add(-24*time.Hour)); got != "ayer" {
		t.Fatalf("one-day relative time = %q", got)
	}
	if got := localizedNotificationTime("es", now, now.Add(-3*24*time.Hour)); got != "hace 3 días" {
		t.Fatalf("multi-day relative time = %q", got)
	}
}
