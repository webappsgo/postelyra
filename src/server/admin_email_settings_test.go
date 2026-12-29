package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestAdminEmailSettingsPageAndAPI(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "admin-email-settings.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	password := "email-settings-admin-password"
	encodedPassword, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (username,email,email_verified,password,enabled) VALUES ('email-admin','admin@example.test',1,?,1)`, encodedPassword); err != nil {
		t.Fatal(err)
	}
	identity, err := auth.New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader("username=email-admin&password="+url.QueryEscape(password)))
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginResponse := httptest.NewRecorder()
	if err := identity.Login(loginResponse, login); err != nil {
		t.Fatal(err)
	}
	cookies := loginResponse.Result().Cookies()
	csrfRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, cookie := range cookies {
		csrfRequest.AddCookie(cookie)
	}
	csrf := identity.CSRFToken(csrfRequest)
	principal := Principal{ID: 1, Username: "email-admin", Kind: "admin", Role: "admin"}
	s := NewWithDependencies(cfg, db, identity, nil)

	pageRequest := withEmailAdminRoute(httptest.NewRequest(http.MethodGet, "/server/administration/email-admin/profile/email", nil), "email-admin", "")
	pageRequest.Header.Set("Accept", "text/html")
	for _, cookie := range cookies {
		pageRequest.AddCookie(cookie)
	}
	pageResponse := httptest.NewRecorder()
	s.handleAdminEmailSettingsPage(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), "admin@example.test") || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), "optional notification address") {
		t.Fatalf("GET admin email settings = %d %s", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}

	badCSRF := withEmailAdminRoute(httptest.NewRequest(http.MethodPost, "/server/administration/email-admin/profile/email", strings.NewReader("csrf_token=bad&operation=notification")), "email-admin", "")
	badCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range cookies {
		badCSRF.AddCookie(cookie)
	}
	badCSRFResponse := httptest.NewRecorder()
	s.handleAdminEmailSettingsPage(badCSRFResponse, badCSRF)
	if badCSRFResponse.Code != http.StatusForbidden {
		t.Fatalf("POST admin email settings without valid CSRF = %d", badCSRFResponse.Code)
	}

	invalidChoice := postAdminEmailSettings(t, s, cookies, csrf, url.Values{"operation": {"notification"}, "use_account_email": {"not-a-boolean"}})
	if invalidChoice.Code != http.StatusBadRequest {
		t.Fatalf("invalid use-account-email choice = %d, want 400", invalidChoice.Code)
	}
	updated := postAdminEmailSettings(t, s, cookies, csrf, url.Values{"operation": {"notification"}, "notification_email": {"alerts@example.test"}})
	if updated.Code != http.StatusSeeOther {
		t.Fatalf("save notification email = %d %s", updated.Code, compactJSONBody(updated.Body.Bytes()))
	}
	settings, err := s.loadAdminEmailSettings(context.Background(), principal.ID)
	if err != nil || settings.NotificationEmail != "alerts@example.test" || !settings.NotificationEmailVerified {
		t.Fatalf("notification settings = %#v, %v", settings, err)
	}
	cleared := postAdminEmailSettings(t, s, cookies, csrf, url.Values{"operation": {"notification"}, "use_account_email": {"true"}, "notification_email": {"ignored@example.test"}})
	if cleared.Code != http.StatusSeeOther {
		t.Fatalf("use account email = %d %s", cleared.Code, compactJSONBody(cleared.Body.Bytes()))
	}
	settings, err = s.loadAdminEmailSettings(context.Background(), principal.ID)
	if err != nil || settings.NotificationEmail != "" || !settings.NotificationEmailVerified {
		t.Fatalf("cleared notification settings = %#v, %v", settings, err)
	}

	invalidAccount := s.applyAdminEmailSettings(context.Background(), httptest.NewRequest(http.MethodPatch, "/", nil), principal, userEmailSettingsInput{Operation: "account", Email: "new@example.test", CurrentPassword: "wrong"})
	if invalidAccount == nil || invalidAccount.Error() != "current password is incorrect" {
		t.Fatalf("account email with wrong password = %v", invalidAccount)
	}
	if err := s.applyAdminEmailSettings(context.Background(), httptest.NewRequest(http.MethodPatch, "/", nil), principal, userEmailSettingsInput{Operation: "account", Email: "new@example.test", CurrentPassword: password}); err != nil {
		t.Fatalf("change account email without enrolled MFA: %v", err)
	}
	settings, err = s.loadAdminEmailSettings(context.Background(), principal.ID)
	if err != nil || settings.AccountEmail != "new@example.test" || !settings.AccountEmailVerified {
		t.Fatalf("updated account settings = %#v, %v", settings, err)
	}

	apiGet := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/email-admin/profile/email", nil)
	apiGet = withEmailAdminRoute(apiGet, "email-admin", "administration")
	apiGet = apiEmailSettingsPrincipal(apiGet, principal)
	apiGetResponse := httptest.NewRecorder()
	s.handleAdminEmailSettingsAPI(apiGetResponse, apiGet)
	if apiGetResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(apiGetResponse.Body.Bytes()), `"account_email":"new@example.test"`) {
		t.Fatalf("GET admin email API = %d %s", apiGetResponse.Code, compactJSONBody(apiGetResponse.Body.Bytes()))
	}
	apiPatch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/email-admin/profile/email", strings.NewReader(`{"operation":"notification","notification_email":"api-alerts@example.test"}`))
	apiPatch.Header.Set("Content-Type", "application/json")
	apiPatch = withEmailAdminRoute(apiPatch, "email-admin", "administration")
	apiPatch = apiEmailSettingsPrincipal(apiPatch, principal)
	apiPatchResponse := httptest.NewRecorder()
	s.handleAdminEmailSettingsAPI(apiPatchResponse, apiPatch)
	if apiPatchResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(apiPatchResponse.Body.Bytes()), `"notification_email":"api-alerts@example.test"`) {
		t.Fatalf("PATCH admin email API = %d %s", apiPatchResponse.Code, compactJSONBody(apiPatchResponse.Body.Bytes()))
	}
	apiMismatch := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/other/profile/email", nil)
	apiMismatch = withEmailAdminRoute(apiMismatch, "other", "administration")
	apiMismatch = apiEmailSettingsPrincipal(apiMismatch, principal)
	mismatchResponse := httptest.NewRecorder()
	s.handleAdminEmailSettingsAPI(mismatchResponse, apiMismatch)
	if mismatchResponse.Code != http.StatusNotFound {
		t.Fatalf("email API owner mismatch = %d", mismatchResponse.Code)
	}
}

func postAdminEmailSettings(t *testing.T, s *Server, cookies []*http.Cookie, csrf string, values url.Values) *httptest.ResponseRecorder {
	t.Helper()
	values.Set("csrf_token", csrf)
	request := withEmailAdminRoute(httptest.NewRequest(http.MethodPost, "/server/administration/email-admin/profile/email", strings.NewReader(values.Encode())), "email-admin", "")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	s.handleAdminEmailSettingsPage(response, request)
	return response
}

func withEmailAdminRoute(request *http.Request, username, adminPath string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("admin_username", username)
	if adminPath != "" {
		routeContext.URLParams.Add("admin_path", adminPath)
	}
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}

func apiEmailSettingsPrincipal(request *http.Request, principal Principal) *http.Request {
	return request.WithContext(context.WithValue(request.Context(), apiPrincipalContextKey{}, principal))
}
