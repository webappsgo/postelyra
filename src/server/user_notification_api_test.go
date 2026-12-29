package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestUserNotificationAPIsAreOwnerScopedAndEnforceRequiredEvents(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Users.Enabled = config.Boolean(true)
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "users.db")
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
	for _, userID := range []int64{7, 8} {
		if err := s.createUserNotification(ctx, userID, "profile_updated", "success", "Profile updated", "Your profile was updated.", "/users/settings"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.createUserNotification(ctx, 7, "password_changed", "success", "Password changed", "Your password was changed.", "/users/settings/security"); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 101; index++ {
		if err := s.createUserNotification(ctx, 7, "profile_updated", "success", "Profile updated", "Your profile was updated.", "/users/settings"); err != nil {
			t.Fatal(err)
		}
	}
	var ownID, otherID string
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM user_notifications WHERE user_id=7`).Scan(&ownID); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM user_notifications WHERE user_id=8`).Scan(&otherID); err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer usr_rw-token")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	response := request(http.MethodGet, "/api/v1/users/notifications?unread=true", "")
	var listed struct {
		Data       []userNotificationRecord `json:"data"`
		Pagination struct {
			Page  int `json:"page"`
			Limit int `json:"limit"`
			Total int `json:"total"`
			Pages int `json:"pages"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode own unread notifications: %v", err)
	}
	seenOwn, seenOther := false, false
	for _, item := range listed.Data {
		seenOwn = seenOwn || item.ID == ownID
		seenOther = seenOther || item.ID == otherID
	}
	if response.Code != http.StatusOK || !seenOwn || seenOther || listed.Pagination.Page != 1 || listed.Pagination.Limit != 250 || listed.Pagination.Total != 100 || listed.Pagination.Pages != 1 {
		t.Fatalf("GET own unread notifications = %d own=%q other=%q data=%#v pagination=%#v", response.Code, ownID, otherID, listed.Data, listed.Pagination)
	}
	page := request(http.MethodGet, "/api/v1/users/notifications?page=2&limit=1", "")
	pageBody := compactJSONBody(page.Body.Bytes())
	if page.Code != http.StatusOK || !strings.Contains(pageBody, `"pagination":{"limit":1,"page":2,"pages":100,"total":100}`) || !strings.Contains(pageBody, `"data":[`) {
		t.Fatalf("GET notification page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	lastPage := request(http.MethodGet, "/api/v1/users/notifications?page=100&limit=1", "")
	var lastPageResponse struct {
		Data       []userNotificationRecord `json:"data"`
		Pagination struct {
			Total int `json:"total"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(lastPage.Body.Bytes(), &lastPageResponse); err != nil || lastPage.Code != http.StatusOK || len(lastPageResponse.Data) != 1 || lastPageResponse.Pagination.Total != 100 {
		t.Fatalf("GET notification history at retention boundary = %d data=%d pagination=%#v error=%v", lastPage.Code, len(lastPageResponse.Data), lastPageResponse.Pagination, err)
	}
	pageBeyondRetention := request(http.MethodGet, "/api/v1/users/notifications?page=101&limit=1", "")
	var beyondResponse struct {
		Data []userNotificationRecord `json:"data"`
	}
	if err := json.Unmarshal(pageBeyondRetention.Body.Bytes(), &beyondResponse); err != nil || pageBeyondRetention.Code != http.StatusOK || len(beyondResponse.Data) != 0 {
		t.Fatalf("GET notification page beyond retention = %d data=%d error=%v", pageBeyondRetention.Code, len(beyondResponse.Data), err)
	}
	if invalid := request(http.MethodGet, "/api/v1/users/notifications?limit=251", ""); invalid.Code != http.StatusBadRequest || !strings.Contains(invalid.Body.String(), "pagination") {
		t.Fatalf("GET invalid notification page = %d %s", invalid.Code, compactJSONBody(invalid.Body.Bytes()))
	}
	localizedRequest := httptest.NewRequest(http.MethodGet, "/api/v1/users/notifications?limit=251", nil)
	localizedRequest.Header.Set("Authorization", "Bearer usr_rw-token")
	localizedRequest.Header.Set("Accept", "application/json")
	localizedRequest.Header.Set("Accept-Language", "fr")
	localizedResponse := httptest.NewRecorder()
	s.router.ServeHTTP(localizedResponse, localizedRequest)
	if localizedResponse.Code != http.StatusBadRequest || !strings.Contains(localizedResponse.Body.String(), "Les paramètres de pagination des notifications sont invalides.") {
		t.Fatalf("French notification API error = %d %s", localizedResponse.Code, compactJSONBody(localizedResponse.Body.Bytes()))
	}
	for _, value := range []string{"yes", "on", "enabled"} {
		if response := request(http.MethodGet, "/api/v1/users/notifications?unread="+value, ""); response.Code != http.StatusOK {
			t.Errorf("GET unread notifications with %q = %d %s", value, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
	if response := request(http.MethodGet, "/api/v1/users/notifications?unread=perhaps", ""); response.Code != http.StatusBadRequest {
		t.Errorf("GET unread notifications with invalid boolean = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	} else if !strings.Contains(response.Body.String(), "One or more notification preferences are invalid") {
		t.Errorf("invalid unread filter did not use a localized API message: %s", compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodPost, "/api/v1/users/notifications/"+otherID+"/read", ""); response.Code != http.StatusNotFound {
		t.Fatalf("mark another user's notification read = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodPost, "/api/v1/users/notifications/"+ownID+"/read", ""); response.Code != http.StatusOK {
		t.Fatalf("mark own notification read = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = request(http.MethodGet, "/api/v1/users/notifications/preferences", "")
	var preferencesResponse struct {
		OK   bool `json:"ok"`
		Data struct {
			Notifications userNotificationPreferences `json:"notifications"`
			Required      []string                    `json:"required"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &preferencesResponse); err != nil || response.Code != http.StatusOK || !preferencesResponse.OK || !preferencesResponse.Data.Notifications.WebUI["login_alert"] || !containsString(preferencesResponse.Data.Required, "login_alert") {
		t.Fatalf("GET notification preferences = %d %s, decode error %v", response.Code, compactJSONBody(response.Body.Bytes()), err)
	}
	response = request(http.MethodPatch, "/api/v1/users/notifications/preferences", `{"notifications":{"webui":{"profile_updated":false}}}`)
	if err := json.Unmarshal(response.Body.Bytes(), &preferencesResponse); err != nil || response.Code != http.StatusOK || preferencesResponse.Data.Notifications.WebUI["profile_updated"] {
		t.Fatalf("PATCH notification preferences = %d %s, decode error %v", response.Code, compactJSONBody(response.Body.Bytes()), err)
	}
	if response := request(http.MethodPatch, "/api/v1/users/notifications/preferences", `{"notifications":{"webui":{"login_alert":false}}}`); response.Code != http.StatusBadRequest || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"code":"VALIDATION_FAILED"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `notifications.webui.login_alert`) {
		t.Fatalf("disable required security preference = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodPost, "/api/v1/users/notifications/read-all", ""); response.Code != http.StatusOK {
		t.Fatalf("mark all notifications read = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := request(http.MethodDelete, "/api/v1/users/notifications", ""); response.Code != http.StatusOK {
		t.Fatalf("clear notification center = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var remaining int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id=7`).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("caller notification count after clear = %d, error %v", remaining, err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id=8`).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("other user notification count after clear = %d, error %v", remaining, err)
	}
}
