package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
)

type emailSettingsTestAuth struct{ recoveryTestAuth }

func (emailSettingsTestAuth) UserTOTPStatus(context.Context, int64) (bool, int, error) {
	return false, 0, nil
}

func (emailSettingsTestAuth) VerifyTOTP(string, int64, string) error {
	return context.Canceled
}

func (emailSettingsTestAuth) UseRecoveryCode(string, int64, string) error {
	return context.Canceled
}

func TestUserEmailSettingsUpdatesAndClearsNotificationAddress(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	password, err := auth.HashPassword("email settings password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,verified) VALUES ('email-settings-user','account@example.test',?,1)`, password)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	principal := Principal{ID: userID, Kind: "user", Username: "email-settings-user"}
	if err := s.applyUserEmailSettings(context.Background(), httptest.NewRequest(http.MethodPost, "/users/settings/email", nil), principal, userEmailSettingsInput{Operation: "notification", NotificationEmail: "updates@example.test", CurrentPassword: "email settings password"}); err != nil {
		t.Fatalf("save notification address: %v", err)
	}
	var notification string
	var verified int
	if err := testUsersStore(t, db).QueryRow(`SELECT notification_email,notification_email_verified FROM users WHERE id=?`, userID).Scan(&notification, &verified); err != nil || notification != "updates@example.test" || verified != 1 {
		t.Fatalf("notification address = %q verified=%d err=%v", notification, verified, err)
	}
	if err := s.applyUserEmailSettings(context.Background(), httptest.NewRequest(http.MethodPost, "/users/settings/email", nil), principal, userEmailSettingsInput{Operation: "notification", CurrentPassword: "email settings password"}); err != nil {
		t.Fatalf("clear notification address: %v", err)
	}
	var isNull bool
	if err := testUsersStore(t, db).QueryRow(`SELECT notification_email IS NULL,notification_email_verified FROM users WHERE id=?`, userID).Scan(&isNull, &verified); err != nil || !isNull || verified != 1 {
		t.Fatalf("cleared notification address null=%t verified=%d err=%v", isNull, verified, err)
	}
}

func TestUserAccountEmailChangeRequiresPasswordAndAutoVerifiesWithoutSMTP(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.auth = emailSettingsTestAuth{}
	password, err := auth.HashPassword("email settings password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,verified) VALUES ('account-change-user','old@example.test',?,1)`, password)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	principal := Principal{ID: userID, Kind: "user", Username: "account-change-user"}
	request := httptest.NewRequest(http.MethodPost, "/users/settings/email", nil)
	if err := s.applyUserEmailSettings(context.Background(), request, principal, userEmailSettingsInput{Operation: "account", Email: "new@example.test", CurrentPassword: "wrong password"}); err == nil {
		t.Fatal("account email accepted an incorrect current password")
	}
	if err := s.applyUserEmailSettings(context.Background(), request, principal, userEmailSettingsInput{Operation: "account", Email: "new@example.test", CurrentPassword: "email settings password"}); err != nil {
		t.Fatalf("change account email: %v", err)
	}
	var email string
	var verified int
	if err := testUsersStore(t, db).QueryRow(`SELECT email,verified FROM users WHERE id=?`, userID).Scan(&email, &verified); err != nil || email != "new@example.test" || verified != 1 {
		t.Fatalf("changed account email = %q verified=%d err=%v", email, verified, err)
	}
}

func TestUserNotificationVerificationDoesNotChangeAccountEmail(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	password, err := auth.HashPassword("verified user password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,verified) VALUES ('notification-verify-user','account@example.test',?,1)`, password)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE users SET notification_email=?,notification_email_verified=0 WHERE id=?`, "notify@example.test", userID); err != nil {
		t.Fatal(err)
	}
	token := "notification-verification-token-with-enough-entropy"
	digest := sha256.Sum256([]byte(token))
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO email_verifications (token_hash,user_type,user_id,email,purpose,created_at,expires_at) VALUES (?,'user',?,?,'notification',?,?)`, hex.EncodeToString(digest[:]), userID, "notify@example.test", time.Now().Unix(), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/verify/"+token, nil)
	if err := s.verifyUserEmail(request.Context(), request, token); err != nil {
		t.Fatalf("verify notification address: %v", err)
	}
	var account, notification string
	var verified int
	if err := testUsersStore(t, db).QueryRow(`SELECT email,notification_email,notification_email_verified FROM users WHERE id=?`, userID).Scan(&account, &notification, &verified); err != nil || account != "account@example.test" || notification != "notify@example.test" || verified != 1 {
		t.Fatalf("verified addresses account=%q notification=%q verified=%d err=%v", account, notification, verified, err)
	}
	var verificationNotifications int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id=?`, userID).Scan(&verificationNotifications); err != nil || verificationNotifications != 0 {
		t.Fatalf("email verification generated %d user notifications, err=%v", verificationNotifications, err)
	}
}

func TestUserAccountVerificationCommitsPendingAddress(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	password, err := auth.HashPassword("verified user password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,verified) VALUES ('account-verify-user','old@example.test',?,1)`, password)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	token := "account-verification-token-with-enough-entropy"
	digest := sha256.Sum256([]byte(token))
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO email_verifications (token_hash,user_type,user_id,email,purpose,created_at,expires_at) VALUES (?,'user',?,?,'account',?,?)`, hex.EncodeToString(digest[:]), userID, "new@example.test", time.Now().Unix(), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/verify/"+token, nil)
	if err := s.verifyUserEmail(request.Context(), request, token); err != nil {
		t.Fatalf("verify pending account address: %v", err)
	}
	var account string
	if err := testUsersStore(t, db).QueryRow(`SELECT email FROM users WHERE id=?`, userID).Scan(&account); err != nil || account != "new@example.test" {
		t.Fatalf("committed account address = %q err=%v", account, err)
	}
}

func TestUserNotificationEmailChangeKeepsCurrentAddressUntilVerification(t *testing.T) {
	t.Setenv("DOMAIN", "mail.example.test")
	s, db := newRecoveryTestServer(t)
	port, _ := startRegistrationSMTP(t)
	s.cfg.Server.PublicOrigin = "https://mail.example.test"
	s.cfg.Server.FQDN = "mail.example.test"
	s.cfg.Server.Notifications.Email.Enabled = config.Boolean(true)
	s.cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	s.cfg.Server.Notifications.Email.SMTP.Port = port
	s.cfg.Server.Notifications.Email.SMTP.TLS = "none"
	s.cfg.Server.Notifications.Email.From.Email = "no-reply@mail.example.test"
	password, err := auth.HashPassword("notification change password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,verified,notification_email,notification_email_verified) VALUES ('notification-change-user','account@example.test',?,1,'old-notify@example.test',1)`, password)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	principal := Principal{ID: userID, Kind: "user", Username: "notification-change-user"}
	request := httptest.NewRequest(http.MethodPost, "/users/settings/email", nil)
	if err := s.applyUserEmailSettings(context.Background(), request, principal, userEmailSettingsInput{Operation: "notification", NotificationEmail: "new-notify@example.test", CurrentPassword: "notification change password"}); err != nil {
		t.Fatalf("request notification email change: %v", err)
	}
	var current string
	var verified int
	if err := testUsersStore(t, db).QueryRow(`SELECT notification_email,notification_email_verified FROM users WHERE id=?`, userID).Scan(&current, &verified); err != nil || current != "old-notify@example.test" || verified != 1 {
		t.Fatalf("pending notification address replaced current address: email=%q verified=%d err=%v", current, verified, err)
	}
	var tokenHash string
	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash FROM email_verifications WHERE user_type='user' AND user_id=? AND purpose='notification' AND verified_at IS NULL`, userID).Scan(&tokenHash); err != nil || tokenHash == "" {
		t.Fatalf("notification verification token was not stored as a hash: %q err=%v", tokenHash, err)
	}
}

func TestAdminNotificationVerificationDoesNotChangeAccountEmail(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	password, err := auth.HashPassword("verified admin password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := testUsersStore(t, db).Exec(`INSERT INTO admins (username,email,password) VALUES ('notification-verify-admin','admin@example.test',?)`, password)
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE admins SET notification_email=?,notification_email_verified=0 WHERE id=?`, "admin-notify@example.test", adminID); err != nil {
		t.Fatal(err)
	}
	token := "admin-notification-verification-token-entropy"
	digest := sha256.Sum256([]byte(token))
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO email_verifications (token_hash,user_type,user_id,email,purpose,created_at,expires_at) VALUES (?,'admin',?,?,'notification',?,?)`, hex.EncodeToString(digest[:]), adminID, "admin-notify@example.test", time.Now().Unix(), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/verify/"+token, nil)
	if err := s.verifyUserEmail(request.Context(), request, token); err != nil {
		t.Fatalf("verify admin notification address: %v", err)
	}
	var account, notification string
	var verified int
	if err := testUsersStore(t, db).QueryRow(`SELECT email,notification_email,notification_email_verified FROM admins WHERE id=?`, adminID).Scan(&account, &notification, &verified); err != nil || account != "admin@example.test" || notification != "admin-notify@example.test" || verified != 1 {
		t.Fatalf("verified admin addresses account=%q notification=%q verified=%d err=%v", account, notification, verified, err)
	}
}

func TestUserEmailSettingsPageRendersAddressesAndRequiresCSRF(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.auth = emailSettingsTestAuth{}
	password, err := auth.HashPassword("email settings page password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (id,username,email,password,verified,notification_email,notification_email_verified) VALUES (7,'email-page-user','page@example.test',?,1,'alerts@example.test',1)`, password); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodGet, "/users/settings/email", nil)
	request.Header.Set("X-Test-Identity", "user")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("User-Agent", "Mozilla/5.0")
	response := httptest.NewRecorder()
	s.handleUserEmailSettingsPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("email settings page status = %d, body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	for _, value := range []string{"Account email", "page@example.test", "Notification email", "alerts@example.test", "Verified"} {
		if !strings.Contains(compactJSONBody(response.Body.Bytes()), value) {
			t.Errorf("email settings page omitted %q from body: %s", value, compactJSONBody(response.Body.Bytes()))
		}
	}

	request = httptest.NewRequest(http.MethodPost, "/users/settings/email/notification", strings.NewReader("email=next%40example.test&current_password=email+settings+page+password&csrf_token=invalid"))
	request.Header.Set("X-Test-Identity", "user")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	s.handleUserEmailSettingsPage(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("email settings POST without a valid CSRF token = %d, want 403", response.Code)
	}
	var notification string
	if err := testUsersStore(t, db).QueryRow(`SELECT notification_email FROM users WHERE id=7`).Scan(&notification); err != nil || notification != "alerts@example.test" {
		t.Fatalf("CSRF-rejected request changed notification email to %q, err=%v", notification, err)
	}
}

func TestUserEmailSettingsPageUpdatesNotificationAddress(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.auth = emailSettingsTestAuth{}
	password, err := auth.HashPassword("email settings page password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (id,username,email,password,verified) VALUES (7,'email-page-user','page@example.test',?,1)`, password); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/users/settings/email/notification", strings.NewReader("email=next%40example.test&current_password=email+settings+page+password&csrf_token=csrf"))
	request.Header.Set("X-Test-Identity", "user")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	s.handleUserEmailSettingsPage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/settings/email?saved=notification" {
		t.Fatalf("email settings POST = %d, Location=%q, body=%s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
	var notification string
	var verified int
	if err := testUsersStore(t, db).QueryRow(`SELECT notification_email,notification_email_verified FROM users WHERE id=7`).Scan(&notification, &verified); err != nil || notification != "next@example.test" || verified != 1 {
		t.Fatalf("updated notification address = %q, verified=%d, err=%v", notification, verified, err)
	}
}

func TestUserEmailSettingsAPIAuthenticationMethodsAndUpdate(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	password, err := auth.HashPassword("email settings API password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (id,username,email,password,verified) VALUES (7,'email-api-user','api@example.test',?,1)`, password); err != nil {
		t.Fatal(err)
	}
	apiRequest := func(method, body string, authenticated bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "/api/v1/users/settings/email", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		if authenticated {
			request = request.WithContext(context.WithValue(request.Context(), apiPrincipalContextKey{}, Principal{ID: 7, Username: "email-api-user", Kind: "user", Scope: "read-write"}))
		}
		response := httptest.NewRecorder()
		s.handleUserEmailSettingsAPI(response, request)
		return response
	}

	if response := apiRequest(http.MethodGet, "", false); response.Code != http.StatusForbidden {
		t.Errorf("unauthenticated email API GET = %d, want 403", response.Code)
	}
	if response := apiRequest(http.MethodGet, "", true); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"account_email":"api@example.test"`) {
		t.Errorf("email API GET = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := apiRequest(http.MethodPost, "{}", true); response.Code != http.StatusMethodNotAllowed {
		t.Errorf("email API POST = %d, want 405", response.Code)
	}
	if response := apiRequest(http.MethodPatch, "{", true); response.Code != http.StatusBadRequest {
		t.Errorf("email API invalid JSON PATCH = %d, want 400", response.Code)
	}
	if response := apiRequest(http.MethodPatch, `{"operation":"notification","notification_email":"api-alerts@example.test","current_password":"incorrect"}`, true); response.Code != http.StatusBadRequest {
		t.Errorf("email API notification PATCH with incorrect password = %d, want 400", response.Code)
	}
	var unchanged sql.NullString
	if err := testUsersStore(t, db).QueryRow(`SELECT notification_email FROM users WHERE id=7`).Scan(&unchanged); err != nil || unchanged.Valid {
		t.Fatalf("incorrect password changed notification email: %#v err=%v", unchanged, err)
	}
	response := apiRequest(http.MethodPatch, `{"operation":"notification","notification_email":"api-alerts@example.test","current_password":"email settings API password"}`, true)
	if response.Code != http.StatusOK {
		t.Fatalf("email API notification PATCH = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			NotificationEmail string `json:"notification_email"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || !result.OK || result.Data.NotificationEmail != "api-alerts@example.test" {
		t.Fatalf("email API PATCH response = %#v, err=%v", result, err)
	}
}
