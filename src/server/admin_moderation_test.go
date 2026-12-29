package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
)

type adminModerationTestMFAAuth struct {
	panelTestAuth
	manager interface {
		DisableUserMFAByAdmin(context.Context, int64) (int, error)
	}
}

func (a adminModerationTestMFAAuth) DisableUserMFAByAdmin(ctx context.Context, userID int64) (int, error) {
	return a.manager.DisableUserMFAByAdmin(ctx, userID)
}

func TestModeratedUserStatus(t *testing.T) {
	tests := []struct {
		name     string
		enabled  int
		verified int
		disabled int
		deleted  bool
		want     string
	}{
		{name: "active", enabled: 1, verified: 1, want: "active"},
		{name: "pending verification", verified: 0, want: "pending_verification"},
		{name: "disabled", verified: 1, disabled: 1, want: "disabled"},
		{name: "deleted", verified: 1, deleted: true, want: "deleted"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := moderatedUserStatus(test.enabled, test.verified, test.disabled, test.deleted); got != test.want {
				t.Fatalf("moderatedUserStatus() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestAdminModerationAPIStateAndActivity(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	server.cfg.Server.Users.Enabled = config.Boolean(true)
	now := time.Now().UTC().Unix()
	result, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,role,enabled,verified,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)`, "moderated-user", "member@example.test", "hash", "user", 1, 1, now, now)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO user_sessions (id,user_id,ip_address,created_at,expires_at,last_active) VALUES (?,?,?,?,?,?)`, "moderated-session", userID, "192.0.2.1", now, now+3600, now); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/server/administration/moderation/users/" + strconv.FormatInt(userID, 10)
	response := allowlistAPIRequest(server, http.MethodPost, base+"/disable", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"status":"disabled"`) {
		t.Fatalf("disable user = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var enabled, disabled, sessions int
	if err := testUsersStore(t, db).QueryRow(`SELECT enabled,moderation_disabled FROM users WHERE id=?`, userID).Scan(&enabled, &disabled); err != nil || enabled != 0 || disabled != 1 {
		t.Fatalf("disabled account state = enabled:%d disabled:%d err:%v", enabled, disabled, err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_sessions WHERE user_id=?`, userID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("sessions after disable = %d, err:%v", sessions, err)
	}
	var suspensionNotifications int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id=? AND title='Account suspended'`, userID).Scan(&suspensionNotifications); err != nil || suspensionNotifications != 1 {
		t.Fatalf("suspension notifications after disable = %d, err:%v", suspensionNotifications, err)
	}
	response = allowlistAPIRequest(server, http.MethodPost, base+"/disable", "")
	if response.Code != http.StatusOK {
		t.Fatalf("repeated disable user = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id=? AND title='Account suspended'`, userID).Scan(&suspensionNotifications); err != nil || suspensionNotifications != 1 {
		t.Fatalf("repeated disable created %d suspension notifications, err:%v", suspensionNotifications, err)
	}
	response = allowlistAPIRequest(server, http.MethodPost, base+"/enable", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"status":"active"`) {
		t.Fatalf("enable user = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if err := server.recordUserActivity(context.Background(), "moderated-user", "failed"); err != nil {
		t.Fatal(err)
	}
	if err := server.recordUserAPIRequest(context.Background(), userID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	response = allowlistAPIRequest(server, http.MethodGet, base, "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"event":"login_failed"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"request_count":1`) || strings.Contains(compactJSONBody(response.Body.Bytes()), "member@example.test") {
		t.Fatalf("moderation detail = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodDelete, base, `{"confirm":true,"username":"moderated-user","reason":"confirmed abuse report"}`)
	if response.Code != http.StatusAccepted || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"status":"deleted"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"purge_after":`) {
		t.Fatalf("schedule deletion = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminModerationCanDisableUserTOTPAndRecoveryKeys(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	server.cfg.Server.Users.Enabled = config.Boolean(true)
	manager, err := auth.New(db, server.cfg)
	if err != nil {
		t.Fatal(err)
	}
	server.auth = adminModerationTestMFAAuth{panelTestAuth: panelTestAuth{}, manager: manager}
	now := time.Now().UTC().Unix()
	result, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,role,enabled,verified,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)`, "mfa-moderation-target", "mfa-target@example.test", "hash", "user", 1, 1, now, now)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO totp_secrets (user_type,user_id,secret,state) VALUES ('user',?,'encrypted:v1','active')`, []any{userID}},
		{`INSERT INTO recovery_keys (user_type,user_id,set_id,key_hash,state) VALUES ('user',?,'set-1','recovery-hash','active')`, []any{userID}},
		{`INSERT INTO passkeys (id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state) VALUES ('mfa-passkey','credential-mfa-passkey','user',?,'security key','cHVibGlj','mail.example.test','{}','active')`, []any{userID}},
		{`INSERT INTO user_sessions (id,user_id,ip_address,created_at,expires_at,last_active) VALUES ('mfa-session',?,'192.0.2.8',?,?,?)`, []any{userID, now, now + 3600, now}},
	} {
		if _, err := testUsersStore(t, db).Exec(statement.query, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	base := "/api/v1/server/administration/moderation/users/" + strconv.FormatInt(userID, 10) + "/2fa/disable"
	response := allowlistAPIRequest(server, http.MethodPost, base, `{"confirm":true,"username":"wrong-user","reason":"support ticket CASE-4812"}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("wrong username confirmation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodPost, base, `{"confirm":true,"username":"mfa-moderation-target","reason":"support ticket CASE-4812 identity verified"}`)
	body := compactJSONBody(response.Body.Bytes())
	if response.Code != http.StatusOK || !strings.Contains(body, `"totp_enabled":false`) || !strings.Contains(body, `"passkey_count":1`) || !strings.Contains(body, `"mfa_enabled":true`) {
		t.Fatalf("disable moderated user MFA = %d %s", response.Code, body)
	}
	for _, query := range []string{
		`SELECT COUNT(*) FROM totp_secrets WHERE user_type='user' AND user_id=?`,
		`SELECT COUNT(*) FROM recovery_keys WHERE user_type='user' AND user_id=?`,
		`SELECT COUNT(*) FROM user_sessions WHERE user_id=?`,
	} {
		var count int
		if err := testUsersStore(t, db).QueryRow(query, userID).Scan(&count); err != nil || count != 0 {
			t.Errorf("rows for %q = %d, err=%v", query, count, err)
		}
	}
	var passkeys int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM passkeys WHERE user_type='user' AND user_id=? AND state='active'`, userID).Scan(&passkeys); err != nil || passkeys != 1 {
		t.Fatalf("passkeys remaining = %d, err=%v", passkeys, err)
	}
}

func TestAdminModerationPagesRenderListAndUserDetails(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	server.cfg.Server.Users.Enabled = config.Boolean(true)
	now := time.Now().UTC().Unix()
	result, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,role,enabled,verified,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)`, "moderation-page-user", "private@example.test", "hash", "user", 1, 1, now, now)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.recordUserActivity(context.Background(), "moderation-page-user", "success"); err != nil {
		t.Fatal(err)
	}
	if err := server.recordUserAPIRequest(context.Background(), userID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/server/administration/moderation/users", "/server/administration/moderation/users/" + strconv.FormatInt(userID, 10)} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "moderation-page-user") {
			t.Fatalf("GET %s = %d %s", path, response.Code, compactJSONBody(response.Body.Bytes()))
		}
		if strings.Contains(compactJSONBody(response.Body.Bytes()), "private@example.test") {
			t.Fatalf("moderation page exposed an email address: %s", compactJSONBody(response.Body.Bytes()))
		}
		if strings.HasSuffix(path, "/"+strconv.FormatInt(userID, 10)) && (!strings.Contains(compactJSONBody(response.Body.Bytes()), `action="/server/administration/moderation/users/`+strconv.FormatInt(userID, 10)+`/disable"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `action="/server/administration/moderation/users/`+strconv.FormatInt(userID, 10)+`/delete"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `action="/server/administration/moderation/users/`+strconv.FormatInt(userID, 10)+`/password-reset"`)) {
			t.Fatalf("user detail lacks distinct status, deletion, and password reset forms: %s", compactJSONBody(response.Body.Bytes()))
		}
		if strings.HasSuffix(path, "/"+strconv.FormatInt(userID, 10)) && (!strings.Contains(compactJSONBody(response.Body.Bytes()), `action="/server/administration/moderation/users/`+strconv.FormatInt(userID, 10)+`/2fa/disable"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `name="current_password"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Verification channel and ticket/reference")) {
			t.Fatalf("user detail lacks fresh-authenticated two-factor moderation controls: %s", compactJSONBody(response.Body.Bytes()))
		}
	}
	response := allowlistAPIRequest(server, http.MethodGet, "/api/v1/server/administration/moderation/users", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "moderation-page-user") {
		t.Fatalf("GET moderation list API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminModerationPasswordResetRequiresVerifiedEmailAndSendsAdminTemplate(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	useEmailTemplateConfig(t)
	server, db := newRecoveryTestServer(t)
	port, messages := startRegistrationSMTP(t)
	server.cfg.Server.PublicOrigin = "https://example.com"
	server.cfg.Server.FQDN = "example.com"
	server.cfg.Server.Notifications.Email.Enabled = config.Boolean(true)
	server.cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	server.cfg.Server.Notifications.Email.SMTP.Port = port
	server.cfg.Server.Notifications.Email.SMTP.TLS = "none"
	server.cfg.Server.Notifications.Email.From.Name = "Postelyra"
	server.cfg.Server.Notifications.Email.From.Email = "no-reply@example.com"
	server.setEmailTransportAvailable(false)
	now := time.Now().UTC().Unix()
	result, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,role,enabled,verified,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)`, "reset-target", "reset-target@example.test", "hash", "user", 1, 0, now, now)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/server/administration/moderation/users/" + strconv.FormatInt(userID, 10) + "/password-reset"
	response := allowlistAPIRequest(server, http.MethodPost, base, `{"reason":"ééééééééé"}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("nine-character reason = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodPost, base, `{"reason":"User requested help"}`)
	if response.Code != http.StatusConflict || !strings.Contains(compactJSONBody(response.Body.Bytes()), "EMAIL_NOT_VERIFIED") {
		t.Fatalf("unverified account reset = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var tokenCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM password_resets`).Scan(&tokenCount); err != nil || tokenCount != 0 {
		t.Fatalf("unverified email created %d reset tokens, err=%v", tokenCount, err)
	}
	var resetNotices int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id=? AND title='Password reset required'`, userID).Scan(&resetNotices); err != nil || resetNotices != 0 {
		t.Fatalf("unverified email created %d reset notices, err=%v", resetNotices, err)
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE users SET verified=1 WHERE id=?`, userID); err != nil {
		t.Fatal(err)
	}
	server.setEmailTransportAvailable(true)
	response = allowlistAPIRequest(server, http.MethodPost, base, `{"reason":"User requested help"}`)
	body := compactJSONBody(response.Body.Bytes())
	if response.Code != http.StatusAccepted || !strings.Contains(body, `"sent":true`) || strings.Contains(body, "reset-target@example.test") || strings.Contains(body, "reset_link") || strings.Contains(body, "token") {
		t.Fatalf("verified account reset = %d %s", response.Code, body)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id=? AND title='Password reset required'`, userID).Scan(&resetNotices); err != nil || resetNotices != 1 {
		t.Fatalf("password reset notices after admin request = %d, err=%v", resetNotices, err)
	}
	email := receiveSMTPMessage(t, messages)
	if !strings.Contains(strings.ToLower(email), "administrator") || !strings.Contains(email, "reset-target@example.test") || !strings.Contains(email, "/server/auth/password/reset?token=") || strings.Contains(email, "Request IP:") {
		t.Fatalf("admin reset notification missing expected content: %s", email)
	}
	var storedHash, userType string
	var storedID, expires int64
	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash,user_type,user_id,expires_at FROM password_resets`).Scan(&storedHash, &userType, &storedID, &expires); err != nil {
		t.Fatal(err)
	}
	if len(storedHash) != 64 || userType != "user" || storedID != userID || expires <= time.Now().Unix() || strings.Contains(email, storedHash) {
		t.Fatalf("reset token storage is invalid: hash=%q type=%q id=%d expires=%d", storedHash, userType, storedID, expires)
	}
	pagePath := "/server/administration/moderation/users/" + strconv.FormatInt(userID, 10) + "/password-reset"
	invalidForm := httptest.NewRequest(http.MethodPost, "http://example.com"+pagePath, strings.NewReader("reason=User+requested+help"))
	invalidForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidForm.Header.Set("X-Test-Identity", "admin")
	invalidResponse := httptest.NewRecorder()
	server.router.ServeHTTP(invalidResponse, invalidForm)
	if invalidResponse.Code != http.StatusForbidden {
		t.Fatalf("password reset form without CSRF = %d %s", invalidResponse.Code, invalidResponse.Body.String())
	}
	form := url.Values{"csrf_token": {"csrf"}, "reason": {"User requested help"}}
	request := httptest.NewRequest(http.MethodPost, "http://example.com"+pagePath, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("X-Test-Identity", "admin")
	pageResponse := httptest.NewRecorder()
	server.router.ServeHTTP(pageResponse, request)
	if pageResponse.Code != http.StatusSeeOther || pageResponse.Header().Get("Location") != "/server/administration/moderation/users/"+strconv.FormatInt(userID, 10) {
		t.Fatalf("password reset form = %d %s location=%q", pageResponse.Code, pageResponse.Body.String(), pageResponse.Header().Get("Location"))
	}
	if pageEmail := receiveSMTPMessage(t, messages); !strings.Contains(strings.ToLower(pageEmail), "administrator") {
		t.Fatalf("password reset page used the wrong email template: %s", pageEmail)
	}
}

func TestAdminModerationOrganizationsAPIAndPurge(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	now := time.Now().UTC().Unix()
	for _, slug := range []string{"moderated-alpha", "moderated-beta"} {
		var description any = "description"
		if slug == "moderated-beta" {
			description = nil
		}
		if _, err := testUsersStore(t, db).Exec(`INSERT INTO orgs(slug,name,description,visibility,owner_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`, slug, "Private Org "+slug, description, "private", 8, now, now); err != nil {
			t.Fatal(err)
		}
	}
	base := "/api/v1/server/administration/moderation/orgs"
	response := allowlistAPIRequest(server, http.MethodGet, base+"?limit=1&q=MODERATED-", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"next_cursor":"`) || strings.Contains(compactJSONBody(response.Body.Bytes()), "description") || strings.Contains(compactJSONBody(response.Body.Bytes()), "email") {
		t.Fatalf("organization list = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(username,email,password,role,enabled,verified,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`, "private-owner", "private@example.test", "hash", "user", 1, 1, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO org_members(org_id,user_id,role,created_at) SELECT id,1,'owner',? FROM orgs WHERE slug='moderated-alpha'`, now); err != nil {
		t.Fatal(err)
	}
	response = allowlistAPIRequest(server, http.MethodGet, base+"/moderated-alpha", "")
	if response.Code != http.StatusOK || strings.Contains(compactJSONBody(response.Body.Bytes()), "private@example.test") || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"member_count":1`) {
		t.Fatalf("organization detail = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodGet, base+"/moderated-beta", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"description":""`) {
		t.Fatalf("organization detail with a null description = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	for _, path := range []string{"/server/administration/moderation/orgs", "/server/administration/moderation/orgs/moderated-alpha", "/server/administration/moderation/orgs/moderated-beta"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Accept", "text/html")
		page := httptest.NewRecorder()
		server.router.ServeHTTP(page, request)
		if page.Code != http.StatusOK || strings.Contains(compactJSONBody(page.Body.Bytes()), "private@example.test") {
			t.Fatalf("moderation page GET %s = %d %s", path, page.Code, compactJSONBody(page.Body.Bytes()))
		}
		if path == "/server/administration/moderation/orgs/moderated-alpha" && (!strings.Contains(compactJSONBody(page.Body.Bytes()), "Schedule permanent deletion") || !strings.Contains(compactJSONBody(page.Body.Bytes()), `action="/server/administration/moderation/orgs/moderated-alpha/delete"`) || !strings.Contains(compactJSONBody(page.Body.Bytes()), `name="csrf_token"`)) {
			t.Fatalf("organization detail lacks deletion form or CSRF token: %s", compactJSONBody(page.Body.Bytes()))
		}
	}
	response = allowlistAPIRequest(server, http.MethodPost, base+"/moderated-alpha/disable", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"status":"disabled"`) {
		t.Fatalf("disable organization = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodPost, base+"/moderated-alpha/disable", "")
	if response.Code != http.StatusOK {
		t.Fatalf("idempotent disable = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodDelete, base+"/moderated-alpha", `{"confirm":true,"slug":"moderated-alpha","reason":"confirmed policy violation"}`)
	if response.Code != http.StatusAccepted || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"status":"deleted"`) {
		t.Fatalf("schedule organization purge = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodDelete, base+"/moderated-alpha", `{"confirm":true,"slug":"moderated-alpha","reason":"confirmed policy violation"}`)
	if response.Code != http.StatusConflict {
		t.Fatalf("repeat organization deletion = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE orgs SET deleted_at=? WHERE slug='moderated-alpha'`, now-1); err != nil {
		t.Fatal(err)
	}
	if err := server.cleanupModeratedOrganizations(context.Background()); err != nil {
		t.Fatal(err)
	}
	var orgs, audits int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM orgs WHERE slug='moderated-alpha'`).Scan(&orgs); err != nil || orgs != 0 {
		t.Fatalf("purged organization count = %d, err=%v", orgs, err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM org_audit_events WHERE org_slug='moderated-alpha' AND event_type='org.deleted'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("retained moderation audit count = %d, err=%v", audits, err)
	}
}

func TestAdminOrganizationInviteModerationContract(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	server.cfg.Server.Orgs.Creation.Mode = "invite"
	base := "/api/v1/server/administration/moderation/orgs/invites"
	response := allowlistAPIRequest(server, http.MethodPost, base, `{"label":"Quarterly rollout","expires_in_days":3}`)
	if response.Code != http.StatusCreated || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"code":"ocr_`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"label":"Quarterly rollout"`) {
		t.Fatalf("issue organization code = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var storedHash, storedLabel string
	var expires int64
	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash,label,expires_at FROM org_creation_invites`).Scan(&storedHash, &storedLabel, &expires); err != nil || strings.HasPrefix(storedHash, "ocr_") || storedLabel != "Quarterly rollout" || expires <= time.Now().Unix() {
		t.Fatalf("stored organization code hash=%q label=%q expires=%d err=%v", storedHash, storedLabel, expires, err)
	}
	response = allowlistAPIRequest(server, http.MethodGet, base, "")
	body := compactJSONBody(response.Body.Bytes())
	if response.Code != http.StatusOK || strings.Contains(body, "ocr_") || !strings.Contains(body, "Quarterly rollout") || !strings.Contains(body, "active") {
		t.Fatalf("list organization codes = %d %s", response.Code, body)
	}
	var id int64
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM org_creation_invites`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	response = allowlistAPIRequest(server, http.MethodDelete, base+"/"+strconv.FormatInt(id, 10), "")
	if response.Code != http.StatusNoContent {
		t.Fatalf("revoke organization code = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
