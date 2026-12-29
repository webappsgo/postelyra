package server

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestValidRegularUsername(t *testing.T) {
	tests := []struct {
		username string
		valid    bool
	}{
		{username: "ab", valid: true},
		{username: "mail-admin7", valid: true},
		{username: "a", valid: false},
		{username: "-name", valid: false},
		{username: "name-", valid: false},
		{username: "two--hyphens", valid: false},
		{username: "Upper", valid: false},
		{username: "has space", valid: false},
		{username: "administration", valid: false},
	}
	for _, test := range tests {
		t.Run(test.username, func(t *testing.T) {
			if got := validRegularUsername(test.username); got != test.valid {
				t.Fatalf("validRegularUsername(%q) = %t, want %t", test.username, got, test.valid)
			}
		})
	}
}

func TestAdminInvitePageCreatesAndRevokesSingleUseLink(t *testing.T) {
	server, db := newAllowlistTestServer(t, true)
	page := "/server/administration/users/invites"
	request := httptest.NewRequest(http.MethodGet, page, nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Create an invitation") || !strings.Contains(response.Body.String(), `name="expires_at"`) || !strings.Contains(response.Body.String(), `name="role"`) {
		t.Fatalf("GET invite page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	request = httptest.NewRequest(http.MethodPost, page, strings.NewReader("csrf_token=csrf&username=page-invite&expires_at="+url.QueryEscape(expiresAt)+"&role=user"))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "text/html")
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != page {
		t.Fatalf("POST invite page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != deliveryCookieName || cookies[0].Path != page || !cookies[0].HttpOnly || cookies[0].MaxAge != 60 || strings.Contains(cookies[0].Value, "/server/auth/invite/user/") {
		t.Fatalf("one-time invite delivery cookie = %#v", cookies)
	}
	nonce, err := base64.RawURLEncoding.DecodeString(cookies[0].Value)
	if err != nil || len(nonce) != 32 {
		t.Fatalf("delivery cookie does not contain a 32-byte nonce: %v", err)
	}
	digest := sha256.Sum256(nonce)
	var encrypted string
	if err := testServerStore(t, db).QueryRow(`SELECT value_enc FROM delivery_views WHERE id_hash=?`, hex.EncodeToString(digest[:])).Scan(&encrypted); err != nil || !strings.HasPrefix(encrypted, "enc:v1:") {
		t.Fatalf("delivery value was not encrypted at rest: encrypted=%q err=%v", encrypted, err)
	}
	delivery := httptest.NewRequest(http.MethodGet, page, nil)
	delivery.AddCookie(cookies[0])
	delivery.Header.Set("X-Test-Identity", "admin")
	delivery.Header.Set("Accept", "text/html")
	deliveryResponse := httptest.NewRecorder()
	server.router.ServeHTTP(deliveryResponse, delivery)
	if deliveryResponse.Code != http.StatusOK || !strings.Contains(deliveryResponse.Body.String(), "/server/auth/invite/user/") || !strings.Contains(deliveryResponse.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("one-time invite delivery page = %d %s", deliveryResponse.Code, compactJSONBody(deliveryResponse.Body.Bytes()))
	}
	if err := testServerStore(t, db).QueryRow(`SELECT id_hash FROM delivery_views WHERE id_hash=?`, hex.EncodeToString(digest[:])).Scan(new(string)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("delivery row was not removed after being consumed: %v", err)
	}
	replay := httptest.NewRequest(http.MethodGet, page, nil)
	replay.Header.Set("X-Test-Identity", "admin")
	replay.Header.Set("Accept", "text/html")
	replayResponse := httptest.NewRecorder()
	server.router.ServeHTTP(replayResponse, replay)
	if strings.Contains(replayResponse.Body.String(), "/server/auth/invite/user/") {
		t.Fatal("invite link was displayed again after consuming its one-use cookie")
	}
	var inviteID int64
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM invites WHERE username=?`, "page-invite").Scan(&inviteID); err != nil {
		t.Fatal(err)
	}
	revoke := httptest.NewRequest(http.MethodPost, page+"/"+strconv.FormatInt(inviteID, 10)+"/revoke", strings.NewReader("csrf_token=csrf"))
	revoke.Header.Set("X-Test-Identity", "admin")
	revoke.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, revoke)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "revoked=1") {
		t.Fatalf("revoke invitation = %d location=%q body=%s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
}

func TestInviteExpiryFromDuration(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, test := range []struct {
		value    string
		accepted bool
		duration time.Duration
	}{
		{value: "1h", accepted: true, duration: time.Hour},
		{value: "6h", accepted: true, duration: 6 * time.Hour},
		{value: "24h", accepted: true, duration: 24 * time.Hour},
		{value: "48h", accepted: true, duration: 48 * time.Hour},
		{value: "168h", accepted: true, duration: 7 * 24 * time.Hour},
		{value: "2h", accepted: false},
		{value: "", accepted: false},
	} {
		t.Run(test.value, func(t *testing.T) {
			got, err := inviteExpiryFromDuration(test.value, now)
			if (err == nil) != test.accepted {
				t.Fatalf("inviteExpiryFromDuration(%q) error = %v, accepted = %t", test.value, err, test.accepted)
			}
			if test.accepted && !got.Equal(now.Add(test.duration)) {
				t.Fatalf("invite expiry = %s, want %s", got, now.Add(test.duration))
			}
		})
	}
}

func TestInviteCodeHashRejectsInvalidLength(t *testing.T) {
	for _, value := range []string{"", "short", string(make([]byte, 129))} {
		if _, _, err := inviteCodeHash(value); err == nil {
			t.Fatalf("inviteCodeHash accepted token of length %d", len(value))
		}
	}
}

func TestRegularUserInviteAPIValidatesAndConsumesSingleUseInvite(t *testing.T) {
	server, _ := newAllowlistTestServer(t, true)
	base := "/api/v1/server/administration/users/invites"
	created := allowlistAPIRequest(server, http.MethodPost, base, `{"username":"new-member","expires_at":null}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create invite = %d %s", created.Code, compactJSONBody(created.Body.Bytes()))
	}
	var envelope struct {
		Data struct {
			ID   int64  `json:"id"`
			Code string `json:"code"`
			Role string `json:"role"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &envelope); err != nil || envelope.Data.ID < 1 || envelope.Data.Code == "" || envelope.Data.Role != "user" {
		t.Fatalf("created invite response = %s, err=%v", compactJSONBody(created.Body.Bytes()), err)
	}
	invalidRole := allowlistAPIRequest(server, http.MethodPost, base, `{"username":"invalid-role","role":"server-admin","expires_at":null}`)
	if invalidRole.Code != http.StatusUnprocessableEntity {
		t.Fatalf("create invite with invalid role = %d %s", invalidRole.Code, compactJSONBody(invalidRole.Body.Bytes()))
	}
	listed := allowlistAPIRequest(server, http.MethodGet, base, "")
	if listed.Code != http.StatusOK || !strings.Contains(compactJSONBody(listed.Body.Bytes()), `"username":"new-member"`) {
		t.Fatalf("list invites = %d %s", listed.Code, compactJSONBody(listed.Body.Bytes()))
	}
	detailPath := base + "/" + strconv.FormatInt(envelope.Data.ID, 10)
	detail := allowlistAPIRequest(server, http.MethodGet, detailPath, "")
	if detail.Code != http.StatusOK || !strings.Contains(compactJSONBody(detail.Body.Bytes()), `"username":"new-member"`) {
		t.Fatalf("get invite detail = %d %s", detail.Code, compactJSONBody(detail.Body.Bytes()))
	}
	validationPath := "/api/v1/server/auth/invite/user/" + envelope.Data.Code
	validated := allowlistAPIRequest(server, http.MethodGet, validationPath, "")
	if validated.Code != http.StatusOK || !strings.Contains(compactJSONBody(validated.Body.Bytes()), `"username":"new-member"`) {
		t.Fatalf("validate invite = %d %s", validated.Code, compactJSONBody(validated.Body.Bytes()))
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/auth/invite/user/"+envelope.Data.Code, nil)
	pageRequest.Header.Set("Accept", "text/html")
	pageResponse := httptest.NewRecorder()
	server.router.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), "new-member") {
		t.Fatalf("render invite page = %d %s", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}
	accepted := allowlistAPIRequest(server, http.MethodPost, validationPath, `{"email":"new-member@example.test","password":"valid member password"}`)
	if accepted.Code != http.StatusCreated || !strings.Contains(compactJSONBody(accepted.Body.Bytes()), `"status":"active"`) {
		t.Fatalf("accept invite = %d %s", accepted.Code, compactJSONBody(accepted.Body.Bytes()))
	}
	if strings.Contains(compactJSONBody(accepted.Body.Bytes()), "new-member@example.test") {
		t.Fatalf("accept invite returned an unmasked email: %s", compactJSONBody(accepted.Body.Bytes()))
	}
	replayed := allowlistAPIRequest(server, http.MethodGet, validationPath, "")
	if replayed.Code != http.StatusNotFound {
		t.Fatalf("replayed invite validation = %d %s, want 404", replayed.Code, compactJSONBody(replayed.Body.Bytes()))
	}
	second := allowlistAPIRequest(server, http.MethodPost, base, `{"username":"revocable-user","expires_at":null}`)
	if second.Code != http.StatusCreated {
		t.Fatalf("create revocable invite = %d %s", second.Code, compactJSONBody(second.Body.Bytes()))
	}
	var secondEnvelope struct {
		Data struct {
			ID int64 `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(second.Body.Bytes(), &secondEnvelope); err != nil || secondEnvelope.Data.ID < 1 {
		t.Fatalf("second invite response = %s, err=%v", compactJSONBody(second.Body.Bytes()), err)
	}
	secondPath := base + "/" + strconv.FormatInt(secondEnvelope.Data.ID, 10)
	revoked := allowlistAPIRequest(server, http.MethodDelete, secondPath, "")
	if revoked.Code != http.StatusOK || !strings.Contains(compactJSONBody(revoked.Body.Bytes()), `"revoked":true`) {
		t.Fatalf("revoke invite = %d %s", revoked.Code, compactJSONBody(revoked.Body.Bytes()))
	}
	if revokedDetail := allowlistAPIRequest(server, http.MethodGet, secondPath, ""); revokedDetail.Code != http.StatusOK || !strings.Contains(compactJSONBody(revokedDetail.Body.Bytes()), `"status":"revoked"`) {
		t.Fatalf("revoked invite details = %d %s, want revoked status", revokedDetail.Code, compactJSONBody(revokedDetail.Body.Bytes()))
	}
}

func TestAcceptedInviteSendsCanonicalUserWelcomeEmail(t *testing.T) {
	useEmailTemplateConfig(t)
	server, _ := newAllowlistTestServer(t)
	server.setEmailTransportAvailable(true)
	port, messages := startRegistrationSMTP(t)
	server.cfg.Server.Users.Enabled = config.Boolean(true)
	requireVerification := config.Boolean(false)
	server.cfg.Server.Users.Registration.RequireEmailVerification = &requireVerification
	server.cfg.Server.FQDN = "mail.example.test"
	server.cfg.Server.Notifications.Email.Enabled = config.Boolean(true)
	server.cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	server.cfg.Server.Notifications.Email.SMTP.Port = port
	server.cfg.Server.Notifications.Email.SMTP.TLS = "none"
	server.cfg.Server.Notifications.Email.From.Name = "Postelyra"
	server.cfg.Server.Notifications.Email.From.Email = "no-reply@mail.example.test"
	principal := Principal{ID: 1, Kind: "admin", Username: "operator"}
	invite, code, err := server.createUserInvite(t.Context(), principal, adminInviteRequest{Username: "welcome-member"})
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://mail.example.test"+userInvitePath(code), nil)
	status, username, email, err := server.acceptUserInvite(request.Context(), request, code, "welcome-member@example.test", "welcome member password")
	if err != nil {
		t.Fatalf("accept invite %d: %v", invite.ID, err)
	}
	if status != "active" || username != "welcome-member" || email != "welcome-member@example.test" {
		t.Fatalf("accepted invite result = status %q username %q email %q", status, username, email)
	}
	message := receiveSMTPMessage(t, messages)
	if !strings.Contains(message, "This email was sent to: welcome-member@example.test") || !strings.Contains(message, "https://mail.example.test/users/settings") {
		t.Fatalf("invite welcome email did not contain account identity and profile URL: %q", message)
	}
}
