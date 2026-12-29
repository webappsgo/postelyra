package server

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestServerAdminInviteCreatesValidatesAndConsumes(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(username,password,email,is_primary) VALUES(?,?,?,1)`, "primary-admin", "$argon2id$placeholder", "primary@example.test"); err != nil {
		t.Fatal(err)
	}
	created := allowlistAPIRequest(server, http.MethodPost, "/api/v1/server/administration/admins/invite", `{"max_uses":1}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create invite = %d %s", created.Code, compactJSONBody(created.Body.Bytes()))
	}
	var envelope struct {
		Data serverAdminInviteResult `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	token := strings.TrimPrefix(envelope.Data.InviteURL, "/server/auth/invite/server/")
	if token == "" || !strings.Contains(compactJSONBody(created.Body.Bytes()), `"url"`) || !strings.Contains(compactJSONBody(created.Body.Bytes()), `"id"`) {
		t.Fatalf("invite URL was not returned in the expected field: %s", compactJSONBody(created.Body.Bytes()))
	}
	validation := httptest.NewRequest(http.MethodGet, envelope.Data.InviteURL, nil)
	validation.Header.Set("Accept", "text/html")
	validationResponse := httptest.NewRecorder()
	server.router.ServeHTTP(validationResponse, validation)
	if validationResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(validationResponse.Body.Bytes()), `name="username"`) {
		t.Fatalf("invite acceptance page = %d %s", validationResponse.Code, compactJSONBody(validationResponse.Body.Bytes()))
	}
	accepted := httptest.NewRequest(http.MethodPost, envelope.Data.InviteURL, strings.NewReader("csrf_token=csrf&username=backup-admin&email=backup%40example.test&password=correct-horse-battery-staple"))
	accepted.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	accepted.Header.Set("Accept", "text/html")
	acceptedResponse := httptest.NewRecorder()
	server.router.ServeHTTP(acceptedResponse, accepted)
	if acceptedResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(acceptedResponse.Body.Bytes()), "account is ready") {
		t.Fatalf("accept invite = %d %s", acceptedResponse.Code, compactJSONBody(acceptedResponse.Body.Bytes()))
	}
	var passwordHash string
	if err := testUsersStore(t, db).QueryRow(`SELECT password FROM admins WHERE username=?`, "backup-admin").Scan(&passwordHash); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(passwordHash, "$argon2id$") {
		t.Fatalf("administrator password was not hashed with Argon2id: %q", passwordHash)
	}
	reused := allowlistAPIRequest(server, http.MethodGet, "/api/v1/server/auth/invite/server/"+url.PathEscape(token), "")
	if reused.Code != http.StatusNotFound {
		t.Fatalf("consumed invite validation = %d %s", reused.Code, compactJSONBody(reused.Body.Bytes()))
	}
}

func TestServerAdminsPageShowsOnlyCurrentIdentityAndAggregateCount(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(username,password,email,is_primary) VALUES(?,?,?,1)`, "primary-admin", "$argon2id$placeholder", "primary@example.test"); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/admins", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Total administrators") || !strings.Contains(response.Body.String(), `action="/server/administration/admins/manage"`) || strings.Contains(compactJSONBody(response.Body.Bytes()), "primary-admin") {
		t.Fatalf("admin overview leaks account details or omits count: %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	count := allowlistAPIRequest(server, http.MethodGet, "/api/v1/server/administration/admins/count", "")
	if count.Code != http.StatusOK || strings.TrimSpace(compactJSONBody(count.Body.Bytes())) != "1" {
		t.Fatalf("admin count API = %d %q", count.Code, compactJSONBody(count.Body.Bytes()))
	}
}

func TestServerAdminManageFormTargetsOnlyTypedUsernameAndUsesGenericTargetFailure(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(username,password,email,is_primary) VALUES(?,?,?,1)`, "admin", "$argon2id$placeholder", "admin@example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(username,password,email,is_primary) VALUES(?,?,?,0)`, "backup-admin", "$argon2id$placeholder", "backup@example.test"); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/admins/manage", strings.NewReader(url.Values{
		"csrf_token": {"csrf"}, "username": {"backup-admin"}, "action": {"disable"}, "reason": {"Access review completed."},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("disable known admin = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var enabled int
	if err := testUsersStore(t, db).QueryRow(`SELECT enabled FROM admins WHERE username=?`, "backup-admin").Scan(&enabled); err != nil || enabled != 0 {
		t.Fatalf("known admin enabled state = %d, err=%v", enabled, err)
	}
	unknown := httptest.NewRequest(http.MethodPost, "/server/administration/admins/manage", strings.NewReader(url.Values{
		"csrf_token": {"csrf"}, "username": {"missing-admin"}, "action": {"disable"}, "reason": {"Access review completed."},
	}.Encode()))
	unknown.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	unknown.Header.Set("Accept", "text/html")
	unknown.Header.Set("X-Test-Identity", "admin")
	unknownResponse := httptest.NewRecorder()
	server.router.ServeHTTP(unknownResponse, unknown)
	if unknownResponse.Code != http.StatusNotFound || !strings.Contains(unknownResponse.Body.String(), "No such administrator or action is not allowed") || strings.Contains(unknownResponse.Body.String(), "missing-admin") {
		t.Fatalf("unknown admin response = %d %s", unknownResponse.Code, compactJSONBody(unknownResponse.Body.Bytes()))
	}
}

func TestServerAdminInviteListAndRevokeAreScopedToCreator(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(username,password,email,is_primary) VALUES(?,?,?,1)`, "primary-admin", "$argon2id$placeholder", "primary@example.test"); err != nil {
		t.Fatal(err)
	}
	first := allowlistAPIRequest(server, http.MethodPost, "/api/v1/server/administration/admins/invite", `{"max_uses":1}`)
	if first.Code != http.StatusCreated {
		t.Fatalf("create own invite = %d", first.Code)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO invites(code,username,role,max_uses,use_count,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)`, "other-invite-hash", "", "admin", 1, 0, time.Now().UTC().Add(time.Hour).Unix(), 2, time.Now().UTC().Unix()); err != nil {
		t.Fatal(err)
	}
	list := allowlistAPIRequest(server, http.MethodGet, "/api/v1/server/administration/admins/invites", "")
	body := compactJSONBody(list.Body.Bytes())
	if list.Code != http.StatusOK || strings.Count(body, `"id"`) != 1 || strings.Contains(body, `"url"`) || strings.Contains(body, `"hash"`) {
		t.Fatalf("own invite list exposed unexpected entries or secrets: %d %s", list.Code, body)
	}
	var listed struct {
		Data []serverAdminInviteRecord `json:"data"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &listed); err != nil || len(listed.Data) != 1 {
		t.Fatalf("own invite list = %#v, %v", listed, err)
	}
	other := allowlistAPIRequest(server, http.MethodDelete, "/api/v1/server/administration/admins/invites/2", "")
	if other.Code != http.StatusNotFound {
		t.Fatalf("revoking another admin's invite = %d %s", other.Code, compactJSONBody(other.Body.Bytes()))
	}
	revoked := allowlistAPIRequest(server, http.MethodDelete, "/api/v1/server/administration/admins/invites/1", "")
	if revoked.Code != http.StatusOK || !strings.Contains(compactJSONBody(revoked.Body.Bytes()), `"status":"revoked"`) {
		t.Fatalf("revoke own invite = %d %s", revoked.Code, compactJSONBody(revoked.Body.Bytes()))
	}
}

func TestServerAdminAccountAPIProtectsAndChangesAccounts(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(username,password,email,is_primary) VALUES(?,?,?,1)`, "admin", "$argon2id$placeholder", "admin@example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(username,password,email,is_primary) VALUES(?,?,?,0)`, "backup-admin", "$argon2id$placeholder", "backup@example.test"); err != nil {
		t.Fatal(err)
	}
	root := "/api/v1/server/administration/admins/backup-admin"
	disabled := allowlistAPIRequest(server, http.MethodPost, root+"/disable", `{"reason":"Administrator access is no longer required."}`)
	if disabled.Code != http.StatusOK || !strings.Contains(compactJSONBody(disabled.Body.Bytes()), `"status":"disabled"`) {
		t.Fatalf("disable account = %d %s", disabled.Code, compactJSONBody(disabled.Body.Bytes()))
	}
	enabled := allowlistAPIRequest(server, http.MethodPost, root+"/enable", `{"reason":"Administrator access has been reviewed and approved."}`)
	if enabled.Code != http.StatusOK || !strings.Contains(compactJSONBody(enabled.Body.Bytes()), `"status":"active"`) {
		t.Fatalf("enable account = %d %s", enabled.Code, compactJSONBody(enabled.Body.Bytes()))
	}
	removed := allowlistAPIRequest(server, http.MethodDelete, root, "")
	if removed.Code != http.StatusOK || !strings.Contains(compactJSONBody(removed.Body.Bytes()), `"deleted":true`) {
		t.Fatalf("delete account = %d %s", removed.Code, compactJSONBody(removed.Body.Bytes()))
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(username,password,email,is_primary) VALUES(?,?,?,0)`, "other-admin", "$argon2id$placeholder", "other@example.test"); err != nil {
		t.Fatal(err)
	}
	self := allowlistAPIRequest(server, http.MethodPost, "/api/v1/server/administration/admins/admin/disable", `{"reason":"Self changes are prohibited."}`)
	if self.Code != http.StatusConflict {
		t.Fatalf("self-disable status = %d %s", self.Code, compactJSONBody(self.Body.Bytes()))
	}
}

func TestServerAdminInvitationAndAccountActionsWorkAsHTMLForms(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	for _, row := range []struct {
		username string
		primary  int
	}{
		{username: "admin", primary: 1},
		{username: "backup-admin", primary: 0},
	} {
		if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(username,password,email,is_primary) VALUES(?,?,?,?)`, row.username, "$argon2id$placeholder", row.username+"@example.test", row.primary); err != nil {
			t.Fatal(err)
		}
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/admins/invite", nil)
	pageRequest.Header.Set("X-Test-Identity", "admin")
	pageRequest.Header.Set("Accept", "text/html")
	pageResponse := httptest.NewRecorder()
	server.router.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("admin invite action GET = %d %s", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}
	adminsPage := httptest.NewRecorder()
	adminsRequest := httptest.NewRequest(http.MethodGet, "/server/administration/admins", nil)
	adminsRequest.Header.Set("X-Test-Identity", "admin")
	adminsRequest.Header.Set("Accept", "text/html")
	server.router.ServeHTTP(adminsPage, adminsRequest)
	if adminsPage.Code != http.StatusOK || !strings.Contains(adminsPage.Body.String(), "Create invitation") || !strings.Contains(adminsPage.Body.String(), "expires_at") {
		t.Fatalf("server administrators page invite form = %d %s", adminsPage.Code, compactJSONBody(adminsPage.Body.Bytes()))
	}
	inviteForm := url.Values{"csrf_token": {"csrf"}, "expires_at": {time.Now().UTC().Add(time.Hour).Format(time.RFC3339)}, "max_uses": {"1"}}
	inviteRequest := httptest.NewRequest(http.MethodPost, "/server/administration/admins/invite", strings.NewReader(inviteForm.Encode()))
	inviteRequest.Header.Set("X-Test-Identity", "admin")
	inviteRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	inviteRequest.Header.Set("Accept", "text/html")
	inviteResponse := httptest.NewRecorder()
	server.router.ServeHTTP(inviteResponse, inviteRequest)
	if inviteResponse.Code != http.StatusOK || !strings.Contains(inviteResponse.Body.String(), "Invite created.") || !strings.Contains(inviteResponse.Body.String(), "/server/auth/invite/server/") || !strings.Contains(inviteResponse.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("admin invite delivery page = %d", inviteResponse.Code)
	}
	if !strings.Contains(compactJSONBody(inviteResponse.Body.Bytes()), "Invitation 1") || !strings.Contains(compactJSONBody(inviteResponse.Body.Bytes()), `/server/administration/admins/invites/1/revoke`) {
		t.Fatal("admin invite page omitted the caller-owned invite list and revoke form")
	}
	revokeForm := url.Values{"csrf_token": {"csrf"}}
	revokeRequest := httptest.NewRequest(http.MethodPost, "/server/administration/admins/invites/1/revoke", strings.NewReader(revokeForm.Encode()))
	revokeRequest.Header.Set("X-Test-Identity", "admin")
	revokeRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokeResponse := httptest.NewRecorder()
	server.router.ServeHTTP(revokeResponse, revokeRequest)
	if revokeResponse.Code != http.StatusSeeOther {
		t.Fatalf("revoke admin invite form = %d %s", revokeResponse.Code, compactJSONBody(revokeResponse.Body.Bytes()))
	}
	var revokedAt sql.NullInt64
	if err := testUsersStore(t, db).QueryRow(`SELECT revoked_at FROM invites WHERE id=1`).Scan(&revokedAt); err != nil || !revokedAt.Valid {
		t.Fatalf("HTML form did not revoke the caller's invite: revoked_at=%v err=%v", revokedAt, err)
	}
	invalidInviteForm := url.Values{"csrf_token": {"csrf"}, "expires_at": {"not-a-timestamp"}, "max_uses": {"1"}}
	invalidInviteRequest := httptest.NewRequest(http.MethodPost, "/server/administration/admins/invite", strings.NewReader(invalidInviteForm.Encode()))
	invalidInviteRequest.Header.Set("X-Test-Identity", "admin")
	invalidInviteRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidInviteRequest.Header.Set("Accept", "text/html")
	invalidInviteResponse := httptest.NewRecorder()
	server.router.ServeHTTP(invalidInviteResponse, invalidInviteRequest)
	if invalidInviteResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(invalidInviteResponse.Body.Bytes()), "invitation could not be created") {
		t.Fatalf("invalid admin invite form = %d, expected an invalid-settings message", invalidInviteResponse.Code)
	}
	formRequest := httptest.NewRequest(http.MethodPost, "/server/administration/admins/manage", strings.NewReader("csrf_token=csrf&username=backup-admin&action=disable&reason=No+longer+requires+administrator+access."))
	formRequest.Header.Set("X-Test-Identity", "admin")
	formRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formResponse := httptest.NewRecorder()
	server.router.ServeHTTP(formResponse, formRequest)
	if formResponse.Code != http.StatusSeeOther {
		t.Fatalf("admin disable form = %d %s", formResponse.Code, compactJSONBody(formResponse.Body.Bytes()))
	}
	var enabled int
	if err := testUsersStore(t, db).QueryRow(`SELECT enabled FROM admins WHERE username=?`, "backup-admin").Scan(&enabled); err != nil || enabled != 0 {
		t.Fatalf("HTML form left administrator enabled=%d, err=%v", enabled, err)
	}
}
