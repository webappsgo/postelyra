package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

type orgMemberAPITestAuth struct{ panelTestAuth }

func (auth orgMemberAPITestAuth) AuthenticateAPI(r *http.Request) (Principal, bool) {
	if r.Header.Get("Authorization") == "Bearer adm_admin-token" {
		return Principal{ID: 1, Username: "admin", Kind: "admin", Scope: "global"}, true
	}
	if r.Header.Get("Authorization") == "Bearer usr_owner-token" {
		return Principal{ID: 7, Username: "owner", Kind: "user", OrgID: 3, Scope: "read-write"}, true
	}
	if r.Header.Get("Authorization") == "Bearer usr_member-token" {
		return Principal{ID: 8, Username: "member", Kind: "user", OrgID: 3, Scope: "read-write"}, true
	}
	if r.Header.Get("Authorization") == "Bearer usr_org-admin-token" {
		return Principal{ID: 15, Username: "org-admin", Kind: "user", OrgID: 3, Scope: "read-write"}, true
	}
	if r.Header.Get("Authorization") == "Bearer org_org-token" {
		return Principal{ID: 3, Username: "acme", Kind: "org", OrgID: 3, Scope: "read-write"}, true
	}
	return auth.panelTestAuth.AuthenticateAPI(r)
}

func TestOrgMemberProfileVisibility(t *testing.T) {
	joinedAt := time.Date(2024, time.August, 1, 10, 0, 0, 0, time.UTC).Unix()
	tests := []struct {
		name           string
		visibility     string
		orgVisibility  int
		wantName       string
		wantAvatar     bool
		wantVisibility string
	}{
		{name: "public profile", visibility: "public", orgVisibility: 0, wantName: "Jane Doe", wantAvatar: true, wantVisibility: "public"},
		{name: "private profile visible to org", visibility: "private", orgVisibility: 1, wantName: "Jane Doe", wantAvatar: true, wantVisibility: "org_only"},
		{name: "private profile hidden in org", visibility: "private", orgVisibility: 0, wantVisibility: "hidden"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := orgMemberProfile(7, "jane", "Jane Doe", "upload", "/uploads/avatars/user_7_original.png", "jane@example.test", tt.visibility, tt.orgVisibility, "member", 17, joinedAt, false)
			if got.Username != "jane" || got.Role != "member" || got.MemberID != 17 {
				t.Fatalf("identity fields = %#v", got)
			}
			if got.DisplayName != tt.wantName || (len(got.Avatar) != 0) != tt.wantAvatar || got.ProfileVisibility != tt.wantVisibility {
				t.Fatalf("visibility fields = %#v", got)
			}
			if !got.JoinedAt.Equal(time.Unix(joinedAt, 0).UTC()) {
				t.Fatalf("joined time = %s", got.JoinedAt)
			}
		})
	}
}

func TestOrgMemberAPIMembershipRolesAndOwnerProtection(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "org-members.db")
	cfg.Server.Security.EncryptionKey = testServerEncryptionKey
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users (id,username,email,password,display_name,visibility,org_visibility) VALUES (7,'owner','owner@example.test','hash','Owner','public',1)`,
		`INSERT INTO users (id,username,email,password,display_name,visibility,org_visibility) VALUES (8,'member','member@example.test','hash','Member','private',1)`,
		`INSERT INTO users (id,username,email,password,enabled,display_name,visibility,org_visibility) VALUES (9,'new-member','new@example.test','hash',1,'','private',0)`,
		`INSERT INTO users (id,username,email,password,enabled) VALUES (10,'disabled-member','disabled@example.test','hash',0)`,
		`INSERT INTO users (id,username,email,password,account_status,enabled,verified) VALUES (11,'pending-user','pending@example.test','hash','pending_activation',1,1)`,
		`INSERT INTO users (id,username,email,password,account_status,enabled,verified) VALUES (12,'deleted-user','deleted@example.test','hash','deleted',1,1)`,
		`INSERT INTO users (id,username,email,password,account_status,enabled,verified) VALUES (13,'unverified-user','unverified@example.test','hash','active',1,0)`,
		`INSERT INTO users (id,username,email,password,account_status,enabled,verified) VALUES (14,'default-admin-target','default-admin@example.test','hash','active',1,1)`,
		`INSERT INTO users (id,username,email,password,account_status,enabled,verified) VALUES (15,'org-admin','org-admin@example.test','hash','active',1,1)`,
		`INSERT INTO users (id,username,email,password,account_status,enabled,verified) VALUES (16,'page-default-target','page-default@example.test','hash','active',1,1)`,
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO org_members (id,org_id,user_id,role) VALUES (30,3,7,'owner'),(31,3,8,'member'),(32,3,15,'admin')`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithDependencies(cfg, db, orgMemberAPITestAuth{}, NewSQLPanelStore(db))
	request := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	listed := request(http.MethodGet, "/api/v1/orgs", "usr_rw-token", "")
	if listed.Code != http.StatusOK || !strings.Contains(compactJSONBody(listed.Body.Bytes()), `"slug":"acme"`) {
		t.Fatalf("organization list = %d %s", listed.Code, compactJSONBody(listed.Body.Bytes()))
	}
	createdOrg := request(http.MethodPost, "/api/v1/orgs", "usr_rw-token", `{"name":"Example Org","slug":"example-org"}`)
	if createdOrg.Code != http.StatusCreated || !strings.Contains(compactJSONBody(createdOrg.Body.Bytes()), `"your_role":"owner"`) {
		t.Fatalf("organization create = %d %s", createdOrg.Code, compactJSONBody(createdOrg.Body.Bytes()))
	}
	duplicateOrg := request(http.MethodPost, "/api/v1/orgs", "usr_rw-token", `{"name":"Example Org","slug":"example-org"} `)
	if duplicateOrg.Code != http.StatusConflict {
		t.Fatalf("duplicate organization create = %d %s", duplicateOrg.Code, compactJSONBody(duplicateOrg.Body.Bytes()))
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE users SET verified=1 WHERE id=9`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO org_preferences(org_id,default_member_role) VALUES(3,'admin') ON CONFLICT(org_id) DO UPDATE SET default_member_role='admin'`); err != nil {
		t.Fatal(err)
	}
	s.cfg.Server.Orgs.Creation.Mode = "admin_only"
	userCreateDenied := request(http.MethodPost, "/api/v1/orgs", "usr_rw-token", `{"name":"User Org","slug":"user-org"}`)
	if userCreateDenied.Code != http.StatusForbidden {
		t.Fatalf("user create under admin_only = %d %s", userCreateDenied.Code, compactJSONBody(userCreateDenied.Body.Bytes()))
	}
	adminCreate := request(http.MethodPost, "/api/v1/orgs", "adm_admin-token", `{"name":"Admin Org","slug":"admin-org","owner_id":9}`)
	if adminCreate.Code != http.StatusCreated || !strings.Contains(compactJSONBody(adminCreate.Body.Bytes()), `"your_role":"owner"`) {
		t.Fatalf("admin create under admin_only = %d %s", adminCreate.Code, compactJSONBody(adminCreate.Body.Bytes()))
	}
	s.cfg.Server.Orgs.Creation.Mode = "disabled"
	disabledCreate := request(http.MethodPost, "/api/v1/orgs", "adm_admin-token", `{"name":"Disabled Org","slug":"disabled-org","owner_id":9}`)
	if disabledCreate.Code != http.StatusForbidden {
		t.Fatalf("organization create under disabled = %d %s", disabledCreate.Code, compactJSONBody(disabledCreate.Body.Bytes()))
	}
	orgListRequest := httptest.NewRequest(http.MethodGet, "/orgs", nil)
	orgListRequest.Header.Set("X-Test-Identity", "user")
	orgListRequest.Header.Set("Accept", "text/html")
	orgListResponse := httptest.NewRecorder()
	s.router.ServeHTTP(orgListResponse, orgListRequest)
	if orgListResponse.Code != http.StatusOK || strings.Contains(compactJSONBody(orgListResponse.Body.Bytes()), `href="/orgs/new"`) {
		t.Fatalf("disabled organization list exposes create action: %d %s", orgListResponse.Code, compactJSONBody(orgListResponse.Body.Bytes()))
	}
	orgNewRequest := httptest.NewRequest(http.MethodGet, "/orgs/new", nil)
	orgNewRequest.Header.Set("X-Test-Identity", "user")
	orgNewRequest.Header.Set("Accept", "text/html")
	orgNewResponse := httptest.NewRecorder()
	s.router.ServeHTTP(orgNewResponse, orgNewRequest)
	if orgNewResponse.Code != http.StatusForbidden {
		t.Fatalf("disabled organization creation page = %d %s", orgNewResponse.Code, compactJSONBody(orgNewResponse.Body.Bytes()))
	}
	creationCode := "one-time-organization-code"
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO org_creation_invites(token_hash,created_by,created_at) VALUES(?,?,?)`, hashOrgCreationInviteCode(creationCode), 1, time.Now().UTC().Unix()); err != nil {
		t.Fatal(err)
	}
	s.cfg.Server.Orgs.Creation.Mode = "invite"
	expiredCode := "expired-organization-code"
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO org_creation_invites(token_hash,created_by,created_at,expires_at) VALUES(?,?,?,?)`, hashOrgCreationInviteCode(expiredCode), 1, time.Now().UTC().Unix()-86400, time.Now().UTC().Unix()-1); err != nil {
		t.Fatal(err)
	}
	expiredCreate := request(http.MethodPost, "/api/v1/orgs", "usr_rw-token", `{"name":"Expired Org","slug":"expired-org","creation_code":"expired-organization-code"}`)
	if expiredCreate.Code != http.StatusForbidden {
		t.Fatalf("expired organization creation code = %d %s", expiredCreate.Code, compactJSONBody(expiredCreate.Body.Bytes()))
	}
	invitedCreate := request(http.MethodPost, "/api/v1/orgs", "usr_rw-token", `{"name":"Invited Org","slug":"invited-org","creation_code":"one-time-organization-code"}`)
	if invitedCreate.Code != http.StatusCreated {
		t.Fatalf("organization create with invite = %d %s", invitedCreate.Code, compactJSONBody(invitedCreate.Body.Bytes()))
	}
	replayedCreate := request(http.MethodPost, "/api/v1/orgs", "usr_rw-token", `{"name":"Replay Org","slug":"replay-org","creation_code":"one-time-organization-code"}`)
	if replayedCreate.Code != http.StatusForbidden {
		t.Fatalf("replayed organization creation code = %d %s", replayedCreate.Code, compactJSONBody(replayedCreate.Body.Bytes()))
	}
	var storedCreationCode string
	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash FROM org_creation_invites`).Scan(&storedCreationCode); err != nil || storedCreationCode == creationCode || storedCreationCode != hashOrgCreationInviteCode(creationCode) {
		t.Fatalf("organization creation code storage = %q, err=%v", storedCreationCode, err)
	}
	adminForm := url.Values{"csrf_token": {"csrf"}, "label": {"first invitation"}, "expires_in_days": {"7"}}
	showIssuedCode := func(response *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "/server/administration/moderation/orgs/invites", nil)
		request.Header.Set("Accept", "text/html")
		request.Header.Set("X-Test-Identity", "admin")
		for _, cookie := range response.Result().Cookies() {
			request.AddCookie(cookie)
		}
		page := httptest.NewRecorder()
		s.router.ServeHTTP(page, request)
		return page
	}
	adminRequest := httptest.NewRequest(http.MethodPost, "/server/administration/moderation/orgs/invites", strings.NewReader(adminForm.Encode()))
	adminRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	adminRequest.Header.Set("Accept", "text/html")
	adminRequest.Header.Set("X-Test-Identity", "admin")
	adminResponse := httptest.NewRecorder()
	s.router.ServeHTTP(adminResponse, adminRequest)
	if adminResponse.Code != http.StatusSeeOther || adminResponse.Header().Get("Location") != "/server/administration/moderation/orgs/invites" {
		t.Fatalf("admin creation code issue = %d %s", adminResponse.Code, compactJSONBody(adminResponse.Body.Bytes()))
	}
	adminResponse = showIssuedCode(adminResponse)
	if adminResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(adminResponse.Body.Bytes()), "Copy this code now. It is shown only once.") || !strings.Contains(adminResponse.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("admin creation code delivery = %d %s", adminResponse.Code, compactJSONBody(adminResponse.Body.Bytes()))
	}
	match := regexp.MustCompile(`>ocr_[A-Za-z0-9_-]{43}<`).FindString(compactJSONBody(adminResponse.Body.Bytes()))
	if match == "" {
		t.Fatalf("issued creation code was not shown once in the admin response")
	}
	issuedCode := strings.Trim(match, "><")
	userForm := url.Values{"csrf_token": {"csrf"}, "name": {"Web Invited Org"}, "slug": {"web-invited-org"}, "creation_code": {issuedCode}}
	userRequest := httptest.NewRequest(http.MethodPost, "/orgs/new", strings.NewReader(userForm.Encode()))
	userRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	userRequest.Header.Set("X-Test-Identity", "user")
	userResponse := httptest.NewRecorder()
	s.router.ServeHTTP(userResponse, userRequest)
	if userResponse.Code != http.StatusSeeOther || userResponse.Header().Get("Location") != "/orgs/web-invited-org" {
		t.Fatalf("web organization creation with issued code = %d %q %s", userResponse.Code, userResponse.Header().Get("Location"), compactJSONBody(userResponse.Body.Bytes()))
	}
	adminForm.Set("label", "second invitation")
	adminRequest = httptest.NewRequest(http.MethodPost, "/server/administration/moderation/orgs/invites", strings.NewReader(adminForm.Encode()))
	adminRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	adminRequest.Header.Set("Accept", "text/html")
	adminRequest.Header.Set("X-Test-Identity", "admin")
	adminResponse = httptest.NewRecorder()
	s.router.ServeHTTP(adminResponse, adminRequest)
	if adminResponse.Code != http.StatusSeeOther || adminResponse.Header().Get("Location") != "/server/administration/moderation/orgs/invites" {
		t.Fatalf("second admin creation code issue = %d %s", adminResponse.Code, compactJSONBody(adminResponse.Body.Bytes()))
	}
	adminResponse = showIssuedCode(adminResponse)
	match = regexp.MustCompile(`>ocr_[A-Za-z0-9_-]{43}<`).FindString(compactJSONBody(adminResponse.Body.Bytes()))
	if adminResponse.Code != http.StatusOK || match == "" {
		t.Fatalf("second admin creation code issue = %d %s", adminResponse.Code, compactJSONBody(adminResponse.Body.Bytes()))
	}
	revokedCode := strings.Trim(match, "><")
	var revokedID int64
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM org_creation_invites WHERE token_hash=?`, hashOrgCreationInviteCode(revokedCode)).Scan(&revokedID); err != nil {
		t.Fatal(err)
	}
	revokeForm := url.Values{"csrf_token": {"csrf"}}
	revokeRequest := httptest.NewRequest(http.MethodPost, "/server/administration/moderation/orgs/invites/"+formatInt(revokedID)+"/revoke", strings.NewReader(revokeForm.Encode()))
	revokeRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokeRequest.Header.Set("Accept", "text/html")
	revokeRequest.Header.Set("X-Test-Identity", "admin")
	revokeResponse := httptest.NewRecorder()
	s.router.ServeHTTP(revokeResponse, revokeRequest)
	if revokeResponse.Code != http.StatusSeeOther || revokeResponse.Header().Get("Location") != "/server/administration/moderation/orgs/invites" {
		t.Fatalf("admin creation code revoke = %d %s", revokeResponse.Code, compactJSONBody(revokeResponse.Body.Bytes()))
	}
	revokedUse := url.Values{"csrf_token": {"csrf"}, "name": {"Revoked Org"}, "slug": {"revoked-org"}, "creation_code": {revokedCode}}
	revokedUseRequest := httptest.NewRequest(http.MethodPost, "/orgs/new", strings.NewReader(revokedUse.Encode()))
	revokedUseRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokedUseRequest.Header.Set("X-Test-Identity", "user")
	revokedUseResponse := httptest.NewRecorder()
	s.router.ServeHTTP(revokedUseResponse, revokedUseRequest)
	if revokedUseResponse.Code != http.StatusForbidden {
		t.Fatalf("revoked organization creation code use = %d", revokedUseResponse.Code)
	}
	s.cfg.Server.Orgs.Creation.Mode = "open"
	updatedOrg := request(http.MethodPatch, "/api/v1/orgs/acme", "usr_owner-token", `{"name":"Acme Corporation"}`)
	if updatedOrg.Code != http.StatusOK || !strings.Contains(compactJSONBody(updatedOrg.Body.Bytes()), `"name":"Acme Corporation"`) {
		t.Fatalf("organization profile update = %d %s", updatedOrg.Code, compactJSONBody(updatedOrg.Body.Bytes()))
	}
	deniedOrgUpdate := request(http.MethodPatch, "/api/v1/orgs/acme", "usr_member-token", `{"name":"Not Allowed"}`)
	if deniedOrgUpdate.Code != http.StatusForbidden {
		t.Fatalf("member organization profile update = %d %s", deniedOrgUpdate.Code, compactJSONBody(deniedOrgUpdate.Body.Bytes()))
	}
	created := request(http.MethodPost, "/api/v1/orgs/acme/members", "usr_rw-token", `{"user_id":9}`)
	if created.Code != http.StatusCreated || !strings.Contains(compactJSONBody(created.Body.Bytes()), `"user_id":9`) || !strings.Contains(compactJSONBody(created.Body.Bytes()), `"role":"admin"`) || strings.Contains(compactJSONBody(created.Body.Bytes()), `"username"`) || strings.Contains(compactJSONBody(created.Body.Bytes()), `"joined_at"`) {
		t.Fatalf("owner direct-add response = %d %s", created.Code, compactJSONBody(created.Body.Bytes()))
	}
	var createdPayload struct {
		Data struct {
			ID int64 `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdPayload); err != nil || createdPayload.Data.ID < 1 {
		t.Fatalf("created member ID could not be read: %d, %v, body=%s", createdPayload.Data.ID, err, compactJSONBody(created.Body.Bytes()))
	}
	memberID := createdPayload.Data.ID
	adminFallback := request(http.MethodPost, "/api/v1/orgs/acme/members", "usr_org-admin-token", `{"user_id":14}`)
	if adminFallback.Code != http.StatusCreated || !strings.Contains(compactJSONBody(adminFallback.Body.Bytes()), `"role":"member"`) {
		t.Fatalf("org admin omitted-role default = %d %s, want member fallback", adminFallback.Code, compactJSONBody(adminFallback.Body.Bytes()))
	}
	duplicate := request(http.MethodPost, "/api/v1/orgs/acme/members", "usr_rw-token", `{"user_id":9}`)
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate membership = %d %s, want 409", duplicate.Code, compactJSONBody(duplicate.Body.Bytes()))
	}
	disabled := request(http.MethodPost, "/api/v1/orgs/acme/members", "usr_rw-token", `{"user_id":10}`)
	if disabled.Code != http.StatusNotFound {
		t.Fatalf("disabled user direct-add = %d %s, want 404", disabled.Code, compactJSONBody(disabled.Body.Bytes()))
	}
	for _, userID := range []int{11, 12, 13} {
		inactive := request(http.MethodPost, "/api/v1/orgs/acme/members", "usr_rw-token", fmt.Sprintf(`{"user_id":%d}`, userID))
		if inactive.Code != http.StatusNotFound {
			t.Fatalf("inactive user %d direct-add = %d %s, want 404", userID, inactive.Code, compactJSONBody(inactive.Body.Bytes()))
		}
	}
	noEmailVerification := config.Boolean(false)
	s.cfg.Server.Users.Registration.RequireEmailVerification = &noEmailVerification
	unverified := request(http.MethodPost, "/api/v1/orgs/acme/members", "usr_rw-token", `{"user_id":13}`)
	if unverified.Code != http.StatusCreated {
		t.Fatalf("unverified user direct-add when verification is not required = %d %s, want 201", unverified.Code, compactJSONBody(unverified.Body.Bytes()))
	}
	s.cfg.Server.Users.Registration.RequireEmailVerification = nil
	form := url.Values{"csrf_token": {"csrf"}, "user_id": {"11"}, "role": {"member"}}
	pageRequest := httptest.NewRequest(http.MethodPost, "/orgs/acme/members", strings.NewReader(form.Encode()))
	pageRequest.Header.Set("X-Test-Identity", "user")
	pageRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusNotFound {
		t.Fatalf("pending-activation SSR direct-add = %d %s, want 404", pageResponse.Code, pageResponse.Body.String())
	}
	profile := request(http.MethodGet, fmt.Sprintf("/api/v1/orgs/acme/members/%d", memberID), "usr_rw-token", "")
	if profile.Code != http.StatusOK || !strings.Contains(compactJSONBody(profile.Body.Bytes()), `"profile_visibility":"hidden"`) || strings.Contains(compactJSONBody(profile.Body.Bytes()), `"display_name"`) {
		t.Fatalf("hidden member profile = %d %s", profile.Code, compactJSONBody(profile.Body.Bytes()))
	}
	ownerRemoval := request(http.MethodDelete, "/api/v1/orgs/acme/members/30", "usr_rw-token", "")
	if ownerRemoval.Code != http.StatusForbidden {
		t.Fatalf("owner removal = %d %s, want 403", ownerRemoval.Code, compactJSONBody(ownerRemoval.Body.Bytes()))
	}
	memberGrant := request(http.MethodPost, "/api/v1/orgs/acme/members", "usr_member-token", `{"user_id":9,"role":"admin"}`)
	if memberGrant.Code != http.StatusForbidden {
		t.Fatalf("member admin grant = %d %s, want 403", memberGrant.Code, compactJSONBody(memberGrant.Body.Bytes()))
	}
	orgTokenGrant := request(http.MethodPost, "/api/v1/orgs/acme/members", "org_org-token", `{"user_id":9,"role":"admin"}`)
	if orgTokenGrant.Code != http.StatusForbidden {
		t.Fatalf("organization token member grant = %d %s, want 403", orgTokenGrant.Code, compactJSONBody(orgTokenGrant.Body.Bytes()))
	}
	orgTokenInvites := request(http.MethodGet, "/api/v1/orgs/acme/invites", "org_org-token", "")
	if orgTokenInvites.Code != http.StatusForbidden {
		t.Fatalf("organization token invite access = %d %s, want 403", orgTokenInvites.Code, compactJSONBody(orgTokenInvites.Body.Bytes()))
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO org_invites(org_id,email,pending_email,role,token_hash,created_by,created_at,expires_at) VALUES(3,'invite@example.test','invite@example.test','member','test-invite-hash',7,?,?)`, time.Now().UTC().Unix(), time.Now().UTC().Add(24*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	orgTokenRevoke := request(http.MethodDelete, "/api/v1/orgs/acme/invites/1", "org_org-token", "")
	if orgTokenRevoke.Code != http.StatusForbidden {
		t.Fatalf("organization token invite revocation = %d %s, want 403", orgTokenRevoke.Code, compactJSONBody(orgTokenRevoke.Body.Bytes()))
	}
	updated := request(http.MethodPatch, fmt.Sprintf("/api/v1/orgs/acme/members/%d", memberID), "usr_rw-token", `{"role":"member"}`)
	if updated.Code != http.StatusOK || !strings.Contains(compactJSONBody(updated.Body.Bytes()), `"role":"member"`) {
		t.Fatalf("member role update = %d %s", updated.Code, compactJSONBody(updated.Body.Bytes()))
	}
	removed := request(http.MethodDelete, fmt.Sprintf("/api/v1/orgs/acme/members/%d", memberID), "usr_rw-token", "")
	if removed.Code != http.StatusOK {
		t.Fatalf("member removal = %d %s", removed.Code, compactJSONBody(removed.Body.Bytes()))
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE orgs SET visibility='public' WHERE id=3`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO org_preferences(org_id,show_members) VALUES(3,0) ON CONFLICT(org_id) DO UPDATE SET show_members=0`); err != nil {
		t.Fatal(err)
	}
	privateRoster := request(http.MethodGet, "/api/v1/orgs/acme/members", "", "")
	if privateRoster.Code != http.StatusNotFound {
		t.Fatalf("public member list with show_members=false = %d %s, want 404", privateRoster.Code, compactJSONBody(privateRoster.Body.Bytes()))
	}
	memberRoster := request(http.MethodGet, "/api/v1/orgs/acme/members", "usr_owner-token", "")
	if memberRoster.Code != http.StatusOK || !strings.Contains(compactJSONBody(memberRoster.Body.Bytes()), `"username":"member"`) {
		t.Fatalf("organization member list with show_members=false = %d %s, want member-visible roster", memberRoster.Code, compactJSONBody(memberRoster.Body.Bytes()))
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE org_preferences SET show_members=1 WHERE org_id=3`); err != nil {
		t.Fatal(err)
	}
	publicRoster := request(http.MethodGet, "/api/v1/orgs/acme/members", "", "")
	if publicRoster.Code != http.StatusOK || !strings.Contains(compactJSONBody(publicRoster.Body.Bytes()), `"username":"owner"`) || strings.Contains(compactJSONBody(publicRoster.Body.Bytes()), `"username":"member"`) {
		t.Fatalf("public member list with show_members=true = %d %s, want public profiles only", publicRoster.Code, compactJSONBody(publicRoster.Body.Bytes()))
	}
	memberPage := httptest.NewRequest(http.MethodGet, "/orgs/acme/members", nil)
	memberPage.Header.Set("Accept", "text/html")
	memberPageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(memberPageResponse, memberPage)
	if memberPageResponse.Code != http.StatusSeeOther || memberPageResponse.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("anonymous organization member page = %d location=%q, want login redirect", memberPageResponse.Code, memberPageResponse.Header().Get("Location"))
	}
	ownerPage := httptest.NewRequest(http.MethodGet, "/orgs/acme/members", nil)
	ownerPage.Header.Set("Accept", "text/html")
	ownerPage.Header.Set("X-Test-Identity", "user")
	ownerPageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(ownerPageResponse, ownerPage)
	ownerPageBody := ownerPageResponse.Body.String()
	pickerStart := strings.Index(ownerPageBody, `name="user_id"`)
	pickerEnd := -1
	if pickerStart >= 0 {
		if relativeEnd := strings.Index(ownerPageBody[pickerStart:], "</select>"); relativeEnd >= 0 {
			pickerEnd = pickerStart + relativeEnd
		}
	}
	if ownerPageResponse.Code != http.StatusOK || !strings.Contains(ownerPageBody, "owner") || !strings.Contains(ownerPageBody, "member") || pickerStart < 0 || pickerEnd < 0 {
		t.Fatalf("owner organization member page = %d %s, want member management roster", ownerPageResponse.Code, ownerPageResponse.Body.String())
	}
	picker := ownerPageBody[pickerStart:pickerEnd]
	for _, inactiveName := range []string{"disabled-member", "pending-user", "deleted-user", "unverified-user"} {
		if strings.Contains(picker, inactiveName) {
			t.Fatalf("inactive user %q appeared in the SSR direct-add picker: %s", inactiveName, picker)
		}
	}
	pageForm := url.Values{"csrf_token": {"csrf"}, "user_id": {"16"}}
	pageAddRequest := httptest.NewRequest(http.MethodPost, "/orgs/acme/members", strings.NewReader(pageForm.Encode()))
	pageAddRequest.Header.Set("X-Test-Identity", "user")
	pageAddRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pageAddResponse := httptest.NewRecorder()
	s.router.ServeHTTP(pageAddResponse, pageAddRequest)
	var pageDefaultRole string
	if pageAddResponse.Code != http.StatusSeeOther || testUsersStore(t, db).QueryRow(`SELECT role FROM org_members WHERE org_id=3 AND user_id=16`).Scan(&pageDefaultRole) != nil || pageDefaultRole != "admin" {
		t.Fatalf("owner SSR omitted-role add = %d role=%q %s, want redirect and admin default", pageAddResponse.Code, pageDefaultRole, pageAddResponse.Body.String())
	}
}
