package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

type orgInvitePreferenceTestAuth struct{ panelTestAuth }

func (auth orgInvitePreferenceTestAuth) Authenticate(r *http.Request) (Principal, bool) {
	if r.Header.Get("X-Test-Identity") == "org-admin" {
		return Principal{ID: 8, Username: "org-admin", Kind: "user", OrgID: 3}, true
	}
	return auth.panelTestAuth.Authenticate(r)
}

func (auth orgInvitePreferenceTestAuth) AuthenticateAPI(r *http.Request) (Principal, bool) {
	if r.Header.Get("Authorization") == "Bearer usr_org-admin" {
		return Principal{ID: 8, Username: "org-admin", Kind: "user", Scope: "read-write"}, true
	}
	return auth.panelTestAuth.AuthenticateAPI(r)
}

func TestOrgInviteAPIDeniesAdminWhenInvitesDisabled(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "org-invite-preferences.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users (id,username,email,password,enabled,verified) VALUES (7,'owner','owner@example.test','hash',1,1)`,
		`INSERT INTO users (id,username,email,password,enabled,verified) VALUES (8,'org-admin','org-admin@example.test','hash',1,1)`,
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO org_members (org_id,user_id,role) VALUES (3,7,'owner'),(3,8,'admin')`,
		`INSERT INTO org_preferences (org_id,allow_invites) VALUES (3,0)`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}

	s := NewWithDependencies(cfg, db, orgInvitePreferenceTestAuth{}, NewSQLPanelStore(db))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/acme/invites", strings.NewReader(`{"email":"new-member@example.test"}`))
	req.Header.Set("Authorization", "Bearer usr_org-admin")
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, req)
	if response.Code != http.StatusForbidden || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"error":"INVITES_DISABLED"`) {
		t.Fatalf("disabled org admin invite = %d %s, want 403 INVITES_DISABLED", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	pageReq := httptest.NewRequest(http.MethodPost, "/orgs/acme/members/invite", strings.NewReader("csrf_token=csrf&email=new-member%40example.test&role=member"))
	pageReq.Header.Set("X-Test-Identity", "org-admin")
	pageReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(pageResponse, pageReq)
	if pageResponse.Code != http.StatusForbidden || !strings.Contains(pageResponse.Body.String(), "Organization invitations are disabled by the owner.") {
		t.Fatalf("disabled org admin page invite = %d %s, want 403 disabled message", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}
	var inviteCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM org_invites WHERE org_id=3`).Scan(&inviteCount); err != nil || inviteCount != 0 {
		t.Fatalf("disabled org admin created %d invitations, query error %v", inviteCount, err)
	}
}
