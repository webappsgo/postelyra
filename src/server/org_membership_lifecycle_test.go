package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

type organizationLifecycleAuth struct {
	panelTestAuth
	principal Principal
}

func (a organizationLifecycleAuth) Authenticate(*http.Request) (Principal, bool) {
	return a.principal, true
}

func (a organizationLifecycleAuth) AuthenticateAPI(*http.Request) (Principal, bool) {
	return a.principal, true
}

func organizationLifecycleServer(t *testing.T, principal Principal) (*Server, *database.DB) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "organization-lifecycle.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	passwordHash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(7,'owner','owner@example.test',?,1,1)`, []any{passwordHash}},
		{`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(8,'member','member@example.test',?,1,1)`, []any{passwordHash}},
		{`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(9,'manager','manager@example.test',?,1,1)`, []any{passwordHash}},
		{`INSERT INTO orgs(id,slug,name,owner_id) VALUES(3,'acme','Acme',7)`, nil},
		{`INSERT INTO org_members(org_id,user_id,role) VALUES(3,7,'owner'),(3,8,'member'),(3,9,'admin')`, nil},
	} {
		if _, err := testUsersStore(t, db).Exec(statement.query, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Unix()
	for i, session := range []struct {
		id     string
		userID int
	}{{strings.Repeat("a", 64), 7}, {strings.Repeat("b", 64), 8}} {
		if _, err := testUsersStore(t, db).Exec(`INSERT INTO user_sessions(id,user_id,ip_address,user_agent,created_at,last_active,expires_at) VALUES(?,?,?,?,?,?,?)`, session.id, session.userID, "192.0.2.8", "test-agent", now-60, now-10, now+3600); err != nil {
			t.Fatalf("insert session %d: %v", i, err)
		}
	}
	auth := organizationLifecycleAuth{principal: principal}
	return NewWithDependencies(cfg, db, auth, NewSQLPanelStore(db)), db
}

func TestOrganizationMemberLeaveAPIAndWebFlow(t *testing.T) {
	server, db := organizationLifecycleServer(t, Principal{ID: 8, Username: "member", Kind: "user", Scope: "read-write"})
	apiRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/acme/members/me", nil)
	apiRequest.Header.Set("Authorization", "Bearer usr_rw-token")
	apiRequest.Header.Set("Accept", "application/json")
	apiResponse := httptest.NewRecorder()
	server.router.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusNoContent {
		t.Fatalf("member leave API = %d %s", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()))
	}
	var remaining int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM org_members WHERE org_id=3 AND user_id=8`).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("member membership count = %d, %v", remaining, err)
	}
	var events int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM org_audit_events WHERE org_id=3 AND event_type='org.member_left'`).Scan(&events); err != nil || events != 1 {
		t.Fatalf("member leave audit events = %d, %v", events, err)
	}

	ownerServer, _ := organizationLifecycleServer(t, Principal{ID: 7, Username: "owner", Kind: "user", Scope: "read-write"})
	ownerRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/acme/members/me", nil)
	ownerRequest.Header.Set("Authorization", "Bearer usr_rw-token")
	ownerRequest.Header.Set("Accept", "application/json")
	ownerResponse := httptest.NewRecorder()
	ownerServer.router.ServeHTTP(ownerResponse, ownerRequest)
	if ownerResponse.Code != http.StatusConflict || !strings.Contains(compactJSONBody(ownerResponse.Body.Bytes()), "LAST_OWNER") {
		t.Fatalf("last owner leave API = %d %s", ownerResponse.Code, compactJSONBody(ownerResponse.Body.Bytes()))
	}
	webForm := "csrf_token=csrf"
	webRequest := httptest.NewRequest(http.MethodPost, "/orgs/acme/members/leave", strings.NewReader(webForm))
	webRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	webRequest.Header.Set("X-Test-Identity", "user")
	webRequest.Header.Set("Accept", "text/html")
	webResponse := httptest.NewRecorder()
	ownerServer.router.ServeHTTP(webResponse, webRequest)
	if webResponse.Code != http.StatusConflict {
		t.Fatalf("last owner leave web form = %d %s", webResponse.Code, compactJSONBody(webResponse.Body.Bytes()))
	}
}

func TestOrganizationSessionRevocationRoleRules(t *testing.T) {
	adminServer, _ := organizationLifecycleServer(t, Principal{ID: 9, Username: "manager", Kind: "user", Scope: "read-write"})
	ownerSessionID := organizationSessionOpaqueID(strings.Repeat("a", 64))
	memberSessionID := organizationSessionOpaqueID(strings.Repeat("b", 64))
	adminRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/acme/security/sessions/"+ownerSessionID, nil)
	adminRequest.Header.Set("Authorization", "Bearer usr_rw-token")
	adminRequest.Header.Set("Accept", "application/json")
	adminResponse := httptest.NewRecorder()
	adminServer.router.ServeHTTP(adminResponse, adminRequest)
	if adminResponse.Code != http.StatusForbidden {
		t.Fatalf("organization admin owner-session revocation = %d %s", adminResponse.Code, compactJSONBody(adminResponse.Body.Bytes()))
	}

	ownerServer, db := organizationLifecycleServer(t, Principal{ID: 7, Username: "owner", Kind: "user", Scope: "read-write"})
	listRequest := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/acme/security/sessions", nil)
	listRequest.Header.Set("Authorization", "Bearer usr_rw-token")
	listRequest.Header.Set("Accept", "application/json")
	listResponse := httptest.NewRecorder()
	ownerServer.router.ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(listResponse.Body.Bytes()), `"session_id":"`+memberSessionID+`"`) || !strings.Contains(compactJSONBody(listResponse.Body.Bytes()), `"user_id":8`) || !strings.Contains(compactJSONBody(listResponse.Body.Bytes()), `"total_pages":1`) {
		t.Fatalf("organization session list = %d %s", listResponse.Code, compactJSONBody(listResponse.Body.Bytes()))
	}
	deleteRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/orgs/acme/security/sessions/"+memberSessionID, nil)
	deleteRequest.Header.Set("Authorization", "Bearer usr_rw-token")
	deleteRequest.Header.Set("Accept", "application/json")
	deleteResponse := httptest.NewRecorder()
	ownerServer.router.ServeHTTP(deleteResponse, deleteRequest)
	if deleteResponse.Code != http.StatusNoContent {
		t.Fatalf("organization owner member-session revocation = %d %s", deleteResponse.Code, compactJSONBody(deleteResponse.Body.Bytes()))
	}
	var remaining int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_sessions WHERE id=?`, strings.Repeat("b", 64)).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("revoked member session count = %d, %v", remaining, err)
	}
}

func TestOrganizationSessionPageProvidesNoJavaScriptRevokeForm(t *testing.T) {
	server, db := organizationLifecycleServer(t, Principal{ID: 7, Username: "owner", Kind: "user", Scope: "read-write"})
	sessionID := organizationSessionOpaqueID(strings.Repeat("b", 64))
	get := httptest.NewRequest(http.MethodGet, "/orgs/acme/security/sessions", nil)
	get.Header.Set("Accept", "text/html")
	get.Header.Set("X-Test-Identity", "user")
	page := httptest.NewRecorder()
	server.router.ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), "/orgs/acme/security/sessions/"+sessionID+"/revoke") || !strings.Contains(compactJSONBody(page.Body.Bytes()), "name=\"csrf_token\"") {
		t.Fatalf("organization sessions page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	post := httptest.NewRequest(http.MethodPost, "/orgs/acme/security/sessions/"+sessionID+"/revoke", strings.NewReader("csrf_token=csrf&operation=revoke"))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Accept", "text/html")
	post.Header.Set("X-Test-Identity", "user")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/orgs/acme/security/sessions?revoked=1" {
		t.Fatalf("organization session revoke form = %d %q %s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
	var remaining int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_sessions WHERE id=?`, strings.Repeat("b", 64)).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("revoked page session count = %d, %v", remaining, err)
	}
}

func TestOrganizationOwnershipTransferAPI(t *testing.T) {
	server, db := organizationLifecycleServer(t, Principal{ID: 7, Username: "owner", Kind: "user", Scope: "read-write"})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/acme/transfer", strings.NewReader(`{"member_id":8,"password":"correct horse battery staple","confirm":"acme"}`))
	request.Header.Set("Authorization", "Bearer usr_rw-token")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"owner":{"member_id":8,"username":"member"}`) {
		t.Fatalf("organization ownership transfer API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var ownerID int64
	if err := testUsersStore(t, db).QueryRow(`SELECT owner_id FROM orgs WHERE id=3`).Scan(&ownerID); err != nil || ownerID != 8 {
		t.Fatalf("organization API owner ID = %d, %v", ownerID, err)
	}
}
