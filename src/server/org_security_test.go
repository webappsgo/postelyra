package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestOrganizationSessionsAreRestrictedToManagers(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "org-sessions.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(7,'owner','owner@example.test','hash',1,1)`,
		`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(8,'member','member@example.test','hash',1,1)`,
		`INSERT INTO orgs(id,slug,name,owner_id) VALUES(3,'acme','Acme',7)`,
		`INSERT INTO org_members(org_id,user_id,role) VALUES(3,7,'owner')`,
		`INSERT INTO org_members(org_id,user_id,role) VALUES(3,8,'member')`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Unix()
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO user_sessions(id,user_id,ip_address,user_agent,created_at,last_active,expires_at) VALUES(?,?,?,?,?,?,?)`, strings.Repeat("a", 64), 8, "192.0.2.8", "test-agent", now-60, now-10, now+3600); err != nil {
		t.Fatal(err)
	}
	s := NewWithDependencies(cfg, db, panelTestAuth{}, NewSQLPanelStore(db))
	securityRequest := httptest.NewRequest(http.MethodGet, "/orgs/acme/security", nil)
	securityRequest.Header.Set("X-Test-Identity", "user")
	securityRequest.Header.Set("Accept", "text/html")
	securityResponse := httptest.NewRecorder()
	s.router.ServeHTTP(securityResponse, securityRequest)
	if securityResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(securityResponse.Body.Bytes()), "Organization security") || !strings.Contains(compactJSONBody(securityResponse.Body.Bytes()), "/orgs/acme/security/audit") {
		t.Fatalf("organization security page = %d %s", securityResponse.Code, compactJSONBody(securityResponse.Body.Bytes()))
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/acme/security/sessions", nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer usr_rw-token")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"username":"member"`) || strings.Contains(compactJSONBody(response.Body.Bytes()), strings.Repeat("a", 64)) {
		t.Fatalf("organization session list = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	adminRequest := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/acme/security/sessions", nil)
	adminRequest.Header.Set("Accept", "application/json")
	adminRequest.Header.Set("Authorization", "Bearer adm_test-token")
	adminResponse := httptest.NewRecorder()
	s.router.ServeHTTP(adminResponse, adminRequest)
	if adminResponse.Code != http.StatusForbidden || strings.Contains(compactJSONBody(adminResponse.Body.Bytes()), `"username":"member"`) || strings.Contains(compactJSONBody(adminResponse.Body.Bytes()), "192.0.2.8") {
		t.Fatalf("server admin organization session list = %d %s", adminResponse.Code, compactJSONBody(adminResponse.Body.Bytes()))
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/orgs/acme/security/sessions", nil)
	pageRequest.Header.Set("X-Test-Identity", "user")
	pageRequest.Header.Set("Accept", "text/html")
	pageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(pageResponse, pageRequest)
	opaqueSessionID := organizationSessionOpaqueID(strings.Repeat("a", 64))
	if pageResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), "member") || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), "192.0.2.8") || !strings.Contains(pageResponse.Body.String(), `href="/orgs/acme/security"`) || !strings.Contains(pageResponse.Body.String(), `action="/orgs/acme/security/sessions/`+opaqueSessionID+`/revoke"`) || strings.Contains(pageResponse.Body.String(), `name="operation"`) || !strings.Contains(pageResponse.Body.String(), `<h1 class="page-title">Active sessions</h1>`) || strings.Contains(pageResponse.Body.String(), `<h2 class="admin-card-heading" id="page-table-heading">Active sessions</h2>`) || !strings.Contains(pageResponse.Body.String(), "Member session records") {
		t.Fatalf("organization sessions page = %d %s", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}
	revokeRequest := httptest.NewRequest(http.MethodPost, "/orgs/acme/security/sessions/"+opaqueSessionID+"/revoke", strings.NewReader("csrf_token=csrf"))
	revokeRequest.Header.Set("X-Test-Identity", "user")
	revokeRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokeResponse := httptest.NewRecorder()
	s.router.ServeHTTP(revokeResponse, revokeRequest)
	if revokeResponse.Code != http.StatusSeeOther || revokeResponse.Header().Get("Location") != "/orgs/acme/security/sessions?revoked=1" {
		t.Fatalf("organization session revoke = %d, location %q", revokeResponse.Code, revokeResponse.Header().Get("Location"))
	}
	feedbackRequest := httptest.NewRequest(http.MethodGet, revokeResponse.Header().Get("Location"), nil)
	feedbackRequest.Header.Set("X-Test-Identity", "user")
	feedbackRequest.Header.Set("Accept", "text/html")
	feedbackResponse := httptest.NewRecorder()
	s.router.ServeHTTP(feedbackResponse, feedbackRequest)
	if feedbackResponse.Code != http.StatusOK || !strings.Contains(feedbackResponse.Body.String(), "The member session was ended.") {
		t.Fatalf("organization session revoke feedback = %d %s", feedbackResponse.Code, compactJSONBody(feedbackResponse.Body.Bytes()))
	}
}
