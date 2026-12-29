package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestPublicOrganizationProfileAPIAndPage(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "org-profile.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO orgs(id,slug,name,description,visibility,owner_id,created_at) VALUES(1,'example-org','Example Org','Mail hosting','public',7,1700000000)`); err != nil {
		t.Fatal(err)
	}
	s := New(cfg, db)
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/example-org", nil)
	apiRequest.Header.Set("Accept", "application/json")
	for _, request := range []*http.Request{apiRequest, httptest.NewRequest(http.MethodGet, "/orgs/example-org", nil)} {
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Errorf("GET %s = %d %s", request.URL.Path, response.Code, compactJSONBody(response.Body.Bytes()))
		}
		if request.URL.Path == "/api/v1/orgs/example-org" && (!strings.Contains(compactJSONBody(response.Body.Bytes()), `"member_count":0`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"visibility":"public"`)) {
			t.Errorf("public profile response missing safe profile fields: %s", compactJSONBody(response.Body.Bytes()))
		}
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE orgs SET visibility='private' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/orgs/example-org", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("anonymous private profile status = %d, body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/orgs/example-org", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("anonymous private profile page status = %d", response.Code)
	}
}

func TestOrganizationDeleteAPIFollowsConfirmationContract(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	server.store = NewSQLPanelStore(db)
	hash, err := auth.HashPassword("owner password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(7,'owner','owner@example.test',?,1,1)`, hash); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO orgs(id,slug,name,owner_id) VALUES(3,'example-org','Example Org',7)`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO org_members(org_id,user_id,role) VALUES(3,7,'owner')`); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/orgs/example-org"
	for _, test := range []struct {
		body string
		want int
	}{{`{"confirm_name":"Example Org","password":"owner password"}`, http.StatusBadRequest}, {`{"confirm":"example-org","password":"wrong"}`, http.StatusUnauthorized}} {
		request := httptest.NewRequest(http.MethodDelete, path, strings.NewReader(test.body))
		request.Header.Set("Authorization", "Bearer usr_rw-token")
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, request)
		if response.Code != test.want {
			t.Fatalf("DELETE with body %s = %d %s, want %d", test.body, response.Code, compactJSONBody(response.Body.Bytes()), test.want)
		}
	}
	request := httptest.NewRequest(http.MethodDelete, path, strings.NewReader(`{"confirm":"example-org","password":"owner password"}`))
	request.Header.Set("Authorization", "Bearer usr_rw-token")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("DELETE with valid confirmation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
