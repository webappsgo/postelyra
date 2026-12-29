package server

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestModeratedOrganizationAccessIsBlocked(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	now := time.Now().UTC().Unix()
	result, err := testUsersStore(t, db).Exec(`INSERT INTO orgs(slug,name,description,visibility,owner_id,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`, "inactive-org", "Inactive", "", "public", 1, "disabled", now, now)
	if err != nil {
		t.Fatal(err)
	}
	orgID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/orgs/inactive-org", "/api/v1/orgs/inactive-org", "/api/v1/mail/domains?org_id=" + strconv.FormatInt(orgID, 10)} {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		request.Header.Set("X-Test-Identity", "admin")
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d %s", target, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
}

func TestUnknownOrganizationDoesNotMaskMissingAPICredentials(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/missing-org/tokens", nil)
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated organization API = %d %s, want 401", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestOrganizationTwoFactorRequirementBlocksOnlyUnprotectedMembers(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	users := testUsersStore(t, db)
	for _, statement := range []string{
		`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(7,'member','member@example.test','hash',1,1)`,
		`INSERT INTO orgs(id,slug,name,owner_id) VALUES(3,'secure-org','Secure Org',7)`,
		`INSERT INTO org_members(org_id,user_id,role) VALUES(3,7,'owner')`,
		`INSERT INTO org_preferences(org_id,require_2fa) VALUES(3,1)`,
	} {
		if _, err := users.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	call := func(path string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("X-Test-Identity", "user")
		response := httptest.NewRecorder()
		handler := server.activeOrganizationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		handler.ServeHTTP(response, request)
		return response
	}
	if response := call("/orgs/secure-org/mail/domains"); response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "/users/security") {
		t.Fatalf("member without MFA = %d %s, want security setup denial", response.Code, response.Body.String())
	}
	if response := call("/orgs/secure-org"); response.Code != http.StatusNoContent {
		t.Fatalf("public organization profile = %d %s, want accessible", response.Code, response.Body.String())
	}
	if _, err := users.Exec(`INSERT INTO totp_secrets(user_type,user_id,secret,state) VALUES('user',7,'encrypted-secret','active')`); err != nil {
		t.Fatal(err)
	}
	if response := call("/orgs/secure-org/mail/domains"); response.Code != http.StatusNoContent {
		t.Fatalf("member with active MFA = %d %s, want accessible", response.Code, response.Body.String())
	}
}
