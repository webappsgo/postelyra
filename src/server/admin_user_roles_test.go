package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestNormalizeRoleName(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
		valid bool
	}{
		{input: " readonly ", want: "readonly", valid: true},
		{input: "staff-2", want: "staff-2", valid: true},
		{input: "", valid: false},
		{input: "2staff", valid: false},
		{input: "Upper", valid: false},
		{input: "bad role", valid: false},
	} {
		got, err := normalizeRoleName(test.input)
		if (err == nil) != test.valid || got != test.want {
			t.Errorf("normalizeRoleName(%q) = %q, %v; want %q, valid=%v", test.input, got, err, test.want, test.valid)
		}
	}
}

func TestRolePermissionsAreCanonicalAndBuiltinsAreFixed(t *testing.T) {
	got, err := normalizeRolePermissions([]string{"moderate", "read", "read"})
	if err != nil || !reflect.DeepEqual(got, []string{"read", "moderate"}) {
		t.Fatalf("normalized permissions = %#v, %v", got, err)
	}
	if _, err := normalizeRolePermissions([]string{"own_all"}); err == nil {
		t.Fatal("unknown permission was accepted")
	}
	if got := canonicalRolePermissions("moderator"); !reflect.DeepEqual(got, []string{"read", "write", "moderate"}) {
		t.Fatalf("moderator permissions = %#v", got)
	}
	if got := canonicalRolePermissions("admin"); !reflect.DeepEqual(got, []string{"read", "write", "delete", "moderate"}) {
		t.Fatalf("admin permissions = %#v", got)
	}
}

func TestAdminUserRolesAPICoversCustomRoleLifecycle(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	s.cfg.Server.Users.Enabled = true

	request := func(method, id string, payload any) *httptest.ResponseRecorder {
		t.Helper()
		var body bytes.Buffer
		if payload != nil {
			if err := json.NewEncoder(&body).Encode(payload); err != nil {
				t.Fatal(err)
			}
		}
		r := httptest.NewRequest(method, "/api/v1/server/administration/roles", &body)
		if id != "" {
			route := chi.NewRouteContext()
			route.URLParams.Add("id", id)
			r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, route))
		}
		w := httptest.NewRecorder()
		s.handleAdminUserRolesAPI(w, r)
		return w
	}

	list := request(http.MethodGet, "", nil)
	if list.Code != http.StatusOK || !bytes.Contains([]byte(compactJSONBody(list.Body.Bytes())), []byte(`"name":"admin"`)) {
		t.Fatalf("list built-in roles = %d %s", list.Code, list.Body.String())
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/users/roles", nil)
	pageRequest.Header.Set("Accept", "text/html")
	page := httptest.NewRecorder()
	s.handleAdminUserRolesPage(page, pageRequest)
	if page.Code != http.StatusOK || !bytes.Contains(page.Body.Bytes(), []byte(`class="page-admin site-main"`)) {
		t.Fatalf("render user roles page = %d %s", page.Code, page.Body.String())
	}

	created := request(http.MethodPost, "", map[string]any{"name": "support-team", "permissions": []string{"moderate", "read"}})
	if created.Code != http.StatusCreated {
		t.Fatalf("create custom role = %d %s", created.Code, created.Body.String())
	}
	var createdResponse struct {
		Data struct {
			Role userRole `json:"role"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdResponse); err != nil {
		t.Fatal(err)
	}
	role := createdResponse.Data.Role
	if role.ID < 1 || role.Name != "support-team" || !reflect.DeepEqual(role.Permissions, []string{"read", "moderate"}) || role.Builtin {
		t.Fatalf("created role = %#v", role)
	}
	roleID := strconv.FormatInt(role.ID, 10)
	detailRequest := httptest.NewRequest(http.MethodGet, "/server/administration/users/roles/"+roleID, nil)
	detailRequest.Header.Set("Accept", "text/html")
	route := chi.NewRouteContext()
	route.URLParams.Add("id", roleID)
	detailRequest = detailRequest.WithContext(context.WithValue(detailRequest.Context(), chi.RouteCtxKey, route))
	detail := httptest.NewRecorder()
	s.handleAdminUserRolePage(detail, detailRequest)
	if detail.Code != http.StatusOK || !bytes.Contains(detail.Body.Bytes(), []byte("support-team")) {
		t.Fatalf("render custom role page = %d %s", detail.Code, detail.Body.String())
	}

	invalid := request(http.MethodPost, "", map[string]any{"name": "bad role", "permissions": []string{"read"}})
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid role response = %d %s", invalid.Code, invalid.Body.String())
	}
	immutable := request(http.MethodPatch, "1", map[string]any{"name": "admin", "permissions": []string{"read"}})
	if immutable.Code != http.StatusForbidden {
		t.Fatalf("built-in role update response = %d %s", immutable.Code, immutable.Body.String())
	}

	updated := request(http.MethodPatch, roleID, map[string]any{"name": "support-lead", "permissions": []string{"write", "read"}})
	if updated.Code != http.StatusOK || !bytes.Contains([]byte(compactJSONBody(updated.Body.Bytes())), []byte(`"name":"support-lead"`)) {
		t.Fatalf("update custom role = %d %s", updated.Code, updated.Body.String())
	}
	editForm := url.Values{"csrf_token": {"csrf"}, "name": {"support-manager"}, "permission_read": {"true"}, "permission_write": {"true"}}
	editRequest := httptest.NewRequest(http.MethodPost, "/server/administration/users/roles/"+roleID, bytes.NewBufferString(editForm.Encode()))
	editRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	editRequest.Header.Set("Accept", "text/html")
	editRoute := chi.NewRouteContext()
	editRoute.URLParams.Add("id", roleID)
	editRequest = editRequest.WithContext(context.WithValue(editRequest.Context(), chi.RouteCtxKey, editRoute))
	editPage := httptest.NewRecorder()
	s.handleAdminUserRolePage(editPage, editRequest)
	if editPage.Code != http.StatusSeeOther || editPage.Header().Get("Location") != editRequest.URL.Path+"?saved=1" {
		t.Fatalf("save custom role page = %d %s %s", editPage.Code, editPage.Header().Get("Location"), editPage.Body.String())
	}

	userRoleID, err := s.configuredUserRoleID(context.Background(), "user")
	if err != nil {
		t.Fatal(err)
	}
	deleteForm := url.Values{"csrf_token": {"csrf"}, "confirm": {"support-manager"}, "replacement_role_id": {strconv.FormatInt(userRoleID, 10)}}
	deleteRequest := httptest.NewRequest(http.MethodPost, "/server/administration/users/roles/"+roleID+"/delete", bytes.NewBufferString(deleteForm.Encode()))
	deleteRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	deleteRoute := chi.NewRouteContext()
	deleteRoute.URLParams.Add("id", roleID)
	deleteRequest = deleteRequest.WithContext(context.WithValue(deleteRequest.Context(), chi.RouteCtxKey, deleteRoute))
	deletePage := httptest.NewRecorder()
	s.handleAdminUserRoleDeletePage(deletePage, deleteRequest)
	if deletePage.Code != http.StatusSeeOther || deletePage.Header().Get("Location") != "/server/administration/users/roles?deleted=1" {
		t.Fatalf("delete custom role page = %d %s %s", deletePage.Code, deletePage.Header().Get("Location"), deletePage.Body.String())
	}
	if _, err := s.getUserRole(context.Background(), roleID); err == nil {
		t.Fatal("deleted role is still available")
	}
}

func TestAdminUserRoleRoutesFollowLiveMultiUserSetting(t *testing.T) {
	s := testServer()
	request := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/server/administration/users/roles", nil)
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, r)
		return w
	}
	if response := request(); response.Code != http.StatusNotFound {
		t.Fatalf("roles page while multi-user is disabled = %d, want 404", response.Code)
	}
	s.cfg.Server.Users.Enabled = true
	if response := request(); response.Code == http.StatusNotFound {
		t.Fatal("roles page stayed unavailable after multi-user was enabled")
	}
}
