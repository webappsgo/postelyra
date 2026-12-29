package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

type permissionTestAuth struct {
	panelTestAuth
	permissions map[string]bool
}

func (a permissionTestAuth) Authenticate(r *http.Request) (Principal, bool) {
	return Principal{ID: 42, Kind: "user"}, true
}

func (a permissionTestAuth) UserHasPermission(_ context.Context, _ int64, permission string) (bool, error) {
	return a.permissions[permission], nil
}

func TestRegularUserPermissionMiddlewareUsesHTTPMethodMapping(t *testing.T) {
	server := &Server{cfg: testServer().cfg, auth: permissionTestAuth{permissions: map[string]bool{"read": true}}}
	called := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
	handler := server.regularUserPermissionMiddleware(next)
	get := httptest.NewRequest(http.MethodGet, "/users/settings", nil)
	get.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, get)
	if response.Code != http.StatusOK || !called {
		t.Fatalf("GET with read permission = %d, downstream called %v", response.Code, called)
	}

	called = false
	post := httptest.NewRequest(http.MethodPost, "/users/settings", nil)
	post.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, post)
	if response.Code != http.StatusOK || !called {
		t.Fatalf("account self-service POST without write permission = %d, downstream called %v", response.Code, called)
	}
}

func TestRegularUserOrganizationCreationUsesConfiguredCreationMode(t *testing.T) {
	server := &Server{cfg: testServer().cfg, auth: permissionTestAuth{permissions: map[string]bool{"read": true}}}
	called := false
	handler := server.regularUserPermissionMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	request := httptest.NewRequest(http.MethodPost, "/orgs", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !called {
		t.Fatalf("organization creation route was blocked by role mapping: %d", response.Code)
	}
}

func TestOrganizationScopedRoutesUseOrganizationAuthorization(t *testing.T) {
	for _, test := range []struct {
		method string
		path   string
	}{
		{method: http.MethodPost, path: "/orgs/acme/mail/domains"},
		{method: http.MethodDelete, path: "/orgs/acme/mailboxes/12"},
		{method: http.MethodPatch, path: "/api/v1/orgs/acme/settings"},
		{method: http.MethodDelete, path: "/api/v1/orgs/acme/members/12"},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		if permission := requiredRegularUserPermission(request, "private"); permission != "" {
			t.Errorf("%s %s requires regular-user permission %q; organization role must authorize the route", test.method, test.path, permission)
		}
	}

	for _, test := range []struct {
		method string
		path   string
		want   string
	}{
		{method: http.MethodPost, path: "/api/v1/mail/users", want: "write"},
		{method: http.MethodPost, path: "/orgs/invite/accept/token", want: "write"},
		{method: http.MethodGet, path: "/orgs/acme", want: "read"},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		if permission := requiredRegularUserPermission(request, "private"); permission != test.want {
			t.Errorf("%s %s permission = %q, want %q", test.method, test.path, permission, test.want)
		}
	}
}

func TestRegularUserPermissionMiddlewareAllowsOrganizationMutationWithRoleOwnedAuthorization(t *testing.T) {
	server := &Server{cfg: testServer().cfg, auth: permissionTestAuth{permissions: map[string]bool{"read": true}}}
	called := false
	handler := server.regularUserPermissionMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	request := httptest.NewRequest(http.MethodPost, "/orgs/acme/mail/domains", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !called {
		t.Fatalf("organization mutation without global write permission = %d, downstream called %v", response.Code, called)
	}
}

func TestRegularUserPermissionMiddlewareLeavesPublicOrganizationProfileReadable(t *testing.T) {
	auth := permissionTestAuth{permissions: map[string]bool{}}
	server := &Server{cfg: testServer().cfg, auth: auth}
	called := false
	handler := server.regularUserPermissionMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	request := httptest.NewRequest(http.MethodGet, "/orgs/public-space", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !called {
		t.Fatalf("public organization profile was blocked: %d", response.Code)
	}
}
