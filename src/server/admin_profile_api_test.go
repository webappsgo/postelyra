package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminProfileAPIRoutesRequireBearerToken(t *testing.T) {
	s := testServer()
	s.auth = panelTestAuth{}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/panel-user/profile", strings.NewReader(`{"username":"new-name"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("PATCH profile without bearer token = %d, want 401 challenge: %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminProfileAPIRoutesAreSelfOnly(t *testing.T) {
	s := testServer()
	s.auth = panelTestAuth{}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/another-admin/profile", strings.NewReader(`{"username":"new-name"}`))
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("PATCH another admin profile = %d, want %d: %s", response.Code, http.StatusNotFound, compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminProfileAPIRouteAcceptsMatchingUsernameBeforeStorage(t *testing.T) {
	s := testServer()
	s.auth = panelTestAuth{}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/panel-user/profile", strings.NewReader(`{"username":"new-name"}`))
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("PATCH own profile without storage = %d, want %d: %s", response.Code, http.StatusServiceUnavailable, compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminProfileAPIRouteRejectsReservedSectionUsername(t *testing.T) {
	s := testServer()
	s.auth = panelTestAuth{}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/panel-user/profile", strings.NewReader(`{"username":"settings"}`))
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(compactJSONBody(response.Body.Bytes()), "That username is already in use.") {
		t.Fatalf("PATCH reserved username = %d, want taken-name conflict: %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
