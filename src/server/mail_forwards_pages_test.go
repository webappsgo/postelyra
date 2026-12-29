package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestOrganizationForwardPageListsAndMutatesRules(t *testing.T) {
	s := NewWithDependencies(testServer().cfg, nil, panelTestAuth{}, panelTestStore{})
	get := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/orgs/acme/forwards", nil)
	request.Header.Set("X-Test-Identity", "user")
	request.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(get, request)
	if get.Code != http.StatusOK || !strings.Contains(compactJSONBody(get.Body.Bytes()), "outside@example.net") || !strings.Contains(compactJSONBody(get.Body.Bytes()), "Create") {
		t.Fatalf("GET organization forwards page = %d %s", get.Code, compactJSONBody(get.Body.Bytes()))
	}
	post := func(fields url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/orgs/acme/forwards", strings.NewReader(fields.Encode()))
		request.Header.Set("X-Test-Identity", "user")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	base := url.Values{"csrf_token": {"csrf"}, "mailbox_id": {"1"}, "destinations": {"outside@example.net\nsecond@example.net"}, "keep_local": {"true"}, "enabled": {"true"}}
	create := cloneValues(base)
	create.Set("operation", "create")
	if response := post(create); response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "created=1") {
		t.Fatalf("create organization forward = %d %q", response.Code, response.Header().Get("Location"))
	}
	update := cloneValues(base)
	update.Set("operation", "update")
	update.Set("forward_id", "5")
	if response := post(update); response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "updated=1") {
		t.Fatalf("update organization forward = %d %q", response.Code, response.Header().Get("Location"))
	}
	remove := url.Values{"csrf_token": {"csrf"}, "operation": {"delete"}, "forward_id": {"5"}, "confirm_delete": {"yes"}}
	if response := post(remove); response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "deleted=1") {
		t.Fatalf("delete organization forward = %d %q", response.Code, response.Header().Get("Location"))
	}
	remove.Set("confirm_delete", "no")
	if response := post(remove); response.Code != http.StatusBadRequest {
		t.Fatalf("unconfirmed forward deletion = %d", response.Code)
	}
}

func cloneValues(value url.Values) url.Values {
	result := make(url.Values, len(value))
	for key, values := range value {
		result[key] = append([]string(nil), values...)
	}
	return result
}
