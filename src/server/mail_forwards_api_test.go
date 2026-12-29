package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMailForwardsAPIScopesAndCRUD(t *testing.T) {
	cfg := testServer().cfg
	s := NewWithDependencies(cfg, nil, panelTestAuth{}, panelTestStore{})
	request := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", token)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	list := request(http.MethodGet, "/api/v1/mail/forwards?org_id=3", "Bearer usr_rw-token", "")
	if list.Code != http.StatusOK || !strings.Contains(compactJSONBody(list.Body.Bytes()), "outside@example.net") || !strings.Contains(compactJSONBody(list.Body.Bytes()), `"pagination":{"limit":50,"page":1,"pages":1,"total":1}`) {
		t.Fatalf("list forwards = %d %s", list.Code, compactJSONBody(list.Body.Bytes()))
	}
	page := request(http.MethodGet, "/api/v1/mail/forwards?org_id=3&page=2&limit=1", "Bearer usr_rw-token", "")
	if page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), `"pagination":{"limit":1,"page":2,"pages":1,"total":1}`) || !strings.Contains(compactJSONBody(page.Body.Bytes()), `"data":[]`) {
		t.Fatalf("page beyond forward results = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	create := request(http.MethodPost, "/api/v1/mail/forwards", "Bearer usr_rw-token", `{"org_id":3,"mailbox_id":1,"destinations":["outside@example.net"],"keep_local":true}`)
	if create.Code != http.StatusCreated || !strings.Contains(compactJSONBody(create.Body.Bytes()), `"data":{"id":5`) {
		t.Fatalf("create forward = %d %s", create.Code, compactJSONBody(create.Body.Bytes()))
	}
	update := request(http.MethodPut, "/api/v1/mail/forwards/5", "Bearer usr_rw-token", `{"org_id":3,"mailbox_id":1,"destinations":["new@example.net"],"keep_local":false,"enabled":true}`)
	if update.Code != http.StatusOK || !strings.Contains(compactJSONBody(update.Body.Bytes()), `"data":{"id":5`) {
		t.Fatalf("update forward = %d %s", update.Code, compactJSONBody(update.Body.Bytes()))
	}
	remove := request(http.MethodDelete, "/api/v1/mail/forwards/5?org_id=3", "Bearer usr_rw-token", "")
	if remove.Code != http.StatusNoContent {
		t.Fatalf("delete forward = %d %s", remove.Code, compactJSONBody(remove.Body.Bytes()))
	}
	denied := request(http.MethodPost, "/api/v1/mail/forwards", "Bearer usr_read-token", `{"org_id":3,"mailbox_id":1,"destinations":["outside@example.net"]}`)
	if denied.Code != http.StatusForbidden || !strings.Contains(compactJSONBody(denied.Body.Bytes()), "INSUFFICIENT_SCOPE") {
		t.Fatalf("read-only token create = %d %s", denied.Code, compactJSONBody(denied.Body.Bytes()))
	}
	wrongOrg := request(http.MethodGet, "/api/v1/mail/forwards?org_id=4", "Bearer usr_rw-token", "")
	if wrongOrg.Code != http.StatusForbidden {
		t.Fatalf("cross-organization list = %d %s", wrongOrg.Code, compactJSONBody(wrongOrg.Body.Bytes()))
	}
	badPage := request(http.MethodGet, "/api/v1/mail/forwards?org_id=3&limit=0", "Bearer usr_rw-token", "")
	if badPage.Code != http.StatusBadRequest {
		t.Fatalf("invalid forwarding pagination = %d %s", badPage.Code, compactJSONBody(badPage.Body.Bytes()))
	}
	legacyOffset := request(http.MethodGet, "/api/v1/mail/forwards?org_id=3&offset=0", "Bearer usr_rw-token", "")
	if legacyOffset.Code != http.StatusBadRequest {
		t.Fatalf("forward offset pagination = %d %s", legacyOffset.Code, compactJSONBody(legacyOffset.Body.Bytes()))
	}
	badAddress := request(http.MethodPost, "/api/v1/mail/forwards", "Bearer usr_rw-token", `{"org_id":3,"mailbox_id":1,"destinations":["not an address"]}`)
	if badAddress.Code != http.StatusBadRequest {
		t.Fatalf("invalid forwarding destination = %d %s", badAddress.Code, compactJSONBody(badAddress.Body.Bytes()))
	}
}
