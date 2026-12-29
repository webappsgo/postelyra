package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type stubMailServiceController struct {
	services []MailServiceStatus
	name     string
	action   string
	err      error
}

func (c *stubMailServiceController) List(context.Context) ([]MailServiceStatus, error) {
	return c.services, c.err
}

func (c *stubMailServiceController) Apply(_ context.Context, name, action string) (MailServiceStatus, error) {
	c.name, c.action = name, action
	if c.err != nil {
		return MailServiceStatus{}, c.err
	}
	return MailServiceStatus{Name: name, State: "running", Enabled: true, Version: "test-version", UptimeSeconds: 60}, nil
}

func TestMailServicesAPIIsOperatorScopedAndValidatesActions(t *testing.T) {
	controller := &stubMailServiceController{services: []MailServiceStatus{{Name: "postfix", State: "running", Enabled: true, Version: "3.8.1", UptimeSeconds: 120}}}
	s := NewWithAuthenticator(testServer().cfg, nil, panelTestAuth{})
	s.mailServices = controller
	request := func(method, path, token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, r)
		return w
	}
	list := request(http.MethodGet, "/api/v1/mail/services", "Bearer adm_test-token", "")
	if list.Code != http.StatusOK || !strings.Contains(compactJSONBody(list.Body.Bytes()), "3.8.1") {
		t.Fatalf("list mail services = %d %s", list.Code, compactJSONBody(list.Body.Bytes()))
	}
	start := request(http.MethodPatch, "/api/v1/mail/services/postfix", "Bearer adm_test-token", `{"running":true}`)
	if start.Code != http.StatusOK || controller.name != "postfix" || controller.action != "start" {
		t.Fatalf("start mail service = %d %s action=%s/%s", start.Code, compactJSONBody(start.Body.Bytes()), controller.name, controller.action)
	}
	disable := request(http.MethodPatch, "/api/v1/mail/services/postfix", "Bearer adm_test-token", `{"enabled":false}`)
	if disable.Code != http.StatusOK || controller.action != "disable" {
		t.Fatalf("disable mail service = %d %s action=%s", disable.Code, compactJSONBody(disable.Body.Bytes()), controller.action)
	}
	for _, body := range []string{`{}`, `{"running":true,"enabled":false}`, `{"reload":false}`, `{"unknown":true}`} {
		if invalid := request(http.MethodPatch, "/api/v1/mail/services/postfix", "Bearer adm_test-token", body); invalid.Code != http.StatusBadRequest {
			t.Errorf("invalid service action %s = %d %s", body, invalid.Code, compactJSONBody(invalid.Body.Bytes()))
		}
	}
	if denied := request(http.MethodPatch, "/api/v1/mail/services/postfix", "Bearer usr_rw-token", `{"running":false}`); denied.Code != http.StatusForbidden {
		t.Fatalf("user-token service control = %d %s", denied.Code, compactJSONBody(denied.Body.Bytes()))
	}
	if missing := request(http.MethodPatch, "/api/v1/mail/services/unknown", "Bearer adm_test-token", `{"running":true}`); missing.Code != http.StatusNotFound {
		t.Fatalf("unsupported mail service = %d %s", missing.Code, compactJSONBody(missing.Body.Bytes()))
	}
}

func TestBuiltInOperatorTokenAuthenticatesAdminAPIWithoutDatabase(t *testing.T) {
	cfg := testServer().cfg
	cfg.Server.Token = "adm_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
	s := New(cfg, nil)
	s.mailServices = &stubMailServiceController{services: []MailServiceStatus{{Name: "postfix", State: "running"}}}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/mail/services", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "postfix") {
		t.Fatalf("built-in operator API request = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"kind":"operator"`) {
		t.Fatalf("built-in operator token check = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/mail/services", nil)
	request.Header.Set("Authorization", "Bearer adm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid built-in operator API token = %d, want 401", response.Code)
	}
}

func TestAdminMailServicesPageListsAndConfirmsOperations(t *testing.T) {
	controller := &stubMailServiceController{services: []MailServiceStatus{{Name: "postfix", State: "running", Enabled: true, Version: "3.8.1", UptimeSeconds: 120}}}
	s := testServer()
	s.auth = panelTestAuth{}
	s.mailServices = controller
	request := httptest.NewRequest(http.MethodGet, "/server/administration/mail/services", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "postfix") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "3.8.1") {
		t.Fatalf("mail services page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/mail/services", strings.NewReader("csrf_token=csrf&service=postfix&operation=reload&confirm=yes"))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	redirect := httptest.NewRecorder()
	s.router.ServeHTTP(redirect, post)
	if redirect.Code != http.StatusSeeOther || controller.name != "postfix" || controller.action != "reload" {
		t.Fatalf("confirmed service reload = %d action=%s/%s", redirect.Code, controller.name, controller.action)
	}
	post = httptest.NewRequest(http.MethodPost, "/server/administration/mail/services", strings.NewReader("csrf_token=csrf&service=postfix&operation=stop&confirm=no"))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refused := httptest.NewRecorder()
	s.router.ServeHTTP(refused, post)
	if refused.Code != http.StatusBadRequest || controller.action != "reload" {
		t.Fatalf("unconfirmed service operation = %d action=%s", refused.Code, controller.action)
	}
}
