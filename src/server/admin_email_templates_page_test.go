package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminEmailTemplatePagesAndResetForm(t *testing.T) {
	s := newRateLimitAdminTestServer(t)
	method := httptest.NewRequest(http.MethodGet, "/server/administration/email/templates/security_alert/reset", nil)
	method.Header.Set("X-Test-Identity", "admin")
	methodResponse := httptest.NewRecorder()
	s.router.ServeHTTP(methodResponse, method)
	if methodResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("email template reset method = %d", methodResponse.Code)
	}

	csrf := httptest.NewRequest(http.MethodPost, "/server/administration/email/templates/security_alert/reset", strings.NewReader("csrf_token=invalid"))
	csrf.Header.Set("X-Test-Identity", "admin")
	csrf.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	csrfResponse := httptest.NewRecorder()
	s.router.ServeHTTP(csrfResponse, csrf)
	if csrfResponse.Code != http.StatusForbidden {
		t.Fatalf("email template reset with invalid CSRF = %d", csrfResponse.Code)
	}

	missing := httptest.NewRequest(http.MethodPost, "/server/administration/email/templates/not-a-template/reset", strings.NewReader("csrf_token=csrf"))
	missing.Header.Set("X-Test-Identity", "admin")
	missing.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	missingResponse := httptest.NewRecorder()
	s.router.ServeHTTP(missingResponse, missing)
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("unknown email template reset = %d", missingResponse.Code)
	}

	page := httptest.NewRequest(http.MethodGet, "/server/administration/email/templates/security_alert", nil)
	page.Header.Set("X-Test-Identity", "admin")
	page.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, page)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Email template: security_alert") {
		t.Fatalf("email template page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if body := compactJSONBody(response.Body.Bytes()); !strings.Contains(body, `href="/server/administration/email"`) {
		t.Fatalf("email template page does not show the Configure SMTP link: %s", body)
	}
	if body := compactJSONBody(response.Body.Bytes()); strings.Contains(body, "/email/templates/security_alert/test") {
		t.Fatalf("email template page exposes an unusable test form without SMTP: %s", body)
	}
	refused := httptest.NewRequest(http.MethodPost, "/server/administration/email/templates/security_alert/reset", strings.NewReader("csrf_token=csrf"))
	refused.Header.Set("X-Test-Identity", "admin")
	refused.Header.Set("Accept", "text/html")
	refused.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refusedResponse := httptest.NewRecorder()
	s.router.ServeHTTP(refusedResponse, refused)
	if refusedResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("email template reset without typed confirmation = %d", refusedResponse.Code)
	}
	reset := httptest.NewRequest(http.MethodPost, "/server/administration/email/templates/security_alert/reset", strings.NewReader("csrf_token=csrf&confirm=security_alert"))
	reset.Header.Set("X-Test-Identity", "admin")
	reset.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resetResponse := httptest.NewRecorder()
	s.router.ServeHTTP(resetResponse, reset)
	if resetResponse.Code != http.StatusSeeOther || !strings.Contains(resetResponse.Header().Get("Location"), "saved=1") {
		t.Fatalf("email template reset = %d %s", resetResponse.Code, compactJSONBody(resetResponse.Body.Bytes()))
	}
	if page := httptest.NewRecorder(); func() bool {
		request := httptest.NewRequest(http.MethodGet, "/server/administration/email/templates/security_alert", nil)
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Accept", "text/html")
		s.router.ServeHTTP(page, request)
		body := compactJSONBody(page.Body.Bytes())
		return page.Code == http.StatusOK && strings.Contains(body, "/email/templates/security_alert/preview") && !strings.Contains(body, "/email/templates/security_alert/test")
	}() == false {
		t.Fatalf("email template page does not keep preview available while hiding the test form: %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	s.setEmailTransportAvailable(true)
	available := httptest.NewRequest(http.MethodGet, "/server/administration/email/templates/security_alert", nil)
	available.Header.Set("X-Test-Identity", "admin")
	available.Header.Set("Accept", "text/html")
	availableResponse := httptest.NewRecorder()
	s.router.ServeHTTP(availableResponse, available)
	availableBody := compactJSONBody(availableResponse.Body.Bytes())
	if availableResponse.Code != http.StatusOK || !strings.Contains(availableBody, "/email/templates/security_alert/preview") || !strings.Contains(availableBody, "/email/templates/security_alert/test") {
		t.Fatalf("email template page does not restore SMTP test form when available: %d %s", availableResponse.Code, availableBody)
	}
}
