package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServerRedirectsToAboutPermanently(t *testing.T) {
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server", nil)
	testServer().router.ServeHTTP(response, request)
	if response.Code != http.StatusMovedPermanently {
		t.Fatalf("GET /server = %d, want 301", response.Code)
	}
	if location := response.Header().Get("Location"); location != "/server/about" {
		t.Fatalf("redirect location = %q, want /server/about", location)
	}
}

func TestDPOPageUsesConfiguredEmailAndPrivacyLink(t *testing.T) {
	s := testServer()
	s.cfg.Server.Contact.DPO.Name = "Dr. Example"
	s.cfg.Server.Contact.DPO.Email = "dpo@example.com"
	s.cfg.Server.Contact.General.Email = "general@example.com"
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/dpo", nil)
	request.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /server/dpo = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, expected := range []string{
		`<h1 class="page-title">Data Protection Officer</h1>`,
		"Dr. Example",
		`href="mailto:dpo@example.com"`,
		`href="/server/privacy"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("DPO page is missing %q", expected)
		}
	}
	if strings.Contains(body, "general@example.com") || strings.Contains(body, "/server/contact") {
		t.Fatal("DPO page exposed the fallback address or linked to the contact form")
	}
}

func TestDPOPageFallsBackToGeneralEmailAndSecurityWhenUnset(t *testing.T) {
	s := testServer()
	s.cfg.Server.Contact.DPO.Name = "Privacy Officer"
	s.cfg.Server.Contact.General.Email = "general@example.com"
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/dpo", nil)
	request.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "Privacy Officer") || !strings.Contains(body, `href="mailto:general@example.com"`) {
		t.Fatalf("DPO general-email fallback response = %d: %s", response.Code, body)
	}

	s.cfg.Server.Contact.General.Email = ""
	response = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/server/dpo", nil)
	request.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(response, request)
	body = response.Body.String()
	if !strings.Contains(body, `href="/server/security"`) || !strings.Contains(body, `href="/server/privacy"`) {
		t.Fatalf("DPO page with no contact is missing the security or privacy link: %s", body)
	}
	if strings.Contains(body, `href="mailto:`) || strings.Contains(body, "/server/contact") || strings.Contains(body, s.cfg.Server.AdminPath) {
		t.Fatal("DPO page with no contact exposed an address, contact form, or admin path")
	}
}

func TestDPOAPIUsesFallbackEmailAndRequestOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	s := testServer()
	s.cfg.Server.Contact.DPO.Name = "Dr. Example"
	s.cfg.Server.Contact.General.Email = "general@example.com"
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/dpo", nil)
	request.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/server/dpo = %d: %s", response.Code, response.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode DPO API response: %v", err)
	}
	if body["name"] != "Dr. Example" || body["email"] != "general@example.com" {
		t.Fatalf("DPO API identity = %#v", body)
	}
	privacyURL, ok := body["privacy_url"].(string)
	if !ok || !strings.HasSuffix(privacyURL, "/server/privacy") || !isAbsoluteURL(privacyURL) {
		t.Fatalf("privacy_url = %#v, want an absolute URL ending in /server/privacy", body["privacy_url"])
	}
}

func TestDPOAPIAlwaysReturnsEmptyEmailAndPrivacyURLField(t *testing.T) {
	s := testServer()
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/dpo", nil)
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/server/dpo without contact = %d: %s", response.Code, response.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode DPO API response: %v", err)
	}
	if body["email"] != "" {
		t.Fatalf("empty DPO email = %#v, want empty string", body["email"])
	}
	if _, exists := body["privacy_url"]; !exists {
		t.Fatal("DPO API response omitted privacy_url")
	}
}
