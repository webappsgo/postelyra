package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestPrivacyPageShowsPreferencesAndConditionalCCPANotice(t *testing.T) {
	useEmptyPageContentConfig(t)
	s := testServer()
	s.cfg.Server.Privacy = config.DefaultPrivacySettings()
	s.cfg.Server.Contact.General.Email = "general@example.test"
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/privacy", nil)
	request.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /server/privacy = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if !strings.Contains(body, `<article class="stack" data-page="privacy">`) {
		t.Fatal("privacy page content template was not rendered")
	}
	if !strings.Contains(body, `id="ccpa-notice"`) || strings.Contains(body, `action="/server/ccpa"`) {
		t.Fatal("not-sold policy did not show its notice without an opt-out control")
	}
	if !strings.Contains(body, `href="/server/preferences#privacy"`) || !strings.Contains(body, `href="/server/security"`) {
		t.Fatal("privacy page is missing its preferences or DPO fallback link")
	}
	if strings.Contains(body, "general@example.test") {
		t.Fatal("privacy contact fell back to the general contact address")
	}

	s.cfg.Server.Privacy.Data.Sold = true
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /server/privacy with data sales enabled = %d", response.Code)
	}
	body = response.Body.String()
	if !strings.Contains(body, `id="ccpa-opt-out"`) || !strings.Contains(body, `action="/server/ccpa"`) || strings.Contains(body, `id="ccpa-notice"`) {
		t.Fatal("sold policy did not show only the CCPA opt-out controls")
	}
}
