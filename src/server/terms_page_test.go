package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTermsPageRendersCompleteBuiltInSections(t *testing.T) {
	useEmptyPageContentConfig(t)
	s := testServer()
	s.cfg.Server.Branding.Title = "Example Mail"
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/terms", nil)
	request.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /server/terms = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if !strings.Contains(body, `<article class="stack" data-page="terms">`) {
		t.Fatal("terms page content template was not rendered")
	}
	for _, section := range []string{"acceptance", "account-terms", "acceptable-use", "content", "termination", "liability", "changes", "governing-law"} {
		if !strings.Contains(body, `id="`+section+`"`) {
			t.Errorf("terms page is missing section %q", section)
		}
	}
	for _, expected := range []string{"Using Example Mail", "/server/security/policy", "The laws of the United States"} {
		if !strings.Contains(body, expected) {
			t.Errorf("terms page is missing %q", expected)
		}
	}
}
