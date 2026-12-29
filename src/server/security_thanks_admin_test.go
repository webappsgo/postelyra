package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestSecurityThanksAdminControlsPublicAcknowledgments(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	if _, err := testServerStore(t, db).Exec(`INSERT INTO security_thanks(tracking_id,credit,severity,disclosed_on,visible,sort_order) VALUES(?,?,?,?,?,?),(?,?,?,?,?,?)`, "sec_0123456789abcdef", "Public Researcher", "high", "2026-01-01", true, 2, "sec_fedcba9876543210", "Private Researcher", "low", "2026-01-02", false, 1); err != nil {
		t.Fatalf("insert acknowledgments: %v", err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	request := func(method, path string, fields url.Values) *httptest.ResponseRecorder {
		var body strings.Reader
		if fields != nil {
			body = *strings.NewReader(fields.Encode())
		}
		httpRequest := httptest.NewRequest(method, path, &body)
		httpRequest.Header.Set("Accept", "text/html")
		httpRequest.Header.Set("X-Test-Identity", "admin")
		if method == http.MethodPost {
			httpRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, httpRequest)
		return response
	}
	public := request(http.MethodGet, "/server/security/thanks", nil)
	if public.Code != http.StatusOK || !strings.Contains(compactJSONBody(public.Body.Bytes()), "Public Researcher") || strings.Contains(compactJSONBody(public.Body.Bytes()), "Private Researcher") {
		t.Fatalf("public acknowledgments visibility = %d %s", public.Code, compactJSONBody(public.Body.Bytes()))
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/security/thanks", nil)
	apiResponse := httptest.NewRecorder()
	s.router.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), "Private Researcher") || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), "Public Researcher") {
		t.Fatalf("acknowledgment API visibility = %d %s", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()))
	}
	adminPage := request(http.MethodGet, "/server/administration/security/thanks", nil)
	if adminPage.Code != http.StatusOK || !strings.Contains(compactJSONBody(adminPage.Body.Bytes()), "Private Researcher") || !strings.Contains(compactJSONBody(adminPage.Body.Bytes()), "Save acknowledgment") {
		t.Fatalf("admin acknowledgment page = %d %s", adminPage.Code, compactJSONBody(adminPage.Body.Bytes()))
	}
	update := request(http.MethodPost, "/server/administration/security/thanks", url.Values{"csrf_token": {"csrf"}, "tracking_id": {"sec_fedcba9876543210"}, "credit": {"Researcher"}, "handle": {"@researcher"}, "visible": {"true"}, "sort_order": {"0"}})
	if update.Code != http.StatusSeeOther || update.Header().Get("Location") != "/server/administration/security/thanks" {
		t.Fatalf("update acknowledgment = %d %q %s", update.Code, update.Header().Get("Location"), compactJSONBody(update.Body.Bytes()))
	}
	public = request(http.MethodGet, "/server/security/thanks", nil)
	if public.Code != http.StatusOK || !strings.Contains(compactJSONBody(public.Body.Bytes()), "@researcher") || strings.Index(compactJSONBody(public.Body.Bytes()), "Researcher") > strings.Index(compactJSONBody(public.Body.Bytes()), "Public Researcher") || strings.Contains(compactJSONBody(public.Body.Bytes()), "Private Researcher") {
		t.Fatalf("updated public acknowledgment order/content = %d %s", public.Code, compactJSONBody(public.Body.Bytes()))
	}
}
