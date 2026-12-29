package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminAuditLogPageFilteringExportAndPagination(t *testing.T) {
	s := newRateLimitAdminTestServer(t)
	s.logDirectory = t.TempDir()
	log := strings.Join([]string{
		`{"time":"2026-12-01T12:00:00Z","event":"admin.account_updated","actor":"alice","source_ip":"192.0.2.1","success":true,"severity":"info"}`,
		`{"time":"2026-12-02T12:00:00Z","event":"security.login_failed","actor":"bob","source_ip":"192.0.2.2","success":false,"severity":"high"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(s.logDirectory, "audit.log"), []byte(log), 0600); err != nil {
		t.Fatal(err)
	}
	request := func(method, target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.handleAdminAuditLogs(w, r)
		return w
	}
	page := request(http.MethodGet, "/server/administration/audit?limit=1", "")
	if page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), "Audit Log") || !strings.Contains(compactJSONBody(page.Body.Bytes()), "security.login_failed") {
		t.Fatalf("audit page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	jsonExport := request(http.MethodGet, "/server/administration/audit?format=json&range=current&limit=1&offset=1", "")
	if jsonExport.Code != http.StatusOK || !strings.Contains(jsonExport.Header().Get("Content-Disposition"), ".json") || !strings.Contains(compactJSONBody(jsonExport.Body.Bytes()), "alice") {
		t.Fatalf("audit JSON export = %d %s", jsonExport.Code, compactJSONBody(jsonExport.Body.Bytes()))
	}
	csvExport := request(http.MethodGet, "/server/administration/audit?format=csv&range=full", "")
	if csvExport.Code != http.StatusOK || !strings.Contains(csvExport.Header().Get("Content-Type"), "text/csv") || !strings.Contains(compactJSONBody(csvExport.Body.Bytes()), "security.login_failed") {
		t.Fatalf("audit CSV export = %d %s", csvExport.Code, compactJSONBody(csvExport.Body.Bytes()))
	}
	redirect := request(http.MethodPost, "/server/administration/audit", "csrf_token=csrf&category=security&format=json")
	if redirect.Code != http.StatusSeeOther || !strings.Contains(redirect.Header().Get("Location"), "category=security") {
		t.Fatalf("audit filter redirect = %d %s", redirect.Code, redirect.Header().Get("Location"))
	}
	for _, target := range []string{
		"/server/administration/audit?limit=0",
		"/server/administration/audit?offset=-1",
		"/server/administration/audit?format=xml",
		"/server/administration/audit?actor=" + strings.Repeat("x", 201),
	} {
		if response := request(http.MethodGet, target, ""); response.Code != http.StatusBadRequest {
			t.Errorf("GET %s = %d, want 400", target, response.Code)
		}
	}
}
