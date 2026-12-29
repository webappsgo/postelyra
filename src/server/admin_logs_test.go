package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestAdminLogPageAndAPIAreScopedAndRedacted(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "access.log"), []byte("GET /healthz token=private-value\nPOST /login status=401\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.SetLogDirectory(directory)

	request := httptest.NewRequest(http.MethodGet, "/server/administration/logs?log=access.log&limit=1&offset=0", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "POST /login") || strings.Contains(compactJSONBody(response.Body.Bytes()), "private-value") {
		t.Fatalf("log page response = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if !strings.Contains(compactJSONBody(response.Body.Bytes()), "Download JSON") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Next page") {
		t.Fatalf("log page is missing export or pagination controls: %s", compactJSONBody(response.Body.Bytes()))
	}
	if !strings.Contains(compactJSONBody(response.Body.Bytes()), "/logs/access.log/clear") || !strings.Contains(compactJSONBody(response.Body.Bytes()), `name="confirm"`) {
		t.Fatalf("log page is missing its typed clear form: %s", compactJSONBody(response.Body.Bytes()))
	}

	request = httptest.NewRequest(http.MethodGet, "/server/administration/logs?log=access.log&format=csv", nil)
	request.Header.Set("X-Test-Identity", "admin")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Disposition"), "postelyra-access.csv") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "entry") {
		t.Fatalf("log CSV export = %d %v %s", response.Code, response.Header(), compactJSONBody(response.Body.Bytes()))
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs?log=access.log&limit=1&offset=1", nil)
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"total":2`) || strings.Contains(compactJSONBody(response.Body.Bytes()), "private-value") {
		t.Fatalf("log API response = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	request = httptest.NewRequest(http.MethodGet, "/server/administration/logs?log=../secret", nil)
	request.Header.Set("X-Test-Identity", "admin")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid log query status = %d", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/server/administration/logs/access.log/clear", nil)
	request.Header.Set("X-Test-Identity", "admin")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET clear action status = %d", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/server/administration/logs/access.log/clear", strings.NewReader("csrf_token=csrf&confirm=CLEAR"))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	contents, err := os.ReadFile(filepath.Join(directory, "access.log"))
	if response.Code != http.StatusSeeOther || err != nil || len(contents) != 0 {
		t.Fatalf("clear log response = %d, contents=%q, err=%v", response.Code, contents, err)
	}

	if err := os.WriteFile(filepath.Join(directory, "access.log"), []byte("api clear\n"), 0600); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/logs/access.log", nil)
	request.Header.Set("Authorization", "Bearer adm_test-token")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	contents, err = os.ReadFile(filepath.Join(directory, "access.log"))
	if response.Code != http.StatusOK || err != nil || len(contents) != 0 {
		t.Fatalf("API clear log response = %d, contents=%q, err=%v", response.Code, contents, err)
	}

	request = httptest.NewRequest(http.MethodPost, "/server/administration/logs/audit.log/clear", strings.NewReader("csrf_token=csrf&confirm=CLEAR"))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("audit log clear status = %d", response.Code)
	}
}

func TestAdminLogPageUsesConfiguredAuditFilenameAndProtectsIt(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "events.log"), []byte("{\"event\":\"configured_audit\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Log.Audit.File = "events.log"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.SetLogDirectory(directory)

	request := httptest.NewRequest(http.MethodGet, "/server/administration/logs?log=events.log", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "configured_audit") {
		t.Fatalf("configured audit log page = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/server/administration/logs/events.log/clear", strings.NewReader("csrf_token=csrf&confirm=CLEAR"))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("configured audit clear status = %d", response.Code)
	}
}

func TestAdminLogAutoRefreshShowsNewestFilteredPageAndPreservesFilters(t *testing.T) {
	directory := t.TempDir()
	contents := "GET /healthz needle\nPOST /first needle\nPOST /latest needle\n"
	if err := os.WriteFile(filepath.Join(directory, "access.log"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.SetLogDirectory(directory)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/logs/access.log?search=needle&limit=1&offset=1&refresh=30", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "POST /latest needle") || strings.Contains(body, "POST /first needle") {
		t.Fatalf("auto-refresh log page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if !strings.Contains(body, `http-equiv="refresh" content="30"`) || !strings.Contains(body, "Disable 30-second auto-refresh") {
		t.Fatalf("auto-refresh response omitted the 30-second refresh or disable link: %s", compactJSONBody(response.Body.Bytes()))
	}
	if !strings.Contains(body, "search=needle") || strings.Contains(body, "refresh=30&amp;search=needle") {
		t.Fatalf("auto-refresh toggle did not preserve filters or clear refresh: %s", compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminLogFileDownloadIsAnAuthenticatedAttachment(t *testing.T) {
	directory := t.TempDir()
	contents := "GET /healthz status=200\n"
	if err := os.WriteFile(filepath.Join(directory, "access.log"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.SetLogDirectory(directory)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/logs/access.log/download", nil)
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(response.Header().Get("Content-Disposition"), `filename="postelyra-access.log"`) || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != contents {
		t.Fatalf("raw log attachment = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
}

func TestConfiguredLogFileNamesWorkInViewerAndDownload(t *testing.T) {
	directory := t.TempDir()
	contents := "GET /custom name=status=200\n"
	if err := os.WriteFile(filepath.Join(directory, "web-access.txt"), []byte(contents), 0600); err != nil { t.Fatal(err) }
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Log.Access.File = "web-access.txt"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.SetLogDirectory(directory)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/logs?log=web-access.txt", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "GET /custom name=status=200") || !strings.Contains(response.Body.String(), "web-access.txt") || !strings.Contains(response.Body.String(), "/api/v1/server/administration/logs/access/export?format=text") { t.Fatalf("configured log page = %d %s", response.Code, compactJSONBody(response.Body.Bytes())) }

	request = httptest.NewRequest(http.MethodGet, "/server/administration/logs/web-access.txt/download", nil)
	request.Header.Set("X-Test-Identity", "admin")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != contents || !strings.Contains(response.Header().Get("Content-Disposition"), `filename="postelyra-web-access.txt"`) { t.Fatalf("configured log attachment = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String()) }
	if err := truncateAdminLog(directory, "web-access.txt", s.configuredClearableLogFiles()...); err != nil { t.Fatalf("clear configured log: %v", err) }
}
