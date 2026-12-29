package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestAdminLogExportAPIStreamsFilteredRawLines(t *testing.T) {
	directory := t.TempDir()
	contents := "2026-01-01T00:00:00Z [INFO] first keep\n2026-01-02T00:00:00Z [INFO] second keep\n2026-01-03T00:00:00Z [INFO] third skip\n"
	if err := os.WriteFile(filepath.Join(directory, "access.log"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.AppName = "Mail Admin"
	cfg.Log.Access.File = "access.log"
	cfg.Log.Server.File = "server.log"
	cfg.Log.Error.File = "error.log"
	cfg.Log.Audit.File = "audit.log"
	cfg.Log.Security.File = "security.log"
	cfg.Log.Debug.File = "debug.log"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.SetLogDirectory(directory)

	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/access/export?format=text&since=2026-01-02T00%3A00%3A00Z&q=keep", nil)
	request.Header.Set("Authorization", "Bearer adm_test-token")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Header().Get("Content-Disposition"), `postelyra-access-`) || response.Body.String() != "2026-01-02T00:00:00Z [INFO] second keep\n" {
		t.Fatalf("filtered text export = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/access/export?format=cef", nil)
	request.Header.Set("Authorization", "Bearer adm_test-token")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid format status = %d body=%s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/unknown/export?format=text", nil)
	request.Header.Set("Authorization", "Bearer adm_test-token")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unknown log status = %d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminLogExportFiltersLargeSourceBeforeApplyingExportCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Errorf("close large access log: %v", err)
		}
	})
	const sourceSize = int64(101 << 20)
	if _, err := file.WriteString("2026-01-01T00:00:00Z irrelevant "); err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(sourceSize); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte("\n2026-01-02T00:00:00Z selected needle\n"), sourceSize-38); err != nil {
		t.Fatal(err)
	}
	entries, err := readFilteredExport(path, time.Time{}, false, time.Time{}, false, "needle", 10, "text", "access", nil)
	if err != nil || len(entries) != 1 || entries[0].raw != "2026-01-02T00:00:00Z selected needle" {
		t.Fatalf("filtered large source entries=%v err=%v", entries, err)
	}
}

func TestTimestampFromLogLineSupportsApacheNginxAndCEF(t *testing.T) {
	tests := []struct {
		name string
		line string
		want time.Time
	}{
		{name: "apache", line: `192.0.2.1 - - [16/Dec/2026:01:02:03 -0500] "GET / HTTP/1.1" 200 10`, want: time.Date(2026, 12, 16, 6, 2, 3, 0, time.UTC)},
		{name: "nginx", line: `192.0.2.1 - - [16/Dec/2026:01:02:03 -0500] "GET / HTTP/1.1" 200 10`, want: time.Date(2026, 12, 16, 6, 2, 3, 0, time.UTC)},
		{name: "cef", line: `CEF:0|Postelyra|Server|1|login|failed|5|rt=1797400923000 src=192.0.2.1`, want: time.UnixMilli(1797400923000).UTC()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := timestampFromLogLine(test.line)
			if !ok || !got.Equal(test.want) {
				t.Fatalf("timestampFromLogLine = %s, %v; want %s", got, ok, test.want)
			}
		})
	}
}

func TestReadFilteredExportKeepsUnrecognizedRawLinesWithoutTimeFilter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	contents := "custom-format without timestamp\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	entries, err := readFilteredExport(path, time.Time{}, false, time.Time{}, false, "", 10, "text", "access", nil)
	if err != nil || len(entries) != 1 || entries[0].raw != strings.TrimSpace(contents) {
		t.Fatalf("unfiltered raw entries=%v err=%v", entries, err)
	}
}

func TestAdminLogExportJSONKeepsStructuredEntries(t *testing.T) {
	directory := t.TempDir()
	line := `{"time":"2026-01-01T00:00:00Z","level":"INFO","msg":"retained"}`
	if err := os.WriteFile(filepath.Join(directory, "access.log"), []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Log.Access = config.LogAccessConfig{Type: "json", File: "access.log"}
	cfg.Log.Server.File = "server.log"
	cfg.Log.Error.File = "error.log"
	cfg.Log.Audit.File = "audit.log"
	cfg.Log.Security.File = "security.log"
	cfg.Log.Debug.File = "debug.log"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.SetLogDirectory(directory)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/access/export?format=json", nil)
	request.Header.Set("Authorization", "Bearer adm_test-token")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/x-ndjson" || !strings.Contains(response.Header().Get("Content-Disposition"), ".ndjson") || !strings.Contains(body, `"entry":{"level":"INFO","msg":"retained","time":"2026-01-01T00:00:00Z"}`) || strings.Contains(body, `"line":`) {
		t.Fatalf("JSON log export = %d headers=%v body=%q", response.Code, response.Header(), body)
	}
}

func TestAdminLogExportJSONRetainsLinesWithoutTimestamps(t *testing.T) {
	directory := t.TempDir()
	line := "custom security event without a timestamp"
	if err := os.WriteFile(filepath.Join(directory, "access.log"), []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.AppName = "Mail Admin"
	cfg.Log.Access.File = "access.log"
	cfg.Log.Server.File = "server.log"
	cfg.Log.Error.File = "error.log"
	cfg.Log.Audit.File = "audit.log"
	cfg.Log.Security.File = "security.log"
	cfg.Log.Debug.File = "debug.log"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.SetLogDirectory(directory)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/access/export?format=json", nil)
	request.Header.Set("Authorization", "Bearer adm_test-token")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	want := `{"time":null,"line":"` + line + `"}` + "\n"
	if response.Code != http.StatusOK || response.Body.String() != want {
		t.Fatalf("untimestamped JSON export = %d body=%q, want %q", response.Code, response.Body.String(), want)
	}
}
