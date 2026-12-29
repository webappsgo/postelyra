package securitydata

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNVDUpdaterWritesFullAndIncrementalDataAtomically(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Query().Get("resultsPerPage") != "2000" || r.URL.Query().Get("startIndex") != "0" {
			t.Errorf("unexpected pagination query: %s", r.URL.RawQuery)
		}
		if requests > 1 && (r.URL.Query().Get("lastModStartDate") == "" || r.URL.Query().Get("lastModEndDate") == "") {
			t.Error("incremental request omitted its modification window")
		}
		id := "CVE-2026-0001"
		if requests > 1 {
			id = "CVE-2026-0002"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"startIndex": 0, "resultsPerPage": nvdPageSize, "totalResults": 1,
			"vulnerabilities": []any{map[string]any{"cve": map[string]any{"id": id, "descriptions": []any{}}}},
		})
	}))
	defer server.Close()

	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	current := now
	updater := &NVDUpdater{Source: server.URL, APIKey: "test-key", Client: server.Client(), Now: func() time.Time { return current }}
	directory := filepath.Join(t.TempDir(), "security", "cve")
	if err := updater.Update(context.Background(), directory); err != nil {
		t.Fatalf("initial update: %v", err)
	}
	current = now.Add(time.Hour)
	if err := updater.Update(context.Background(), directory); err != nil {
		t.Fatalf("incremental update: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "nvd.json"))
	if err != nil {
		t.Fatalf("read NVD database: %v", err)
	}
	if !strings.Contains(string(data), "CVE-2026-0001") || !strings.Contains(string(data), "CVE-2026-0002") {
		t.Fatalf("incremental data did not preserve and append records: %s", data)
	}
	marker, err := os.ReadFile(filepath.Join(directory, ".last_updated"))
	if err != nil || strings.TrimSpace(string(marker)) != current.Format(time.RFC3339) {
		t.Fatalf("freshness marker = %q, error = %v", marker, err)
	}
}

func TestNVDUpdaterKeepsLastGoodDatabaseOnIncompleteResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"startIndex":0,"resultsPerPage":2000,"totalResults":1,"vulnerabilities":[]}`))
	}))
	defer server.Close()
	directory := t.TempDir()
	dataPath := filepath.Join(directory, "nvd.json")
	markerPath := filepath.Join(directory, ".last_updated")
	initial := []byte(`[ {"id":"CVE-2026-0001"} ]`)
	initialMarker := []byte("2026-12-02T00:00:00Z\n")
	if err := os.WriteFile(dataPath, initial, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerPath, initialMarker, 0600); err != nil {
		t.Fatal(err)
	}
	updater := &NVDUpdater{Source: server.URL, APIKey: "test-key", Client: server.Client(), Now: func() time.Time { return time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC) }}
	if err := updater.Update(context.Background(), directory); err == nil {
		t.Fatal("expected incomplete pagination response to fail")
	}
	after, err := os.ReadFile(dataPath)
	if err != nil || string(after) != string(initial) {
		t.Fatalf("failed update changed database: %q, error %v", after, err)
	}
	afterMarker, err := os.ReadFile(markerPath)
	if err != nil || string(afterMarker) != string(initialMarker) {
		t.Fatalf("failed update changed freshness marker: %q, error %v", afterMarker, err)
	}
}

func TestDatasetStatusUsesTheLastGoodMarkerAndAgeLimit(t *testing.T) {
	directory := t.TempDir()
	dataPath := filepath.Join(directory, "nvd.json")
	markerPath := filepath.Join(directory, ".last_updated")
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	if got := DatasetStatus(dataPath, markerPath, now); got != "error" {
		t.Fatalf("missing data status = %q, want error", got)
	}
	if err := os.WriteFile(dataPath, []byte(`[{"id":"CVE-2026-0001"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerPath, []byte(now.Add(-71*time.Hour).Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}
	if got := DatasetStatus(dataPath, markerPath, now); got != "healthy" {
		t.Fatalf("fresh data status = %q, want healthy", got)
	}
	if err := os.WriteFile(markerPath, []byte(now.Add(-73*time.Hour).Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}
	if got := DatasetStatus(dataPath, markerPath, now); got != "degraded" {
		t.Fatalf("stale data status = %q, want degraded", got)
	}
}
