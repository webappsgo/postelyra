package server

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestRequestStatsMiddlewareCountsRequestsAndTracksInflight(t *testing.T) {
	s := testServer()
	var during healthStats
	handler := s.requestStatsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		during = s.requestStatsSnapshot()
		if r.URL.Path == "/missing" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, path := range []string{"/ordinary", "/server/healthz", "/server/metrics", "/missing"} {
		recorder := httptest.NewRecorder()
		status := http.StatusNoContent
		if path == "/missing" {
			status = http.StatusNotFound
		}
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != status {
			t.Fatalf("request %s status = %d, want %d", path, recorder.Code, status)
		}
		if during.ActiveConns != 1 {
			t.Errorf("request %s active connections during handler = %d", path, during.ActiveConns)
		}
	}
	stats := s.requestStatsSnapshot()
	if stats.RequestsTotal != 2 || stats.Requests24h != 2 || stats.ActiveConns != 0 {
		t.Fatalf("request stats after requests = %#v", stats)
	}
	if got := s.errorStats24h(); got != 1 {
		t.Fatalf("HTTP error stats = %d, want 1", got)
	}
}

func TestAdminDashboardShowsRequiredWidgets(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("admin dashboard = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	for _, expected := range []string{"Uptime", "Requests (24 hours)", "Errors (24 hours)", "System resources", "Quick actions", "Recent activity", "Scheduled tasks", "Alerts and warnings", "Create or test a backup"} {
		if !strings.Contains(compactJSONBody(response.Body.Bytes()), expected) {
			t.Errorf("dashboard omitted %q", expected)
		}
	}
	if strings.Contains(response.Body.String(), "NaN") {
		t.Fatal("admin dashboard rendered a non-finite resource metric")
	}
}

func TestDashboardReportsUnavailableSystemSnapshot(t *testing.T) {
	cfg := &config.Config{}
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if snapshot := s.dashboardResourceSnapshot(ctx); !snapshot.unavailable {
		t.Fatal("cancelled system resource snapshot was reported as available")
	}
}

func TestDashboardRejectsNonFiniteResourceMetrics(t *testing.T) {
	for _, value := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if finiteDashboardMetric(value) {
			t.Errorf("non-finite dashboard metric %v was accepted", value)
		}
	}
	if !finiteDashboardMetric(42.5) {
		t.Fatal("finite dashboard metric was rejected")
	}
}

func TestHumanizeAuditAction(t *testing.T) {
	if got, want := humanizeAuditAction("admin.setup_completed"), "Admin Setup Completed"; got != want {
		t.Fatalf("humanizeAuditAction() = %q, want %q", got, want)
	}
}

func TestAdminStatsPageAndAPIExposeAggregateCounters(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/stats", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Requests in the last 24 hours") {
		t.Fatalf("admin stats page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/stats", nil)
	request.Header.Set("Authorization", "Bearer adm_test-token")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "active_connections") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "requests_total") {
		t.Fatalf("admin stats API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestRequestStatsPersistAcrossServerInstances(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	s := NewWithDependencies(cfg, db, nil, nil)
	handler := s.requestStatsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/failed" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, path := range []string{"/one", "/two", "/failed", "/server/healthz"} {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	if err := s.flushRequestStats(context.Background()); err != nil {
		t.Fatalf("flush request stats: %v", err)
	}
	restarted := NewWithDependencies(cfg, db, nil, nil)
	stats := restarted.requestStatsSnapshot()
	if stats.RequestsTotal != 3 || stats.Requests24h != 3 || restarted.errorStats24h() != 1 {
		t.Fatalf("persisted request stats = %#v", stats)
	}
}

func TestRequestStatsUsePeriodicBatchFlusher(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	s := NewWithDependencies(cfg, db, nil, nil)
	handler := s.requestStatsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/counted", nil))
	var rows int
	if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM request_stats WHERE id=1`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("request count was written synchronously: rows=%d err=%v", rows, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go s.requestStatsFlushLoop(ctx, done, 10*time.Millisecond)
	t.Cleanup(func() {
		cancel()
		<-done
	})
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		var total int64
		if err := testServerStore(t, db).QueryRow(`SELECT total_count FROM request_stats WHERE id=1`).Scan(&total); err == nil && total == 1 {
			cancel()
			select {
			case <-done:
				return
			case <-time.After(time.Second):
				t.Fatal("request statistics flusher did not stop after cancellation")
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	t.Fatal("request statistics were not persisted by the periodic flusher")
}
