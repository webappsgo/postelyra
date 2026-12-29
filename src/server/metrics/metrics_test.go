package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/webappsgo/postelyra/src/config"
)

func TestMetricPrefixAndRegistryFamilies(t *testing.T) {
	m, err := New(Options{ProjectName: "Mail Admin--Panel", Metrics: config.MetricsConfig{Enabled: true, IncludeSystem: true, IncludeRuntime: true}})
	if err != nil {
		t.Fatal(err)
	}
	if m.Prefix != "mail_admin_panel" {
		t.Fatalf("metric prefix = %q", m.Prefix)
	}
	m.RecordAuthAttempt("password", "success")
	m.RecordAuthAttempt("server_token", "success")
	m.RecordDBQuery("select", "admins", time.Millisecond, errors.New("timeout while reading"))
	m.RecordCacheHit("sessions")
	m.RecordTaskStart("backup")
	m.RecordTaskEnd("backup", time.Second, nil)
	m.SetBusinessCounts(12, 4, 3)
	m.SetCluster(2, 1, false, 2*time.Second)
	m.RecordClusterElection()
	m.SetTorState(true, true, false)
	m.RecordTorRequest()
	m.RecordRateLimit("per_ip", "limited")
	m.HTTPRequests.WithLabelValues("GET", "/", "200").Inc()
	m.UpdateUptime()

	output := httptest.NewRecorder()
	m.Handler().ServeHTTP(output, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := output.Body.String()
	for _, metric := range []string{
		"mail_admin_panel_app_info", "mail_admin_panel_app_uptime_seconds", "mail_admin_panel_app_start_timestamp",
		"mail_admin_panel_http_requests_total", "mail_admin_panel_db_queries_total", "mail_admin_panel_db_errors_total",
		"mail_admin_panel_db_busy_total", "mail_admin_panel_db_write_wait_seconds", "mail_admin_panel_cache_hits_total",
		"mail_admin_panel_scheduler_tasks_total", "mail_admin_panel_auth_attempts_total", "mail_admin_panel_users_total",
		"mail_admin_panel_cluster_nodes_total", "mail_admin_panel_tor_requests_total", "mail_admin_panel_ratelimit_blocked_total",
		"mail_admin_panel_system_cpu_usage_percent", "mail_admin_panel_go_goroutines",
	} {
		if !strings.Contains(body, metric) {
			t.Errorf("metrics exposition missing %s", metric)
		}
	}
	if !strings.Contains(body, `method="server_token",status="success"`) {
		t.Error("operator-token authentication metric was not preserved")
	}
	if !strings.Contains(body, `error_type="timeout"`) || !strings.Contains(body, `limit="per_ip"`) {
		t.Fatalf("metric labels were not recorded: %s", body)
	}
}

func TestNewRejectsInvalidProjectAndHistogramBuckets(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("New accepted an empty project name")
	}
	if _, err := New(Options{ProjectName: "postelyra", Metrics: config.MetricsConfig{DurationBuckets: []float64{1, 0.5}}}); err == nil {
		t.Fatal("New accepted unsorted histogram buckets")
	}
	if _, err := New(Options{ProjectName: "postelyra", Metrics: config.MetricsConfig{SizeBuckets: []float64{1, 1}}}); err == nil {
		t.Fatal("New accepted duplicate histogram buckets")
	}
}

func TestHTTPMiddlewareNormalizesAndCapturesResponses(t *testing.T) {
	m, err := New(Options{ProjectName: "postelyra", Metrics: config.MetricsConfig{Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	path := "/server/administration/users/123e4567-e89b-12d3-a456-426614174000/mailboxes/987"
	if got := NormalizePath(path); got != "/server/administration/users/:id/mailboxes/:id" {
		t.Fatalf("NormalizePath = %q", got)
	}
	handler := m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		if _, err := io.WriteString(w, "created"); err != nil {
			t.Errorf("write response: %v", err)
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader("abc"))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || response.Body.String() != "created" {
		t.Fatalf("middleware response = %d %q", response.Code, response.Body.String())
	}
	output := httptest.NewRecorder()
	m.Handler().ServeHTTP(output, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := output.Body.String()
	if !strings.Contains(body, `path="/server/administration/users/:id/mailboxes/:id"`) || strings.Contains(body, "123e4567-e89b-12d3-a456-426614174000") || strings.Contains(body, `status="500"`) {
		t.Fatalf("HTTP metrics exposed a raw ID or wrong status: %s", body)
	}
}

func TestMetricsAuthRequiresHeaderAndSupportsFirewalledMode(t *testing.T) {
	called := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { called++; w.WriteHeader(http.StatusNoContent) })
	for _, test := range []struct {
		name       string
		header     string
		query      string
		wantStatus int
	}{
		{name: "missing", wantStatus: http.StatusUnauthorized},
		{name: "query token", query: "?token=secret", wantStatus: http.StatusUnauthorized},
		{name: "wrong", header: "Bearer wrong", wantStatus: http.StatusUnauthorized},
		{name: "valid", header: "Bearer secret", wantStatus: http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
			request.URL.RawQuery = strings.TrimPrefix(test.query, "?")
			if test.header != "" {
				request.Header.Set("Authorization", test.header)
			}
			response := httptest.NewRecorder()
			MetricsAuth("prometheus", "secret", false, next).ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d", response.Code, test.wantStatus)
			}
		})
	}
	if called != 1 {
		t.Fatalf("authenticated handler calls = %d, want 1", called)
	}
	response := httptest.NewRecorder()
	MetricsAuth("prometheus", "", false, next).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusForbidden || response.Body.Len() != 0 {
		t.Fatalf("empty-token response = %d %q", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	MetricsAuth("prometheus", "", true, next).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("firewalled handler response = %d", response.Code)
	}
}

func TestServiceHandlerUsesConfiguredPerServiceTokenAndEnabledState(t *testing.T) {
	m, err := New(Options{ProjectName: "postelyra", Metrics: config.MetricsConfig{
		Enabled: true,
		Auth:    config.MetricsAuthConfig{Tokens: map[string]string{"prometheus": "scrape-secret"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	m.ServiceHandler("prometheus", nil).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/metrics", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("missing configured token response = %d", response.Code)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
	request.Header.Set("Authorization", "Bearer scrape-secret")
	response = httptest.NewRecorder()
	m.ServiceHandler("prometheus", nil).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("configured prometheus handler response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	disabled, err := New(Options{ProjectName: "postelyra"})
	if err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	disabled.ServiceHandler("prometheus", nil).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/metrics", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled metrics response = %d", response.Code)
	}
}

func TestDashboardIsGrafana42AndIncludesMetricCategories(t *testing.T) {
	m, err := New(Options{ProjectName: "postelyra", Metrics: config.MetricsConfig{Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	m.GrafanaHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/metrics/grafana", nil))
	var dashboard map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &dashboard); err != nil {
		t.Fatalf("dashboard JSON: %v", err)
	}
	if dashboard["schemaVersion"] != float64(42) || dashboard["title"] != "postelyra Metrics" {
		t.Fatalf("dashboard metadata = %#v", dashboard)
	}
	encoded, _ := json.Marshal(dashboard["panels"])
	panels := string(encoded)
	for _, metric := range []string{"http_requests_total", "db_queries_total", "cache_hits_total", "scheduler_tasks_total", "system_memory_usage_percent", "users_total", "users_active", "api_tokens_active"} {
		if !strings.Contains(panels, metric) {
			t.Errorf("dashboard missing %s", metric)
		}
	}
	if !strings.Contains(string(encoded), "timeseries") || !strings.Contains(string(encoded), "gauge") || !strings.Contains(string(encoded), "stat") {
		t.Fatalf("dashboard lacks required panel types: %s", encoded)
	}
}

func TestLokiHandlerReturnsOnlySanitizedDeliveryStatus(t *testing.T) {
	secret := "https://loki.example/token=private"
	handler := LokiHandler(func() LokiDeliveryStatus {
		lastSuccess := "2026-10-10T10:00:00-04:00"
		failure := secret
		return LokiDeliveryStatus{Enabled: true, State: "sending", QueueDepth: -5, LastSuccessAt: &lastSuccess, LastFailureCode: &failure}
	})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/metrics/loki", nil))
	var status map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if len(status) != 5 || status["queue_depth"] != float64(0) || status["last_failure_code"] != "other" || status["last_success_at"] != "2026-10-10T14:00:00Z" {
		t.Fatalf("Loki status = %#v", status)
	}
	if strings.Contains(response.Body.String(), secret) {
		t.Fatal("Loki response exposed raw status data")
	}
	response = httptest.NewRecorder()
	LokiHandler(nil).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/metrics/loki", nil))
	if !strings.Contains(response.Body.String(), `"state":"disabled"`) {
		t.Fatalf("disabled Loki status = %s", response.Body.String())
	}
}

type fakeSystemSource struct{}

func (fakeSystemSource) CPUPercent(context.Context) (float64, error) { return 12.5, nil }
func (fakeSystemSource) Memory(context.Context) (uint64, uint64, float64, error) {
	return 50, 100, 50, nil
}
func (fakeSystemSource) Disk(_ context.Context, path string) (uint64, uint64, float64, error) {
	if path == "/data" {
		return 30, 100, 30, nil
	}
	return 0, 0, 0, errors.New("unknown path")
}

func TestReadSystemSnapshotUsesHostResourceSource(t *testing.T) {
	snapshot, err := ReadSystemSnapshot(context.Background(), "/data", fakeSystemSource{})
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.CPUPercent != 12.5 || snapshot.MemoryUsedBytes != 50 || snapshot.MemoryTotalBytes != 100 || snapshot.MemoryPercent != 50 || snapshot.DiskUsedBytes != 30 || snapshot.DiskTotalBytes != 100 || snapshot.DiskPercent != 30 {
		t.Fatalf("system snapshot = %#v", snapshot)
	}
}

func TestCollectorUpdatesConfiguredSystemAndRuntimeMetrics(t *testing.T) {
	m, err := New(Options{ProjectName: "postelyra", DataDir: "/data", Metrics: config.MetricsConfig{Enabled: true, IncludeSystem: true, IncludeRuntime: true}})
	if err != nil {
		t.Fatal(err)
	}
	collector := NewCollector(m, "/data", time.Second, fakeSystemSource{})
	collector.Collect(context.Background())
	if got := testutil.ToFloat64(m.SystemCPUUsage); got != 12.5 {
		t.Fatalf("CPU gauge = %v", got)
	}
	if got := testutil.ToFloat64(m.SystemMemoryUsed); got != 50 {
		t.Fatalf("memory-used gauge = %v", got)
	}
	if got := testutil.ToFloat64(m.SystemDiskTotal.WithLabelValues("/data")); got != 100 {
		t.Fatalf("disk-total gauge = %v", got)
	}
	if testutil.ToFloat64(m.GoGoroutines) < 1 {
		t.Fatal("runtime goroutine gauge was not refreshed")
	}
}
