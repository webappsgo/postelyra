package metrics

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"math"
	"net"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/webappsgo/postelyra/src/config"
)

var (
	pathUUID = regexp.MustCompile(`(?i)(^|/)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	pathID   = regexp.MustCompile(`/[0-9]+(/|$)`)
)

// Options supplies application identity and persisted metrics settings.
type Options struct {
	ProjectName string
	Version     string
	Commit      string
	BuildDate   string
	DataDir     string
	Metrics     config.MetricsConfig
}

// Metrics owns an isolated Prometheus registry and the application's metric families.
type Metrics struct {
	Registry *prometheus.Registry
	Prefix   string
	started  time.Time
	settings config.MetricsConfig

	AppInfo               *prometheus.GaugeVec
	AppUptime             prometheus.Gauge
	AppStartTime          prometheus.Gauge
	HTTPRequests          *prometheus.CounterVec
	HTTPDuration          *prometheus.HistogramVec
	HTTPRequestSize       *prometheus.HistogramVec
	HTTPResponseSize      *prometheus.HistogramVec
	HTTPActiveRequests    prometheus.Gauge
	DBQueries             *prometheus.CounterVec
	DBQueryDuration       *prometheus.HistogramVec
	DBConnectionsOpen     prometheus.Gauge
	DBConnectionsInUse    prometheus.Gauge
	DBErrors              *prometheus.CounterVec
	DBBusy                prometheus.Counter
	DBWriteWait           prometheus.Histogram
	CacheHits             *prometheus.CounterVec
	CacheMisses           *prometheus.CounterVec
	CacheEvictions        *prometheus.CounterVec
	CacheSize             *prometheus.GaugeVec
	CacheBytes            *prometheus.GaugeVec
	SchedulerTasks        *prometheus.CounterVec
	SchedulerDuration     *prometheus.HistogramVec
	SchedulerRunning      *prometheus.GaugeVec
	SchedulerLastRun      *prometheus.GaugeVec
	AuthAttempts          *prometheus.CounterVec
	AuthSessionsActive    prometheus.Gauge
	UsersTotal            prometheus.Gauge
	UsersActive           prometheus.Gauge
	APITokensActive       prometheus.Gauge
	SystemCPUUsage        prometheus.Gauge
	SystemMemoryUsage     prometheus.Gauge
	SystemMemoryUsed      prometheus.Gauge
	SystemMemoryTotal     prometheus.Gauge
	SystemDiskUsage       *prometheus.GaugeVec
	SystemDiskUsed        *prometheus.GaugeVec
	SystemDiskTotal       *prometheus.GaugeVec
	GoGoroutines          prometheus.Gauge
	GoMemAlloc            prometheus.Gauge
	GoMemSys              prometheus.Gauge
	GoGCRuns              prometheus.Counter
	GoGCPauseTotal        prometheus.Counter
	ClusterNodesTotal     prometheus.Gauge
	ClusterNodesHealthy   prometheus.Gauge
	ClusterIsPrimary      prometheus.Gauge
	ClusterSyncLag        prometheus.Gauge
	ClusterElections      prometheus.Counter
	TorEnabled            prometheus.Gauge
	TorRunning            prometheus.Gauge
	TorCircuitEstablished prometheus.Gauge
	TorRequests           prometheus.Counter
	RateLimitRequests     *prometheus.CounterVec
	RateLimitBlocked      *prometheus.CounterVec
	RemoteLogDropped      prometheus.Counter
}

// New creates a registry with all required metric families and optional system/runtime families.
func New(cfg Options) (*Metrics, error) {
	if cfg.ProjectName == "" {
		return nil, errors.New("metrics project name is required")
	}
	prefix := metricPrefix(cfg.ProjectName)
	if prefix == "" {
		return nil, errors.New("metrics project name has no valid characters")
	}
	if cfg.Version == "" {
		cfg.Version = "devel"
	}
	if cfg.Commit == "" {
		cfg.Commit = "N/A"
	}
	if cfg.BuildDate == "" {
		cfg.BuildDate = "N/A"
	}
	if len(cfg.Metrics.DurationBuckets) == 0 {
		cfg.Metrics.DurationBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
	}
	if len(cfg.Metrics.SizeBuckets) == 0 {
		cfg.Metrics.SizeBuckets = []float64{100, 1000, 10000, 100000, 1000000, 10000000}
	}
	if !validBuckets(cfg.Metrics.DurationBuckets) || !validBuckets(cfg.Metrics.SizeBuckets) {
		return nil, errors.New("metrics histogram buckets must be positive and strictly increasing")
	}
	reg := prometheus.NewRegistry()
	newCounter := func(name, help string, labels ...string) *prometheus.CounterVec {
		return prometheus.NewCounterVec(prometheus.CounterOpts{Name: prefix + "_" + name, Help: help}, labels)
	}
	newHistogram := func(name, help string, buckets []float64, labels ...string) *prometheus.HistogramVec {
		return prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: prefix + "_" + name, Help: help, Buckets: buckets}, labels)
	}
	newGauge := func(name, help string) prometheus.Gauge {
		return prometheus.NewGauge(prometheus.GaugeOpts{Name: prefix + "_" + name, Help: help})
	}
	newGaugeVec := func(name, help string, labels ...string) *prometheus.GaugeVec {
		return prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: prefix + "_" + name, Help: help}, labels)
	}
	m := &Metrics{Registry: reg, Prefix: prefix, started: time.Now(), settings: cfg.Metrics,
		AppInfo:   prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: prefix + "_app_info", Help: "Application information"}, []string{"version", "commit", "build_date", "go_version"}),
		AppUptime: newGauge("app_uptime_seconds", "Application uptime in seconds"), AppStartTime: newGauge("app_start_timestamp", "Unix timestamp when the application started"),
		HTTPRequests:       newCounter("http_requests_total", "Total number of HTTP requests", "method", "path", "status"),
		HTTPDuration:       newHistogram("http_request_duration_seconds", "HTTP request duration in seconds", cfg.Metrics.DurationBuckets, "method", "path"),
		HTTPRequestSize:    newHistogram("http_request_size_bytes", "HTTP request size in bytes", cfg.Metrics.SizeBuckets, "method", "path"),
		HTTPResponseSize:   newHistogram("http_response_size_bytes", "HTTP response size in bytes", cfg.Metrics.SizeBuckets, "method", "path"),
		HTTPActiveRequests: newGauge("http_active_requests", "Number of active HTTP requests"),
		DBQueries:          newCounter("db_queries_total", "Total database queries", "operation", "table"),
		DBQueryDuration:    newHistogram("db_query_duration_seconds", "Database query duration in seconds", []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1}, "operation", "table"),
		DBConnectionsOpen:  newGauge("db_connections_open", "Number of open database connections"), DBConnectionsInUse: newGauge("db_connections_in_use", "Number of database connections in use"),
		DBErrors: newCounter("db_errors_total", "Total database errors", "operation", "error_type"), DBBusy: prometheus.NewCounter(prometheus.CounterOpts{Name: prefix + "_db_busy_total", Help: "SQLite writes that encountered a busy or locked error and were retried"}),
		DBWriteWait: prometheus.NewHistogram(prometheus.HistogramOpts{Name: prefix + "_db_write_wait_seconds", Help: "Time a SQLite write waited for the write handle and file lock", Buckets: cfg.Metrics.DurationBuckets}),
		CacheHits:   newCounter("cache_hits_total", "Total cache hits", "cache"), CacheMisses: newCounter("cache_misses_total", "Total cache misses", "cache"), CacheEvictions: newCounter("cache_evictions_total", "Total cache evictions", "cache"),
		CacheSize: newGaugeVec("cache_size", "Current number of cache items", "cache"), CacheBytes: newGaugeVec("cache_bytes", "Current cache size in bytes", "cache"),
		SchedulerTasks: newCounter("scheduler_tasks_total", "Total scheduled task executions", "task", "status"), SchedulerDuration: newHistogram("scheduler_task_duration_seconds", "Scheduled task duration in seconds", []float64{0.1, 0.5, 1, 5, 10, 30, 60, 300, 600}, "task"),
		SchedulerRunning: newGaugeVec("scheduler_tasks_running", "Number of currently running scheduled tasks", "task"), SchedulerLastRun: newGaugeVec("scheduler_last_run_timestamp", "Unix timestamp of the last scheduled task run", "task"),
		AuthAttempts: newCounter("auth_attempts_total", "Total authentication attempts", "method", "status"), AuthSessionsActive: newGauge("auth_sessions_active", "Number of active sessions"),
		UsersTotal: newGauge("users_total", "Total registered users"), UsersActive: newGauge("users_active", "Users active in the last 24 hours"), APITokensActive: newGauge("api_tokens_active", "Number of active API tokens"),
		ClusterNodesTotal: newGauge("cluster_nodes_total", "Total nodes in the cluster"), ClusterNodesHealthy: newGauge("cluster_nodes_healthy", "Healthy nodes in the cluster"), ClusterIsPrimary: newGauge("cluster_is_primary", "Whether this node is the cluster primary"), ClusterSyncLag: newGauge("cluster_sync_lag_seconds", "Replication lag from the cluster primary in seconds"), ClusterElections: prometheus.NewCounter(prometheus.CounterOpts{Name: prefix + "_cluster_elections_total", Help: "Total primary elections"}),
		TorEnabled: newGauge("tor_enabled", "Whether a Tor binary was found and the hidden service is active"), TorRunning: newGauge("tor_running", "Whether the Tor process is running"), TorCircuitEstablished: newGauge("tor_circuit_established", "Whether the Tor circuit is established"), TorRequests: prometheus.NewCounter(prometheus.CounterOpts{Name: prefix + "_tor_requests_total", Help: "Total requests via the Tor hidden service"}),
		RateLimitRequests: newCounter("ratelimit_requests_total", "Total requests processed by rate limiters", "limit", "status"), RateLimitBlocked: newCounter("ratelimit_blocked_total", "Total requests blocked by rate limiters", "limit"),
		RemoteLogDropped: prometheus.NewCounter(prometheus.CounterOpts{Name: prefix + "_remote_log_dropped_events_total", Help: "Total remote log events dropped because a sink queue was full"}),
	}
	if cfg.Metrics.IncludeSystem {
		m.SystemCPUUsage = newGauge("system_cpu_usage_percent", "Current CPU usage percentage")
		m.SystemMemoryUsage = newGauge("system_memory_usage_percent", "Current memory usage percentage")
		m.SystemMemoryUsed = newGauge("system_memory_used_bytes", "Memory currently in use")
		m.SystemMemoryTotal = newGauge("system_memory_total_bytes", "Total system memory")
		m.SystemDiskUsage = newGaugeVec("system_disk_usage_percent", "Disk usage percentage for the data directory", "path")
		m.SystemDiskUsed = newGaugeVec("system_disk_used_bytes", "Disk space used for the data directory", "path")
		m.SystemDiskTotal = newGaugeVec("system_disk_total_bytes", "Total disk space for the data directory", "path")
	}
	if cfg.Metrics.IncludeRuntime {
		m.GoGoroutines = newGauge("go_goroutines", "Current number of goroutines")
		m.GoMemAlloc = newGauge("go_mem_alloc_bytes", "Bytes allocated and in use on the heap")
		m.GoMemSys = newGauge("go_mem_sys_bytes", "Total bytes obtained from the system")
		m.GoGCRuns = prometheus.NewCounter(prometheus.CounterOpts{Name: prefix + "_go_gc_runs_total", Help: "Total number of garbage collection runs"})
		m.GoGCPauseTotal = prometheus.NewCounter(prometheus.CounterOpts{Name: prefix + "_go_gc_pause_total_seconds", Help: "Total time spent in garbage collection pauses"})
	}
	collectors := []prometheus.Collector{m.AppInfo, m.AppUptime, m.AppStartTime, m.HTTPRequests, m.HTTPDuration, m.HTTPRequestSize, m.HTTPResponseSize, m.HTTPActiveRequests,
		m.DBQueries, m.DBQueryDuration, m.DBConnectionsOpen, m.DBConnectionsInUse, m.DBErrors, m.DBBusy, m.DBWriteWait,
		m.CacheHits, m.CacheMisses, m.CacheEvictions, m.CacheSize, m.CacheBytes, m.SchedulerTasks, m.SchedulerDuration, m.SchedulerRunning, m.SchedulerLastRun,
		m.AuthAttempts, m.AuthSessionsActive, m.UsersTotal, m.UsersActive, m.APITokensActive, m.ClusterNodesTotal, m.ClusterNodesHealthy, m.ClusterIsPrimary, m.ClusterSyncLag, m.ClusterElections,
		m.TorEnabled, m.TorRunning, m.TorCircuitEstablished, m.TorRequests, m.RateLimitRequests, m.RateLimitBlocked, m.RemoteLogDropped}
	if m.SystemCPUUsage != nil {
		collectors = append(collectors, m.SystemCPUUsage, m.SystemMemoryUsage, m.SystemMemoryUsed, m.SystemMemoryTotal, m.SystemDiskUsage, m.SystemDiskUsed, m.SystemDiskTotal)
	}
	if m.GoGoroutines != nil {
		collectors = append(collectors, m.GoGoroutines, m.GoMemAlloc, m.GoMemSys, m.GoGCRuns, m.GoGCPauseTotal)
	}
	for _, collector := range collectors {
		if err := reg.Register(collector); err != nil {
			return nil, err
		}
	}
	m.AppInfo.WithLabelValues(cfg.Version, cfg.Commit, cfg.BuildDate, runtime.Version()).Set(1)
	m.AppStartTime.Set(float64(m.started.Unix()))
	return m, nil
}

// RecordRemoteLogDrop counts an event dropped by a bounded remote log queue.
func (m *Metrics) RecordRemoteLogDrop() { m.RemoteLogDropped.Inc() }

// metricPrefix maps a project name to a Prometheus-safe snake-case prefix.
func metricPrefix(projectName string) string {
	var out strings.Builder
	separator := false
	for _, character := range strings.ToLower(projectName) {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			if separator && out.Len() > 0 {
				out.WriteByte('_')
			}
			out.WriteRune(character)
			separator = false
		} else {
			separator = true
		}
	}
	return strings.Trim(out.String(), "_")
}

func validBuckets(buckets []float64) bool {
	previous := 0.0
	for _, bucket := range buckets {
		if bucket <= previous || math.IsNaN(bucket) || math.IsInf(bucket, 0) {
			return false
		}
		previous = bucket
	}
	return true
}

// UpdateUptime refreshes the application uptime gauge.
func (m *Metrics) UpdateUptime() {
	m.AppUptime.Set(time.Since(m.started).Seconds())
}

// StartUptimeUpdater refreshes the uptime gauge until the context is cancelled.
func (m *Metrics) StartUptimeUpdater(ctx context.Context, interval time.Duration) {
	if m == nil || ctx == nil {
		return
	}
	if interval <= 0 {
		interval = time.Second
	}
	m.UpdateUptime()
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.UpdateUptime()
			}
		}
	}()
}

// Handler returns the Prometheus exposition handler for this registry.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{EnableOpenMetrics: false})
}

// Enabled reports whether metrics routes should be mounted.
func (m *Metrics) Enabled() bool { return m != nil && m.settings.Enabled }

// RootAliasesEnabled reports whether the short /metrics aliases should be mounted.
func (m *Metrics) RootAliasesEnabled() bool { return m != nil && m.settings.Root.Enabled }

// Middleware records low-cardinality HTTP request metrics.
func (m *Metrics) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method := normalizeMethod(r.Method)
		path := NormalizePath(r.URL.Path)
		if r.ContentLength > 0 {
			m.HTTPRequestSize.WithLabelValues(method, path).Observe(float64(r.ContentLength))
		}
		m.HTTPActiveRequests.Inc()
		defer m.HTTPActiveRequests.Dec()
		started := time.Now()
		tracked := &responseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(tracked, r)
		m.HTTPRequests.WithLabelValues(method, path, strconv.Itoa(tracked.status)).Inc()
		m.HTTPDuration.WithLabelValues(method, path).Observe(time.Since(started).Seconds())
		m.HTTPResponseSize.WithLabelValues(method, path).Observe(float64(tracked.size))
	})
}

// NormalizePath replaces UUID and numeric path segments to limit metric cardinality.
func NormalizePath(path string) string {
	path = pathUUID.ReplaceAllString(path, `${1}:id`)
	return pathID.ReplaceAllString(path, `/:id${1}`)
}

func normalizeMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions, http.MethodHead:
		return method
	default:
		return "OTHER"
	}
}

type responseWriter struct {
	http.ResponseWriter
	status      int
	size        int
	wroteHeader bool
}

func (w *responseWriter) WriteHeader(status int) {
	if w.wroteHeader || status < 100 || status > 999 {
		return
	}
	w.wroteHeader = true
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseWriter) Write(body []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(body)
	w.size += n
	return n, err
}

func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *responseWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying response writer does not support hijacking")
	}
	return hijacker.Hijack()
}

func (w *responseWriter) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

// MetricsAuth protects a metrics service with its own bearer token.
func MetricsAuth(service, token string, allowUnauthenticated bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !allowUnauthenticated {
			if token == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			expected := []byte("Bearer " + token)
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), expected) != 1 {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// RecordDBQuery records a query, duration, and a classified error when present.
func (m *Metrics) RecordDBQuery(operation, table string, duration time.Duration, err error) {
	operation, table = normalizeLabel(operation, "unknown"), normalizeLabel(table, "unknown")
	m.DBQueries.WithLabelValues(operation, table).Inc()
	m.DBQueryDuration.WithLabelValues(operation, table).Observe(duration.Seconds())
	if err != nil {
		m.DBErrors.WithLabelValues(operation, classifyDBError(err)).Inc()
	}
}

func (m *Metrics) RecordSQLiteBusy() { m.DBBusy.Inc() }

func (m *Metrics) ObserveSQLiteWriteWait(duration time.Duration) {
	m.DBWriteWait.Observe(duration.Seconds())
}

func (m *Metrics) SetDBConnections(open, inUse int) {
	m.DBConnectionsOpen.Set(float64(open))
	m.DBConnectionsInUse.Set(float64(inUse))
}

func (m *Metrics) RecordCacheHit(name string) {
	m.CacheHits.WithLabelValues(normalizeLabel(name, "unknown")).Inc()
}
func (m *Metrics) RecordCacheMiss(name string) {
	m.CacheMisses.WithLabelValues(normalizeLabel(name, "unknown")).Inc()
}
func (m *Metrics) RecordCacheEviction(name string) {
	m.CacheEvictions.WithLabelValues(normalizeLabel(name, "unknown")).Inc()
}
func (m *Metrics) SetCacheSize(name string, items, bytes int64) {
	name = normalizeLabel(name, "unknown")
	m.CacheSize.WithLabelValues(name).Set(float64(items))
	m.CacheBytes.WithLabelValues(name).Set(float64(bytes))
}

func (m *Metrics) RecordTaskStart(task string) {
	m.SchedulerRunning.WithLabelValues(normalizeLabel(task, "unknown")).Inc()
}

func (m *Metrics) RecordTaskEnd(task string, duration time.Duration, err error) {
	task = normalizeLabel(task, "unknown")
	m.SchedulerRunning.WithLabelValues(task).Dec()
	m.SchedulerDuration.WithLabelValues(task).Observe(duration.Seconds())
	m.SchedulerLastRun.WithLabelValues(task).SetToCurrentTime()
	status := "success"
	if err != nil {
		status = "error"
	}
	m.SchedulerTasks.WithLabelValues(task, status).Inc()
}

func (m *Metrics) RecordAuthAttempt(method, status string) {
	method = oneOf(method, "password", "server_token", "api_token", "oidc", "ldap", "2fa")
	status = oneOf(status, "success", "failed", "blocked")
	m.AuthAttempts.WithLabelValues(method, status).Inc()
}

func (m *Metrics) SetActiveSessions(count int64) { m.AuthSessionsActive.Set(float64(count)) }
func (m *Metrics) SetBusinessCounts(users, activeUsers, activeTokens int64) {
	m.UsersTotal.Set(float64(users))
	m.UsersActive.Set(float64(activeUsers))
	m.APITokensActive.Set(float64(activeTokens))
}

func (m *Metrics) SetCluster(nodes, healthy int64, primary bool, lag time.Duration) {
	m.ClusterNodesTotal.Set(float64(nodes))
	m.ClusterNodesHealthy.Set(float64(healthy))
	if primary {
		m.ClusterIsPrimary.Set(1)
	} else {
		m.ClusterIsPrimary.Set(0)
	}
	m.ClusterSyncLag.Set(lag.Seconds())
}

func (m *Metrics) RecordClusterElection() { m.ClusterElections.Inc() }
func (m *Metrics) SetTorState(enabled, running, circuitEstablished bool) {
	m.TorEnabled.Set(boolFloat(enabled))
	m.TorRunning.Set(boolFloat(running))
	m.TorCircuitEstablished.Set(boolFloat(circuitEstablished))
}
func (m *Metrics) RecordTorRequest() { m.TorRequests.Inc() }
func (m *Metrics) RecordRateLimit(limit, status string) {
	limit = oneOf(limit, "global", "per_ip", "per_user", "per_endpoint")
	status = oneOf(status, "allowed", "limited")
	m.RateLimitRequests.WithLabelValues(limit, status).Inc()
	if status == "limited" {
		m.RateLimitBlocked.WithLabelValues(limit).Inc()
	}
}

func normalizeLabel(value, fallback string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || len(value) > 80 {
		return fallback
	}
	for _, character := range value {
		if character != '_' && character != '-' && character != '.' && (character < 'a' || character > 'z') && (character < '0' || character > '9') {
			return fallback
		}
	}
	return value
}

func oneOf(value string, valid ...string) string {
	for _, candidate := range valid {
		if value == candidate {
			return value
		}
	}
	return "other"
}

func classifyDBError(err error) string {
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "connection"):
		return "connection"
	case strings.Contains(message, "timeout"):
		return "timeout"
	case strings.Contains(message, "constraint"):
		return "constraint"
	case strings.Contains(message, "duplicate"):
		return "duplicate"
	default:
		return "other"
	}
}

func boolFloat(value bool) float64 {
	if value {
		return 1
	}
	return 0
}
