package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/logger"
	"github.com/webappsgo/postelyra/src/paths"
	appmetrics "github.com/webappsgo/postelyra/src/server/metrics"
)

const projectMetricsName = "postelyra"

func (s *Server) initializeMetrics(dataDir string) {
	if dataDir == "" {
		dataDir = paths.GetDefaultPaths().Data
	}
	s.metricsMu.Lock()
	s.metricsDataDir = dataDir
	s.metricsMu.Unlock()
	value, err := appmetrics.New(appmetrics.Options{
		ProjectName: projectMetricsName,
		Version:     currentBuild.Version,
		Commit:      currentBuild.Commit,
		BuildDate:   currentBuild.BuildDate,
		DataDir:     dataDir,
		Metrics:     s.cfg.Server.Metrics,
	})
	if err != nil {
		s.metricsMu.Lock()
		s.metrics = nil
		s.metricsMu.Unlock()
		database.SetMetrics(nil)
		logger.SetRemoteDropObserver(nil)
		logger.Warn("monitoring metrics could not be initialized")
		return
	}
	s.metricsMu.Lock()
	s.metrics = value
	s.metricsMu.Unlock()
	if value.Enabled() {
		database.SetMetrics(value)
		logger.SetRemoteDropObserver(value.RecordRemoteLogDrop)
	} else {
		database.SetMetrics(nil)
		logger.SetRemoteDropObserver(nil)
	}
}

func (s *Server) currentMetrics() *appmetrics.Metrics {
	s.metricsMu.RLock()
	defer s.metricsMu.RUnlock()
	return s.metrics
}

func (s *Server) recordAuthMetric(method, status string) {
	if metrics := s.currentMetrics(); metrics != nil {
		metrics.RecordAuthAttempt(method, status)
	}
}

func (s *Server) metricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		metrics := s.currentMetrics()
		if metrics == nil || !metrics.Enabled() {
			next.ServeHTTP(w, r)
			return
		}
		if s.torRequestHost(r) != "" {
			metrics.RecordTorRequest()
		}
		metrics.Middleware(next).ServeHTTP(w, r)
	})
}

func (s *Server) metricsHandler(rootAlias bool, service string, serviceFromPath bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		current := s.currentMetrics()
		if current == nil || !current.Enabled() || rootAlias && !current.RootAliasesEnabled() {
			http.NotFound(w, r)
			return
		}
		selectedService := service
		if serviceFromPath {
			selectedService = chi.URLParam(r, "service")
		}
		current.ServiceHandler(selectedService, lokiDeliverySnapshot).ServeHTTP(w, r)
	}
}

func lokiDeliverySnapshot() appmetrics.LokiDeliveryStatus {
	status := logger.LokiStatus()
	result := appmetrics.LokiDeliveryStatus{
		Enabled:         status.Enabled,
		State:           status.State,
		QueueDepth:      status.QueueDepth,
		LastFailureCode: status.LastFailureCode,
	}
	if status.LastSuccessAt != nil {
		value := status.LastSuccessAt.UTC().Format(time.RFC3339)
		result.LastSuccessAt = &value
	}
	return result
}

func (s *Server) updateMetricsSettings(ctx context.Context, update metricsAdminPageUpdate) error {
	if err := saveMetricsSettings(ctx, update); err != nil {
		return err
	}
	if cfg := config.Get(); cfg != nil {
		s.cfg.Server.Metrics = cfg.Server.Metrics
	}
	s.metricsMu.RLock()
	dataDir := s.metricsDataDir
	s.metricsMu.RUnlock()
	s.initializeMetrics(dataDir)
	if s.scheduler != nil {
		s.scheduler.SetMetrics(s.currentMetrics())
	}
	if s.cacheClient != nil {
		s.cacheClient.SetMetrics(s.currentMetrics())
	}
	return nil
}

func (s *Server) registerMetricsRoutes() {
	for _, route := range []struct {
		path      string
		service   string
		rootAlias bool
		fromPath  bool
	}{
		{path: "/server/metrics", service: "prometheus"},
		{path: "/server/metrics/prometheus", service: "prometheus"},
		{path: "/server/metrics/grafana", service: "grafana"},
		{path: "/server/metrics/loki", service: "loki"},
		{path: "/server/metrics/{service}", fromPath: true},
		{path: "/api/metrics", service: "prometheus"},
		{path: "/api/metrics/{service}", fromPath: true},
		{path: "/metrics", service: "prometheus", rootAlias: true},
		{path: "/metrics/{service}", rootAlias: true, fromPath: true},
	} {
		s.router.Get(route.path, s.metricsHandler(route.rootAlias, route.service, route.fromPath))
	}
	apiBase := "/api/" + s.cfg.Server.APIVersion + "/server/metrics"
	if s.cfg.Server.APIVersion == "" {
		apiBase = "/api/v1/server/metrics"
	}
	s.router.Get(apiBase, s.metricsHandler(false, "prometheus", false))
	s.router.Get(apiBase+"/prometheus", s.metricsHandler(false, "prometheus", false))
	s.router.Get(apiBase+"/grafana", s.metricsHandler(false, "grafana", false))
	s.router.Get(apiBase+"/loki", s.metricsHandler(false, "loki", false))
	s.router.Get(apiBase+"/{service}", s.metricsHandler(false, "", true))
}

func (s *Server) startMetricsCollectors(ctx context.Context) {
	metrics := s.currentMetrics()
	if metrics == nil || !metrics.Enabled() {
		return
	}
	metrics.StartUptimeUpdater(ctx, time.Second)
	s.metricsMu.RLock()
	dataDir := s.metricsDataDir
	s.metricsMu.RUnlock()
	appmetrics.NewCollector(metrics, dataDir, 15*time.Second, nil).Start(ctx)
	s.collectDatabaseMetrics(ctx, metrics)
	s.updateTorMetrics(metrics)
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.collectDatabaseMetrics(ctx, metrics)
				s.updateTorMetrics(metrics)
			}
		}
	}()
}

func (s *Server) updateTorMetrics(metrics *appmetrics.Metrics) {
	if metrics == nil {
		return
	}
	service, state := s.torServiceSnapshot()
	enabled := service != nil && service.OnionAddress() != ""
	running := enabled && state == "connected"
	circuitEstablished := false
	if running {
		circuitEstablished = service.Status().CircuitsActive > 0
	}
	metrics.SetTorState(enabled, running, circuitEstablished)
}

func (s *Server) collectDatabaseMetrics(ctx context.Context, metrics *appmetrics.Metrics) {
	if s.db == nil || !s.db.HasServerStore() || metrics == nil {
		return
	}
	serverStats := s.db.ServerStats()
	open, inUse := serverStats.OpenConnections, serverStats.InUse
	if s.db.HasUsersStore() && !s.db.StoresShared() {
		usersStats := s.db.UsersStats()
		open += usersStats.OpenConnections
		inUse += usersStats.InUse
	}
	metrics.SetDBConnections(open, inUse)
	queryCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	now := time.Now().Unix()
	bind := func(query string) string {
		if s.db.Driver() != "pgx" {
			return query
		}
		return strings.ReplaceAll(query, "?", "$1")
	}
	var adminSessions, userSessions int64
	if err := serverRow(queryCtx, s.db, bind("SELECT COUNT(*) FROM admin_sessions WHERE expires_at > ?"), now).Scan(&adminSessions); err != nil {
		return
	}
	if s.db.HasUsersStore() {
		if err := usersRow(queryCtx, s.db, bind("SELECT COUNT(*) FROM user_sessions WHERE expires_at > ?"), now).Scan(&userSessions); err != nil {
			return
		}
	}
	metrics.SetActiveSessions(adminSessions + userSessions)
	if !s.db.HasUsersStore() {
		return
	}
	var users, activeUsers, activeTokens int64
	if err := usersRow(queryCtx, s.db, "SELECT COUNT(*) FROM users WHERE enabled = 1").Scan(&users); err != nil {
		return
	}
	if err := usersRow(queryCtx, s.db, bind("SELECT COUNT(*) FROM users WHERE enabled = 1 AND last_login >= ?"), now-24*60*60).Scan(&activeUsers); err != nil {
		return
	}
	if err := usersRow(queryCtx, s.db, bind("SELECT COUNT(*) FROM tokens WHERE expires_at IS NULL OR expires_at > ?"), now).Scan(&activeTokens); err != nil {
		return
	}
	metrics.SetBusinessCounts(users, activeUsers, activeTokens)
}
