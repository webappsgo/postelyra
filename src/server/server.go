package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/blocklist"
	appcache "github.com/webappsgo/postelyra/src/cache"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/customdomain"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/geoip"
	graphqlapi "github.com/webappsgo/postelyra/src/graphql"
	i2pservice "github.com/webappsgo/postelyra/src/i2p"
	"github.com/webappsgo/postelyra/src/logger"
	"github.com/webappsgo/postelyra/src/paths"
	"github.com/webappsgo/postelyra/src/scheduler"
	appmetrics "github.com/webappsgo/postelyra/src/server/metrics"
	appsignal "github.com/webappsgo/postelyra/src/signal"
	service "github.com/webappsgo/postelyra/src/svcmgr"
	"github.com/webappsgo/postelyra/src/swagger"
	torservice "github.com/webappsgo/postelyra/src/tor"
)

// Server represents the HTTP server
type Server struct {
	cfg                        *config.Config
	smtpMu                     sync.RWMutex
	smtpAvailable              bool
	smtpStateKnown             bool
	smtpDetectedHost           string
	smtpDetectedPort           int
	mtaSTSPolicies             mtaSTSPolicyCache
	cacheClient                *appcache.Client
	blocklists                 *blocklist.Manager
	torService                 *torservice.Service
	torState                   string
	torAddressLogged           string
	torMu                      sync.RWMutex
	torCancel                  context.CancelFunc
	torHTTPServer              *http.Server
	i2pService                 *i2pservice.Service
	i2pState                   string
	i2pProvider                string
	i2pAddressLogged           string
	i2pMu                      sync.RWMutex
	i2pCancel                  context.CancelFunc
	i2pHTTPServer              *http.Server
	i2pRestart                 chan i2pRestartRequest
	i2pDone                    chan struct{}
	configWatcher              *config.ConfigWatcher
	logDirectory               string
	db                         *database.DB
	clusterConfigMu            sync.Mutex
	encryptionRotationMu       sync.Mutex
	clusterConfigVersion       int64
	clusterSecretsVersion      int64
	clusterConfigInitialized   bool
	clusterConfigFailureLogged bool
	urlResolverMu              sync.RWMutex
	urlResolverLoaded          bool
	urlResolverDomains         []string
	reverseProxyTransportOnce  sync.Once
	reverseProxyTransport      *http.Transport
	router                     *chi.Mux
	routeSnapshot              atomic.Pointer[serverRouteSnapshot]
	routeRefreshMu             sync.Mutex
	httpServer                 *http.Server
	listener                   net.Listener
	httpServers                []*http.Server
	listeners                  []net.Listener
	nativeSMTPListeners        []nativeSMTPListener
	listenerHandoffs           []*listenerHandoff
	httpLifecycleMu            sync.Mutex
	auth                       Authenticator
	store                      MailPanelStore
	mailQueue                  MailQueueManager
	mailServices               mailServiceController
	postfixLogOffsetMu         sync.Mutex
	postfixLogOffsets          map[string]int64
	domains                    *customdomain.Manager
	domainResolver             *customdomain.Resolver
	globalACME                 *autocert.Manager
	globalACMEMu               sync.RWMutex
	globalACMEErr              error
	globalACMEDomainsMu        sync.RWMutex
	globalACMEDomains          []string
	globalDNSMu                sync.Mutex
	selfHealthURL              string
	selfHealthDial             string
	selfHealthServer           string
	securityKeyMu              sync.Mutex
	globalTLSMu                sync.RWMutex
	globalTLSCert              *tls.Certificate
	globalTLSCertSource        string
	operatorTokenHash          [32]byte
	operatorTokenMu            sync.RWMutex
	clusterInstanceID          string
	globalDNSCert              *tls.Certificate
	globalDNSRetry             time.Time
	geoIP                      *geoip.Manager
	geoIPUnavailableMu         sync.Mutex
	geoIPUnavailableLog        time.Time
	metrics                    *appmetrics.Metrics
	metricsDataDir             string
	metricsMu                  sync.RWMutex
	scheduler                  *scheduler.Scheduler
	apiRoutes                  *api.Registry
	restartMu                  sync.RWMutex
	restartNeeded              bool
	shuttingDown               bool
	clusterRemoved             bool
	startedElevated            bool
	updateRestart              chan struct{}
	updateRestarted            bool
	serviceRestarted           bool
	restartReasons             []string
	requestStatsMu             sync.Mutex
	requestTotal               int64
	requestActive              int64
	requestBuckets             map[int64]int64
	requestErrors              map[int64]int64
	requestPending             map[int64]int64
	requestErrorPending        map[int64]int64
	activeHTTPRequests         atomic.Int64
	requestStatsDone           chan struct{}
	clusterHealthMu            sync.RWMutex
	clusterHealth              clusterInfo
	cpuSampleMu                sync.Mutex
	cpuSampleTotal             uint64
	cpuSampleIdle              uint64
	cpuSampleValid             bool
	maintenanceMu              sync.RWMutex
	maintenance                maintenanceState
	cleanupBackupDir           string
	cleanupTempDir             string
	backupDirectory            string
	applicationPaths           *paths.Paths
	restoreCoordinator         func(string, string, string, string)
	maintenanceCancel          context.CancelFunc
	databaseRecoveryCheck      func(context.Context) error
	brandingAssetsMu           sync.RWMutex
	brandingAssets             map[string]string
	brandingCancel             context.CancelFunc
	contactState               *contactRuntimeState
	notificationHub            *notificationEventHub
	submitGuard                *inFlightSubmitGuard
	allowlistMu                sync.RWMutex
	allowlistRefreshMu         sync.Mutex
	allowlistAdmin             []adminAllowlistRecord
	allowlistLoadedAt          time.Time
}

type serverRouteSnapshot struct {
	router    *chi.Mux
	apiRoutes *api.Registry
}

// SetStartedElevated preserves the startup privilege decision across privilege drops.
func (s *Server) SetStartedElevated(value bool) {
	s.startedElevated = value
}

// RequestUpdateRestart asks the server loop to shut down after a verified update is staged.
func (s *Server) RequestUpdateRestart() {
	s.restartMu.Lock()
	s.updateRestarted = true
	s.restartMu.Unlock()
	select {
	case s.updateRestart <- struct{}{}:
	default:
	}
}

// UpdateRestartRequested reports whether shutdown was requested for a staged update.
func (s *Server) UpdateRestartRequested() bool {
	s.restartMu.RLock()
	defer s.restartMu.RUnlock()
	return s.updateRestarted
}

// RequestServiceRestart asks the supervisor to restart after node configuration changes.
func (s *Server) RequestServiceRestart() {
	s.restartMu.Lock()
	s.serviceRestarted = true
	s.restartMu.Unlock()
	select {
	case s.updateRestart <- struct{}{}:
	default:
	}
}

// ServiceRestartRequested reports whether a configuration change requested a supervised restart.
func (s *Server) ServiceRestartRequested() bool {
	s.restartMu.RLock()
	defer s.restartMu.RUnlock()
	return s.serviceRestarted
}

// HasServiceSupervisor reports whether the process is running under a manager
// that restarts it after the restart-support exit status.
func HasServiceSupervisor() bool {
	return os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" || os.Getenv("SVDIR") != "" || os.Getenv("S6_LOGGING") != ""
}

// SetCache attaches the configured cache client to the running server.
func (s *Server) SetCache(client *appcache.Client) {
	s.cacheClient = client
	if client != nil {
		client.SetMetrics(s.currentMetrics())
	}
}

// SetLogDirectory configures the operator log source for the admin viewer.
func (s *Server) SetLogDirectory(directory string) { s.logDirectory = directory }

// SetApplicationPaths retains the startup-resolved filesystem paths for backup operations.
func (s *Server) SetApplicationPaths(applicationPaths *paths.Paths) {
	if applicationPaths == nil {
		s.applicationPaths = nil
		s.initializeMetrics(paths.GetDefaultPaths().Data)
		return
	}
	copy := *applicationPaths
	s.applicationPaths = &copy
	s.initializeMetrics(copy.Data)
	s.backupDirectory = copy.Backup
	manager, err := blocklist.NewManager(copy.Data, s.cfg.Server.Security.Blocklists, s.cfg.Server.TrustedProxies)
	if err != nil {
		logger.Warn("blocklists could not be initialized; continuing with the last available security state")
		return
	}
	s.blocklists = manager
	s.syncBlocklistTask()
}

// SetRestoreCoordinator connects online restore requests to the process lifecycle.
func (s *Server) SetRestoreCoordinator(coordinator func(string, string, string, string)) {
	s.restoreCoordinator = coordinator
}

// New creates a new server instance
func New(cfg *config.Config, db *database.DB) *Server {
	return NewWithAuthenticator(cfg, db, nil)
}

// NewWithAuthenticator creates a server with the identity and CSRF contract
// required by protected server-rendered routes. A nil authenticator keeps all
// protected routes closed until the authentication layer is wired.
func NewWithAuthenticator(cfg *config.Config, db *database.DB, auth Authenticator) *Server {
	return NewWithDependencies(cfg, db, auth, nil)
}

// NewWithDependencies creates a server with authentication and tenant-scoped
// persistence dependencies. Protected operations remain closed or unavailable
// while either dependency is absent.
func NewWithDependencies(cfg *config.Config, db *database.DB, auth Authenticator, store MailPanelStore) *Server {
	if cfg == nil {
		cfg = &config.Config{}
	}
	if cfg.Server.AdminPath == "" {
		cfg.Server.AdminPath = "administration"
	}
	if cfg.Server.Notifications.WebUI == (config.NotificationWebUIConfig{}) {
		cfg.Server.Notifications.WebUI = config.NotificationWebUIConfig{Position: "top-right", Duration: 3, WarningDuration: 5}
	}
	if cfg.Server.Security.Blocklists.Action == "" {
		cfg.Server.Security.Blocklists = config.DefaultBlocklistConfig()
	}
	s := &Server{
		cfg:                 cfg,
		clusterInstanceID:   newClusterInstanceID(),
		db:                  db,
		router:              chi.NewRouter(),
		auth:                auth,
		store:               store,
		mailQueue:           nativeMailQueue{db: db},
		mailServices:        systemMailServiceController{},
		requestBuckets:      make(map[int64]int64),
		requestErrors:       make(map[int64]int64),
		requestPending:      make(map[int64]int64),
		requestErrorPending: make(map[int64]int64),
		contactState:        newContactRuntimeState(),
		notificationHub:     newNotificationEventHub(),
		submitGuard:         newInFlightSubmitGuard(),
		i2pRestart:          make(chan i2pRestartRequest, 4),
		updateRestart:       make(chan struct{}, 1),
	}
	s.setOperatorTokenHash(cfg.Server.Token)
	s.loadRequestStats()
	s.initializeMetrics(paths.GetDefaultPaths().Data)
	if err := s.recoverInstallationSecretRotationAudit(context.Background()); err != nil {
		logger.Error("pending installation-secret rotation audit could not be recovered")
	}
	if err := s.recoverEncryptionKeyRotation(context.Background()); err != nil {
		logger.Error("pending encryption-key rotation could not be recovered")
		s.setMaintenanceFailure("encryption_key_rotation", "Encryption-key rotation recovery is incomplete", false)
	}
	if err := s.reloadAdminAllowlist(); err != nil {
		logger.Warn("admin allowlist could not be loaded; configured entries remain active")
	}
	if db != nil {
		var domainManager *customdomain.Manager
		if manager, err := customdomain.NewManager(db); err == nil {
			manager.Configure(cfg.Server.Features.CustomDomains)
			if cfg.Server.Security.EncryptionKey != "" {
				_ = manager.ConfigureACME(cfg.Server.SSL.ACMEEmail(), bool(cfg.Server.SSL.ACMEStaging()), cfg.Server.Security.EncryptionKey, cfg.Server.Features.CustomDomains.SSLRenewalDays, !bool(cfg.Server.SSL.Enabled) && cfg.Server.Port != 443)
			}
			s.domains = manager
			domainManager = manager
		}
		if resolver, err := customdomain.NewResolver(db, time.Minute); err == nil {
			s.domainResolver = resolver
			if domainManager != nil {
				domainManager.SetInvalidator(resolver.Invalidate)
			}
		}
	}
	if bool(cfg.Server.SSL.ACMEEnabled()) {
		s.setGlobalACMEDomains(config.CertificateDomainsForMode(cfg.Server.SSL.LetsEncryptSettings, cfg.Server.Mode))
		s.globalACME, s.globalACMEErr = newGlobalACME(db, cfg.Server.SSL.ACMEEmail(), cfg.Server.FQDN, cfg.Server.Security.EncryptionKey, bool(cfg.Server.SSL.ACMEStaging()), s.globalACMEDomainSnapshot)
		if s.globalACMEErr == nil && cfg.Server.SSL.ACMEChallenge() == "dns-01" {
			settings := cfg.Server.SSL.LetsEncryptSettings
			if settings == nil || settings.DNSProvider == "" || len(settings.DNSCredentials) == 0 {
				s.globalACMEErr = errors.New("DNS-01 requires a provider and encrypted credentials")
			} else if credentials, err := settings.DecryptedDNSCredentials(cfg.Server.Security.EncryptionKey); err != nil {
				s.globalACMEErr = err
			} else {
				s.globalACMEErr = customdomain.ValidateDNSProvider(settings.DNSProvider, credentials)
			}
		}
	}

	// Setup middleware per AI.md PART 16
	s.setupMiddleware()

	// Setup routes
	s.setupRoutes()
	s.routeSnapshot.Store(&serverRouteSnapshot{router: s.router, apiRoutes: s.apiRoutes})

	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	snapshot := s.routeSnapshot.Load()
	if snapshot == nil {
		s.router.ServeHTTP(w, r)
		return
	}
	snapshot.router.ServeHTTP(w, r)
}

func (s *Server) activeRouteSnapshot() *serverRouteSnapshot {
	if snapshot := s.routeSnapshot.Load(); snapshot != nil {
		return snapshot
	}
	return &serverRouteSnapshot{router: s.router, apiRoutes: s.apiRoutes}
}

func (s *Server) refreshRoutes() {
	s.routeRefreshMu.Lock()
	defer s.routeRefreshMu.Unlock()
	s.router = chi.NewRouter()
	s.setupMiddleware()
	s.setupRoutes()
	s.routeSnapshot.Store(&serverRouteSnapshot{router: s.router, apiRoutes: s.apiRoutes})
}

// NewDatabaseMaintenanceServer serves only the health and read-only maintenance paths while database initialization is unavailable.
func NewDatabaseMaintenanceServer(cfg *config.Config) *Server {
	s := NewWithDependencies(cfg, nil, nil, nil)
	s.setMaintenanceFailure("database_connection", "Database connection is unavailable", false)
	return s
}

// SetDatabaseRecoveryCheck installs the startup database probe used while the server is in database maintenance.
func (s *Server) SetDatabaseRecoveryCheck(check func(context.Context) error) {
	s.databaseRecoveryCheck = check
}

// setupMiddleware configures middleware stack
// Recovery wraps the request pipeline; path security is the first policy middleware.
func (s *Server) setupMiddleware() {
	s.router.Use(s.recoverer)
	s.router.Use(middleware.RequestID)
	s.router.Use(s.securityHeaders)
	s.router.Use(s.metricsMiddleware)
	s.router.Use(s.activeRequestLimitMiddleware)
	s.router.Use(s.requestStatsMiddleware)
	s.router.Use(s.corsMiddleware)
	s.router.Use(s.normalizeURL)
	s.router.Use(s.adminHTMLContentNegotiation)
	s.router.Use(s.pathSecurity)
	s.router.Use(s.buildStampHeader)
	s.router.Use(s.maintenanceMiddleware)
	s.router.Use(s.apiTextExtension)
	s.router.Use(s.apiContentNegotiation)
	s.router.Use(s.trustedRealIP)
	s.router.Use(s.accessLogMiddleware)
	s.router.Use(s.allowlistMiddleware)
	s.router.Use(s.blocklistMiddleware)
	s.router.Use(s.rateLimitMiddleware)
	s.router.Use(s.geoIPMiddleware)
	s.router.Use(s.reverseProxyMiddleware)
	s.router.Use(s.customDomainMiddleware)
	s.router.Use(middleware.Timeout(60 * time.Second))
	s.router.Use(s.clusterRemovedMiddleware)
	s.router.Use(s.activeOrganizationMiddleware)
	s.router.Use(s.passwordChangeRequiredMiddleware)
	s.router.Use(s.regularUserPermissionMiddleware)
	s.router.Use(s.inFlightSubmitMiddleware)
	s.router.Use(s.recoverer)
}

func (s *Server) clusterRemovedMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.restartMu.RLock()
		removed := s.clusterRemoved
		s.restartMu.RUnlock()
		if removed && r.URL.Path != "/server/healthz" {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "CLUSTER_REMOVED", "message": "This node has left its cluster and must be rejoined before serving requests."})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SetGeoIPManager attaches the optional country risk signal before the server starts.
func (s *Server) SetGeoIPManager(manager *geoip.Manager) {
	s.geoIP = manager
	if err := s.configureGeoIPOutbound(); err != nil {
		logger.Warn("GeoIP updates cannot use the configured Tor outbound network")
	}
}

func (s *Server) outboundHTTPClient(userPreference *bool) (*http.Client, error) {
	settings := s.torConfigSnapshot()
	useTor := torservice.ShouldUseTor(settings, userPreference)
	service, _ := s.torServiceSnapshot()
	if useTor && (service == nil || !service.OutboundEnabled()) {
		return nil, errors.New("tor outbound routing is configured but unavailable")
	}
	if service != nil {
		client := service.GetHTTPClient(useTor)
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return client, nil
	}
	return &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func (s *Server) configureGeoIPOutbound() error {
	if s.geoIP == nil {
		return nil
	}
	client, err := s.outboundHTTPClient(nil)
	if err != nil {
		return err
	}
	client.Timeout = 2 * time.Minute
	s.geoIP.SetHTTPClient(client)
	return nil
}

// SetScheduler attaches the scheduler to its administrative page and notifications.
func (s *Server) SetScheduler(value *scheduler.Scheduler) {
	s.scheduler = value
	if value == nil {
		return
	}
	if s.cfg != nil {
		value.SetClusterIdentity(s.cfg.Server.Cluster.ClusterID, s.cfg.Server.Cluster.ID)
		value.SetNotificationSettings(s.cfg.Server.Notify)
	}
	value.SetNotificationHandler(s.handleOperationalSchedulerNotification)
	if s.db != nil {
		s.db.SetMirrorEventHandler(value.HandleDatabaseMirrorEvent)
	}
	value.SetMetrics(s.currentMetrics())
	value.SetSelfHealthCheck(s.SelfHealthCheck)
	value.RegisterTask("security_cleanup", "Security Report Cleanup", "30 3 * * *", s.cleanupSecurityReports, true)
	value.RegisterTask("org_activity_summary", "Organization Activity Summary", "0 4 * * 1", s.sendOrganizationActivitySummaries, true)
	value.RegisterTask("organization_moderation_purge", "Purge Moderated Organizations", "15 3 * * *", s.cleanupModeratedOrganizations, true)
	value.RegisterTask("keyserver_retry", "OpenPGP Keyserver Retry", "*/15 * * * *", s.retrySecurityKeyservers, true)
	value.RegisterTask("ip_block_cleanup", "Expired IP Block Release", "@every 1m", s.cleanupExpiredIPBlocks, true)
	if s.db != nil && s.db.HasUsersStore() {
		mailReportSettings := s.readMailReportSettings(context.Background())
		value.RegisterTask("mail_daily_report", "Daily Mail Report", fmt.Sprintf("%d %d * * *", mailReportSettings.Minute, mailReportSettings.Hour), s.runDailyMailReport, mailReportSettings.Enabled)
		value.RegisterTask("mail_daily_report_delivery", "Daily Mail Report Delivery Retry", "* * * * *", s.deliverPendingDailyMailReports, true)
		value.RegisterTask("mail_queue_sample", "Native Mail Queue Sample", "* * * * *", s.sampleNativeMailQueue, true)
		value.RegisterTask("mail_service_health_sample", "Native Mail Service Health Sample", "* * * * *", s.sampleNativeMailServiceHealth, true)
		value.RegisterTask("mail_queue_sample_cleanup", "Native Mail Metrics Retention", "20 3 * * *", s.pruneNativeMailQueueSamples, true)
		value.RegisterTask("mail_webhook_delivery", "Mail Delivery Webhooks", "* * * * *", s.dispatchMailWebhookDeliveries, true)
		value.RegisterTask("native_mail_delivery", "Native Mail Delivery", "* * * * *", s.deliverNativeMailQueue, true)
		value.RegisterTask("agent_dsn_delivery", "Agent DSN Delivery", "* * * * *", s.deliverAgentMailDSNJobs, true)
		value.RegisterTask("mail_event_ingest", "Postfix Delivery Events", "* * * * *", s.ingestPostfixMailLogs, true)
	} else {
		value.UnregisterTask("mail_daily_report")
		value.UnregisterTask("mail_daily_report_delivery")
		value.UnregisterTask("mail_queue_sample")
		value.UnregisterTask("mail_service_health_sample")
		value.UnregisterTask("mail_queue_sample_cleanup")
		value.UnregisterTask("mail_webhook_delivery")
		value.UnregisterTask("native_mail_delivery")
		value.UnregisterTask("agent_dsn_delivery")
		value.UnregisterTask("mail_event_ingest")
	}
	if s.cfg != nil && bool(s.cfg.Server.Users.Enabled) && s.db != nil {
		value.RegisterTask("privacy_request_worker", "Personal Data Request Worker", "* * * * *", s.runPrivacyRequestWorker, true)
		value.RegisterTask("privacy_request_cleanup", "Personal Data Request Cleanup", "45 3 * * *", s.cleanupPrivacyRequests, true)
	} else {
		value.UnregisterTask("privacy_request_worker")
		value.UnregisterTask("privacy_request_cleanup")
	}
	if s.cfg != nil && strings.TrimSpace(s.cfg.Server.Cluster.ClusterID) != "" {
		value.RegisterTask("cluster_heartbeat", "Cluster Node Heartbeat", "@every 30s", s.updateClusterHeartbeat, true)
		value.RegisterTask("cluster_prune", "Cluster Node Pruning", "@every 1m", s.pruneClusterNodes, true)
	} else {
		value.UnregisterTask("cluster_heartbeat")
		value.UnregisterTask("cluster_prune")
	}
	s.syncTorHealthTask()
	s.syncBlocklistTask()
	s.syncI2PHealthTask()
	s.syncUpdateTask()
	value.SetTaskFailureHandler(func(ctx context.Context, task scheduler.Task, taskErr error) {
		values := map[string]string{"task_name": task.Name, "error": taskErr.Error()}
		event := "scheduler_error"
		switch task.ID {
		case "backup_daily", "backup_hourly":
			event = "backup_failed"
		case "ssl_renewal", "custom_domain_ssl_renewal":
			event = "ssl_renewal_failed"
			values["domain"] = s.cfg.Server.FQDN
			if task.ID == "custom_domain_ssl_renewal" {
				values["domain"] = "one or more custom domains"
			}
			values["days_until_expiry"] = "unknown"
			values["next_retry"] = "see scheduler status"
		}
		if err := s.notifyAdminEmail(ctx, event, values); err != nil {
			logger.Warn("failed to send scheduled-task failure notification")
		}
		kind, title, message, link := "error", task.Name+" failed", "The scheduled task failed. Review scheduler status for details.", "/server/"+s.cfg.Server.AdminPath+"/scheduler"
		switch task.ID {
		case "backup_daily", "backup_hourly":
			title, message, link = "Backup failed", "The scheduled backup failed.", "/server/"+s.cfg.Server.AdminPath+"/backup"
		case "ssl_renewal", "custom_domain_ssl_renewal":
			title, message, link = "SSL renewal failed", "A TLS certificate renewal failed. Review scheduler status for details.", "/server/"+s.cfg.Server.AdminPath+"/ssl"
		}
		if err := s.notifyAdminsWebUI(ctx, event, kind, title, message, link); err != nil {
			logger.Warn("failed to store scheduled-task WebUI notification")
		}
	})
	value.SetTaskSuccessHandler(func(ctx context.Context, task scheduler.Task) {
		if task.ID != "backup_daily" && task.ID != "backup_hourly" {
			return
		}
		if err := s.notifyAdminEmail(ctx, "backup_complete", map[string]string{"task_name": task.Name}); err != nil {
			logger.Warn("failed to send scheduled backup notification")
		}
		if err := s.notifyAdminsWebUI(ctx, "backup_complete", "success", "Backup completed", "The scheduled backup completed.", "/server/"+s.cfg.Server.AdminPath+"/backup"); err != nil {
			logger.Warn("failed to store scheduled backup WebUI notification")
		}
	})
}

// setupRoutes configures all HTTP routes
// Per AI.md PART 14: All API routes must be versioned
func (s *Server) setupRoutes() {
	s.registerDebugRoutes()
	apiVersion := s.cfg.Server.APIVersion
	if apiVersion == "" {
		apiVersion = "v1"
	}
	registry := api.NewRegistry(s.router, apiVersion, s.cfg.Server.AdminPath)
	s.apiRoutes = registry
	s.registerDatabaseSettingsRoutes(registry)
	RegisterLogSettingsRoutes(registry, s)
	s.registerMetricsRoutes()
	s.registerTransactionalMailRoutes(registry)
	registerServerMailAdminAPIRoutes(registry, s)
	registerOrgTrustedRelayIPRoutes(registry, s)
	registerOrgMailDomainVerificationRoutes(registry, s)
	registerScopedAgentAPIRoutes(registry, s)
	registerAuthAPIRoutes(registry, s)
	registerSetupAPIRoutes(registry, s)
	registerPreferenceSyncRoutes(registry, s)
	s.registerUserNotificationAPIRoutes(registry)
	s.registerAvatarRoutes(registry)
	s.registerUserPrivacyRoutes(registry)
	s.registerUserSettingsSectionRoutes(registry)
	registerPasskeyAPIRoutes(registry, s)
	registerAdminIPBlockRoutes(registry, s)
	registerAdminUserCreationRoutes(registry, s)
	registerAdminInviteRoutes(registry, s)
	registerServerAdminRoutes(registry, s)
	registerDormantExternalAuthRoutes(registry, s)
	registerExternalProviderAdminRoutes(registry, s)
	registerAdminModerationRoutes(registry, s)
	registerAdminUserRoleRoutes(registry, s)
	registerAdminSiteContentAPIRoutes(registry, s)
	registerAdminNodeRoutes(registry, s)
	registerClusterAutomationRoutes(registry, s)
	s.registerSecurityReportAPIRoutes(registry)
	s.router.Get("/", s.handleHome)
	s.router.Get("/server", s.handleServerRedirect)
	s.router.Get("/server/about", s.handleAboutPage)
	s.router.Post("/server/announcements/dismiss", s.handleAnnouncementDismiss)
	s.router.Get("/server/help", s.handleHelpPage)
	s.router.Get("/server/help/mcp", s.handleMCPHelpPage)
	s.router.Get("/server/privacy", s.handlePrivacyPage)
	s.router.Get("/server/dpo", s.handleDPOPage)
	s.router.Get("/server/terms", s.handleTermsPage)
	s.router.Get("/server/contact", s.handleContactPage)
	s.router.Post("/server/contact", s.handleContactPage)
	s.router.Get("/.well-known/security.txt", s.handleSecurityTxt)
	s.router.Get("/.well-known/pgp-key.asc", s.handlePGPPublicKey)
	s.router.Get("/.well-known/llms.txt", s.handleLLMSTxt)
	s.router.Get("/llms.txt", s.handleLLMSTxt)
	s.router.Get("/server/security", s.handleSecurityOverview)
	s.router.Get("/server/security/policy", s.handleSecurityPolicy)
	s.router.Get("/server/security/thanks", s.handleSecurityThanks)
	s.router.Get("/server/security/report/{tracking_id}", s.handleSecurityStatus)
	adminReports := "/server/" + s.cfg.Server.AdminPath + "/security/reports"
	adminPolicy := "/server/" + s.cfg.Server.AdminPath + "/security/policy"
	adminThanks := "/server/" + s.cfg.Server.AdminPath + "/security/thanks"
	adminKeypair := "/server/" + s.cfg.Server.AdminPath + "/security/keypair"
	adminBackup := "/server/" + s.cfg.Server.AdminPath + "/backup"
	s.router.Handle(adminBackup, s.requireAdmin(http.HandlerFunc(s.handleAdminBackup)))
	s.router.Method(http.MethodPost, adminBackup+"/test", s.requireAdmin(http.HandlerFunc(s.handleAdminBackup)))
	s.router.Method(http.MethodPost, adminBackup+"/password", s.requireAdmin(http.HandlerFunc(s.handleAdminBackup)))
	s.router.Method(http.MethodPost, adminBackup+"/password/remove", s.requireAdmin(http.HandlerFunc(s.handleAdminBackup)))
	s.router.Method(http.MethodPost, adminBackup+"/{id}/delete", s.requireAdmin(http.HandlerFunc(s.handleAdminBackupDeletePage)))
	s.router.Method(http.MethodPost, adminBackup+"/restore", s.requireAdmin(http.HandlerFunc(s.handleAdminBackupRestorePage)))
	s.router.Method(http.MethodGet, adminPolicy, s.requireAdmin(http.HandlerFunc(s.handleAdminSecurityPolicy)))
	s.router.Method(http.MethodPost, adminPolicy, s.requireAdmin(http.HandlerFunc(s.handleAdminSecurityPolicy)))
	s.router.Method(http.MethodPost, adminPolicy+"/reset", s.requireAdmin(http.HandlerFunc(s.handleAdminSecurityPolicy)))
	s.router.Handle(adminThanks, s.requireAdmin(http.HandlerFunc(s.handleAdminSecurityThanks)))
	s.router.Method(http.MethodGet, adminKeypair, s.requireAdmin(http.HandlerFunc(s.handleSecurityKeypairAdmin)))
	s.router.Method(http.MethodPost, adminKeypair+"/generate", s.requireAdmin(http.HandlerFunc(s.handleSecurityKeypairAction)))
	s.router.Method(http.MethodPost, adminKeypair+"/publish", s.requireAdmin(http.HandlerFunc(s.handleSecurityKeypairAction)))
	s.router.Method(http.MethodPost, adminKeypair+"/rotate", s.requireAdmin(http.HandlerFunc(s.handleSecurityKeypairAction)))
	s.router.Method(http.MethodPost, adminKeypair+"/import", s.requireAdmin(http.HandlerFunc(s.handleSecurityKeypairAction)))
	s.router.Method(http.MethodPost, adminKeypair+"/delete", s.requireAdmin(http.HandlerFunc(s.handleSecurityKeypairAction)))
	s.router.Method(http.MethodPost, adminKeypair+"/export", s.requireAdmin(http.HandlerFunc(s.handleSecurityPrivateKeyExport)))
	s.router.Method(http.MethodGet, adminReports, s.requireAdmin(http.HandlerFunc(s.handleSecurityReportsAdmin)))
	s.router.Method(http.MethodGet, adminReports+"/{tracking_id}", s.requireAdmin(http.HandlerFunc(s.handleSecurityReportAdminDetail)))
	s.router.Method(http.MethodPost, adminReports+"/{tracking_id}", s.requireAdmin(http.HandlerFunc(s.handleSecurityReportAdminUpdate)))
	s.router.Get("/robots.txt", s.handleRobots)
	s.router.Get("/sitemap.xml", s.handleSitemap)
	s.router.Get("/feed.xml", s.handleAtomFeed)
	s.router.Get("/rss.xml", s.handleRSSFeed)
	s.router.Get("/manifest.json", s.handleManifest)
	s.router.Get("/sw.js", s.handleServiceWorker)
	s.router.Get("/favicon.ico", s.handleFavicon)
	s.router.Get("/static/css/runtime.css", s.handleRuntimeCSS)
	s.router.Get("/static/*", s.handleStatic)
	s.router.Get("/static/css/accent.css", s.handleAccentCSS)
	s.router.Get("/assets/{name}", s.handleBrandingAsset)
	s.router.Get("/locales/{lang}.json", s.handleLocale)
	if bool(s.cfg.Server.Healthz.Root.Enabled) {
		s.router.Get("/healthz", s.handleHealth)
	}
	s.router.Get("/server/healthz", s.handleHealth)
	s.router.Get("/api/{api_version}/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, s.apiBasePath(), http.StatusMovedPermanently)
	})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}", OperationID: "getAPIRoot", Summary: "Get API discovery and public server origins", Auth: "none", Listed: true, Response: autodiscoverResponse{}, Handler: s.handleAutodiscover})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/autodiscover", OperationID: "getAutodiscover", Summary: "Discover public API and client update information", Auth: "none", Listed: true, Response: autodiscoverResponse{}, Handler: s.handleAutodiscover})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/help", OperationID: "getServerHelp", Summary: "Get server help and operating guidance", Auth: "none", Listed: true, Response: publicHelpAPIResponse{}, Handler: s.handlePublicHelpAPI})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/help/mcp", OperationID: "getMCPHelp", Summary: "Get MCP connection guidance and available tools", Auth: "none", Listed: true, Response: map[string]any{}, Handler: s.handleMCPHelpAPI})
	s.registerMCPRoutes(registry)
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/privacy", OperationID: "getServerPrivacy", Summary: "Get the server privacy information", Auth: "none", Listed: true, Response: publicPageAPIResponse{}, Handler: s.handlePrivacyPage})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/dpo", OperationID: "getServerDPO", Summary: "Get the data protection officer contact and privacy URL", Auth: "none", Listed: true, Response: dpoAPIResponse{}, Handler: s.handleDPOAPI})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/contact", OperationID: "getContactForm", Summary: "Get the report form definition and challenge", Auth: "none", Listed: true, QueryParams: []api.Parameter{{Name: "type", Type: "string"}, {Name: "security_id", Type: "string"}}, Response: contactFormAPIResponse{}, Handler: s.handleContactAPI})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/contact", OperationID: "submitContactReport", Summary: "Submit a report after review and confirmation", Auth: "none", Listed: true, Request: map[string]any{"type": "abuse, dmca or privacy", "form_token": "single-use signed form token", "captcha_id": "simple challenge id", "captcha_answer": "challenge answer", "review_token": "review token on confirm", "confirmed": "confirmation checkbox"}, Response: map[string]any{}, Handler: s.handleContactAPI})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/security", OperationID: "getSecurityOverview", Summary: "Get public security reporting channels", Auth: "none", Listed: true, Response: securityOverviewAPIResponse{}, Handler: s.handleSecurityAPI})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/security/policy", OperationID: "getSecurityPolicy", Summary: "Get the coordinated disclosure policy", Auth: "none", Listed: true, Response: securityPolicyAPIResponse{}, Handler: s.handleSecurityPolicyAPI})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/security/thanks", OperationID: "getSecurityThanks", Summary: "List public security acknowledgments", Auth: "none", Listed: true, Response: map[string]any{"entries": []securityThanksAPIResponse{}}, Handler: s.handleSecurityThanksAPI})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/terms", OperationID: "getServerTerms", Summary: "Get the server terms of use", Auth: "none", Listed: true, Response: publicPageAPIResponse{}, Handler: s.handleTermsPage})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/healthz", OperationID: "getServerHealth", Summary: "Get server health and component status", Auth: "none", Listed: true, Response: map[string]any{"status": "healthy", "checks": map[string]any{}, "stats": map[string]any{}}, Handler: s.handleAPIHealth})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/healthz", OperationID: "getHealthAlias", Summary: "Get current API-version health status", Auth: "none", Listed: true, Response: map[string]any{"status": "healthy", "checks": map[string]any{}, "stats": map[string]any{}}, Handler: s.handleAPIHealth})
	s.router.Get("/server/auth/login", s.handleLogin)
	s.router.Post("/server/auth/login", s.handleLogin)
	s.router.Get("/server/auth/2fa", s.handleLoginChallenge)
	s.router.Post("/server/auth/2fa", s.handleLoginChallenge)
	s.router.Post("/server/auth/recovery/use", s.handleLoginRecovery)
	if bool(s.cfg.Server.Users.Enabled) {
		s.router.Get("/server/auth/register", s.handleRegister)
		s.router.Post("/server/auth/register", s.handleRegister)
		s.router.Get("/server/auth/verify/{token}", s.handleEmailVerification)
		s.router.Post("/server/auth/verify/{token}", s.handleEmailVerification)
		addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/auth/register", OperationID: "registerUser", Summary: "Register a regular user account", Auth: "none", Listed: true, Request: map[string]any{"username": "username", "email": "email address", "password": "password"}, Response: map[string]any{"message": "Registration accepted."}, MountedWhen: "PART 34 Multi-User enabled", Handler: s.handleRegisterAPI})
		addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/auth/verify", OperationID: "verifyUserEmail", Summary: "Verify a regular user email address", Auth: "none", Listed: true, Request: map[string]any{"token": "one-time verification token"}, Response: map[string]any{"success": true}, MountedWhen: "PART 34 Multi-User enabled", Handler: s.handleEmailVerificationAPI})
	}
	s.router.Get("/server/auth/password/forgot", s.handlePasswordForgot)
	s.router.Post("/server/auth/password/forgot", s.handlePasswordForgot)
	s.router.Get("/server/auth/username/forgot", s.handleUsernameForgot)
	s.router.Post("/server/auth/username/forgot", s.handleUsernameForgot)
	s.router.Get("/server/auth/password/reset", s.handlePasswordReset)
	s.router.Post("/server/auth/password/reset", s.handlePasswordReset)
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/auth/password/forgot", OperationID: "requestPasswordReset", Summary: "Request a password reset email", Auth: "none", Listed: true, Request: map[string]any{"identifier": "username or email"}, Response: map[string]any{"message": "If an account matches, an email will be sent."}, SuccessStatus: http.StatusAccepted, Handler: s.handlePasswordForgotAPI})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/auth/username/forgot", OperationID: "requestUsernameReminder", Summary: "Request a username reminder email", Auth: "none", Listed: true, Request: map[string]any{"email": "account email address"}, Response: map[string]any{"message": "If an account matches, an email will be sent."}, SuccessStatus: http.StatusAccepted, Handler: s.handleUsernameForgotAPI})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/auth/password/reset", OperationID: "resetPassword", Summary: "Set a new password using a reset token", Auth: "none", Listed: true, Request: map[string]any{"token": "one-time reset token", "new_password": "new password"}, Response: map[string]any{"message": "Password reset completed."}, Handler: s.handlePasswordResetAPI})
	setupPath := "/server/" + s.cfg.Server.AdminPath + "/setup"
	s.router.Get(setupPath, s.handleSetup)
	s.router.Post(setupPath, s.handleSetup)
	for _, step := range []string{"account", "token", "config", "security", "services", "complete"} {
		s.router.Post(setupPath+"/"+step, s.handleSetup)
	}
	s.router.Post(setupPath+"/totp/setup", s.handleSetupTOTP)
	s.router.Post(setupPath+"/totp/verify", s.handleSetupTOTP)
	s.router.Post(setupPath+"/totp/recovery-keys/ack", s.handleSetupTOTP)
	s.router.Post(setupPath+"/recovery", s.handleSetup)
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/auth/password/change-required", OperationID: "changeRequiredPassword", Summary: "Set a new password on a restricted account", Auth: "token", Listed: true, Request: map[string]any{"new_password": "string"}, Response: map[string]any{"changed": true}, Handler: s.handleRequiredPasswordChangeAPI})
	s.router.Post("/server/auth/logout", s.handleLogout)
	s.router.Get("/server/auth/password/change-required", s.handleRequiredPasswordChangePage)
	s.router.Post("/server/auth/password/change-required", s.handleRequiredPasswordChangePage)
	s.router.Post("/server/auth/passkey/challenge", s.handlePasskeyChallenge)
	s.router.Post("/server/auth/passkey/verify", s.handlePasskeyVerify)
	s.router.Get("/server/preferences", s.handlePreferences)
	s.router.Post("/server/preferences", s.handlePreferences)
	s.router.Get("/server/preferences/sync", s.handlePreferenceSyncPage)
	s.router.Post("/server/preferences/sync", s.handlePreferenceSyncPage)
	s.router.Get("/server/preferences/sync/import", s.handlePreferenceSyncImport)
	s.router.Post("/server/consent", s.handleConsent)
	s.router.Post("/server/ccpa", s.handleCCPAOptOut)
	s.router.Get("/server/tracking.js", s.handleTrackingJS)
	s.router.Group(func(r chi.Router) {
		r.Use(s.requireIdentity)
		r.Use(s.requireUserFamily)
		r.Get("/users", s.handleUserHome)
		r.Get("/users/notifications", s.handleUserNotifications)
		r.Get("/users/notifications/ws", s.handleUserNotificationSocket)
		r.Post("/users/notifications", s.handleUserNotifications)
		r.Post("/users/notifications/{notification_id}/read", s.handleUserNotificationRead)
		r.Get("/users/settings", s.handleUserSettings)
		r.Post("/users/settings", s.handleUserSettings)
		r.Get("/users/settings/email", s.handleUserEmailSettingsPage)
		r.Post("/users/settings/email/account", s.handleUserEmailSettingsPage)
		r.Post("/users/settings/email/notification", s.handleUserEmailSettingsPage)
		r.Post("/users/settings/email/notification/remove", s.handleUserEmailSettingsPage)
		r.Post("/users/settings/email/use-account", s.handleUserEmailSettingsPage)
		r.Post("/users/settings/email/passkey/challenge", s.handleUserEmailPasskeyChallenge)
		r.Get("/users/security", s.handleUserSecurity)
		r.Get("/users/tokens", s.handleUserTokensPage)
		r.Post("/users/tokens", s.handleUserTokensPage)
		r.Post("/users/tokens/{token_id}/rotate", s.handleUserTokensPage)
		r.Post("/users/tokens/{token_id}/delete", s.handleUserTokensPage)
		r.Get("/users/agents", s.handleScopedAgentPage)
		r.Get("/users/agents/add", s.handleScopedAgentPage)
		r.Post("/users/agents/add", s.handleScopedAgentPage)
		r.Get("/users/agents/{name}", s.handleScopedAgentPage)
		r.Post("/users/agents/{name}", s.handleScopedAgentPage)
		r.Get("/users/security/passkeys", s.handleUserPasskeysPage)
		r.Post("/users/security/passkeys", s.handleUserPasskeysPage)
		r.Post("/users/security/passkeys/setup", s.handleUserPasskeySetup)
		r.Post("/users/security/passkeys/register", s.handleUserPasskeyRegister)
		r.Post("/users/security/passkeys/registration/start", s.handleUserPasskeySetup)
		r.Post("/users/security/passkeys/registration/complete", s.handleUserPasskeyRegister)
		r.Get("/users/security/2fa", s.handleUserTOTPPage)
		r.Post("/users/security/2fa", s.handleUserTOTPPage)
		r.Post("/users/security/2fa/start", s.handleUserTOTPPage)
		r.Post("/users/security/2fa/verify", s.handleUserTOTPPage)
		r.Get("/users/security/recovery", s.handleUserRecoveryPage)
		r.Post("/users/security/recovery", s.handleUserRecoveryPage)
		r.Post("/users/security/recovery-keys/ack", s.handleUserRecoveryAcknowledgment)
		r.Get("/users/settings/notifications", s.handleUserNotificationPreferences)
		r.Post("/users/settings/notifications", s.handleUserNotificationPreferences)
		r.Get("/users/security/sessions", s.handleUserSessions)
		r.Post("/users/security/sessions", s.handleUserSessions)
		r.Post("/users/security/sessions/{session_id}/revoke", s.handleUserSessions)
		r.Get("/users/security/password", s.handleUserPasswordPage)
		r.Post("/users/security/password", s.handleUserPasswordPage)
		r.Get("/users/vacation", s.handleUserVacation)
		r.Post("/users/vacation", s.handleUserVacation)
		r.Get("/users/aliases", s.handleUserPrivacyAliases)
		r.Get("/users/aliases/new", s.handleUserPrivacyAliasNew)
		r.Post("/users/aliases/new", s.handleUserPrivacyAliasNew)
		r.Get("/users/aliases/{id}", s.handleUserPrivacyAlias)
		r.Post("/users/aliases/{id}", s.handleUserPrivacyAlias)
		r.Get("/users/quota", s.handleUserQuota)
		r.Get("/users/domains", s.handleUserCustomDomains)
		r.Get("/users/domains/add", s.handleUserCustomDomainAdd)
		r.Post("/users/domains/add", s.handleUserCustomDomainAdd)
		r.Get("/users/domains/{domain}", s.handleUserCustomDomain)
		r.Get("/users/domains/{domain}/dns", s.handleUserCustomDomainDNS)
		r.Get("/users/domains/{domain}/ssl", s.handleUserCustomDomainSSL)
		r.Post("/users/domains/{domain}/ssl", s.handleUserCustomDomainSSL)
		r.Post("/users/domains/{domain}/ssl/renew", s.handleUserCustomDomainSSLRenew)
		r.Post("/users/domains/{domain}/verify", s.handleUserCustomDomainVerify)
		r.Get("/users/domains/{domain}/delete", s.handleUserCustomDomainDeleteConfirm)
		r.Post("/users/domains/{domain}/delete", s.handleUserCustomDomainDelete)
	})
	s.router.Get("/orgs/{slug}/email/verify/{token}", s.handleOrganizationEmailVerificationPage)
	s.router.Post("/orgs/{slug}/email/verify/{token}", s.handleOrganizationEmailVerificationPage)
	s.router.Group(func(r chi.Router) {
		r.Use(s.requireIdentity)
		r.Get("/orgs", s.handleOrgHome)
		r.Get("/orgs/new", s.handleOrgHome)
		r.Post("/orgs/new", s.handleOrgHome)
		r.Get("/orgs/invite/accept/{token}", s.handleOrgInviteAcceptPage)
		r.Post("/orgs/invite/accept/{token}", s.handleOrgInviteAcceptPage)
		r.Get("/orgs/{slug}/settings", s.handleOrgSettingsPage)
		r.Post("/orgs/{slug}/settings", s.handleOrgSettingsPage)
		r.Post("/orgs/{slug}/avatar", s.handleOrganizationAvatarPage)
		r.Post("/orgs/{slug}/avatar/reset", s.handleOrganizationAvatarResetPage)
		r.Get("/orgs/{slug}/tokens", s.handleOrganizationTokensPage)
		r.Post("/orgs/{slug}/tokens", s.handleOrganizationTokensPage)
		r.Get("/orgs/{slug}/email", s.handleOrganizationEmailPage)
		r.Post("/orgs/{slug}/email", s.handleOrganizationEmailPage)
		r.Post("/orgs/{slug}/email/preferences", s.handleOrganizationEmailPreferencesPage)
		r.Get("/orgs/{slug}/security/audit", s.handleOrganizationAuditPage)
		r.Get("/orgs/{slug}/security/audit/export", s.handleOrganizationAuditPage)
		r.Post("/orgs/{slug}/security/audit/export", s.handleOrganizationAuditExportPage)
		r.Get("/orgs/{slug}/security", s.handleOrganizationSecurityPage)
		r.Get("/orgs/{slug}/security/sessions", s.handleOrganizationSessionsPage)
		r.Post("/orgs/{slug}/security/sessions/{session_id}/revoke", s.handleOrganizationSessionRevokePage)
		r.Get("/orgs/{slug}/domains/add", s.handleOrgCustomDomainAdd)
		r.Get("/orgs/{slug}/domains", s.handleOrgCustomDomains)
		r.Post("/orgs/{slug}/domains/add", s.handleOrgCustomDomainAdd)
		r.Get("/orgs/{slug}/domains/{domain}", s.handleOrgCustomDomain)
		r.Get("/orgs/{slug}/domains/{domain}/dns", s.handleOrgCustomDomainDNS)
		r.Get("/orgs/{slug}/domains/{domain}/ssl", s.handleOrgCustomDomainSSL)
		r.Post("/orgs/{slug}/domains/{domain}/ssl", s.handleOrgCustomDomainSSL)
		r.Post("/orgs/{slug}/domains/{domain}/ssl/renew", s.handleOrgCustomDomainSSLRenew)
		r.Post("/orgs/{slug}/domains/{domain}/verify", s.handleOrgCustomDomainVerify)
		r.Get("/orgs/{slug}/domains/{domain}/delete", s.handleOrgCustomDomainDeleteConfirm)
		r.Post("/orgs/{slug}/domains/{domain}/delete", s.handleOrgCustomDomainDelete)
		r.Get("/orgs/{slug}/mail/domains", s.handleOrgDomains)
		r.Post("/orgs/{slug}/mail/domains", s.handleOrgDomains)
		r.Get("/orgs/{slug}/mail/domains/{id}/dns", s.handleOrgMailDomainDNS)
		r.Post("/orgs/{slug}/mail/domains/{id}/dns", s.handleOrgMailDomainDNS)
		r.Post("/orgs/{slug}/mail/domains/{id}/verification", s.handleOrgMailDomainVerificationPage)
		r.Get("/orgs/{slug}/mail/domains/{id}/verify", s.handleOrgMailDomainVerificationPage)
		r.Post("/orgs/{slug}/mail/domains/{id}/verify", s.handleOrgMailDomainVerificationPage)
		r.Get("/orgs/{slug}/agents", s.handleScopedAgentPage)
		r.Get("/orgs/{slug}/agents/add", s.handleScopedAgentPage)
		r.Post("/orgs/{slug}/agents/add", s.handleScopedAgentPage)
		r.Get("/orgs/{slug}/agents/{name}", s.handleScopedAgentPage)
		r.Post("/orgs/{slug}/agents/{name}", s.handleScopedAgentPage)
		r.Post("/orgs/{slug}/agents/remove", s.handleScopedAgentPage)
		r.Get("/orgs/{slug}/mail/relay-ips", s.handleOrgTrustedRelayIPsPage)
		r.Post("/orgs/{slug}/mail/relay-ips", s.handleOrgTrustedRelayIPsPage)
		r.Get("/orgs/{slug}/mail/messages", s.handleOrgMailMessagesPage)
		r.Get("/orgs/{slug}/mail/messages/{id}", s.handleOrgMailMessagePage)
		r.Get("/orgs/{slug}/mail/webhooks", s.handleOrgMailWebhooksPage)
		r.Get("/orgs/{slug}/mail/webhooks/new", s.handleOrgMailWebhookNewPage)
		r.Post("/orgs/{slug}/mail/webhooks/new", s.handleOrgMailWebhookNewPage)
		r.Get("/orgs/{slug}/mail/webhooks/{id}", s.handleOrgMailWebhookPage)
		r.Post("/orgs/{slug}/mail/webhooks/{id}", s.handleOrgMailWebhookPage)
		r.Get("/orgs/{slug}/aliases", s.handleOrgAliases)
		r.Post("/orgs/{slug}/aliases", s.handleOrgAliases)
		r.Get("/orgs/{slug}/forwards", s.handleOrgForwards)
		r.Post("/orgs/{slug}/forwards", s.handleOrgForwards)
		r.Get("/orgs/{slug}/members", s.handleOrgMembers)
		r.Post("/orgs/{slug}/members", s.handleOrgMembers)
		r.Post("/orgs/{slug}/members/leave", s.handleOrganizationLeavePage)
		r.Get("/orgs/{slug}/members/invite", s.handleOrgMemberInvitePage)
		r.Post("/orgs/{slug}/members/invite", s.handleOrgMemberInvitePage)
		r.Get("/orgs/{slug}/mailboxes", s.handleOrgMailboxes)
		r.Post("/orgs/{slug}/mailboxes", s.handleOrgMailboxes)
	})
	s.router.Get("/orgs/{slug}", s.handleOrgProfilePage)
	adminRoot := "/server/" + s.cfg.Server.AdminPath
	s.router.Group(func(r chi.Router) {
		r.Use(s.requireAdmin)
		r.Get(adminRoot, s.handleAdminDashboard)
		r.Get(adminRoot+"/", s.handleAdminDashboard)
		r.Get(adminRoot+"/agents", s.handleScopedAgentPage)
		r.Get(adminRoot+"/agents/add", s.handleScopedAgentPage)
		r.Post(adminRoot+"/agents/add", s.handleScopedAgentPage)
		r.Get(adminRoot+"/agents/{name}", s.handleScopedAgentPage)
		r.Post(adminRoot+"/agents/{name}", s.handleScopedAgentPage)
		r.Post(adminRoot+"/agents/remove", s.handleScopedAgentPage)
		r.Get(adminRoot+"/search", s.handleAdminSearchPage)
		r.Get(adminRoot+"/settings", s.handleAdminSettings)
		r.Get(adminRoot+"/url", s.handleAdminURLPage)
		r.Post(adminRoot+"/url", s.handleAdminURLPage)
		r.Get(adminRoot+"/security/auth", s.handleAdminAuthOverview)
		r.Post(adminRoot+"/security/auth", s.handleAdminAuthOverview)
		r.Get(adminRoot+"/security/settings", s.handleAdminSecuritySettings)
		r.Post(adminRoot+"/security/settings", s.handleAdminSecuritySettings)
		r.Get(adminRoot+"/security/encryption", s.handleAdminEncryptionKey)
		r.Post(adminRoot+"/security/secrets/{name}/rotate", s.handleAdminSecretRotation)
		for _, kind := range []string{"oidc", "ldap", "saml"} {
			providerRoot := adminRoot + "/security/auth/" + kind
			r.Method(http.MethodGet, providerRoot, http.HandlerFunc(s.externalProviderAdminPage(kind)))
			r.Method(http.MethodPost, providerRoot, http.HandlerFunc(s.externalProviderAdminPage(kind)))
			r.Method(http.MethodGet, providerRoot+"/new", http.HandlerFunc(s.externalProviderAdminPage(kind)))
			r.Method(http.MethodPost, providerRoot+"/new", http.HandlerFunc(s.externalProviderAdminPage(kind)))
			r.Method(http.MethodGet, providerRoot+"/{provider}", http.HandlerFunc(s.externalProviderAdminPage(kind)))
			r.Method(http.MethodPost, providerRoot+"/{provider}", http.HandlerFunc(s.externalProviderAdminPage(kind)))
			r.Post(providerRoot+"/{provider}/enabled", s.externalProviderAdminPage(kind))
			r.Post(providerRoot+"/{provider}/test", s.externalProviderAdminPage(kind))
			r.Post(providerRoot+"/{provider}/remove", s.externalProviderAdminPage(kind))
			if kind == "saml" {
				r.Post(providerRoot+"/{provider}/certificate", s.handleSAMLProviderCertificatePage)
			}
		}
		r.Post(adminRoot+"/settings", s.handleAdminSettings)
		r.Get(adminRoot+"/database", s.handleAdminDatabasePage)
		r.Post(adminRoot+"/database", s.handleAdminDatabasePage)
		r.Post(adminRoot+"/database/test", s.handleAdminDatabaseTestPage)
		r.Get(adminRoot+"/network", s.handleAdminNetworkPage)
		r.Post(adminRoot+"/network", s.handleAdminNetworkPage)
		r.Get(adminRoot+"/branding", s.handleAdminBrandingPage)
		r.Post(adminRoot+"/branding", s.handleAdminBrandingPage)
		r.Get(adminRoot+"/email", s.handleAdminEmailPage)
		r.Post(adminRoot+"/email", s.handleAdminEmailPage)
		r.Post(adminRoot+"/email/test", s.handleAdminEmailPage)
		r.Get(adminRoot+"/email/templates", s.handleAdminEmailTemplatesPage)
		r.Get(adminRoot+"/email/templates/{name}", s.handleAdminEmailTemplatePage)
		r.Post(adminRoot+"/email/templates/{name}", s.handleAdminEmailTemplatePage)
		r.Post(adminRoot+"/email/templates/{name}/reset", s.handleAdminEmailTemplateResetPage)
		r.Post(adminRoot+"/email/templates/{name}/preview", s.handleAdminEmailTemplatePreviewPage)
		r.Post(adminRoot+"/email/templates/{name}/test", s.handleAdminEmailTemplateTestPage)
		r.Get(adminRoot+"/info", s.handleAdminInfo)
		r.Get(adminRoot+"/stats", s.handleAdminStats)
		r.Get(adminRoot+"/metrics", s.adminMetricsSettingsHandler(loadMetricsSettings, s.updateMetricsSettings))
		r.Post(adminRoot+"/metrics", s.adminMetricsSettingsHandler(loadMetricsSettings, s.updateMetricsSettings))
		r.Get(adminRoot+"/announcements", s.handleAdminAnnouncementsPage)
		r.Post(adminRoot+"/announcements", s.handleAdminAnnouncementsPage)
		r.Get(adminRoot+"/footer", s.handleAdminFooterPage)
		r.Post(adminRoot+"/footer", s.handleAdminFooterPage)
		r.Get(adminRoot+"/pages", s.handleAdminContentPagesIndex)
		r.Get(adminRoot+"/pages/{page}", s.handleAdminContentPage)
		r.Post(adminRoot+"/pages/{page}", s.handleAdminContentPage)
		r.Post(adminRoot+"/pages/{page}/preview", s.handleAdminContentPagePreview)
		r.Post(adminRoot+"/pages/{page}/delete", s.handleAdminContentPageDelete)
		r.Get(adminRoot+"/logs", s.handleAdminLogs)
		r.Post(adminRoot+"/logs", s.handleAdminLogs)
		r.Get(adminRoot+"/logs/settings", s.HandleAdminLogSettingsPage)
		r.Post(adminRoot+"/logs/settings", s.HandleAdminLogSettingsPage)
		r.Post(adminRoot+"/logs/test-format", s.handleAdminLogFormatTestPage)
		r.Get(adminRoot+"/logs/audit", s.handleAdminAuditLogs)
		r.Get(adminRoot+"/logs/security/fail2ban", s.handleAdminFail2banPage)
		r.Get(adminRoot+"/logs/security/fail2ban/download", s.handleAdminFail2banDownload)
		r.Get(adminRoot+"/logs/{type}/download", s.handleAdminLogFileDownload)
		r.Get(adminRoot+"/logs/{type}", s.handleAdminLogTypePage)
		r.Post(adminRoot+"/logs/{type}/clear", s.handleAdminLogClear)
		r.Get(adminRoot+"/compliance", s.handleAdminCompliancePage)
		r.Post(adminRoot+"/compliance/standards", s.handleAdminComplianceForm)
		r.Post(adminRoot+"/compliance/report", s.handleAdminComplianceReportForm)
		r.Get(adminRoot+"/compliance/report/{report_id}", s.handleAdminComplianceReportPage)
		r.Post(adminRoot+"/compliance/breaches", s.handleAdminComplianceBreachForm)
		r.Post(adminRoot+"/compliance/breaches/{breach_id}", s.handleAdminComplianceBreachUpdateForm)
		r.Get(adminRoot+"/compliance/breaches", s.handleAdminComplianceBreaches)
		r.Get(adminRoot+"/compliance/breaches/{breach_id}", s.handleAdminComplianceBreach)
		r.Get(adminRoot+"/compliance/breaches/{breach_id}/investigate", s.handleAdminComplianceBreach)
		r.Get(adminRoot+"/tracking", s.handleAdminTrackingPage)
		r.Post(adminRoot+"/tracking", s.handleAdminTrackingPage)
		r.Post(adminRoot+"/tracking/test", s.handleAdminTrackingPage)
		r.Get(adminRoot+"/privacy", s.handleAdminPrivacyPage)
		r.Post(adminRoot+"/privacy", s.handleAdminPrivacyPage)
		r.Get(adminRoot+"/notifications", s.handleAdminNotificationsPolicyPage)
		r.Post(adminRoot+"/notifications", s.handleAdminNotificationsPolicyPage)
		r.Get(adminRoot+"/web", s.handleAdminWebPage)
		r.Post(adminRoot+"/web", s.handleAdminWebPage)
		r.Get(adminRoot+"/web/robots", s.handleAdminWebRobotsPage)
		r.Post(adminRoot+"/web/robots", s.handleAdminWebRobotsPage)
		r.Get(adminRoot+"/web/security", s.handleAdminWebSecurityPage)
		r.Post(adminRoot+"/web/security", s.handleAdminWebSecurityPage)
		r.Get(adminRoot+"/web/well-known", s.handleAdminWebWellKnownPage)
		r.Get(adminRoot+"/ssl", s.handleAdminSSL)
		r.Post(adminRoot+"/ssl", s.handleAdminSSL)
		r.Post(adminRoot+"/ssl/renew", s.handleAdminSSL)
		r.Post(adminRoot+"/ssl/dns-credentials", s.handleAdminDNSCredentials)
		r.Get(adminRoot+"/scheduler", s.handleAdminScheduler)
		r.Post(adminRoot+"/scheduler/{id}", s.handleAdminScheduler)
		r.Post(adminRoot+"/scheduler/{id}/run", s.handleAdminScheduler)
		r.Post(adminRoot+"/scheduler/{id}/enable", s.handleAdminScheduler)
		r.Post(adminRoot+"/scheduler/{id}/disable", s.handleAdminScheduler)
		r.Get(adminRoot+"/updates", s.handleAdminUpdatesPage)
		r.Post(adminRoot+"/updates", s.handleAdminUpdatesPage)
		r.Post(adminRoot+"/updates/check", s.handleAdminUpdatesAction)
		r.Post(adminRoot+"/updates/apply", s.handleAdminUpdatesAction)
		r.Post(adminRoot+"/updates/dismiss", s.handleAdminUpdatesAction)
		r.Post(adminRoot+"/restart", s.handleAdminRestartPage)
		r.Get(adminRoot+"/nodes", s.handleAdminNodesPage)
		r.Get(adminRoot+"/nodes/add", s.handleAdminNodesAddPage)
		r.Post(adminRoot+"/nodes/add", s.handleAdminNodesAddPage)
		r.Post(adminRoot+"/nodes/add/join", s.handleAdminNodeJoinPage)
		r.Post(adminRoot+"/nodes/api-key", s.handleAdminClusterAPIKeyPage)
		r.Post(adminRoot+"/nodes/api-key/remove", s.handleAdminClusterAPIKeyPage)
		r.Get(adminRoot+"/nodes/settings", s.handleAdminNodesSettingsPage)
		r.Post(adminRoot+"/nodes/settings", s.handleAdminNodesSettingsPage)
		r.Get(adminRoot+"/nodes/remove", s.handleAdminNodesRemovePage)
		r.Post(adminRoot+"/nodes/remove", s.handleAdminNodesRemovePage)
		r.Get(adminRoot+"/nodes/{node}", s.handleAdminNodeDetailPage)
		r.Get(adminRoot+"/network/tor", s.handleAdminTorPage)
		r.Post(adminRoot+"/network/tor", s.handleAdminTorPage)
		r.Post(adminRoot+"/network/tor/validate", s.handleAdminTorPage)
		r.Post(adminRoot+"/network/tor/restart", s.handleAdminTorPage)
		r.Post(adminRoot+"/network/tor/regenerate", s.handleAdminTorPage)
		r.Post(adminRoot+"/network/tor/vanity", s.handleAdminTorPage)
		r.Post(adminRoot+"/network/tor/vanity/cancel", s.handleAdminTorPage)
		r.Post(adminRoot+"/network/tor/vanity/apply", s.handleAdminTorPage)
		r.Post(adminRoot+"/network/tor/import", s.handleAdminTorPage)
		r.Get(adminRoot+"/network/i2p", s.handleAdminI2PPage)
		r.Post(adminRoot+"/network/i2p", s.handleAdminI2PPage)
		r.Post(adminRoot+"/network/i2p/validate", s.handleAdminI2PPage)
		r.Post(adminRoot+"/network/i2p/restart", s.handleAdminI2PPage)
		r.Post(adminRoot+"/network/i2p/regenerate", s.handleAdminI2PPage)
		r.Get(adminRoot+"/network/blocklists", s.handleAdminBlocklistsPage)
		r.Post(adminRoot+"/network/blocklists", s.handleAdminBlocklistsPage)
		r.Post(adminRoot+"/network/blocklists/update", s.handleAdminBlocklistsPage)
		r.Post(adminRoot+"/network/blocklists/update/{id}", s.handleAdminBlocklistsPage)
		r.Post(adminRoot+"/network/blocklists/sources", s.handleAdminBlocklistsPage)
		r.Post(adminRoot+"/network/blocklists/sources/{id}", s.handleAdminBlocklistsPage)
		r.Post(adminRoot+"/network/blocklists/sources/{id}/remove", s.handleAdminBlocklistsPage)
		r.Get(adminRoot+"/{admin_username}/profile", s.handleAdminProfilePage)
		r.Post(adminRoot+"/{admin_username}/profile", s.handleAdminProfilePage)
		r.Post(adminRoot+"/{admin_username}/profile/token", s.handleAdminProfileTokenPage)
		r.Post(adminRoot+"/{admin_username}/profile/token/existing", s.handleAdminProfileTokenPage)
		r.Post(adminRoot+"/{admin_username}/profile/password", s.handleAdminPasswordPage)
		r.Get(adminRoot+"/{admin_username}/profile/email", s.handleAdminEmailSettingsPage)
		r.Post(adminRoot+"/{admin_username}/profile/email", s.handleAdminEmailSettingsPage)
		r.Post(adminRoot+"/{admin_username}/profile/email/passkey/challenge", s.handleAdminEmailPasskeyChallenge)
		r.Post(adminRoot+"/{admin_username}/profile/security/reauthenticate/passkey/challenge", s.handleAdminEmailPasskeyChallenge)
		r.Get(adminRoot+"/{admin_username}/preferences", s.handleAdminPreferencesPage)
		r.Post(adminRoot+"/{admin_username}/preferences", s.handleAdminPreferencesPage)
		r.Get(adminRoot+"/{admin_username}/notifications", s.handleAdminNotificationsPage)
		r.Get(adminRoot+"/{admin_username}/notifications/ws", s.handleAdminNotificationSocket)
		r.Post(adminRoot+"/{admin_username}/notifications", s.handleAdminNotificationsPage)
		r.Post(adminRoot+"/{admin_username}/notifications/{notification_id}/read", s.handleAdminNotificationRead)
		r.Get(adminRoot+"/security", s.handleAdminSecurityOverview)
		r.Post(adminRoot+"/security/token/regenerate", s.handleAdminOperatorTokenRegenerate)
		r.Get(adminRoot+"/security/ratelimit", s.handleAdminRateLimitPage)
		r.Post(adminRoot+"/security/ratelimit", s.handleAdminRateLimitPage)
		r.Get(adminRoot+"/security/allowlist", s.handleAdminAllowlistPage)
		r.Post(adminRoot+"/security/allowlist", s.handleAdminAllowlistPage)
		r.Post(adminRoot+"/security/allowlist/check", s.handleAdminAllowlistPage)
		r.Post(adminRoot+"/security/allowlist/{id}/delete", s.handleAdminAllowlistRemovePage)
		r.Get(adminRoot+"/security/firewall", s.handleAdminFirewall)
		r.Get(adminRoot+"/security/blocked-ips", s.handleAdminIPBlocksPage)
		r.Post(adminRoot+"/security/blocked-ips", s.handleAdminIPBlocksPage)
		r.Get(adminRoot+"/security/locked-accounts", s.handleAdminLockedAccountsPage)
		r.Get(adminRoot+"/network/geoip", s.handleAdminGeoIP)
		r.Post(adminRoot+"/network/geoip", s.handleAdminGeoIP)
		r.Post(adminRoot+"/network/geoip/update", s.handleAdminGeoIPUpdate)
		r.Get(adminRoot+"/security/tokens", s.handleAdminTokensPage)
		r.Post(adminRoot+"/security/tokens/{id}/revoke", s.handleAdminTokensPage)
		r.Post(adminRoot+"/security/tokens/{id}/rotate", s.handleAdminTokensPage)
		r.Get(adminRoot+"/{admin_username}/profile/security", s.handleAdminSecurity)
		r.Get(adminRoot+"/{admin_username}/profile/security/totp/setup", s.handleAdminSecurity)
		r.Post(adminRoot+"/{admin_username}/profile/security/totp/setup", s.handleAdminSecurity)
		r.Post(adminRoot+"/{admin_username}/profile/security/totp/verify", s.handleAdminSecurity)
		r.Post(adminRoot+"/{admin_username}/profile/security/totp/disable", s.handleAdminSecurity)
		r.Post(adminRoot+"/{admin_username}/profile/security/totp/recovery-keys", s.handleAdminSecurity)
		r.Post(adminRoot+"/{admin_username}/profile/security/recovery-keys/ack", s.handleAdminSecurity)
		r.Get(adminRoot+"/{admin_username}/profile/security/passkey/setup", s.handleAdminSecurity)
		r.Post(adminRoot+"/{admin_username}/profile/security/passkey/setup", s.handleAdminPasskeySetup)
		r.Post(adminRoot+"/{admin_username}/profile/security/passkey/register", s.handleAdminPasskeyRegister)
		r.Post(adminRoot+"/{admin_username}/profile/security/passkey/{passkey_id}/rename", s.handleAdminPasskeyManage)
		r.Post(adminRoot+"/{admin_username}/profile/security/passkey/{passkey_id}/delete", s.handleAdminPasskeyManage)
		r.Get(adminRoot+"/domains", s.handleAdminCustomDomains)
		r.Get(adminRoot+"/domains/audit", s.handleAdminCustomDomainAudit)
		r.Get(adminRoot+"/domains/{domain}", s.handleAdminCustomDomain)
		r.Post(adminRoot+"/domains/{domain}/suspend", s.handleAdminCustomDomainAction)
		r.Post(adminRoot+"/domains/{domain}/unsuspend", s.handleAdminCustomDomainAction)
		r.Post(adminRoot+"/domains/{domain}/delete", s.handleAdminCustomDomainAction)
		r.Get(adminRoot+"/proxy/routes", s.handleAdminReverseProxyRoutes)
		r.Post(adminRoot+"/proxy/routes", s.handleAdminReverseProxyRoutes)
		r.Get(adminRoot+"/proxy/routes/{id}", s.handleAdminReverseProxyRoutes)
		r.Post(adminRoot+"/proxy/routes/{id}", s.handleAdminReverseProxyRoutes)
		r.Post(adminRoot+"/proxy/routes/{id}/delete", s.handleAdminReverseProxyRoutes)
		r.Get(adminRoot+"/mail/domains", s.handleAdminDomains)
		r.Post(adminRoot+"/mail/domains", s.handleAdminDomains)
		r.Get(adminRoot+"/mail/relay-domains", s.handleAdminPrivacyRelayDomains)
		r.Post(adminRoot+"/mail/relay-domains", s.handleAdminPrivacyRelayDomains)
		r.Get(adminRoot+"/mail/domains/{id}/dkim", s.handleAdminMailDKIM)
		r.Post(adminRoot+"/mail/domains/{id}/dkim", s.handleAdminMailDKIM)
		r.Get(adminRoot+"/mail/transports", s.handleAdminMailTransports)
		r.Post(adminRoot+"/mail/transports", s.handleAdminMailTransports)
		r.Get(adminRoot+"/mail/queue", s.handleAdminMailQueue)
		r.Post(adminRoot+"/mail/queue", s.handleAdminMailQueue)
		r.Get(adminRoot+"/mail/logs", s.handleAdminMailLogs)
		r.Get(adminRoot+"/mail/stats", s.handleAdminMailStats)
		r.Post(adminRoot+"/mail/stats", s.handleAdminMailStats)
		r.Get(adminRoot+"/mail/aliases", s.handleAdminSystemMailAliases)
		r.Post(adminRoot+"/mail/aliases", s.handleAdminSystemMailAliases)
		r.Get(adminRoot+"/mail/migrations/procmail", s.handleAdminProcmailImport)
		r.Post(adminRoot+"/mail/migrations/procmail", s.handleAdminProcmailImport)
		r.Get(adminRoot+"/mail/graphs", s.handleAdminMailGraphs)
		r.Get(adminRoot+"/mail/reports", s.handleAdminMailReports)
		r.Post(adminRoot+"/mail/reports", s.handleAdminMailReports)
		r.Get(adminRoot+"/mail/diagnostics", s.handleAdminMailDiagnostics)
		r.Post(adminRoot+"/mail/diagnostics", s.handleAdminMailDiagnostics)
		r.Get(adminRoot+"/mail/services", s.handleAdminMailServices)
		r.Post(adminRoot+"/mail/services", s.handleAdminMailServices)
		r.Get(adminRoot+"/mail/domains/aliases", s.handleAdminAliases)
		r.Post(adminRoot+"/mail/domains/aliases", s.handleAdminAliases)
		r.Get(adminRoot+"/mail/users", s.handleAdminUsers)
		r.Post(adminRoot+"/mail/users", s.handleAdminUsers)
		if bool(s.cfg.Server.Users.Enabled) {
			r.Get(adminRoot+"/users", s.handleAdminUsersPage)
			r.Post(adminRoot+"/users", s.handleAdminUsersPage)
		}
		r.Get(adminRoot+"/orgs", s.handleAdminOrganizations)
	})
	s.router.With(s.requireAdminOrMaintenance).Get(adminRoot+"/maintenance", s.handleAdminMaintenance)

	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/about", OperationID: "getServerAbout", Summary: "Get server application information", Auth: "none", Listed: true, Response: aboutResponse{}, Handler: s.handleAbout})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/auth/check", OperationID: "checkAPIToken", Summary: "Check the authenticated API token kind", Auth: "token", Listed: false, Response: map[string]any{"kind": "operator"}, Handler: s.handleAuthCheck})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/version", OperationID: "getServerVersion", Summary: "Get server version and build information", Auth: "none", Listed: true, Response: versionResponse{}, Handler: s.handleVersion})
	aliasCollection := "/api/{api_version}/users/aliases"
	aliasItem := aliasCollection + "/{id}"
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: aliasCollection, OperationID: "listPrivacyAliases", Summary: "List privacy aliases owned by the authenticated user", Auth: "token", Listed: true, Response: map[string]any{"ok": true, "data": []privacyAliasAPIView{}}, MountedWhen: "PART 34 Multi-User enabled", Handler: guardedAPIHandler(s.requireUserAPI, s.handlePrivacyAliasAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: aliasCollection, OperationID: "createPrivacyAlias", Summary: "Create an alias on a verified Postelyra relay domain", Auth: "token", Listed: true, Request: privacyAliasAPIInput{}, Response: map[string]any{"ok": true, "data": privacyAliasAPIView{}}, SuccessStatus: http.StatusCreated, MountedWhen: "PART 34 Multi-User enabled", Handler: guardedAPIHandler(s.requireUserAPI, s.handlePrivacyAliasAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: aliasItem, OperationID: "getPrivacyAlias", Summary: "Read one caller-owned privacy alias", Auth: "token", Listed: true, Response: map[string]any{"ok": true, "data": privacyAliasAPIView{}}, MountedWhen: "PART 34 Multi-User enabled", Handler: guardedAPIHandler(s.requireUserAPI, s.handlePrivacyAliasAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPatch, Path: aliasItem, OperationID: "updatePrivacyAlias", Summary: "Update a caller-owned privacy alias label or enabled state", Auth: "token", Listed: true, Request: privacyAliasAPIInput{}, SuccessStatus: http.StatusNoContent, MountedWhen: "PART 34 Multi-User enabled", Handler: guardedAPIHandler(s.requireUserAPI, s.handlePrivacyAliasAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodDelete, Path: aliasItem, OperationID: "deletePrivacyAlias", Summary: "Delete a caller-owned privacy alias and revoke its reply routes", Auth: "token", Listed: true, SuccessStatus: http.StatusNoContent, MountedWhen: "PART 34 Multi-User enabled", Handler: guardedAPIHandler(s.requireUserAPI, s.handlePrivacyAliasAPI)})
	webhookCollection := "/api/{api_version}/orgs/{slug}/mail/webhooks"
	webhookItem := webhookCollection + "/{id}"
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: webhookCollection, OperationID: "listMailEventWebhooks", Summary: "List organization delivery event webhooks", Auth: "token", Listed: true, Response: map[string]any{"ok": true, "data": []mailEventWebhookAPIView{}}, MountedWhen: "PART 35 Organizations enabled", Handler: guardedAPIHandler(s.requireOrganizationAPI, s.handleMailEventWebhookAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: webhookCollection, OperationID: "createMailEventWebhook", Summary: "Create an HTTPS delivery event webhook and return its signing secret once", Auth: "token", Listed: true, Request: mailEventWebhookAPIInput{}, Response: map[string]any{"ok": true, "data": map[string]any{"url": "string", "event_types": []string{}, "signing_secret": "string"}}, SuccessStatus: http.StatusCreated, MountedWhen: "PART 35 Organizations enabled", Handler: guardedAPIHandler(s.requireOrganizationAPI, s.handleMailEventWebhookAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: webhookItem, OperationID: "getMailEventWebhook", Summary: "Read one organization-owned delivery event webhook without its secret", Auth: "token", Listed: true, Response: map[string]any{"ok": true, "data": mailEventWebhookAPIView{}}, MountedWhen: "PART 35 Organizations enabled", Handler: guardedAPIHandler(s.requireOrganizationAPI, s.handleMailEventWebhookAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPatch, Path: webhookItem, OperationID: "updateMailEventWebhook", Summary: "Update or rotate an organization delivery webhook secret", Auth: "token", Listed: true, Request: mailEventWebhookAPIInput{}, SuccessStatus: http.StatusNoContent, MountedWhen: "PART 35 Organizations enabled", Handler: guardedAPIHandler(s.requireOrganizationAPI, s.handleMailEventWebhookAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodDelete, Path: webhookItem, OperationID: "deleteMailEventWebhook", Summary: "Delete an organization-owned delivery event webhook", Auth: "token", Listed: true, SuccessStatus: http.StatusNoContent, MountedWhen: "PART 35 Organizations enabled", Handler: guardedAPIHandler(s.requireOrganizationAPI, s.handleMailEventWebhookAPI)})
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		response := map[string]any{"success": true, "data": ManagedMailboxView{}}
		status := 0
		var queryParams []api.Parameter
		if method == http.MethodGet {
			response = map[string]any{"success": true, "data": []ManagedMailboxView{}, "pagination": map[string]int{"page": 1, "limit": 250, "total": 0, "pages": 0}}
			queryParams = []api.Parameter{{Name: "org_id", Type: "integer"}, {Name: "page", Type: "integer"}, {Name: "limit", Type: "integer"}}
		} else {
			status = http.StatusCreated
		}
		request := any(managedMailboxInput{})
		if method == http.MethodGet {
			request = nil
		}
		addAPIRoute(registry, api.Route{Method: method, Path: "/api/{api_version}/mail/users", OperationID: operationID(method, "MailUsers"), Summary: "List or create tenant-scoped mailboxes", Auth: "token", Listed: true, Request: request, Response: response, QueryParams: queryParams, SuccessStatus: status, Handler: guardedAPIHandler(s.requireMailUsersAPI, s.handleMailUsersAPI)})
	}
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/mail/users/import", OperationID: "importMailUsersCSV", Summary: "Import tenant-scoped mailboxes from validated CSV data", Auth: "operator", Listed: false, Request: "text/csv", Response: map[string]any{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailUsersImportAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/mail/users/export", OperationID: "exportMailUsersCSV", Summary: "Export credential-free mailbox metadata as CSV", Auth: "operator", Listed: false, Response: "text/csv", Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailUsersExportAPI)})
	for _, route := range []struct {
		method string
		path   string
		name   string
	}{
		{http.MethodGet, "/api/{api_version}/mail/users/{id}", "getMailUser"},
		{http.MethodPut, "/api/{api_version}/mail/users/{id}", "updateMailUser"},
		{http.MethodDelete, "/api/{api_version}/mail/users/{id}", "deleteMailUser"},
	} {
		response := any(map[string]any{"success": true, "data": ManagedMailboxView{}})
		status := 0
		if route.method == http.MethodDelete {
			response = nil
			status = http.StatusNoContent
		}
		request := any(managedMailboxInput{})
		var queryParams []api.Parameter
		if route.method == http.MethodGet || route.method == http.MethodDelete {
			request = nil
			queryParams = []api.Parameter{{Name: "org_id", Type: "integer"}}
		}
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "Read, update, or delete a tenant-scoped mailbox", Auth: "token", Listed: true, Request: request, Response: response, QueryParams: queryParams, SuccessStatus: status, Handler: guardedAPIHandler(s.requireMailUsersAPI, s.handleMailUsersAPI)})
	}
	for _, route := range []struct {
		method string
		path   string
		name   string
	}{
		{http.MethodGet, "/api/{api_version}/mail/aliases", "listMailAliases"},
		{http.MethodPost, "/api/{api_version}/mail/aliases", "createMailAlias"},
		{http.MethodGet, "/api/{api_version}/mail/aliases/{id}", "getMailAlias"},
		{http.MethodPut, "/api/{api_version}/mail/aliases/{id}", "updateMailAlias"},
		{http.MethodDelete, "/api/{api_version}/mail/aliases/{id}", "deleteMailAlias"},
	} {
		response := any(map[string]any{"ok": true, "data": AliasView{}})
		request := any(aliasAPIInput{})
		status := 0
		var queryParams []api.Parameter
		if route.method == http.MethodGet && !strings.Contains(route.path, "{id}") {
			response = map[string]any{"ok": true, "data": []AliasView{}, "pagination": map[string]int{"page": 1, "limit": 50, "total": 0, "pages": 0}}
			queryParams = []api.Parameter{{Name: "org_id", Type: "integer"}, {Name: "domain_id", Type: "integer"}, {Name: "page", Type: "integer"}, {Name: "limit", Type: "integer"}}
		} else if route.method == http.MethodGet {
			queryParams = []api.Parameter{{Name: "org_id", Type: "integer"}}
		} else if route.method == http.MethodDelete {
			request = nil
			response = nil
			status = http.StatusNoContent
			queryParams = []api.Parameter{{Name: "org_id", Type: "integer"}}
		} else if route.method == http.MethodPost {
			status = http.StatusCreated
		}
		if route.method == http.MethodGet {
			request = nil
		}
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "Manage tenant-scoped mail aliases", Auth: "token", Listed: true, Request: request, Response: response, QueryParams: queryParams, SuccessStatus: status, Handler: guardedAPIHandler(s.requireMailAliasAPI, s.handleMailAliasesAPI)})
	}
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/users/security/sessions", OperationID: "listUserSessions", Summary: "List active sessions for the authenticated regular user", Auth: "token", Listed: true, Response: map[string]any{"sessions": []userSessionRecord{}}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserSessionsAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/users/settings", OperationID: "getUserSettings", Summary: "Read the authenticated user's account and display settings", Auth: "token", Listed: true, Response: userAccountSettings{}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserAccountSettingsAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPatch, Path: "/api/{api_version}/users/settings", OperationID: "updateUserSettings", Summary: "Update the authenticated user's account and display settings", Auth: "token", Listed: true, Request: userAccountSettings{}, Response: userAccountSettings{}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserAccountSettingsAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/users/security/password", OperationID: "changeUserPassword", Summary: "Change the authenticated user's account password", Auth: "token", Listed: true, Request: map[string]any{"current_password": "string", "new_password": "string"}, Response: map[string]any{"changed": true}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserPasswordAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs", OperationID: "listOrganizations", Summary: "List organizations for the authenticated user or server administrator", Auth: "token", Listed: true, Response: organizationListResponse{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationsAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/orgs", OperationID: "createOrganization", Summary: "Create an organization under the configured creation policy", Auth: "token", Listed: true, Request: organizationCreateRequest{}, Response: organizationProfileResponse{}, SuccessStatus: http.StatusCreated, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationsAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs/{slug}", OperationID: "getOrganizationProfile", Summary: "Get a public organization profile or a member-visible private profile", Auth: "none", Listed: true, Response: organizationProfileResponse{}, Handler: s.handleOrganizationProfileAPI})
	addAPIRoute(registry, api.Route{Method: http.MethodPatch, Path: "/api/{api_version}/orgs/{slug}", OperationID: "updateOrganizationProfile", Summary: "Update an organization profile as its owner or admin", Auth: "token", Listed: true, Request: organizationProfileUpdateRequest{}, Response: organizationProfileResponse{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationProfileAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodDelete, Path: "/api/{api_version}/orgs/{slug}", OperationID: "deleteOrganization", Summary: "Permanently delete an organization after owner password and slug confirmation", Auth: "token", Listed: true, Request: organizationDeleteRequest{}, SuccessStatus: http.StatusNoContent, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationProfileAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs/{slug}/tokens", OperationID: "listOrganizationTokens", Summary: "List organization API tokens without token material", Auth: "token", Listed: true, Response: map[string]any{"tokens": []organizationToken{}}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationTokensAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/orgs/{slug}/tokens", OperationID: "createOrganizationToken", Summary: "Create an organization API token and disclose it once", Auth: "token", Listed: true, Request: organizationTokenCreateRequest{}, Response: organizationTokenCreated{}, SuccessStatus: http.StatusCreated, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationTokensAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs/{slug}/tokens/{token_id}", OperationID: "getOrganizationToken", Summary: "Get organization API token metadata", Auth: "token", Listed: true, Response: organizationToken{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationTokensAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodDelete, Path: "/api/{api_version}/orgs/{slug}/tokens/{token_id}", OperationID: "revokeOrganizationToken", Summary: "Revoke an organization API token", Auth: "token", Listed: true, Response: map[string]bool{"revoked": true}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationTokensAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs/{slug}/email", OperationID: "getOrganizationEmailSettings", Summary: "Read organization email and verification state", Auth: "token", Listed: true, Response: organizationEmailResponse{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationEmailAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPut, Path: "/api/{api_version}/orgs/{slug}/email", OperationID: "updateOrganizationEmail", Summary: "Set or remove the organization email address", Auth: "token", Listed: true, Request: organizationEmailUpdateInput{}, Response: map[string]any{"status": "pending_verification"}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationEmailAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs/{slug}/email/preferences", OperationID: "getOrganizationEmailPreferences", Summary: "Read organization notification preferences", Auth: "token", Listed: true, Response: organizationNotificationPreferences{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationEmailPreferencesAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPut, Path: "/api/{api_version}/orgs/{slug}/email/preferences", OperationID: "updateOrganizationEmailPreferences", Summary: "Replace organization notification preferences", Auth: "token", Listed: true, Request: organizationNotificationPreferences{}, Response: organizationNotificationPreferences{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationEmailPreferencesAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs/{slug}/security/sessions", OperationID: "listOrganizationSessions", Summary: "List active sessions of organization members for an owner or admin", Auth: "token", Listed: true, Response: map[string]any{"data": []organizationSession{}, "pagination": map[string]any{"page": "integer", "per_page": "integer", "total": "integer", "total_pages": "integer"}}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationSessionsAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodDelete, Path: "/api/{api_version}/orgs/{slug}/security/sessions/{session_id}", OperationID: "revokeOrganizationMemberSession", Summary: "End one organization member session", Auth: "token", Listed: true, Response: map[string]any{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationSessionAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs/{slug}/security/audit", OperationID: "listOrganizationAuditEvents", Summary: "List organization audit events with filters and cursor pagination", Auth: "token", Listed: true, Response: organizationAuditListResponse{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationAuditAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/orgs/{slug}/security/audit/export", OperationID: "createOrganizationAuditExport", Summary: "Create a durable JSON, CSV, or PDF organization audit export", Auth: "token", Listed: true, Request: organizationAuditExportRequest{}, Response: organizationAuditExportResponse{}, SuccessStatus: http.StatusCreated, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationAuditExportAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs/{slug}/security/audit/export/{export_id}", OperationID: "downloadOrganizationAuditExport", Summary: "Download a previously created organization audit export", Auth: "token", Listed: true, Response: "application/octet-stream", Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationAuditExportAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs/{slug}/security/audit/retention", OperationID: "getOrganizationAuditRetention", Summary: "Read organization audit retention settings", Auth: "token", Listed: true, Response: organizationAuditRetention{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationAuditRetentionAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPatch, Path: "/api/{api_version}/orgs/{slug}/security/audit/retention", OperationID: "updateOrganizationAuditRetention", Summary: "Update organization audit retention settings", Auth: "token", Listed: true, Request: organizationAuditRetentionPatch{}, Response: organizationAuditRetention{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationAuditRetentionAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs/{slug}/settings", OperationID: "getOrgSettings", Summary: "Get organization profile, member, and visibility settings", Auth: "token", Listed: true, Response: organizationSettingsResponse{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrgSettingsAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPatch, Path: "/api/{api_version}/orgs/{slug}/settings", OperationID: "updateOrgSettings", Summary: "Update organization profile, member, and visibility settings", Auth: "token", Listed: true, Request: organizationSettings{}, Response: organizationSettingsResponse{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrgSettingsAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs/{slug}/members", OperationID: "listOrgMembers", Summary: "List visible members of a public organization or all members for an organization member", Auth: "none", Listed: true, Response: []orgMemberProfileResponse{}, Handler: s.handleOrgMembersAPI})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/orgs/{slug}/members", OperationID: "addOrgMember", Summary: "Add an existing active user to an organization", Auth: "token", Listed: true, Request: map[string]any{"user_id": "integer", "role": "member|admin"}, Response: orgMemberCreatedResponse{}, SuccessStatus: http.StatusCreated, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrgMembersAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs/{slug}/members/{member_id}", OperationID: "getOrgMember", Summary: "Read an organization member profile", Auth: "token", Listed: true, Response: orgMemberProfileResponse{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrgMemberAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPatch, Path: "/api/{api_version}/orgs/{slug}/members/{member_id}", OperationID: "updateOrgMember", Summary: "Update an organization member role", Auth: "token", Listed: true, Request: map[string]any{"role": "member|admin"}, Response: orgMemberProfileResponse{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrgMemberAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodDelete, Path: "/api/{api_version}/orgs/{slug}/members/{member_id}", OperationID: "removeOrgMember", Summary: "Remove an organization member", Auth: "token", Listed: true, Response: map[string]any{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrgMemberAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodDelete, Path: "/api/{api_version}/orgs/{slug}/members/me", OperationID: "leaveOrganization", Summary: "Leave an organization", Auth: "token", Listed: true, Response: map[string]any{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationLeaveAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/orgs/{slug}/transfer", OperationID: "transferOrganizationOwnership", Summary: "Transfer organization ownership to an existing member", Auth: "token", Listed: true, Request: map[string]any{"member_id": "integer", "password": "string", "confirm": "organization slug"}, Response: map[string]any{"owner": map[string]any{"member_id": "integer", "username": "string"}}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrganizationTransferAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/orgs/{slug}/invites", OperationID: "listOrgInvites", Summary: "List pending organization invitations", Auth: "token", Listed: true, Response: []organizationInvite{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrgInvitesAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/orgs/{slug}/invites", OperationID: "createOrgInvite", Summary: "Create and email an organization invitation", Auth: "token", Listed: true, Request: map[string]any{"email": "string", "role": "member|admin", "expires_at": "RFC3339 UTC or null"}, Response: organizationInviteCreated{}, SuccessStatus: http.StatusCreated, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrgInvitesAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodDelete, Path: "/api/{api_version}/orgs/{slug}/invites/{invite_id}", OperationID: "revokeOrgInvite", Summary: "Revoke a pending organization invitation", Auth: "token", Listed: true, Response: map[string]any{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleOrgInviteAPI)})
	for _, route := range []struct {
		method, path, name string
		request, response  any
	}{
		{http.MethodGet, "/api/{api_version}/users/tokens", "listUserTokens", nil, userTokenListData{}},
		{http.MethodPost, "/api/{api_version}/users/tokens", "createUserToken", userTokenCreateRequest{}, userTokenCreatedData{}},
		{http.MethodGet, "/api/{api_version}/users/tokens/{token_id}", "getUserToken", nil, userTokenRecord{}},
		{http.MethodDelete, "/api/{api_version}/users/tokens/{token_id}", "revokeUserToken", nil, userTokenRevokedData{}},
		{http.MethodPost, "/api/{api_version}/users/tokens/{token_id}/rotate", "rotateUserToken", nil, userTokenRotatedData{}},
	} {
		status := http.StatusOK
		if route.method == http.MethodPost && route.name == "createUserToken" {
			status = http.StatusCreated
		}
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "Manage API tokens owned by the authenticated regular user", Auth: "token", Listed: true, Request: route.request, Response: route.response, SuccessStatus: status, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserTokensAPI)})
	}
	addAPIRoute(registry, api.Route{Method: http.MethodDelete, Path: "/api/{api_version}/users/security/sessions/{session_id}", OperationID: "revokeUserSession", Summary: "Revoke one session owned by the authenticated regular user", Auth: "token", Listed: true, Response: map[string]any{"revoked": true}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserSessionsAPI)})
	for _, route := range []struct {
		method string
		path   string
		name   string
		brief  string
	}{
		{http.MethodGet, "/api/{api_version}/users/security/2fa", "getUserTOTPStatus", "Get two-factor authentication status"},
		{http.MethodPost, "/api/{api_version}/users/security/2fa/start", "startUserTOTP", "Start two-factor enrollment"},
		{http.MethodPost, "/api/{api_version}/users/security/2fa/verify", "verifyUserTOTP", "Verify enrollment and issue one-time recovery keys"},
		{http.MethodPost, "/api/{api_version}/users/security/2fa/disable", "disableUserTOTP", "Disable two-factor authentication"},
		{http.MethodPost, "/api/{api_version}/users/security/recovery-keys/ack", "ackUserRecoveryKeys", "Acknowledge one-time recovery-key display"},
		{http.MethodGet, "/api/{api_version}/users/security/recovery", "getUserRecoveryStatus", "Get recovery-key status"},
		{http.MethodPost, "/api/{api_version}/users/security/recovery/regenerate", "regenerateUserRecoveryKeys", "Replace recovery keys"},
	} {
		request, response := map[string]any{}, map[string]any{}
		switch route.name {
		case "startUserTOTP":
			request = map[string]any{"password": "current account password"}
			response = map[string]any{"status": "pending_setup", "secret": "manual authenticator key", "qr_code": "base64 PNG", "otpauth_url": "authenticator provisioning URI"}
		case "verifyUserTOTP":
			request = map[string]any{"code": "six-digit authenticator code"}
			response = map[string]any{"recovery_keys": []string{}, "acknowledgement_id": "one-time acknowledgment token", "status": "pending_ack"}
		case "ackUserRecoveryKeys":
			request = map[string]any{"acknowledgement_id": "one-time acknowledgment token", "acknowledged": true}
			response = map[string]any{"totp_enabled": true}
		}
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: route.brief, Auth: "token", Listed: true, Request: request, Response: response, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserMFAAPI)})
	}
	for _, route := range []struct {
		method string
		path   string
		name   string
	}{
		{http.MethodGet, "/api/{api_version}/mail/forwards", "listMailForwards"},
		{http.MethodPost, "/api/{api_version}/mail/forwards", "createMailForward"},
		{http.MethodPut, "/api/{api_version}/mail/forwards/{id}", "updateMailForward"},
		{http.MethodDelete, "/api/{api_version}/mail/forwards/{id}", "deleteMailForward"},
	} {
		response := any(map[string]any{"ok": true, "data": ForwardView{}})
		request := any(forwardAPIInput{})
		status := 0
		var queryParams []api.Parameter
		switch route.method {
		case http.MethodGet:
			request = nil
			response = map[string]any{"ok": true, "data": []ForwardView{}, "pagination": map[string]int{"page": 1, "limit": 50, "total": 0, "pages": 0}}
			queryParams = []api.Parameter{{Name: "org_id", Type: "integer"}, {Name: "page", Type: "integer"}, {Name: "limit", Type: "integer"}, {Name: "sort", Type: "string"}, {Name: "order", Type: "string"}}
		case http.MethodPost:
			status = http.StatusCreated
		case http.MethodDelete:
			request = nil
			response = nil
			status = http.StatusNoContent
			queryParams = []api.Parameter{{Name: "org_id", Type: "integer"}}
		}
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "Manage organization-scoped mailbox forwarding rules", Auth: "token", Listed: true, Request: request, Response: response, QueryParams: queryParams, SuccessStatus: status, Handler: guardedAPIHandler(s.requireMailForwardAPI, s.handleMailForwardsAPI)})
	}
	for _, route := range []struct {
		method string
		path   string
		name   string
	}{
		{http.MethodGet, "/api/{api_version}/mail/transports", "listMailTransports"},
		{http.MethodPost, "/api/{api_version}/mail/transports", "createMailTransport"},
		{http.MethodPut, "/api/{api_version}/mail/transports/{id}", "updateMailTransport"},
		{http.MethodDelete, "/api/{api_version}/mail/transports/{id}", "deleteMailTransport"},
	} {
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "Manage operator-controlled mail transport rules", Auth: "operator", Listed: false, Request: transportAPIInput{}, Response: []TransportView{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailTransportsAPI)})
	}
	for _, route := range []struct {
		method  string
		path    string
		name    string
		request any
	}{
		{http.MethodGet, "/api/{api_version}/mail/queue", "listMailQueue", map[string]any{}},
		{http.MethodPost, "/api/{api_version}/mail/queue/flushes", "flushMailQueue", map[string]any{}},
		{http.MethodPatch, "/api/{api_version}/mail/queue/{id}", "updateMailQueueStatus", map[string]any{"held": true}},
		{http.MethodDelete, "/api/{api_version}/mail/queue/{id}", "deleteMailQueueMessage", map[string]any{}},
		{http.MethodPost, "/api/{api_version}/mail/queue/{id}/retries", "retryMailQueueMessage", map[string]any{}},
	} {
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "List or manage the native mail queue", Auth: "operator", Listed: false, Request: route.request, Response: []MailQueueEntry{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailQueueAPI)})
	}
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/mail/stats", OperationID: "getMailStats", Summary: "Get mail delivery, queue, spam, and virus totals for a period", Auth: "operator", Listed: false, Request: map[string]any{}, Response: mailStats{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailStatsAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/mail/stats/spam", OperationID: "getMailSpamStats", Summary: "Get spam and virus totals for a period", Auth: "operator", Listed: false, Request: map[string]any{}, Response: map[string]any{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailSpamStatsAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/mail/services", OperationID: "listMailServices", Summary: "Get installed mail service state, version, and uptime", Auth: "operator", Listed: false, Response: []MailServiceStatus{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailServicesAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodPatch, Path: "/api/{api_version}/mail/services/{name}", OperationID: "updateMailService", Summary: "Change an installed mail service running or enabled state, or reload it", Auth: "operator", Listed: false, Request: map[string]any{"running": true}, Response: MailServiceStatus{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailServicesAPI)})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/mail/logs", OperationID: "listMailLogs", Summary: "Read paginated and filtered mail delivery envelope logs", Auth: "operator", Listed: false, Request: map[string]any{}, Response: []mailLogEntry{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailLogsAPI)})
	for _, route := range []struct {
		method string
		path   string
		name   string
	}{
		{http.MethodGet, "/api/{api_version}/orgs/{slug}/aliases", "listOrgAliases"},
		{http.MethodPost, "/api/{api_version}/orgs/{slug}/aliases", "createOrgAlias"},
		{http.MethodGet, "/api/{api_version}/orgs/{slug}/aliases/{id}", "getOrgAlias"},
		{http.MethodPut, "/api/{api_version}/orgs/{slug}/aliases/{id}", "updateOrgAlias"},
		{http.MethodDelete, "/api/{api_version}/orgs/{slug}/aliases/{id}", "deleteOrgAlias"},
	} {
		response := any(map[string]any{"ok": true, "data": AliasView{}})
		status := 0
		var queryParams []api.Parameter
		if route.method == http.MethodGet && !strings.Contains(route.path, "{id}") {
			response = map[string]any{"ok": true, "data": []AliasView{}, "pagination": map[string]int{"page": 1, "limit": 50, "total": 0, "pages": 0}}
			queryParams = []api.Parameter{{Name: "page", Type: "integer"}, {Name: "limit", Type: "integer"}}
		} else if route.method == http.MethodDelete {
			response = nil
			status = http.StatusNoContent
		} else if route.method == http.MethodPost {
			status = http.StatusCreated
		}
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "Manage organization-owned mail aliases with an organization or operator token", Auth: "token", Listed: true, Request: aliasAPIInput{}, Response: response, QueryParams: queryParams, SuccessStatus: status, Handler: guardedAPIHandler(s.requireMailAliasAPI, s.handleMailAliasesAPI)})
	}
	for _, route := range []struct {
		method string
		path   string
		name   string
	}{
		{http.MethodGet, "/api/{api_version}/mail/domains", "listMailDomains"},
		{http.MethodPost, "/api/{api_version}/mail/domains", "createMailDomain"},
		{http.MethodGet, "/api/{api_version}/mail/domains/{id}", "getMailDomain"},
		{http.MethodPut, "/api/{api_version}/mail/domains/{id}", "updateMailDomain"},
		{http.MethodDelete, "/api/{api_version}/mail/domains/{id}", "deleteMailDomain"},
	} {
		response := any(map[string]any{"ok": true, "data": DomainView{}})
		request := any(mailDomainInput{})
		status := 0
		var queryParams []api.Parameter
		if route.method == http.MethodGet && !strings.Contains(route.path, "{id}") {
			response = map[string]any{"ok": true, "data": []DomainView{}, "pagination": map[string]int{"page": 1, "limit": 50, "total": 0, "pages": 0}}
			queryParams = []api.Parameter{{Name: "org_id", Type: "integer"}, {Name: "page", Type: "integer"}, {Name: "limit", Type: "integer"}, {Name: "sort", Type: "string"}, {Name: "order", Type: "string"}}
		} else if route.method == http.MethodGet {
			queryParams = []api.Parameter{{Name: "org_id", Type: "integer"}}
		} else if route.method == http.MethodDelete {
			request = nil
			response = nil
			status = http.StatusNoContent
			queryParams = []api.Parameter{{Name: "org_id", Type: "integer"}}
		} else if route.method == http.MethodPost {
			status = http.StatusCreated
		}
		if route.method == http.MethodGet {
			request = nil
		}
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "Manage tenant-scoped mail domains", Auth: "token", Listed: true, Request: request, Response: response, QueryParams: queryParams, SuccessStatus: status, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleMailDomainsAPI)})
	}
	for _, route := range []struct {
		method  string
		path    string
		name    string
		auth    string
		listed  bool
		request any
	}{
		{http.MethodPost, "/api/{api_version}/mail/domains/{id}/dkim/keys", "createMailDomainDKIMKey", "operator", false, dkimKeyInput{}},
		{http.MethodGet, "/api/{api_version}/mail/domains/{id}/dkim/dns", "getMailDomainDKIMDNS", "token", true, map[string]any{}},
		{http.MethodGet, "/api/{api_version}/mail/domains/{id}/dns", "getMailDomainDNSRecords", "token", true, map[string]any{}},
		{http.MethodPatch, "/api/{api_version}/mail/domains/{id}/dns", "updateMailDomainDNSPolicies", "token", true, mailDNSPolicyInput{}},
	} {
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "Manage mail domain DKIM and DNS records", Auth: route.auth, Listed: route.listed, Request: route.request, Response: map[string]any{}, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleMailDKIMAPI)})
	}
	for _, route := range []struct {
		method string
		path   string
		name   string
	}{
		{http.MethodGet, "/api/{api_version}/orgs/{slug}/mail/domains", "listOrgMailDomains"},
		{http.MethodPost, "/api/{api_version}/orgs/{slug}/mail/domains", "createOrgMailDomain"},
		{http.MethodGet, "/api/{api_version}/orgs/{slug}/mail/domains/{id}", "getOrgMailDomain"},
		{http.MethodPut, "/api/{api_version}/orgs/{slug}/mail/domains/{id}", "updateOrgMailDomain"},
		{http.MethodDelete, "/api/{api_version}/orgs/{slug}/mail/domains/{id}", "deleteOrgMailDomain"},
	} {
		response := any(map[string]any{"ok": true, "data": DomainView{}})
		request := any(mailDomainInput{})
		status := 0
		var queryParams []api.Parameter
		if route.method == http.MethodGet && !strings.Contains(route.path, "{id}") {
			response = map[string]any{"ok": true, "data": []DomainView{}, "pagination": map[string]int{"page": 1, "limit": 50, "total": 0, "pages": 0}}
			queryParams = []api.Parameter{{Name: "page", Type: "integer"}, {Name: "limit", Type: "integer"}, {Name: "sort", Type: "string"}, {Name: "order", Type: "string"}}
		} else if route.method == http.MethodDelete {
			request = nil
			response = nil
			status = http.StatusNoContent
		} else if route.method == http.MethodPost {
			status = http.StatusCreated
		}
		if route.method == http.MethodGet {
			request = nil
		}
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "Manage organization-owned mail domains with an organization or operator token", Auth: "token", Listed: true, Request: request, Response: response, QueryParams: queryParams, SuccessStatus: status, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, s.handleMailDomainsAPI)})
	}
	for _, route := range []struct {
		method string
		path   string
		name   string
	}{
		{http.MethodGet, "/api/{api_version}/orgs/{slug}/mailboxes", "listOrgMailboxes"},
		{http.MethodPost, "/api/{api_version}/orgs/{slug}/mailboxes", "createOrgMailbox"},
		{http.MethodGet, "/api/{api_version}/orgs/{slug}/mailboxes/{id}", "getOrgMailbox"},
		{http.MethodPut, "/api/{api_version}/orgs/{slug}/mailboxes/{id}", "updateOrgMailbox"},
		{http.MethodDelete, "/api/{api_version}/orgs/{slug}/mailboxes/{id}", "deleteOrgMailbox"},
	} {
		response := any(map[string]any{"success": true, "data": ManagedMailboxView{}})
		request := any(managedMailboxInput{})
		status := 0
		var queryParams []api.Parameter
		if route.method == http.MethodGet && !strings.Contains(route.path, "{id}") {
			response = map[string]any{"success": true, "data": []ManagedMailboxView{}, "pagination": map[string]int{"page": 1, "limit": 250, "total": 0, "pages": 0}}
			queryParams = []api.Parameter{{Name: "page", Type: "integer"}, {Name: "limit", Type: "integer"}}
		} else if route.method == http.MethodDelete {
			request = nil
			response = nil
			status = http.StatusNoContent
		} else if route.method == http.MethodPost {
			status = http.StatusCreated
		}
		if route.method == http.MethodGet {
			request = nil
		}
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "Manage organization-owned mailboxes with an organization or operator token", Auth: "token", Listed: true, Request: request, Response: response, QueryParams: queryParams, SuccessStatus: status, Handler: guardedAPIHandler(s.requireMailUsersAPI, s.handleMailUsersAPI)})
	}
	for _, route := range []struct {
		method   string
		path     string
		name     string
		request  any
		response any
		handler  http.HandlerFunc
	}{
		{http.MethodGet, "/api/{api_version}/users/domains", "listUserCustomDomains", nil, []customdomain.Domain{}, s.handleUserCustomDomainsAPI},
		{http.MethodPost, "/api/{api_version}/users/domains", "createUserCustomDomain", customDomainCreateRequest{}, customDomainCreateResponse{}, s.handleUserCustomDomainsAPI},
		{http.MethodGet, "/api/{api_version}/users/domains/{domain}", "getUserCustomDomain", nil, customdomain.Domain{}, s.handleUserCustomDomainAPI},
		{http.MethodDelete, "/api/{api_version}/users/domains/{domain}", "deleteUserCustomDomain", nil, map[string]string{}, s.handleUserCustomDomainAPI},
		{http.MethodGet, "/api/{api_version}/users/domains/{domain}/dns", "getUserCustomDomainDNS", nil, customDomainDNSResponse{}, s.handleUserCustomDomainDNSAPI},
		{http.MethodGet, "/api/{api_version}/users/domains/{domain}/ssl", "getUserCustomDomainSSL", nil, customdomain.Domain{}, s.handleUserCustomDomainSSLAPI},
		{http.MethodPost, "/api/{api_version}/users/domains/{domain}/ssl", "requestUserCustomDomainSSL", customDomainSSLRequest{}, customdomain.Domain{}, s.handleUserCustomDomainSSLAPI},
		{http.MethodPost, "/api/{api_version}/users/domains/{domain}/ssl/renew", "renewUserCustomDomainSSL", nil, customdomain.Domain{}, s.handleUserCustomDomainSSLAPI},
		{http.MethodPost, "/api/{api_version}/users/domains/{domain}/verify", "verifyUserCustomDomain", nil, customdomain.Domain{}, s.handleUserCustomDomainVerifyAPI},
		{http.MethodGet, "/api/{api_version}/orgs/{slug}/domains", "listOrgCustomDomains", nil, []customdomain.Domain{}, s.handleOrgCustomDomainsAPI},
		{http.MethodPost, "/api/{api_version}/orgs/{slug}/domains", "createOrgCustomDomain", customDomainCreateRequest{}, customDomainCreateResponse{}, s.handleOrgCustomDomainsAPI},
		{http.MethodGet, "/api/{api_version}/orgs/{slug}/domains/{domain}", "getOrgCustomDomain", nil, customdomain.Domain{}, s.handleOrgCustomDomainAPI},
		{http.MethodDelete, "/api/{api_version}/orgs/{slug}/domains/{domain}", "deleteOrgCustomDomain", nil, map[string]string{}, s.handleOrgCustomDomainAPI},
		{http.MethodGet, "/api/{api_version}/orgs/{slug}/domains/{domain}/dns", "getOrgCustomDomainDNS", nil, customDomainDNSResponse{}, s.handleOrgCustomDomainDNSAPI},
		{http.MethodGet, "/api/{api_version}/orgs/{slug}/domains/{domain}/ssl", "getOrgCustomDomainSSL", nil, customdomain.Domain{}, s.handleOrgCustomDomainSSLAPI},
		{http.MethodPost, "/api/{api_version}/orgs/{slug}/domains/{domain}/ssl", "requestOrgCustomDomainSSL", customDomainSSLRequest{}, customdomain.Domain{}, s.handleOrgCustomDomainSSLAPI},
		{http.MethodPost, "/api/{api_version}/orgs/{slug}/domains/{domain}/ssl/renew", "renewOrgCustomDomainSSL", nil, customdomain.Domain{}, s.handleOrgCustomDomainSSLAPI},
		{http.MethodPost, "/api/{api_version}/orgs/{slug}/domains/{domain}/verify", "verifyOrgCustomDomain", nil, customdomain.Domain{}, s.handleOrgCustomDomainVerifyAPI},
	} {
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "Manage an owned custom panel domain", Auth: "token", Listed: true, Request: route.request, Response: route.response, Handler: guardedAPIHandler(s.requireCustomDomainsAPI, route.handler)})
	}
	for _, route := range []struct {
		method  string
		path    string
		name    string
		summary string
		handler http.HandlerFunc
	}{
		{http.MethodGet, "/api/{api_version}/users/settings/email", "getUserEmailSettings", "Get the current user's account and notification email settings", s.handleUserEmailSettingsAPI},
		{http.MethodPatch, "/api/{api_version}/users/settings/email", "updateUserEmailSettings", "Update the current user's account or notification email", s.handleUserEmailSettingsAPI},
		{http.MethodPost, "/api/{api_version}/users/settings/email/passkey/challenge", "beginUserEmailPasskeyReauthentication", "Begin passkey reauthentication for an account email change", s.handleUserEmailPasskeyChallenge},
	} {
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: route.summary, Auth: "token", Listed: true, Request: map[string]any{}, Response: map[string]any{}, Handler: guardedAPIHandler(s.requireUserAPI, route.handler)})
	}
	for _, route := range []struct {
		method  string
		path    string
		name    string
		handler http.HandlerFunc
	}{
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/domains", "listCustomDomains", s.handleAdminCustomDomainsAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/domains/{domain}", "getCustomDomain", s.handleAdminCustomDomainAPI},
		{http.MethodDelete, "/api/{api_version}/server/{admin_path}/domains/{domain}", "deleteCustomDomain", s.handleAdminCustomDomainAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/domains/{domain}/suspend", "suspendCustomDomain", s.handleAdminCustomDomainSuspendAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/domains/{domain}/unsuspend", "unsuspendCustomDomain", s.handleAdminCustomDomainUnsuspendAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/domains/{domain}/ssl/renew", "renewCustomDomainSSL", s.handleAdminCustomDomainSSLRenewAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/settings", "getAdminSettings", s.handleAdminSettingsAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/network", "getAdminNetwork", s.handleAdminNetworkAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/network", "updateAdminNetwork", s.handleAdminNetworkAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/branding", "getAdminBranding", s.handleAdminBrandingAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/branding", "updateAdminBranding", s.handleAdminBrandingAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/email", "getAdminEmail", s.handleAdminEmailAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/email", "updateAdminEmail", s.handleAdminEmailAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/email/test", "sendAdminTestEmail", s.handleAdminEmailTestAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/email/templates", "listEmailTemplates", s.handleAdminEmailTemplatesAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/email/templates/{name}", "getEmailTemplate", s.handleAdminEmailTemplatesAPI},
		{http.MethodPut, "/api/{api_version}/server/{admin_path}/email/templates/{name}", "updateEmailTemplate", s.handleAdminEmailTemplatesAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/email/templates/{name}/reset", "resetEmailTemplate", s.handleAdminEmailTemplatesAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/email/templates/{name}/preview", "previewEmailTemplate", s.handleAdminEmailTemplatesAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/email/templates/{name}/test", "testEmailTemplate", s.handleAdminEmailTemplatesAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/security/ratelimit", "getAdminRateLimitSettings", s.handleAdminRateLimitAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/security/ratelimit", "updateAdminRateLimitSettings", s.handleAdminRateLimitAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/security/auth", "getAdminAuthSettings", s.handleAdminAuthSettingsAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/security/auth", "updateAdminAuthSettings", s.handleAdminAuthSettingsAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/security/settings", "getAdminSecuritySettings", s.handleAdminSecuritySettingsAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/security/settings", "updateAdminSecuritySettings", s.handleAdminSecuritySettingsAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/security/policy", "getAdminSecurityPolicy", s.handleAdminSecurityPolicyAPI},
		{http.MethodPut, "/api/{api_version}/server/{admin_path}/security/policy", "updateAdminSecurityPolicy", s.handleAdminSecurityPolicyAPI},
		{http.MethodDelete, "/api/{api_version}/server/{admin_path}/security/policy", "resetAdminSecurityPolicy", s.handleAdminSecurityPolicyAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/security/allowlist", "listAdminAllowlist", s.handleAdminAllowlistAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/security/allowlist", "addAdminAllowlistEntry", s.handleAdminAllowlistAPI},
		{http.MethodDelete, "/api/{api_version}/server/{admin_path}/security/allowlist/{id}", "removeAdminAllowlistEntry", s.handleAdminAllowlistAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/security/allowlist/check/{ip}", "checkAdminAllowlistEntry", s.handleAdminAllowlistAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/security/tokens", "listAdminSecurityTokens", s.handleAdminSecurityTokensAPI},
		{http.MethodDelete, "/api/{api_version}/server/{admin_path}/security/tokens/{id}", "revokeAdminSecurityToken", s.handleAdminSecurityTokensAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/security/tokens/{id}/rotate", "rotateAdminSecurityToken", s.handleAdminSecurityTokensAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/stats", "getAdminStats", s.handleAdminStatsAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/logs", "listAdminLogs", s.handleAdminLogsAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/logs/{type}/export", "exportAdminLog", s.handleAdminLogExportAPI},
		{http.MethodDelete, "/api/{api_version}/server/{admin_path}/logs/{type}", "clearAdminLog", s.handleAdminLogClearAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/compliance/standards", "getAdminComplianceStandards", s.handleAdminComplianceStandardsAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/compliance/standards", "updateAdminComplianceStandard", s.handleAdminComplianceStandardsAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/compliance", "getAdminComplianceStatus", s.handleAdminComplianceAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/compliance/report", "createAdminComplianceReport", s.handleAdminComplianceAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/compliance/report/{report_id}", "getAdminComplianceReport", s.handleAdminComplianceAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/compliance/breaches", "createAdminComplianceBreach", s.handleAdminComplianceAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}", "updateAdminComplianceBreach", s.handleAdminComplianceAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/compliance/audit", "listAdminComplianceAudit", s.handleAdminComplianceAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/privacy", "getAdminPrivacySettings", s.handleAdminPrivacyAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/privacy", "updateAdminPrivacySettings", s.handleAdminPrivacyAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/notifications", "getAdminNotificationPolicy", s.handleAdminNotificationsPolicyAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/notifications", "updateAdminNotificationPolicy", s.handleAdminNotificationsPolicyAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/web", "getAdminWebSettings", s.handleAdminWebAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/web", "updateAdminWebSettings", s.handleAdminWebAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/web/robots", "getAdminWebRobots", s.handleAdminWebAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/web/robots", "updateAdminWebRobots", s.handleAdminWebAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/web/robots/preview", "previewAdminWebRobots", s.handleAdminWebAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/web/security", "getAdminWebSecurity", s.handleAdminWebAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/web/security", "updateAdminWebSecurity", s.handleAdminWebAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/web/security/preview", "previewAdminWebSecurity", s.handleAdminWebAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/web/well-known", "getAdminWebWellKnown", s.handleAdminWebAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/web/well-known/preview/{name}", "previewAdminWellKnown", s.handleAdminWebAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/settings", "updateAdminSettings", s.handleAdminSettingsAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/url/settings", "getAdminURLSettings", s.handleAdminURLSettingsAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/url/settings", "updateAdminURLSettings", s.handleAdminURLSettingsAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/ssl", "getAdminSSL", s.handleAdminSSLAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/ssl", "updateAdminSSL", s.handleAdminSSLAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/ssl/dns-credentials", "getAdminDNSCredentials", s.handleAdminDNSCredentialsAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/ssl/dns-credentials", "updateAdminDNSCredentials", s.handleAdminDNSCredentialsAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/ssl/renew", "renewAdminSSL", s.handleAdminSSLAPIRenew},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/scheduler", "listAdminScheduledTasks", s.handleAdminSchedulerAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/backup", "listAdminBackups", s.handleAdminBackupAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/backup", "createAdminBackup", s.handleAdminBackupAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/backup/{id}", "getAdminBackup", s.handleAdminBackupAPI},
		{http.MethodDelete, "/api/{api_version}/server/{admin_path}/backup/{id}", "deleteAdminBackup", s.handleAdminBackupAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/backup/{id}/download", "downloadAdminBackup", s.handleAdminBackupAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/backup/restore", "restoreAdminBackup", s.handleAdminBackupAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/backup/test", "testAdminBackup", s.handleAdminBackupAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/backup/settings", "getAdminBackupSettings", s.handleAdminBackupAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/backup/settings", "updateAdminBackupSettings", s.handleAdminBackupAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/scheduler/{id}", "getAdminScheduledTask", s.handleAdminSchedulerAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/scheduler/{id}", "updateAdminScheduledTask", s.handleAdminSchedulerAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/scheduler/{id}/run", "runAdminScheduledTask", s.handleAdminSchedulerRunAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/scheduler/{id}/enable", "enableAdminScheduledTask", s.handleAdminSchedulerEnableAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/scheduler/{id}/disable", "disableAdminScheduledTask", s.handleAdminSchedulerDisableAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/{admin_username}/profile", "getAdminProfile", s.handleAdminProfileAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/{admin_username}/profile", "updateAdminProfile", s.handleAdminProfileAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/email", "getAdminEmailSettings", s.handleAdminEmailSettingsAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/email", "updateAdminEmailSettings", s.handleAdminEmailSettingsAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/email/passkey/challenge", "beginAdminEmailPasskeyReauthentication", s.handleAdminEmailPasskeyChallenge},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/reauthenticate/passkey/challenge", "beginAdminProfilePasskeyReauthentication", s.handleAdminEmailPasskeyChallenge},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/password", "updateAdminPassword", s.handleAdminPasswordAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/token", "getAdminProfileToken", s.handleAdminTokenAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/token", "createAdminProfileToken", s.handleAdminTokenAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/{admin_username}/preferences", "getAdminPreferences", s.handleAdminPreferencesAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/{admin_username}/preferences", "updateAdminPreferences", s.handleAdminPreferencesAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/{admin_username}/notifications", "getAdminNotifications", s.handleAdminNotificationsAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/{admin_username}/notifications", "updateAdminNotifications", s.handleAdminNotificationsAPI},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/security", "getAdminSecurity", s.handleAdminSecurityAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/setup", "setupAdminTOTP", s.handleAdminSecurityAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/verify", "verifyAdminTOTP", s.handleAdminSecurityAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/disable", "disableAdminTOTP", s.handleAdminSecurityAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/recovery-keys", "regenerateAdminRecoveryKeys", s.handleAdminSecurityAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/recovery-keys/ack", "ackAdminRecoveryKeys", s.handleAdminSecurityAPI},
	} {
		request, response := map[string]any{}, map[string]any{}
		switch route.name {
		case "setupAdminTOTP":
			request = map[string]any{"password": "current account password"}
			response = map[string]any{"secret": "manual authenticator key", "qr_code": "base64 PNG", "qr_payload": "authenticator provisioning URI"}
		case "enableAdminTOTP":
			request = map[string]any{"code": "six-digit authenticator code"}
			response = map[string]any{"recovery_keys": []string{}, "acknowledgement_id": "one-time acknowledgment token", "status": "pending_ack"}
		case "ackAdminRecoveryKeys":
			request = map[string]any{"acknowledgement_id": "one-time acknowledgment token", "acknowledged": true}
			response = map[string]any{"totp_enabled": true}
		}
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "Read or manage Server Admin resources", Auth: "operator", Listed: false, Request: request, Response: response, Handler: guardedAPIHandler(s.requireAdminAPI, route.handler)})
	}
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/proxy/routes", OperationID: "listReverseProxyRoutes", Summary: "List configured name-based reverse proxy routes", Auth: "operator", Listed: false, Response: []database.ReverseProxyRoute{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleReverseProxyRoutesAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/proxy/routes", OperationID: "createReverseProxyRoute", Summary: "Create a private upstream route for a verified custom domain", Auth: "operator", Listed: false, Request: reverseProxyRouteInput{}, Response: database.ReverseProxyRoute{}, SuccessStatus: http.StatusCreated, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleReverseProxyRoutesAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/proxy/routes/{id}", OperationID: "getReverseProxyRoute", Summary: "Read one configured reverse proxy route", Auth: "operator", Listed: false, Response: database.ReverseProxyRoute{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleReverseProxyRoutesAPI)},
		{Method: http.MethodPatch, Path: "/api/{api_version}/server/{admin_path}/proxy/routes/{id}", OperationID: "updateReverseProxyRoute", Summary: "Update a configured reverse proxy route", Auth: "operator", Listed: false, Request: reverseProxyRouteInput{}, Response: database.ReverseProxyRoute{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleReverseProxyRoutesAPI)},
		{Method: http.MethodDelete, Path: "/api/{api_version}/server/{admin_path}/proxy/routes/{id}", OperationID: "deleteReverseProxyRoute", Summary: "Delete one configured reverse proxy route", Auth: "operator", Listed: false, Response: map[string]any{"id": "route id", "deleted": true}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleReverseProxyRoutesAPI)},
	} {
		addAPIRoute(registry, route)
	}
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/updates", OperationID: "getAdminUpdates", Summary: "Get server update policy and staged update state", Auth: "operator", Listed: false, Response: adminUpdatesResponse{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminUpdatesAPI)},
		{Method: http.MethodPatch, Path: "/api/{api_version}/server/{admin_path}/updates", OperationID: "updateAdminUpdates", Summary: "Update the server release channel and scheduled update policy", Auth: "operator", Listed: false, Request: adminUpdatePatch{}, Response: config.UpdateSettings{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminUpdatesAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/updates/check", OperationID: "checkAdminUpdates", Summary: "Check the configured release channel and persist the successful result", Auth: "operator", Listed: false, Response: adminUpdateCheckResult{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminUpdatesCheckAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/updates/apply", OperationID: "applyAdminUpdate", Summary: "Stage the verified update and request a supervised restart", Auth: "operator", Listed: false, Request: adminUpdateConfirmRequest{}, Response: map[string]string{"state": "staged"}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminUpdatesApplyAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/updates/dismiss", OperationID: "dismissAdminUpdate", Summary: "Dismiss the current update notice for this Server Admin", Auth: "operator", Listed: false, Request: adminUpdateDismissRequest{}, Response: map[string]string{"dismissed_version": ""}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminUpdatesDismissAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/restart", OperationID: "restartAdminServer", Summary: "Request a supervised server restart", Auth: "operator", Listed: false, Request: adminUpdateConfirmRequest{}, Response: map[string]bool{"restarting": true}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminRestartAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/network/i2p", OperationID: "getAdminI2P", Summary: "Get the app-owned I2P status, destination address, and settings", Auth: "operator", Listed: false, Response: map[string]any{"status": i2pservice.Status{}, "config": config.I2PConfig{}}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminI2PAPI)},
		{Method: http.MethodPatch, Path: "/api/{api_version}/server/{admin_path}/network/i2p", OperationID: "updateAdminI2P", Summary: "Validate and update I2P settings", Auth: "operator", Listed: false, Request: config.I2PConfig{}, Response: map[string]any{"success": true, "state": "starting"}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminI2PAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/network/i2p/validate", OperationID: "validateAdminI2P", Summary: "Validate I2P settings without saving", Auth: "operator", Listed: false, Request: config.I2PConfig{}, Response: map[string]any{"valid": true, "errors": []config.I2PValidationError{}}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminI2PAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/network/i2p/regenerate", OperationID: "regenerateAdminI2P", Summary: "Regenerate the I2P destination after explicit confirmation", Auth: "operator", Listed: false, Request: torConfirmation{}, Response: map[string]string{"state": "starting"}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminI2PAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/network/i2p/restart", OperationID: "restartAdminI2P", Summary: "Restart the I2P provider", Auth: "operator", Listed: false, Response: map[string]string{"state": "starting"}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminI2PAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/network/tor", OperationID: "getAdminTor", Summary: "Get the app-owned Tor status, hidden-service address, and settings", Auth: "operator", Listed: false, Response: map[string]any{"status": torservice.Status{}, "config": config.TorConfig{}}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminTorAPI)},
		{Method: http.MethodPatch, Path: "/api/{api_version}/server/{admin_path}/network/tor", OperationID: "updateAdminTor", Summary: "Validate and update Tor settings, then restart Tor", Auth: "operator", Listed: false, Request: config.TorConfig{}, Response: map[string]any{"success": true, "status": map[string]string{"state": "restarting"}}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminTorAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/network/tor/validate", OperationID: "validateAdminTor", Summary: "Validate Tor settings without saving", Auth: "operator", Listed: false, Request: config.TorConfig{}, Response: map[string]any{"valid": true, "errors": []config.TorValidationError{}}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminTorAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/network/tor/restart", OperationID: "restartAdminTor", Summary: "Restart the app-owned Tor process", Auth: "operator", Listed: false, Response: map[string]string{"state": "running"}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminTorAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/network/tor/regenerate", OperationID: "regenerateAdminTor", Summary: "Regenerate the hidden-service address after confirmation", Auth: "operator", Listed: false, Request: torConfirmation{}, Response: map[string]string{"state": "running", "onion_address": ""}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminTorAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/network/tor/vanity", OperationID: "getAdminTorVanity", Summary: "Get in-process onion vanity-search progress and candidates", Auth: "operator", Listed: false, Response: torservice.VanityStatus{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminTorAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/network/tor/vanity", OperationID: "startAdminTorVanity", Summary: "Start a bounded in-process onion vanity search", Auth: "operator", Listed: false, Request: torVanityRequest{}, Response: torservice.VanityStatus{}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminTorAPI)},
		{Method: http.MethodDelete, Path: "/api/{api_version}/server/{admin_path}/network/tor/vanity", OperationID: "cancelAdminTorVanity", Summary: "Cancel the active vanity search and keep found candidates", Auth: "operator", Listed: false, Response: torservice.VanityStatus{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminTorAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/network/tor/vanity/apply", OperationID: "applyAdminTorVanity", Summary: "Apply a selected persisted onion vanity candidate", Auth: "operator", Listed: false, Request: torVanityApplyRequest{}, Response: map[string]string{"onion_address": "", "state": "running"}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminTorAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/network/tor/import", OperationID: "importAdminTorKeys", Summary: "Import a Tor secret-key file or ZIP identity bundle", Auth: "operator", Listed: false, Request: "multipart/form-data", Response: map[string]string{"onion_address": "", "state": "running"}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminTorAPI)},
	} {
		addAPIRoute(registry, route)
	}
	registerBlocklistAPIRoutes(registry, s)
	for _, method := range []string{http.MethodGet, http.MethodPatch} {
		addAPIRoute(registry, api.Route{Method: method, Path: "/api/{api_version}/server/{admin_path}/network/geoip", OperationID: operationID(method, "AdminGeoIPSettings"), Summary: "Read or update GeoIP country rules and operator presets", Auth: "operator", Listed: false, Request: config.GeoIPSettings{}, Response: config.GeoIPSettings{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleAdminGeoIPAPI)})
	}
	s.router.Get("/server/docs/swagger", func(w http.ResponseWriter, r *http.Request) {
		s.handleSwaggerDocumentation(w, r)
	})
	s.router.Get("/server/docs/graphql", func(w http.ResponseWriter, r *http.Request) {
		s.handleGraphQLDocumentation(w, r)
	})
	s.router.Get("/static/css/swagger-theme.css", func(w http.ResponseWriter, r *http.Request) {
		s.serveDocumentationTheme(w, r, "swagger-theme.css", swagger.ThemeCSS())
	})
	s.router.Get("/static/css/graphql-theme.css", func(w http.ResponseWriter, r *http.Request) {
		s.serveDocumentationTheme(w, r, "graphql-theme.css", graphqlapi.ThemeCSS())
	})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/swagger", OperationID: "getOpenAPISpec", Summary: "Get the OpenAPI JSON description of the public API", Auth: "none", Listed: false, Handler: s.handleOpenAPISpec})
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/swagger", OperationID: "getOpenAPIAlias", Summary: "Get the current OpenAPI JSON description", Auth: "none", Listed: false, Handler: s.handleOpenAPISpec})
	for _, route := range []struct {
		method string
		path   string
		name   string
	}{
		{http.MethodGet, "/api/{api_version}/server/graphql", "queryGraphQL"},
		{http.MethodPost, "/api/{api_version}/server/graphql", "postGraphQL"},
		{http.MethodGet, "/api/graphql", "queryGraphQLAlias"},
		{http.MethodPost, "/api/graphql", "postGraphQLAlias"},
	} {
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: "Execute a read-only GraphQL query", Auth: "none", Listed: true, Request: map[string]any{}, Response: map[string]any{}, Handler: s.handleGraphQL})
	}
	registeredAdminRoutes := make([]string, 0)
	for _, route := range s.router.Routes() {
		registeredAdminRoutes = append(registeredAdminRoutes, route.Pattern)
	}
	if err := validateRegisteredAdminRoutes(registeredAdminRoutes, adminRoot); err != nil {
		panic(err)
	}
	s.router.NotFound(s.handleNotFound)
	s.router.MethodNotAllowed(s.handleMethodNotAllowed)
}

func (s *Server) handleOpenAPISpec(w http.ResponseWriter, r *http.Request) {
	version := s.cfg.Server.APIVersion
	if version == "" {
		version = "v1"
	}
	swagger.Handler(s.activeRouteSnapshot().apiRoutes.Routes(), version, s.cfg.Server.AdminPath)(w, r)
}

func (s *Server) handleGraphQL(w http.ResponseWriter, r *http.Request) {
	info := currentBuild
	info.GoVersion = runtime.Version()
	info.Platform = runtime.GOOS + "/" + runtime.GOARCH
	data := map[string]any{
		"apiRoot": s.autodiscoverData(r),
		"about": map[string]any{
			"name":        "postelyra",
			"description": "A web administration panel for managing complete mail server infrastructure.",
			"version":     currentBuild.Version,
			"features":    []string{"server-rendered administration pages", "mailbox self-service pages", "tenant-scoped organization pages", "health and build information"},
		},
		"version": map[string]any{"version": info.Version, "commit": info.Commit, "buildDate": info.BuildDate, "goVersion": info.GoVersion, "platform": info.Platform},
	}
	version := s.cfg.Server.APIVersion
	if version == "" {
		version = "v1"
	}
	graphqlapi.Handler(data, s.activeRouteSnapshot().apiRoutes.Routes(), version, s.cfg.Server.AdminPath)(w, r)
}

func (s *Server) apiBasePath() string {
	version := s.cfg.Server.APIVersion
	if version == "" {
		version = "v1"
	}
	return "/api/" + version
}

func addAPIRoute(registry *api.Registry, route api.Route) {
	if route.MountedWhen == "" && (strings.Contains(route.Path, "/orgs") || strings.Contains(route.Path, "/moderation/orgs")) {
		route.MountedWhen = "PART 35 Organizations enabled"
	}
	if err := registry.Add(route); err != nil {
		panic(err)
	}
}

func guardedAPIHandler(guard func(http.Handler) http.Handler, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		guard(handler).ServeHTTP(w, r)
	}
}

func operationID(method, resource string) string {
	verb := "get"
	switch method {
	case http.MethodGet:
		verb = "list"
	case http.MethodPost:
		verb = "create"
	case http.MethodPut, http.MethodPatch:
		verb = "update"
	case http.MethodDelete:
		verb = "delete"
	}
	return verb + resource
}

// Start starts the HTTP server
// Per AI.md PART 8: Server Startup Sequence Phase 6, step 18
func (s *Server) Start() error {
	return s.start(false)
}

// StartWithPrivilegeDrop binds the configured listeners before switching to the service account.
func (s *Server) StartWithPrivilegeDrop() error {
	return s.start(true)
}

func (s *Server) start(dropPrivileges bool) error {
	if s.httpServer != nil || len(s.httpServers) != 0 {
		return errors.New("HTTP server is already started")
	}
	if err := s.initializeClusterConfig(); err != nil {
		s.logClusterConfigSyncFailure()
	}
	s.migrateBrandingAssets()
	if s.db != nil && bool(s.cfg.Server.Users.Enabled) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := s.seedConfiguredUserRoles(ctx)
		cancel()
		if err != nil {
			return fmt.Errorf("initialize regular-user roles: %w", err)
		}
	}
	addr := fmt.Sprintf("%s:%d", s.cfg.Server.Address, s.cfg.Server.Port)
	dualPort := s.cfg.Server.HTTPSPort > 0
	useTLS := !dualPort && (bool(s.cfg.Server.SSL.Enabled) || s.cfg.Server.Port == 443)
	tlsActive := useTLS || dualPort
	var globalCertificate *tls.Certificate
	if tlsActive {
		var source string
		var certificateErr error
		globalCertificate, source, certificateErr = loadGlobalTLSCertificate(s.cfg)
		if certificateErr != nil {
			return certificateErr
		}
		s.setGlobalTLSCertificate(globalCertificate, source)
		if globalCertificate == nil && s.globalACMEErr != nil {
			return fmt.Errorf("configure global Let's Encrypt: %w", s.globalACMEErr)
		}
	}
	handler := http.Handler(s)
	if (!useTLS || dualPort) && (s.domains != nil || s.globalACMESnapshot() != nil) {
		handler = s.httpACMEHandler(handler)
	}
	handler = headAwareHandler(handler)

	server := &http.Server{
		Addr:    addr,
		Handler: handler,

		// Timeouts per AI.md best practices
		ReadTimeout:       configuredLimitDuration(s.cfg.Server.Limits.ReadTimeout, 30*time.Second),
		WriteTimeout:      configuredLimitDuration(s.cfg.Server.Limits.WriteTimeout, 30*time.Second),
		IdleTimeout:       configuredLimitDuration(s.cfg.Server.Limits.IdleTimeout, 120*time.Second),
		ReadHeaderTimeout: 10 * time.Second,
	}
	var tlsConfig *tls.Config
	if useTLS || dualPort {
		certificates := make([]tls.Certificate, 0, 1)
		if globalCertificate != nil {
			certificates = append(certificates, *globalCertificate)
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: certificates, NextProtos: []string{"h2", "http/1.1", acme.ALPNProto}}
		if s.globalACMESnapshot() != nil {
			tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if s.isGlobalACMEDomain(hello.ServerName) {
					if certificate := s.globalTLSCertificateSnapshot(); certificate != nil && certificate.Leaf != nil && certificate.Leaf.VerifyHostname(hello.ServerName) == nil {
						return certificate, nil
					}
					if s.cfg.Server.SSL.ACMEChallenge() == "dns-01" {
						certificate, err := s.globalDNSCertificate(hello.Context())
						if err != nil {
							return nil, err
						}
						if !certificateCoversDomains(certificate, s.globalACMEDomainSnapshot()) {
							return nil, errors.New("global DNS-01 certificate does not cover the requested host")
						}
						return certificate, nil
					}
					manager := s.globalACMESnapshot()
					if manager == nil {
						return nil, errors.New("global ACME is unavailable")
					}
					certificate, err := manager.GetCertificate(hello)
					if err == nil {
						if err := s.publishGlobalTLSCertificate(certificate); err != nil {
							return nil, err
						}
					}
					if err == nil {
						return certificate, nil
					}
					if len(certificates) == 0 {
						return nil, err
					}
					if certificates[0].Leaf != nil && certificates[0].Leaf.VerifyHostname(hello.ServerName) == nil {
						return &certificates[0], nil
					}
					return nil, err
				}
				if s.domains != nil {
					certificate, err := s.domains.CertificateForClientHello(hello.Context(), hello)
					if err == nil {
						return certificate, nil
					}
					if !errors.Is(err, customdomain.ErrNotFound) && !errors.Is(err, customdomain.ErrSSLUnavailable) {
						return nil, err
					}
				}
				if len(certificates) != 0 {
					return &certificates[0], nil
				}
				return nil, customdomain.ErrSSLUnavailable
			}
		} else if s.domains != nil {
			tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				certificate, err := s.domains.CertificateForClientHello(hello.Context(), hello)
				if err == nil {
					return certificate, nil
				}
				if !errors.Is(err, customdomain.ErrNotFound) && !errors.Is(err, customdomain.ErrSSLUnavailable) {
					return nil, err
				}
				if len(certificates) != 0 {
					return &certificates[0], nil
				}
				return nil, err
			}
		}
		if len(certificates) == 0 && s.globalACMESnapshot() == nil {
			return fmt.Errorf("TLS is enabled without a certificate source for a configured certificate domain")
		}
	}
	if useTLS {
		server.TLSConfig = tlsConfig
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	s.httpServer = server
	s.listener = listener
	s.configureSelfHealthTarget(listener, useTLS)
	s.httpServers = []*http.Server{server}
	s.listeners = []net.Listener{listener}
	if dualPort {
		server.Handler = httpRedirectHandler(handler, s.resolvedPublicHost(), s.cfg.Server.HTTPSPort, func(request *http.Request) bool {
			return s.torRequestHost(request) != "" || s.i2pRequestHost(request) != ""
		})
		httpsAddr := fmt.Sprintf("%s:%d", s.cfg.Server.Address, s.cfg.Server.HTTPSPort)
		httpsListener, listenErr := net.Listen("tcp", httpsAddr)
		if listenErr != nil {
			_ = listener.Close()
			s.httpServer = nil
			s.listener = nil
			s.httpServers = nil
			s.listeners = nil
			return fmt.Errorf("listen on %s: %w", httpsAddr, listenErr)
		}
		httpsServer := &http.Server{
			Addr: httpsAddr, Handler: s, TLSConfig: tlsConfig,
			ReadTimeout: configuredLimitDuration(s.cfg.Server.Limits.ReadTimeout, 30*time.Second), WriteTimeout: configuredLimitDuration(s.cfg.Server.Limits.WriteTimeout, 30*time.Second),
			IdleTimeout: configuredLimitDuration(s.cfg.Server.Limits.IdleTimeout, 120*time.Second), ReadHeaderTimeout: 10 * time.Second,
		}
		s.httpServers = append(s.httpServers, httpsServer)
		s.listeners = append(s.listeners, httpsListener)
	}
	if err := s.startNativeSMTPListeners(); err != nil {
		for _, listener := range s.listeners {
			_ = listener.Close()
		}
		for _, active := range s.nativeSMTPListeners {
			_ = active.listener.Close()
		}
		s.nativeSMTPListeners = nil
		s.httpServer, s.listener, s.httpServers, s.listeners = nil, nil, nil, nil
		return err
	}
	if dropPrivileges {
		if err := service.DropPrivileges(); err != nil {
			var closeErr error
			for _, listener := range s.listeners {
				closeErr = errors.Join(closeErr, listener.Close())
			}
			for _, active := range s.nativeSMTPListeners {
				closeErr = errors.Join(closeErr, active.listener.Close())
			}
			s.nativeSMTPListeners = nil
			s.httpServer = nil
			s.listener = nil
			s.httpServers = nil
			s.listeners = nil
			return errors.Join(err, closeErr)
		}
	}
	s.autodetectSMTP()
	s.startBrandingAssetCache()
	maintenanceContext, cancelMaintenance := context.WithCancel(context.Background())
	s.maintenanceCancel = cancelMaintenance
	s.startRequestStatsFlusher(maintenanceContext)
	s.startMetricsCollectors(maintenanceContext)
	if configPath := config.GetConfigPath(); configPath != "" {
		watcher, watcherErr := config.NewConfigWatcher(configPath, s.cfg, s.handleConfigReload, s.brandingAssetDirectory())
		if watcherErr != nil {
			logger.Warn("configuration watcher could not be created")
		} else if startErr := watcher.Start(maintenanceContext); startErr != nil {
			logger.Warn("configuration watcher could not be started")
		} else {
			s.configWatcher = watcher
		}
	}
	go s.runClusterConfigSync(maintenanceContext)
	go s.monitorCriticalComponents(maintenanceContext)

	s.listenerHandoffs = make([]*listenerHandoff, len(s.listeners))
	for index, activeServer := range s.httpServers {
		handoff := newListenerHandoff(s.listeners[index])
		s.listenerHandoffs[index] = handoff
		activeListener := handoff.view()
		activeTLS := useTLS || (dualPort && index == 1)
		go func(server *http.Server, listener net.Listener, tlsEnabled bool) {
			log.Printf("[INFO] Listening on %s", listener.Addr())
			var serveErr error
			if tlsEnabled {
				serveErr = server.ServeTLS(listener, "", "")
			} else {
				serveErr = server.Serve(listener)
			}
			if serveErr != nil && serveErr != http.ErrServerClosed {
				log.Printf("[ERROR] HTTP server error: %v", serveErr)
			}
		}(activeServer, activeListener, activeTLS)
	}
	for _, active := range s.nativeSMTPListeners {
		go s.serveNativeSMTP(active)
	}
	go s.runAutomatedClusterJoin(maintenanceContext)
	if s.applicationPaths != nil {
		torContext, cancelTor := context.WithCancel(context.Background())
		s.torMu.Lock()
		s.torState = "starting"
		s.torCancel = cancelTor
		s.torMu.Unlock()
		go s.watchOverlayHostname(torContext, filepath.Join(s.applicationPaths.Data, "tor", "site", "hostname"), ".onion", 56, s.logTorAddressOnce)
		go s.startTor(torContext)
		i2pContext, cancelI2P := context.WithCancel(maintenanceContext)
		s.i2pMu.Lock()
		s.i2pCancel, s.i2pDone = cancelI2P, make(chan struct{})
		if settings := s.cfg.Server.I2P; settings.Enabled != nil && bool(*settings.Enabled) {
			s.i2pState = "starting"
		} else {
			s.i2pState = "disabled"
		}
		s.i2pMu.Unlock()
		if s.cfg.Server.I2P.Enabled != nil && bool(*s.cfg.Server.I2P.Enabled) {
			go s.watchOverlayHostname(i2pContext, filepath.Join(s.applicationPaths.Data, "i2p", "site", "hostname"), ".b32.i2p", 52, s.logI2PAddressOnce)
		}
		go func() {
			defer close(s.i2pDone)
			s.startI2P(i2pContext)
		}()
	}
	go func() {
		values := map[string]string{"version": currentBuild.Version, "mode": s.cfg.Server.Mode}
		if err := s.notifyAdminEmail(context.Background(), "startup", values); err != nil {
			logger.Warn("failed to send server startup notification")
		}
	}()

	return nil
}

func (s *Server) startTor(ctx context.Context) {
	torConfig := s.torConfigSnapshot()
	service, backend, err := torservice.Start(ctx, torConfig, s.applicationPaths)
	if err != nil {
		if errors.Is(err, torservice.ErrBinaryNotFound) {
			log.Print("[INFO] Tor binary not found; hidden service is disabled")
			s.setTorState("no_provider")
			return
		}
		log.Printf("[WARN] Tor hidden service is unavailable: %v", err)
		s.setTorState("error")
		return
	}
	service.SetVanityFoundHandler(func(address string) {
		link := "/server/" + s.cfg.Server.AdminPath + "/network/tor?vanity=found"
		if err := s.notifyAdminsWebUI(context.Background(), "tor_vanity_ready", "success", "Tor vanity address ready", "A vanity onion address is ready to apply: "+address, link); err != nil {
			logger.Warn("failed to store Tor vanity-ready notification")
		}
	})
	torHTTPServer := &http.Server{
		Addr: backend.Addr().String(), Handler: s,
		ReadTimeout: configuredLimitDuration(s.cfg.Server.Limits.ReadTimeout, 30*time.Second), WriteTimeout: configuredLimitDuration(s.cfg.Server.Limits.WriteTimeout, 30*time.Second),
		IdleTimeout: configuredLimitDuration(s.cfg.Server.Limits.IdleTimeout, 120*time.Second), ReadHeaderTimeout: 10 * time.Second,
	}
	for {
		s.torMu.Lock()
		if ctx.Err() != nil {
			s.torMu.Unlock()
			_ = service.Close()
			_ = backend.Close()
			return
		}
		latestConfig := s.cfg.Server.Tor
		if reflect.DeepEqual(latestConfig, torConfig) {
			s.torService, s.torHTTPServer, s.torState = service, torHTTPServer, "connected"
			s.torMu.Unlock()
			s.syncTorHealthTask()
			break
		}
		s.torMu.Unlock()
		restartCtx, cancel := context.WithTimeout(ctx, time.Duration(latestConfig.StartupTimeout+latestConfig.BootstrapTimeout)*time.Second)
		restartErr := service.Restart(restartCtx, latestConfig)
		cancel()
		if restartErr != nil {
			_ = service.Close()
			_ = backend.Close()
			s.setTorState("error")
			log.Printf("[WARN] Tor configuration reload failed: %v", restartErr)
			return
		}
		torConfig = latestConfig
	}
	if err := s.configureGeoIPOutbound(); err != nil {
		log.Printf("[WARN] GeoIP Tor outbound configuration is unavailable: %v", err)
	} else if torConfig.UseNetwork && s.geoIP != nil {
		go func() {
			ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			defer cancel()
			if err := s.geoIP.Initialize(ctx); err != nil {
				log.Printf("[WARN] GeoIP initialization over Tor failed; country policy will fail open: %v", err)
			}
		}()
	}
	s.logTorAddressOnce(service.OnionAddress())
	go func() {
		if serveErr := torHTTPServer.Serve(backend); serveErr != nil && serveErr != http.ErrServerClosed {
			log.Printf("[ERROR] Tor HTTP backend failed: %v", serveErr)
		}
	}()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if probeErr := service.Check(); probeErr != nil {
				log.Printf("[WARN] Tor process is unresponsive; attempting restart")
				torConfig = s.torConfigSnapshot()
				restartCtx, cancel := context.WithTimeout(ctx, time.Duration(torConfig.StartupTimeout+torConfig.BootstrapTimeout)*time.Second)
				restartErr := service.Restart(restartCtx, torConfig)
				cancel()
				if restartErr != nil {
					log.Printf("[WARN] Tor restart failed: %v", restartErr)
					s.setTorState("error")
				} else {
					s.setTorState("connected")
				}
			}
		}
	}
}

func (s *Server) torServiceSnapshot() (*torservice.Service, string) {
	s.torMu.RLock()
	defer s.torMu.RUnlock()
	return s.torService, s.torState
}

func (s *Server) setTorState(state string) {
	s.torMu.Lock()
	s.torState = state
	s.torMu.Unlock()
}

func (s *Server) torConfigSnapshot() config.TorConfig {
	s.torMu.RLock()
	defer s.torMu.RUnlock()
	return s.cfg.Server.Tor
}

func (s *Server) setTorConfig(settings config.TorConfig) {
	s.torMu.Lock()
	s.cfg.Server.Tor = settings
	s.torMu.Unlock()
}

func (s *Server) handleConfigReload(event config.ConfigReload) {
	if event.Snapshot == nil {
		return
	}
	if s.cfg.Server.Token != event.Snapshot.Server.Token {
		s.setOperatorTokenHash(event.Snapshot.Server.Token)
		if updater, ok := s.auth.(interface{ SetOperatorToken(string) }); ok {
			updater.SetOperatorToken(event.Snapshot.Server.Token)
		}
	}
	s.cfg.Page.Help = event.Snapshot.Page.Help
	adminPathChanged := s.cfg.Server.AdminPath != event.Snapshot.Server.AdminPath
	s.cfg.Server.AdminPath = event.Snapshot.Server.AdminPath
	s.cfg.Web = event.Snapshot.Web
	if adminPathChanged {
		s.refreshRoutes()
	}
	s.applyHTTPConfigReload(event.Snapshot)
	if s.clusterConfigMode() && s.db != nil {
		configPath := config.GetConfigPath()
		secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
		for _, changed := range event.ChangedFiles {
			if filepath.Clean(changed) != filepath.Clean(secretPath) {
				continue
			}
			nodeID := strings.TrimSpace(s.cfg.Server.Cluster.ID)
			if nodeID == "" {
				nodeID = defaultNodeID()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			err := s.persistLocalClusterSecrets(ctx, configPath, nodeID)
			cancel()
			if err != nil {
				logger.Warn("local cluster secrets could not be synchronized")
			}
			break
		}
	}
	updatedBlocklists := event.Snapshot.Server.Security.Blocklists
	updatedTrustedProxies := append([]string(nil), event.Snapshot.Server.TrustedProxies...)
	if !reflect.DeepEqual(s.cfg.Server.Security.Blocklists, updatedBlocklists) || !reflect.DeepEqual(s.cfg.Server.TrustedProxies, updatedTrustedProxies) {
		if s.blocklists != nil {
			if err := s.blocklists.UpdateConfig(updatedBlocklists, updatedTrustedProxies); err != nil {
				logger.Warn("blocklist configuration reload was rejected")
			} else {
				s.cfg.Server.Security.Blocklists = updatedBlocklists
				s.cfg.Server.TrustedProxies = updatedTrustedProxies
			}
		} else {
			s.cfg.Server.Security.Blocklists = updatedBlocklists
			s.cfg.Server.TrustedProxies = updatedTrustedProxies
		}
		s.syncBlocklistTask()
	}
	updatedURLDetection := event.Snapshot.Server.URLDetection
	if !reflect.DeepEqual(s.cfg.Server.URLDetection, updatedURLDetection) || s.cfg.Server.PublicOrigin != event.Snapshot.Server.PublicOrigin {
		s.cfg.Server.URLDetection = updatedURLDetection
		s.cfg.Server.PublicOrigin = event.Snapshot.Server.PublicOrigin
		s.refreshURLResolver()
	}
	updatedI2P := event.Snapshot.Server.I2P
	if !reflect.DeepEqual(s.i2pConfigSnapshot(), updatedI2P) {
		s.i2pMu.Lock()
		s.cfg.Server.I2P = updatedI2P
		s.i2pMu.Unlock()
		s.syncI2PHealthTask()
		if err := s.requestI2PRestart(false); err != nil {
			log.Printf("[WARN] I2P configuration reload could not be queued: %v", err)
		}
	}
	updated := event.Snapshot.Server.Tor
	if reflect.DeepEqual(s.torConfigSnapshot(), updated) {
		return
	}
	s.torMu.Lock()
	s.cfg.Server.Tor = updated
	service, state := s.torService, s.torState
	s.torMu.Unlock()
	if service == nil || state == "starting" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(updated.StartupTimeout+updated.BootstrapTimeout)*time.Second)
		defer cancel()
		if err := service.Restart(ctx, updated); err != nil {
			log.Printf("[WARN] Tor configuration reload failed: %v", err)
			s.setTorState("error")
			return
		}
		if configureErr := s.configureGeoIPOutbound(); configureErr != nil {
			logger.Warn("GeoIP updates cannot use the configured Tor outbound network")
		} else if updated.UseNetwork && s.geoIP != nil {
			geoContext, geoCancel := context.WithTimeout(ctx, 3*time.Minute)
			if geoErr := s.geoIP.Initialize(geoContext); geoErr != nil {
				log.Printf("[WARN] GeoIP initialization over Tor failed; country policy will fail open: %v", geoErr)
			}
			geoCancel()
		}
		s.setTorState("connected")
	}()
}

func (s *Server) applyHTTPConfigReload(snapshot *config.Config) {
	if snapshot == nil || s.cfg == nil {
		return
	}
	previous := s.cfg.Server.Limits
	updated := snapshot.Server.Limits
	timeoutsChanged := previous.ReadTimeout != updated.ReadTimeout || previous.WriteTimeout != updated.WriteTimeout || previous.IdleTimeout != updated.IdleTimeout
	s.cfg.Server.RateLimit = snapshot.Server.RateLimit
	s.cfg.Server.Limits = updated
	if !timeoutsChanged {
		return
	}
	s.restartMu.Lock()
	shuttingDown := s.shuttingDown
	s.restartMu.Unlock()
	if shuttingDown {
		return
	}
	s.httpLifecycleMu.Lock()
	defer s.httpLifecycleMu.Unlock()
	for index, oldServer := range s.httpServers {
		if index >= len(s.listenerHandoffs) || s.listenerHandoffs[index] == nil {
			continue
		}
		oldHandoff := s.listenerHandoffs[index]
		newServer := &http.Server{
			Addr: oldServer.Addr, Handler: oldServer.Handler, TLSConfig: oldServer.TLSConfig,
			ReadTimeout:       configuredLimitDuration(updated.ReadTimeout, 30*time.Second),
			WriteTimeout:      configuredLimitDuration(updated.WriteTimeout, 30*time.Second),
			IdleTimeout:       configuredLimitDuration(updated.IdleTimeout, 120*time.Second),
			ReadHeaderTimeout: oldServer.ReadHeaderTimeout,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := oldServer.Shutdown(ctx); err != nil {
			log.Printf("[WARN] HTTP listener graceful timeout swap did not drain: %v", err)
			_ = oldServer.Close()
		}
		cancel()
		newView := oldHandoff.view()
		s.httpServers[index] = newServer
		if index == 0 {
			s.httpServer = newServer
		}
		serveHTTPServer(newServer, newView, newServer.TLSConfig != nil)
	}
}

// Shutdown gracefully stops the server
// Per AI.md PART 8: Graceful shutdown on SIGTERM/SIGINT
func (s *Server) Shutdown(ctx context.Context) error {
	log.Println("[INFO] Shutting down HTTP server...")
	if s.cacheClient != nil {
		defer func() {
			if err := s.cacheClient.Close(); err != nil {
				logger.Warn("failed to close cache connection")
			}
		}()
	}
	s.restartMu.Lock()
	s.shuttingDown = true
	s.restartMu.Unlock()
	if s.notificationHub != nil {
		s.notificationHub.closeConnections()
	}
	if s.brandingCancel != nil {
		s.brandingCancel()
		s.brandingCancel = nil
	}
	if s.maintenanceCancel != nil {
		s.maintenanceCancel()
		s.maintenanceCancel = nil
	}
	s.httpLifecycleMu.Lock()
	servers := s.httpServers
	handoffs := s.listenerHandoffs
	nativeSMTPListeners := s.nativeSMTPListeners
	if len(servers) == 0 && s.httpServer != nil {
		servers = []*http.Server{s.httpServer}
	}
	s.httpServers, s.httpServer = nil, nil
	s.listeners, s.listener, s.listenerHandoffs = nil, nil, nil
	s.nativeSMTPListeners = nil
	s.httpLifecycleMu.Unlock()
	var shutdownErrors []error
	for _, activeServer := range servers {
		if err := activeServer.Shutdown(ctx); err != nil {
			shutdownErrors = append(shutdownErrors, fmt.Errorf("gracefully stop HTTP server: %w", err))
			if closeErr := activeServer.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
				shutdownErrors = append(shutdownErrors, fmt.Errorf("force close HTTP server: %w", closeErr))
			}
		}
	}
	for _, handoff := range handoffs {
		if handoff != nil {
			if err := handoff.close(); err != nil {
				shutdownErrors = append(shutdownErrors, fmt.Errorf("close HTTP listener: %w", err))
			}
		}
	}
	for _, active := range nativeSMTPListeners {
		if err := active.server.Shutdown(ctx); err != nil {
			shutdownErrors = append(shutdownErrors, fmt.Errorf("gracefully stop SMTP %s listener: %w", active.profile, err))
			if closeErr := active.listener.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				shutdownErrors = append(shutdownErrors, fmt.Errorf("close SMTP %s listener: %w", active.profile, closeErr))
			}
		}
	}
	if s.scheduler != nil {
		s.scheduler.Stop()
	}
	if s.requestStatsDone != nil {
		select {
		case <-s.requestStatsDone:
		case <-ctx.Done():
			shutdownErrors = append(shutdownErrors, fmt.Errorf("request statistics flusher did not stop before the shutdown deadline: %w", ctx.Err()))
		}
		s.requestStatsDone = nil
	}
	if len(servers) > 0 {
		values := map[string]string{"shutdown_reason": "graceful shutdown requested", "uptime": formatUptime(time.Since(serverStartedAt))}
		if err := s.notifyAdminEmail(ctx, "shutdown", values); err != nil {
			logger.Warn("failed to send server shutdown notification")
		}
	}
	childContext, cancelChildren := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelChildren()
	s.torMu.Lock()
	torService, torHTTPServer, cancelTor := s.torService, s.torHTTPServer, s.torCancel
	if cancelTor != nil {
		cancelTor()
	}
	s.torService, s.torHTTPServer, s.torCancel = nil, nil, nil
	s.torMu.Unlock()
	if torHTTPServer != nil {
		if err := torHTTPServer.Shutdown(childContext); err != nil {
			logger.Warn("failed to stop Tor HTTP backend")
			_ = torHTTPServer.Close()
		}
	}
	if torService != nil {
		if err := torService.CloseContext(childContext); err != nil {
			logger.Warn("failed to stop Tor process")
			shutdownErrors = append(shutdownErrors, fmt.Errorf("stop Tor process: %w", err))
		}
	}
	s.i2pMu.Lock()
	cancelI2P, i2pDone := s.i2pCancel, s.i2pDone
	if cancelI2P != nil {
		cancelI2P()
	}
	s.i2pMu.Unlock()
	if i2pDone != nil {
		select {
		case <-i2pDone:
		case <-childContext.Done():
			logger.Warn("I2P shutdown did not finish before the child-process deadline")
			shutdownErrors = append(shutdownErrors, fmt.Errorf("stop I2P process: %w", childContext.Err()))
		}
	}
	databaseContext, cancelDatabase := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDatabase()
	if err := s.flushRequestStats(databaseContext); err != nil {
		logger.Warn("failed to flush request statistics during shutdown")
		shutdownErrors = append(shutdownErrors, fmt.Errorf("flush request statistics: %w", err))
	}
	log.Println("[INFO] HTTP server stopped")
	return errors.Join(shutdownErrors...)
}

// RenewGlobalCertificate checks and renews the configured panel certificate.
func (s *Server) RenewGlobalCertificate(ctx context.Context) error {
	if s.cfg.Server.HTTPSPort == 0 && !bool(s.cfg.Server.SSL.Enabled) && s.cfg.Server.Port != 443 {
		return nil
	}
	if !bool(s.cfg.Server.SSL.ACMEEnabled()) {
		return nil
	}
	s.globalTLSMu.RLock()
	source := s.globalTLSCertSource
	currentCertificate := s.globalTLSCert
	s.globalTLSMu.RUnlock()
	if source == "explicit" || source == "system" || source == "local" {
		return nil
	}
	if source == "managed" && currentCertificate != nil && currentCertificate.Leaf != nil && currentCertificate.Leaf.NotAfter.After(time.Now().Add(30*24*time.Hour)) {
		return nil
	}
	if s.cfg.Server.SSL.ACMEChallenge() == "dns-01" {
		ctx = context.WithValue(ctx, forceGlobalDNSRenewalKey{}, true)
		certificate, err := s.globalDNSCertificate(ctx)
		if err != nil {
			return err
		}
		return s.publishGlobalTLSCertificate(certificate)
	}
	manager := s.globalACMESnapshot()
	if manager == nil {
		return errors.New("global ACME is not configured")
	}
	domain := s.primaryGlobalACMEDomain()
	if domain == "" {
		return errors.New("global ACME has no configured certificate domain")
	}
	certificate, err := manager.GetCertificate(&tls.ClientHelloInfo{ServerName: domain})
	if err != nil {
		return err
	}
	return s.publishGlobalTLSCertificate(certificate)
}

// WaitForShutdown blocks until shutdown signal received
// Per AI.md PART 8: Register signal handlers (step 19)
func (s *Server) WaitForShutdown(ctx context.Context) {
	quit := make(chan os.Signal, 1)

	appsignal.Notify(quit)
	defer appsignal.Stop(quit)
	for {
		select {
		case sig := <-quit:
			if appsignal.IsReopen(sig) {
				if err := logger.Rotate(); err != nil {
					log.Printf("[WARN] Log reopen failed: %v", err)
				}
				continue
			}
			if appsignal.IsStatusDump(sig) {
				log.Printf("[INFO] Status dump: listeners=%d restart_pending=%t", len(s.listeners), s.restartPending())
				continue
			}
			log.Printf("[INFO] Received signal: %v", sig)
		case <-s.updateRestart:
			log.Printf("[INFO] Shutting down for a supervised configuration restart")
		case <-ctx.Done():
			log.Printf("[INFO] Shutting down after the runtime context was cancelled")
		}
		break
	}

	// Graceful shutdown with 30 second timeout
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := s.Shutdown(ctx); err != nil {
		log.Printf("[ERROR] Server shutdown error: %v", err)
	}
}

// Run starts the server and blocks until shutdown
// This is the main entry point for running the server
func (s *Server) Run() error {
	if err := s.Start(); err != nil {
		return err
	}

	s.WaitForShutdown(context.Background())
	return nil
}

// Listener returns a TCP listener for the configured address
// Per AI.md PART 8: For privileged port binding before privilege drop
func CreateListener(address string, port int) (net.Listener, error) {
	addr := fmt.Sprintf("%s:%d", address, port)
	return net.Listen("tcp", addr)
}
