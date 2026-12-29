package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"

	"github.com/webappsgo/postelyra/src/backup"
	appcache "github.com/webappsgo/postelyra/src/cache"
	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/customdomain"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/geoip"
	"github.com/webappsgo/postelyra/src/logger"
	"github.com/webappsgo/postelyra/src/paths"
	"github.com/webappsgo/postelyra/src/publicip"
	appmetrics "github.com/webappsgo/postelyra/src/server/metrics"
	"gopkg.in/yaml.v3"
)

// Scheduler manages background tasks per AI.md PART 19
type Scheduler struct {
	db     *database.DB
	cache  *appcache.Client
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	tasks               map[string]*Task
	mu                  sync.RWMutex
	state               map[string]*Task
	geoIP               *geoip.Manager
	version             string
	paths               *paths.Paths
	domains             *customdomain.Manager
	refreshPublicIP     func(context.Context) error
	publicIPSnapshot    func() publicip.Snapshot
	globalSSLRenewal    TaskHandler
	cveUpdate           TaskHandler
	selfHealthCheck     TaskHandler
	taskFailureHandler  func(context.Context, Task, error)
	taskSuccessHandler  func(context.Context, Task)
	metrics             *appmetrics.Metrics
	nodeID              string
	clusterEnabled      bool
	timezone            *time.Location
	catchUpWindow       time.Duration
	taskSettings        map[string]config.SchedulerTaskConfig
	notificationConfig  config.NotifyConfig
	notificationHandler func(context.Context, string, map[string]string) error
	notificationMu      sync.Mutex
	databaseSince       time.Time
	databaseFailures    int
	databaseLastAlert   time.Time
	diskAlerts          map[string]time.Time
	filesystemIdentity  func(string) (string, error)
	filesystemCapacity  func(string) (uint64, uint64, uint64, error)
	healthMu            sync.RWMutex
	health              CoreHealth
	lastHeartbeat       time.Time
}

// CoreHealth is the scheduler's most recent periodic health probe snapshot.
type CoreHealth struct {
	Database  string
	Cache     string
	Disk      string
	Scheduler string
	UpdatedAt time.Time
}

// Task represents a scheduled task
type Task struct {
	ID          string
	Type        string
	Timeout     time.Duration
	RetryOnFail bool
	RetryDelay  time.Duration
	CanDisable  bool
	Name        string
	Schedule    string
	Handler     TaskHandler
	Enabled     bool
	LastRun     time.Time
	NextRun     time.Time
	RunCount    int64
	FailCount   int64
	LastStatus  string
	LastError   string
	running     bool
}

// TaskStatus is the administrative view of a task without its executable handler.
type TaskStatus struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Schedule   string    `json:"schedule"`
	Enabled    bool      `json:"enabled"`
	LastRun    time.Time `json:"last_run"`
	NextRun    time.Time `json:"next_run"`
	RunCount   int64     `json:"run_count"`
	FailCount  int64     `json:"fail_count"`
	LastStatus string    `json:"last_status"`
	Running    bool      `json:"running"`
}

// TaskHandler is the function signature for task execution
type TaskHandler func(ctx context.Context) error

var (
	ErrTaskNotFound       = errors.New("scheduled task not found")
	ErrTaskAlreadyRunning = errors.New("scheduled task is already running")
	ErrInvalidSchedule    = errors.New("scheduled task schedule is invalid")
)

// New creates a new scheduler instance per AI.md PART 19
func New(db *database.DB) (*Scheduler, error) {
	ctx, cancel := context.WithCancel(context.Background())
	publicIP, err := publicip.NewManager(db)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("initializing public IP discovery: %w", err)
	}

	s := &Scheduler{
		db:               db,
		ctx:              ctx,
		cancel:           cancel,
		tasks:            make(map[string]*Task),
		state:            make(map[string]*Task),
		refreshPublicIP:  publicIP.Refresh,
		publicIPSnapshot: publicIP.CachedSnapshot,
		timezone:         time.UTC,
		catchUpWindow:    time.Hour,
		taskSettings:     make(map[string]config.SchedulerTaskConfig),
		diskAlerts:       make(map[string]time.Time),
	}

	// Load task state from database
	if err := s.loadState(); err != nil {
		cancel()
		return nil, fmt.Errorf("loading scheduler state: %w", err)
	}

	return s, nil
}

// Configure applies scheduler defaults before Start registers built-in tasks.
func (s *Scheduler) Configure(settings config.SchedulerConfig) {
	location, err := time.LoadLocation(settings.Timezone)
	if err != nil {
		logger.Warnf("invalid server.scheduler.timezone %q; using default America/New_York", settings.Timezone)
		location, _ = time.LoadLocation("America/New_York")
	}
	if location == nil {
		logger.Warn("scheduler timezone default unavailable; using UTC")
		location = time.UTC
	}
	window, err := time.ParseDuration(settings.CatchUpWindow)
	if err != nil || window <= 0 {
		window = time.Hour
	}
	s.mu.Lock()
	s.timezone = location
	s.catchUpWindow = window
	for id, task := range settings.Tasks {
		if task.Schedule != "" && ValidateSchedule(task.Schedule) != nil {
			logger.Warnf("invalid server.scheduler.tasks.%s.schedule ignored; using the built-in schedule", id)
			task.Schedule = ""
		}
		s.taskSettings[id] = task
	}
	s.mu.Unlock()
}

// Start starts the scheduler per AI.md PART 19 Step 16
func (s *Scheduler) Start() {
	logger.Info("Scheduler starting...")
	s.healthMu.Lock()
	s.lastHeartbeat = time.Now().UTC()
	s.healthMu.Unlock()

	// Register built-in tasks per AI.md PART 19
	s.registerBuiltInTasks()
	s.mu.RLock()
	registered := make([]string, 0, len(s.tasks))
	for id := range s.tasks {
		registered = append(registered, id)
	}
	s.mu.RUnlock()
	sort.Strings(registered)
	logger.Infof("Scheduler registered tasks: %s", strings.Join(registered, ", "))
	if err := s.taskHealthCheck(s.ctx); err != nil {
		logger.Warn("initial core health probe reported an error")
	}

	// Check for missed tasks (catch-up)
	s.checkMissedTasks()

	// Start scheduler loop
	s.wg.Add(1)
	go s.run()

	logger.Info("Scheduler started successfully")
}

// SetGeoIPManager wires the node-local dataset updater before Start registers tasks.
func (s *Scheduler) SetGeoIPManager(manager *geoip.Manager) {
	s.mu.Lock()
	s.geoIP = manager
	s.mu.Unlock()
}

// SetAppVersion adds the build version to generated backup manifests.
func (s *Scheduler) SetAppVersion(version string) {
	s.mu.Lock()
	s.version = strings.TrimSpace(version)
	s.mu.Unlock()
}

// SetPaths supplies the effective application paths, including CLI overrides.
func (s *Scheduler) SetPaths(appPaths *paths.Paths) {
	s.mu.Lock()
	if appPaths == nil {
		s.paths = nil
	} else {
		copy := *appPaths
		s.paths = &copy
	}
	s.mu.Unlock()
}

// SetNotificationSettings updates the node-local operational notification policy.
func (s *Scheduler) SetNotificationSettings(settings config.NotifyConfig) {
	s.mu.Lock()
	s.notificationConfig = settings
	if task := s.tasks["disk_check"]; task != nil && settings.DiskLow.Enabled != nil {
		task.Enabled = bool(*settings.DiskLow.Enabled)
	}
	s.mu.Unlock()
}

// SetNotificationHandler connects operational scheduler alerts to the server notification system.
func (s *Scheduler) SetNotificationHandler(handler func(context.Context, string, map[string]string) error) {
	s.mu.Lock()
	s.notificationHandler = handler
	s.mu.Unlock()
}

// HandleDatabaseMirrorEvent forwards remote database transition alerts with configured repeat suppression.
func (s *Scheduler) HandleDatabaseMirrorEvent(event database.MirrorEvent) {
	switch event.Name {
	case "database_error":
		s.notificationMu.Lock()
		if s.databaseSince.IsZero() {
			s.databaseSince = time.Now().UTC()
		}
		settings := s.operationalNotificationSettings()
		now := time.Now().UTC()
		since := event.Since
		if since.IsZero() {
			since = now
		}
		if s.databaseLastAlert.IsZero() || now.Sub(s.databaseLastAlert) >= notificationRepeat(settings.DatabaseError.Repeat, 24*time.Hour) {
			s.databaseLastAlert = now
			s.notificationMu.Unlock()
			s.dispatchOperationalNotification(context.Background(), "database_error", map[string]string{"since": since.Format(time.RFC3339), "error": safeDatabaseError(event.Reason)})
			return
		}
		s.notificationMu.Unlock()
	case "database_recovered":
		s.notificationMu.Lock()
		since := event.Since
		if since.IsZero() {
			since = s.databaseSince
		}
		s.databaseSince = time.Time{}
		s.databaseFailures = 0
		s.databaseLastAlert = time.Time{}
		s.notificationMu.Unlock()
		if since.IsZero() {
			since = time.Now().UTC()
		}
		duration := event.Duration
		if duration <= 0 && !since.IsZero() {
			duration = time.Since(since)
		}
		values := map[string]string{"since": since.Format(time.RFC3339), "duration": duration.Round(time.Second).String(), "replayed": strconv.FormatInt(event.Replayed, 10), "conflicts": strconv.FormatInt(event.Conflicts, 10)}
		s.dispatchOperationalNotification(context.Background(), "database_recovered", values)
	}
}

func (s *Scheduler) operationalNotificationSettings() config.NotifyConfig {
	s.mu.RLock()
	settings := s.notificationConfig
	s.mu.RUnlock()
	return settings
}

func (s *Scheduler) dispatchOperationalNotification(ctx context.Context, event string, values map[string]string) {
	s.mu.RLock()
	handler := s.notificationHandler
	s.mu.RUnlock()
	if handler == nil {
		return
	}
	if err := handler(ctx, event, values); err != nil {
		logger.Errorf("%s notification delivery failed", event)
	}
}

// SetCache attaches the cache backend used by the scheduled cache health probe.
func (s *Scheduler) SetCache(client *appcache.Client) {
	s.mu.Lock()
	s.cache = client
	s.mu.Unlock()
}

// CoreHealthSnapshot returns only the last scheduled health result.
func (s *Scheduler) CoreHealthSnapshot() CoreHealth {
	s.healthMu.RLock()
	result := s.health
	heartbeat := s.lastHeartbeat
	s.healthMu.RUnlock()
	if heartbeat.IsZero() || time.Since(heartbeat) > time.Minute {
		result.Scheduler = "error"
	} else {
		result.Scheduler = "ok"
	}
	return result
}

func (s *Scheduler) RefreshPublicIP(ctx context.Context) error {
	s.mu.RLock()
	refresh := s.refreshPublicIP
	s.mu.RUnlock()
	if refresh == nil {
		return fmt.Errorf("public IP manager is unavailable")
	}
	return refresh(ctx)
}

// PublicIPSnapshot returns the scheduler-owned cached discovery result.
func (s *Scheduler) PublicIPSnapshot() publicip.Snapshot {
	s.mu.RLock()
	snapshot := s.publicIPSnapshot
	s.mu.RUnlock()
	if snapshot == nil {
		return publicip.Snapshot{}
	}
	return snapshot()
}

// ConfigureCustomDomains attaches the configured ownership lifecycle to scheduled maintenance.
func (s *Scheduler) ConfigureCustomDomains(settings config.CustomDomainsConfig) error {
	manager, err := customdomain.NewManager(s.db)
	if err != nil {
		return err
	}
	manager.Configure(settings)
	s.mu.Lock()
	s.domains = manager
	s.mu.Unlock()
	return nil
}

func (s *Scheduler) ConfigureACME(email string, staging bool, encryptionKey string, renewalDays int, httpChallenge bool) error {
	s.mu.RLock()
	manager := s.domains
	s.mu.RUnlock()
	if manager == nil {
		return fmt.Errorf("custom-domain manager is unavailable")
	}
	return manager.ConfigureACME(email, staging, encryptionKey, renewalDays, httpChallenge)
}

// SetGlobalSSLRenewal connects the server FQDN certificate lifecycle to scheduled maintenance.
func (s *Scheduler) SetGlobalSSLRenewal(handler TaskHandler) {
	s.mu.Lock()
	s.globalSSLRenewal = handler
	s.mu.Unlock()
}

// SetCVEUpdate connects the NVD and optional Trivy dataset refresh to the scheduler.
func (s *Scheduler) SetCVEUpdate(handler TaskHandler) {
	s.mu.Lock()
	s.cveUpdate = handler
	s.mu.Unlock()
}

// SetSelfHealthCheck configures the local HTTP request used by the self-check task.
func (s *Scheduler) SetSelfHealthCheck(handler TaskHandler) {
	s.mu.Lock()
	s.selfHealthCheck = handler
	s.mu.Unlock()
}

// Stop stops the scheduler gracefully per AI.md PART 19
func (s *Scheduler) Stop() {
	logger.Info("Scheduler stopping...")

	// Signal shutdown
	s.cancel()

	// Wait for running tasks (max 30 seconds per AI.md PART 19)
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		logger.Info("All scheduled tasks completed")
	case <-time.After(30 * time.Second):
		logger.Warn("Scheduler shutdown timeout - forcing stop")
	}

	// Save final state
	if err := s.saveState(); err != nil {
		logger.Errorf("Failed to save scheduler state: %v", err)
	}

	logger.Info("Scheduler stopped")
}

// run is the main scheduler loop
func (s *Scheduler) run() {
	defer s.wg.Done()

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.healthMu.Lock()
			s.lastHeartbeat = time.Now().UTC()
			s.healthMu.Unlock()
			s.checkAndRunTasks()
		}
	}
}

// checkAndRunTasks checks all tasks and runs those that are due
func (s *Scheduler) checkAndRunTasks() {
	s.mu.RLock()
	now := time.Now()
	due := make([]*Task, 0)
	for _, task := range s.tasks {
		if task.Enabled && !task.running && !now.Before(task.NextRun) {
			due = append(due, task)
		}
	}
	s.mu.RUnlock()
	sort.Slice(due, func(i, j int) bool { return due[i].NextRun.Before(due[j].NextRun) })
	for _, candidate := range due {
		s.mu.Lock()
		task := s.tasks[candidate.ID]
		if task == nil || !task.Enabled || task.running || time.Now().Before(task.NextRun) {
			s.mu.Unlock()
			continue
		}
		task.running = true
		task.NextRun = s.calculateNextRun(task.Schedule)
		s.wg.Add(1)
		s.mu.Unlock()
		go func(t *Task) { defer s.wg.Done(); s.runTask(t) }(task)
	}
}

// runTask executes a single task
func (s *Scheduler) runTask(task *Task) {
	taskContext := s.ctx
	if s.clusterEnabled {
		ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
		defer cancel()
		if task.Type == "global" {
			primary, err := s.db.ReadClusterPrimary(ctx)
			if err != nil || primary.NodeID != s.nodeID {
				s.skipTask(task)
				return
			}
		}
		acquired, err := s.acquireTaskLock(ctx, task)
		if err != nil || !acquired {
			s.skipTask(task)
			if err != nil {
				logger.Warnf("Task %s lock could not be acquired", task.Name)
			}
			return
		}
		defer s.releaseTaskLock(task)
		var stopRenewal func()
		taskContext, stopRenewal = s.startTaskLockRenewal(task)
		defer stopRenewal()
	}
	logger.Debugf("Running scheduled task: %s", task.Name)

	s.mu.RLock()
	metrics := s.metrics
	s.mu.RUnlock()
	startTime := time.Now()
	if metrics != nil {
		metrics.RecordTaskStart(task.ID)
	}

	// Execute task handler
	err := callTaskWithRetryPolicy(taskContext, task.Handler, task.RetryOnFail, task.RetryDelay, task.Timeout, waitForRetry)

	duration := time.Since(startTime)
	if metrics != nil {
		metrics.RecordTaskEnd(task.ID, duration, err)
	}

	// Update task status
	s.mu.Lock()
	task.running = false
	task.LastRun = startTime
	if err != nil {
		task.LastStatus = "failed"
		task.LastError = err.Error()
		task.FailCount++
		logger.Warnf("Task %s failed: %v (duration: %v)", task.Name, err, duration)
	} else {
		task.LastStatus = "success"
		task.LastError = ""
		task.RunCount++
		logger.Debugf("Task %s completed successfully (duration: %v)", task.Name, duration)
	}
	s.mu.Unlock()

	// Save task state to database
	if err := s.saveTaskState(task, true); err != nil {
		logger.Errorf("Saving task %s state failed: %v", task.Name, err)
	}
	if err != nil {
		s.mu.RLock()
		handler := s.taskFailureHandler
		failedTask := *task
		s.mu.RUnlock()
		if handler != nil {
			handler(s.ctx, failedTask, err)
		}
	} else {
		s.mu.RLock()
		handler := s.taskSuccessHandler
		successfulTask := *task
		s.mu.RUnlock()
		if handler != nil {
			handler(s.ctx, successfulTask)
		}
	}

	// Audit log per AI.md PART 11
	logger.Audit("task.executed", "system", map[string]interface{}{
		"task":     task.Name,
		"status":   task.LastStatus,
		"duration": duration.String(),
		"source":   "scheduler",
	})
}

func callTaskWithRetryPolicy(ctx context.Context, handler TaskHandler, retry bool, delay, timeout time.Duration, wait func(context.Context, time.Duration) error) error {
	call := func() error {
		if timeout <= 0 {
			return callTask(handler, ctx)
		}
		attemptContext, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return callTask(handler, attemptContext)
	}
	if !retry {
		return call()
	}
	if delay <= 0 {
		delay = 5 * time.Minute
	}
	var err error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			if err := wait(ctx, delay<<uint(attempt-1)); err != nil {
				return err
			}
		}
		err = call()
		if err == nil || ctx.Err() != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return nil
		}
	}
	return err
}

func waitForRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (s *Scheduler) skipTask(task *Task) {
	s.mu.Lock()
	task.running = false
	task.LastStatus = "skipped"
	task.LastError = ""
	s.mu.Unlock()
}

func (s *Scheduler) acquireTaskLock(ctx context.Context, task *Task) (bool, error) {
	if err := s.saveTaskState(task); err != nil {
		return false, err
	}
	leaseDuration := 2 * task.Timeout
	if leaseDuration < 10*time.Minute {
		leaseDuration = 10 * time.Minute
	}
	lease := time.Now().Add(-leaseDuration).Unix()
	query := `UPDATE scheduler_tasks SET locked_by=?,locked_at=? WHERE id=? AND (locked_by IS NULL OR locked_at IS NULL OR locked_at<?)`
	result, err := s.db.WriteServerExec(ctx, query, s.nodeID, time.Now().UTC().Unix(), s.persistedTaskID(task), lease)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

func (s *Scheduler) startTaskLockRenewal(task *Task) (context.Context, func()) {
	ctx, cancel := context.WithCancel(s.ctx)
	interval := task.Timeout / 2
	if interval < time.Second {
		interval = time.Second
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := s.renewTaskLock(ctx, task); err != nil {
					logger.Warnf("Task %s lock renewal failed", task.Name)
					cancel()
					return
				}
			}
		}
	}()
	return ctx, func() {
		cancel()
		<-done
	}
}

func (s *Scheduler) renewTaskLock(parent context.Context, task *Task) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	query := `UPDATE scheduler_tasks SET locked_at=? WHERE id=? AND locked_by=?`
	result, err := s.db.WriteServerExec(ctx, query, time.Now().UTC().Unix(), s.persistedTaskID(task), s.nodeID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("scheduler task lock is no longer owned by this node")
	}
	return nil
}

func (s *Scheduler) releaseTaskLock(task *Task) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	query := `UPDATE scheduler_tasks SET locked_by=NULL,locked_at=NULL WHERE id=? AND locked_by=?`
	if _, err := s.db.WriteServerExec(ctx, query, s.persistedTaskID(task), s.nodeID); err != nil {
		logger.Warnf("Task %s lock could not be released", task.Name)
	}
}

func (s *Scheduler) persistedTaskID(task *Task) string {
	if s.clusterEnabled && task.Type == "local" && s.nodeID != "" {
		return task.ID + "@" + s.nodeID
	}
	return task.ID
}

// SetMetrics attaches the process metrics collector to scheduled task runs.
func (s *Scheduler) SetMetrics(value *appmetrics.Metrics) {
	s.mu.Lock()
	s.metrics = value
	s.mu.Unlock()
}

// SetClusterIdentity enables shared task coordination for a joined node.
func (s *Scheduler) SetClusterIdentity(clusterID, nodeID string) {
	s.mu.Lock()
	s.clusterEnabled = strings.TrimSpace(clusterID) != ""
	s.nodeID = strings.TrimSpace(nodeID)
	s.mu.Unlock()
}

// SetTaskTimeout changes a task's execution timeout and its corresponding lock lease.
func (s *Scheduler) SetTaskTimeout(id string, timeout time.Duration) error {
	if timeout <= 0 {
		return fmt.Errorf("task timeout must be positive")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	task := s.tasks[id]
	if task == nil {
		return fmt.Errorf("%w: %s", ErrTaskNotFound, id)
	}
	if task.running {
		return fmt.Errorf("%w: %s", ErrTaskAlreadyRunning, id)
	}
	task.Timeout = timeout
	return nil
}

// SetTaskFailureHandler configures an optional observer for failed task runs.
func (s *Scheduler) SetTaskFailureHandler(handler func(context.Context, Task, error)) {
	s.mu.Lock()
	s.taskFailureHandler = handler
	s.mu.Unlock()
}

// SetTaskSuccessHandler configures an optional observer for successful task runs.
func (s *Scheduler) SetTaskSuccessHandler(handler func(context.Context, Task)) {
	s.mu.Lock()
	s.taskSuccessHandler = handler
	s.mu.Unlock()
}

// registerBuiltInTasks registers all required tasks per AI.md PART 19
func (s *Scheduler) registerBuiltInTasks() {
	// Session cleanup - every 15 minutes per AI.md PART 19
	s.RegisterTask("session_cleanup", "Session Cleanup", "@every 15m", s.taskSessionCleanup, true)

	// Token cleanup - every 15 minutes per AI.md PART 19
	s.RegisterTask("token_cleanup", "Token Cleanup", "@every 15m", s.taskTokenCleanup, true)
	s.RegisterTask("security_cleanup", "Security Cleanup", "30 3 * * *", s.taskSecurityCleanup, true)

	// Core dependency probes and the end-to-end HTTP check have separate intervals.
	s.RegisterTask("health_probe", "Core Health Probe", "@every 30s", s.taskHealthCheck, true)
	s.RegisterTask("healthcheck_self", "Self Health Check", "@every 5m", s.taskSelfHealthCheck, true)
	s.RegisterTask("database_check", "Database Connection Check", "@every 1m", s.taskDatabaseCheck, true)
	diskEnabled := true
	if settings := s.operationalNotificationSettings(); settings.DiskLow.Enabled != nil {
		diskEnabled = bool(*settings.DiskLow.Enabled)
	}
	s.RegisterTask("disk_check", "Disk Space Check", "@every 5m", s.taskDiskCheck, diskEnabled)

	s.RegisterTask("public_ip_refresh", "Public IP Refresh", "@every 12h", s.taskPublicIPRefresh, true)

	// SSL renewal - daily at 03:00 per AI.md PART 19
	s.RegisterTask("ssl_renewal", "SSL Certificate Renewal", "0 3 * * *", s.taskSSLRenewal, true)

	// GeoIP update - weekly Sunday at 03:00 per AI.md PART 19
	s.mu.RLock()
	geoIPEnabled := s.geoIP != nil
	s.mu.RUnlock()
	s.RegisterTask("geoip_update", "GeoIP Database Update", "0 3 * * 0", s.taskGeoIPUpdate, geoIPEnabled)

	s.mu.RLock()
	cveUpdate := s.cveUpdate
	s.mu.RUnlock()
	if cveUpdate != nil {
		s.RegisterTask("cve_update", "CVE Database Update", "0 5 * * *", s.taskCVEUpdate, true)
	}

	// Log rotation - daily at 00:00 per AI.md PART 19
	s.RegisterTask("log_rotation", "Log Rotation", "0 0 * * *", s.taskLogRotation, true)

	// Daily backup - daily at 02:00 per AI.md PART 19
	s.RegisterTask("backup_daily", "Daily Backup", "0 2 * * *", s.taskBackupDaily, true)
	s.RegisterTask("backup_hourly", "Hourly Backup", "@hourly", s.taskBackupHourly, false)

	s.mu.RLock()
	domains := s.domains
	s.mu.RUnlock()
	if domains != nil {
		s.RegisterTask("custom_domain_verification", "Custom Domain Verification", "*/15 * * * *", s.taskCustomDomainVerification, true)
		s.RegisterTask("custom_domain_ssl_renewal", "Custom Domain SSL Renewal", "0 4 * * *", s.taskSSLRenewal, true)
		s.RegisterTask("custom_domain_cleanup", "Custom Domain Cleanup", "0 5 * * *", s.taskCustomDomainCleanup, true)
	}
}

func (s *Scheduler) taskDatabaseCheck(ctx context.Context) error {
	settings := s.operationalNotificationSettings()
	if settings.DatabaseError.Enabled != nil && !bool(*settings.DatabaseError.Enabled) {
		return nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	var probeErr error
	if s.db == nil {
		probeErr = errors.New("database store is unavailable")
	} else {
		probeErr = s.db.HealthCheck(probeCtx)
	}
	cancel()
	if probeErr == nil {
		degraded, recovering := false, false
		if s.db != nil {
			degraded, _, recovering, _ = s.db.MirrorStatus()
		}
		if s.db != nil && s.db.Driver() != "sqlite" && (degraded || recovering) {
			return nil
		}
		s.notificationMu.Lock()
		hadFailures := s.databaseFailures > 0
		s.databaseFailures = 0
		s.databaseSince = time.Time{}
		s.databaseLastAlert = time.Time{}
		s.notificationMu.Unlock()
		if hadFailures {
			logger.Info("Database connection recovered")
		}
		return nil
	}
	degraded, mirrorErr := false, error(nil)
	if s.db != nil {
		degraded, _, _, mirrorErr = s.db.MirrorStatus()
	}
	s.notificationMu.Lock()
	if s.databaseSince.IsZero() {
		s.databaseSince = time.Now().UTC()
	}
	s.databaseFailures++
	failureCount := s.databaseFailures
	since := s.databaseSince
	repeat := notificationRepeat(settings.DatabaseError.Repeat, 24*time.Hour)
	immediate := s.db != nil && s.db.Driver() != "sqlite" && degraded
	eligible := immediate || failureCount >= settings.DatabaseError.Failures
	now := time.Now().UTC()
	shouldNotify := eligible && (s.databaseLastAlert.IsZero() || now.Sub(s.databaseLastAlert) >= repeat)
	if shouldNotify {
		s.databaseLastAlert = now
	}
	s.notificationMu.Unlock()
	if shouldNotify {
		errorMessage := "Database health probe failed"
		if immediate && mirrorErr != nil {
			errorMessage = mirrorErr.Error()
		}
		s.dispatchOperationalNotification(ctx, "database_error", map[string]string{"since": since.Format(time.RFC3339), "error": safeDatabaseError(errorMessage)})
	}
	return nil
}

func (s *Scheduler) taskDiskCheck(ctx context.Context) error {
	settings := s.operationalNotificationSettings()
	if settings.DiskLow.Enabled == nil || !bool(*settings.DiskLow.Enabled) {
		return nil
	}
	s.mu.RLock()
	appPaths := s.paths
	if appPaths != nil {
		copy := *appPaths
		appPaths = &copy
	}
	s.mu.RUnlock()
	if appPaths == nil {
		return errors.New("disk check paths are unavailable")
	}
	pathsToCheck := []string{appPaths.Data, appPaths.Log, appPaths.Backup}
	identityFor := s.filesystemIdentity
	if identityFor == nil {
		identityFor = common.FilesystemIdentity
	}
	capacityFor := s.filesystemCapacity
	if capacityFor == nil {
		capacityFor = common.FilesystemCapacity
	}
	seen := make(map[string]struct{}, len(pathsToCheck))
	for _, path := range pathsToCheck {
		if path == "" {
			continue
		}
		identity, err := identityFor(path)
		if err != nil {
			return fmt.Errorf("identify filesystem for %s: %w", path, err)
		}
		if _, exists := seen[identity]; exists {
			continue
		}
		seen[identity] = struct{}{}
		total, free, available, err := capacityFor(path)
		if err != nil {
			return fmt.Errorf("measure filesystem for %s: %w", path, err)
		}
		if total == 0 {
			return fmt.Errorf("filesystem for %s reports no capacity", path)
		}
		if free > total {
			free = total
		}
		used := int((total - free) * 100 / total)
		threshold := settings.DiskLow.ThresholdPercent
		if threshold < 1 || threshold > 100 {
			threshold = 85
		}
		recoveryThreshold := threshold - 5
		if recoveryThreshold < 0 {
			recoveryThreshold = 0
		}
		s.notificationMu.Lock()
		lastAlert, active := s.diskAlerts[identity]
		if used <= recoveryThreshold {
			if active {
				delete(s.diskAlerts, identity)
			}
			s.notificationMu.Unlock()
			if active {
				logger.Info(fmt.Sprintf("Disk space recovered on %s at %d%% used", path, used))
			}
			continue
		}
		repeat := notificationRepeat(settings.DiskLow.Repeat, 24*time.Hour)
		shouldNotify := used >= threshold && (!active || time.Since(lastAlert) >= repeat)
		if shouldNotify {
			s.diskAlerts[identity] = time.Now().UTC()
		}
		s.notificationMu.Unlock()
		if shouldNotify {
			freeBytes := available
			values := map[string]string{"path": path, "used_percent": strconv.Itoa(used), "free": formatBytes(freeBytes), "threshold_percent": strconv.Itoa(threshold)}
			logger.Warn(fmt.Sprintf("Disk space is low on %s: %d%% used, %d bytes free", path, used, freeBytes))
			s.dispatchOperationalNotification(ctx, "disk_low", values)
		}
	}
	return nil
}

func notificationRepeat(value string, fallback time.Duration) time.Duration {
	duration, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil || duration <= 0 {
		return fallback
	}
	return duration
}

func safeDatabaseError(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(value, "@") || strings.Contains(value, "password=") || strings.Contains(value, "token=") {
		return "Database health probe failed"
	}
	if len(value) > 500 {
		value = value[:500]
	}
	return value
}

func formatBytes(value uint64) string {
	const unit = 1024
	if value < unit {
		return fmt.Sprintf("%d B", value)
	}
	div, exp := uint64(unit), 0
	for n := value / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(value)/float64(div), "KMGTPE"[exp])
}

func (s *Scheduler) taskSecurityCleanup(ctx context.Context) error {
	if s.db == nil {
		return errors.New("database is unavailable for security cleanup")
	}
	_, err := s.db.CleanupPremigrationSnapshots(ctx, time.Now().UTC())
	return err
}

func (s *Scheduler) taskCVEUpdate(ctx context.Context) error {
	s.mu.RLock()
	handler := s.cveUpdate
	s.mu.RUnlock()
	if handler == nil {
		return errors.New("CVE database updater is unavailable")
	}
	return handler(ctx)
}

// RegisterTask registers a new task
func (s *Scheduler) RegisterTask(id, name, schedule string, handler TaskHandler, enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	task := &Task{
		ID:         id,
		Type:       taskType(id),
		Timeout:    time.Hour,
		Name:       name,
		Schedule:   schedule,
		Handler:    handler,
		Enabled:    enabled,
		CanDisable: taskCanBeDisabled(id),
		NextRun:    s.calculateNextRun(schedule),
	}
	if settings, ok := s.taskSettings[id]; ok {
		if settings.Schedule != "" {
			task.Schedule = settings.Schedule
		}
		if settings.Enabled != nil {
			if bool(*settings.Enabled) || task.CanDisable {
				task.Enabled = bool(*settings.Enabled)
			} else {
				logger.Warnf("server.scheduler.tasks.%s.enabled cannot disable this required task", id)
			}
		}
		if timeout, err := time.ParseDuration(settings.Timeout); err == nil && timeout > 0 {
			task.Timeout = timeout
		}
		if settings.RetryOnFail != nil {
			task.RetryOnFail = bool(*settings.RetryOnFail)
		}
		if settings.RetryDelay != "" {
			if delay, err := time.ParseDuration(settings.RetryDelay); err == nil && delay > 0 {
				task.RetryDelay = delay
			}
		}
	}
	if saved := s.state[s.persistedTaskID(task)]; saved != nil {
		operationalID := task.ID
		if _, configured := s.taskSettings[id]; !configured && saved.Schedule != "" {
			task.Schedule = saved.Schedule
		}
		if _, configured := s.taskSettings[id]; !configured || s.taskSettings[id].Enabled == nil {
			task.Enabled = saved.Enabled
		}
		if !task.CanDisable {
			task.Enabled = true
		}
		task.LastRun, task.NextRun = saved.LastRun, saved.NextRun
		task.RunCount, task.FailCount = saved.RunCount, saved.FailCount
		task.LastStatus, task.LastError = saved.LastStatus, saved.LastError
		task.ID = operationalID
		if saved.Schedule != "" && saved.Schedule != task.Schedule {
			task.NextRun = s.calculateNextRun(task.Schedule)
		}
	}

	s.tasks[id] = task
	logger.Debugf("Registered task: %s (schedule: %s, enabled: %v)", name, task.Schedule, task.Enabled)
}

// UnregisterTask removes a feature-bound task from this runtime's scheduler.
func (s *Scheduler) UnregisterTask(id string) {
	s.mu.Lock()
	delete(s.tasks, id)
	s.mu.Unlock()
}

// TaskStatuses returns a stable, handler-free snapshot for administrative pages.
func (s *Scheduler) TaskStatuses() []TaskStatus {
	s.mu.RLock()
	statuses := make([]TaskStatus, 0, len(s.tasks))
	for _, task := range s.tasks {
		statuses = append(statuses, TaskStatus{
			ID: task.ID, Name: task.Name, Schedule: task.Schedule, Enabled: task.Enabled,
			LastRun: task.LastRun, NextRun: task.NextRun, RunCount: task.RunCount,
			FailCount: task.FailCount, LastStatus: task.LastStatus, Running: task.running,
		})
	}
	s.mu.RUnlock()
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].ID < statuses[j].ID })
	return statuses
}

// TaskStatus returns one handler-free task view.
func (s *Scheduler) TaskStatus(id string) (TaskStatus, error) {
	s.mu.RLock()
	task := s.tasks[id]
	if task == nil {
		s.mu.RUnlock()
		return TaskStatus{}, fmt.Errorf("%w: %s", ErrTaskNotFound, id)
	}
	status := TaskStatus{
		ID: task.ID, Name: task.Name, Schedule: task.Schedule, Enabled: task.Enabled,
		LastRun: task.LastRun, NextRun: task.NextRun, RunCount: task.RunCount,
		FailCount: task.FailCount, LastStatus: task.LastStatus, Running: task.running,
	}
	s.mu.RUnlock()
	return status, nil
}

// UpdateTask persists schedule and enabled-state changes before publishing them.
func (s *Scheduler) UpdateTask(id, schedule string, enabled *bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	task := s.tasks[id]
	if task == nil {
		return fmt.Errorf("%w: %s", ErrTaskNotFound, id)
	}
	if task.running {
		return fmt.Errorf("%w: %s", ErrTaskAlreadyRunning, id)
	}
	candidate := *task
	if strings.TrimSpace(schedule) != "" {
		if err := ValidateSchedule(schedule); err != nil {
			return err
		}
		candidate.Schedule = strings.TrimSpace(schedule)
		candidate.NextRun = s.calculateNextRun(candidate.Schedule)
	}
	if enabled != nil {
		if !*enabled && !task.CanDisable {
			return fmt.Errorf("scheduled task %s cannot be disabled", id)
		}
		candidate.Enabled = *enabled
		if candidate.Enabled && candidate.NextRun.Before(time.Now()) {
			candidate.NextRun = s.calculateNextRun(candidate.Schedule)
		}
	}
	if err := s.saveTaskState(&candidate); err != nil {
		return fmt.Errorf("persist scheduled task update: %w", err)
	}
	*task = candidate
	return nil
}

func taskCanBeDisabled(id string) bool {
	switch id {
	case "ssl_renewal", "session_cleanup", "token_cleanup", "health_probe", "database_check", "healthcheck_self", "security_cleanup", "keyserver_retry", "ip_block_cleanup", "log_rotation", "tor_health", "i2p_health", "cluster_heartbeat", "cluster_prune", "privacy_request_worker", "privacy_request_cleanup":
		return false
	default:
		return true
	}
}

// ValidateSchedule accepts the scheduler's documented cron and interval forms.
func ValidateSchedule(expression string) error {
	expression = strings.TrimSpace(expression)
	if strings.HasPrefix(expression, "@every ") {
		duration, err := time.ParseDuration(strings.TrimSpace(strings.TrimPrefix(expression, "@every ")))
		if err == nil && duration > 0 {
			return nil
		}
		return ErrInvalidSchedule
	}
	switch expression {
	case "@hourly", "@daily", "@weekly", "@monthly":
		return nil
	}
	fields := strings.Fields(expression)
	if len(fields) != 5 {
		return ErrInvalidSchedule
	}
	for index, field := range fields {
		minimum, maximum := 0, 59
		switch index {
		case 1:
			maximum = 23
		case 2:
			minimum, maximum = 1, 31
		case 3:
			minimum, maximum = 1, 12
		case 4:
			maximum = 7
		}
		if _, ok := cronField(field, minimum, maximum); !ok {
			return ErrInvalidSchedule
		}
	}
	return nil
}

// RunNow schedules an immediate run unless the task is unknown or already running.
func (s *Scheduler) RunNow(id string) error {
	s.mu.Lock()
	task := s.tasks[id]
	if task == nil {
		s.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrTaskNotFound, id)
	}
	if task.running {
		s.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrTaskAlreadyRunning, id)
	}
	task.running = true
	task.NextRun = s.calculateNextRun(task.Schedule)
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		s.runTask(task)
	}()
	return nil
}

// calculateNextRun calculates the next run time based on schedule
// Per AI.md PART 19: Supports cron and interval formats
func (s *Scheduler) calculateNextRun(schedule string) time.Time {
	now := time.Now()

	if strings.HasPrefix(schedule, "@every ") {
		duration, err := time.ParseDuration(strings.TrimSpace(strings.TrimPrefix(schedule, "@every ")))
		if err == nil {
			return now.Add(duration)
		}
	}

	location := s.timezone
	if location == nil {
		location = time.UTC
	}
	localNow := now.In(location)
	// Parse special formats
	switch schedule {
	case "@hourly":
		return time.Date(localNow.Year(), localNow.Month(), localNow.Day(), localNow.Hour()+1, 0, 0, 0, location)
	case "@daily":
		return time.Date(localNow.Year(), localNow.Month(), localNow.Day()+1, 0, 0, 0, 0, location)
	case "@weekly":
		// Next Sunday at 00:00
		days := (7 - int(localNow.Weekday())) % 7
		if days == 0 {
			days = 7
		}
		return time.Date(localNow.Year(), localNow.Month(), localNow.Day()+days, 0, 0, 0, 0, location)
	case "@monthly":
		// First day of next month at 00:00
		year, month, _ := localNow.Date()
		return time.Date(year, month+1, 1, 0, 0, 0, 0, location)
	}

	if strings.HasPrefix(schedule, "@") {
		return now.Add(time.Hour)
	}
	location = s.timezone
	if location == nil {
		location = time.UTC
	}
	return nextCron(schedule, now, location)
}

func nextCron(expression string, from time.Time, location *time.Location) time.Time {
	fields := strings.Fields(expression)
	if len(fields) != 5 {
		logger.Warnf("Invalid scheduler cron expression %q; using one-hour fallback", expression)
		return from.Add(time.Hour)
	}
	minute, okMinute := cronField(fields[0], 0, 59)
	hour, okHour := cronField(fields[1], 0, 23)
	day, okDay := cronField(fields[2], 1, 31)
	month, okMonth := cronField(fields[3], 1, 12)
	weekday, okWeekday := cronField(fields[4], 0, 7)
	if !okMinute || !okHour || !okDay || !okMonth || !okWeekday {
		logger.Warnf("Invalid scheduler cron expression %q; using one-hour fallback", expression)
		return from.Add(time.Hour)
	}
	start := from.UTC().Truncate(time.Minute).Add(-2 * time.Hour)
	firstFuture := from.UTC().Truncate(time.Minute).Add(time.Minute)
	seenLocal := make(map[string]struct{})
	for candidate, end := start, start.AddDate(5, 0, 0); candidate.Before(end); candidate = candidate.Add(time.Minute) {
		local := candidate.In(location)
		localKey := local.Format("2006-01-02 15:04")
		if _, duplicate := seenLocal[localKey]; duplicate {
			continue
		}
		if !candidate.Before(firstFuture) && cronMatchesSkippedLocalTime(candidate, location, minute, hour, day, month, weekday) {
			return candidate
		}
		cronDay := weekday[int(local.Weekday())]
		if local.Weekday() == time.Sunday && weekday[7] {
			cronDay = true
		}
		if minute[local.Minute()] && hour[local.Hour()] && day[local.Day()] && month[int(local.Month())] && cronDay {
			seenLocal[localKey] = struct{}{}
			if !candidate.Before(firstFuture) {
				return candidate
			}
		}
	}
	logger.Warnf("Scheduler cron expression %q has no run in the next five years", expression)
	return from.Add(365 * 24 * time.Hour)
}

func cronMatchesSkippedLocalTime(candidate time.Time, location *time.Location, minute, hour, day, month, weekday map[int]bool) bool {
	previous := candidate.Add(-time.Minute).In(location)
	current := candidate.In(location)
	previousWall := time.Date(previous.Year(), previous.Month(), previous.Day(), previous.Hour(), previous.Minute(), 0, 0, time.UTC)
	currentWall := time.Date(current.Year(), current.Month(), current.Day(), current.Hour(), current.Minute(), 0, 0, time.UTC)
	if !currentWall.After(previousWall.Add(time.Minute)) {
		return false
	}
	for missing := previousWall.Add(time.Minute); missing.Before(currentWall); missing = missing.Add(time.Minute) {
		cronDay := weekday[int(missing.Weekday())]
		if missing.Weekday() == time.Sunday && weekday[7] {
			cronDay = true
		}
		if minute[missing.Minute()] && hour[missing.Hour()] && day[missing.Day()] && month[int(missing.Month())] && cronDay {
			return true
		}
	}
	return false
}

func cronField(value string, min, max int) (map[int]bool, bool) {
	selected := make(map[int]bool)
	for _, part := range strings.Split(value, ",") {
		base, stepText, hasStep := strings.Cut(part, "/")
		step := 1
		if hasStep {
			parsed, err := strconv.Atoi(stepText)
			if err != nil || parsed < 1 {
				return nil, false
			}
			step = parsed
		}
		start, end := min, max
		if base != "*" {
			bounds := strings.SplitN(base, "-", 2)
			parsed, err := strconv.Atoi(bounds[0])
			if err != nil {
				return nil, false
			}
			start, end = parsed, parsed
			if len(bounds) == 2 {
				end, err = strconv.Atoi(bounds[1])
				if err != nil {
					return nil, false
				}
			}
		}
		if start < min || end > max || start > end {
			return nil, false
		}
		for n := start; n <= end; n += step {
			selected[n] = true
		}
	}
	return selected, len(selected) > 0
}

// updateNextRun updates the next run time for a task
func (s *Scheduler) updateNextRun(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if task, ok := s.tasks[id]; ok {
		task.NextRun = s.calculateNextRun(task.Schedule)
	}
}

// checkMissedTasks checks for and runs missed tasks per AI.md PART 19
func (s *Scheduler) checkMissedTasks() {
	catchUpWindow := s.catchUpWindow
	now := time.Now()
	s.mu.RLock()
	due := make([]*Task, 0)
	for _, task := range s.tasks {
		if task.Enabled && !task.running && !task.NextRun.IsZero() && !task.NextRun.After(now) && now.Sub(task.NextRun) <= catchUpWindow {
			due = append(due, task)
		}
	}
	s.mu.RUnlock()
	sort.Slice(due, func(i, j int) bool { return due[i].NextRun.Before(due[j].NextRun) })
	for _, task := range due {
		s.mu.Lock()
		if task.running || !task.Enabled {
			s.mu.Unlock()
			continue
		}
		task.running = true
		task.NextRun = s.calculateNextRun(task.Schedule)
		s.wg.Add(1)
		s.mu.Unlock()
		go func(t *Task) { defer s.wg.Done(); s.runTask(t) }(task)
	}
}

// loadState loads scheduler state from database
func (s *Scheduler) loadState() error {
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	err := s.db.ReadServerRows(ctx, `SELECT id, name, task_type, schedule, enabled, last_run, next_run, last_status, last_error, run_count, fail_count FROM scheduler_tasks`, nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var task Task
			var enabled int
			var lastRun, nextRun sql.NullInt64
			var status, lastError sql.NullString
			if err := rows.Scan(&task.ID, &task.Name, &task.Type, &task.Schedule, &enabled, &lastRun, &nextRun, &status, &lastError, &task.RunCount, &task.FailCount); err != nil {
				return fmt.Errorf("scanning scheduler task: %w", err)
			}
			task.Enabled = enabled != 0
			if lastRun.Valid {
				task.LastRun = time.Unix(lastRun.Int64, 0)
			}
			if nextRun.Valid {
				task.NextRun = time.Unix(nextRun.Int64, 0)
			}
			task.LastStatus, task.LastError = status.String, lastError.String
			s.state[task.ID] = &task
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("querying scheduler tasks: %w", err)
	}
	return nil
}

// saveState saves scheduler state to database
func (s *Scheduler) saveState() error {
	s.mu.RLock()
	tasks := make([]*Task, 0, len(s.tasks))
	for _, task := range s.tasks {
		copyTask := *task
		tasks = append(tasks, &copyTask)
	}
	s.mu.RUnlock()
	for _, task := range tasks {
		if err := s.saveTaskState(task); err != nil {
			return err
		}
	}
	return nil
}

// saveTaskState saves a single task's state to database
func (s *Scheduler) saveTaskState(task *Task, recordHistory ...bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var lastRun, nextRun any
	if !task.LastRun.IsZero() {
		lastRun = task.LastRun.Unix()
	}
	if !task.NextRun.IsZero() {
		nextRun = task.NextRun.Unix()
	}
	persistedID := s.persistedTaskID(task)
	query := `INSERT INTO scheduler_tasks (id, name, task_type, enabled, schedule, last_run, next_run, last_status, last_error, run_count, fail_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, task_type=excluded.task_type, enabled=excluded.enabled, schedule=excluded.schedule, last_run=excluded.last_run, next_run=excluded.next_run, last_status=excluded.last_status, last_error=excluded.last_error, run_count=excluded.run_count, fail_count=excluded.fail_count`
	if s.db.Driver() == "mysql" {
		query = strings.Replace(query, "ON CONFLICT(id) DO UPDATE SET", "ON DUPLICATE KEY UPDATE", 1)
		query = strings.ReplaceAll(query, "excluded.", "VALUES(")
		for _, col := range []string{"name", "task_type", "enabled", "schedule", "last_run", "next_run", "last_status", "last_error", "run_count", "fail_count"} {
			query = strings.Replace(query, "VALUES("+col, "VALUES("+col+")", 1)
		}
	}
	if _, err := s.db.WriteServerExec(ctx, query, persistedID, task.Name, task.Type, boolInt(task.Enabled), task.Schedule, lastRun, nextRun, task.LastStatus, nullableString(task.LastError), task.RunCount, task.FailCount); err != nil {
		return fmt.Errorf("saving scheduler task %s: %w", task.ID, err)
	}
	if len(recordHistory) == 0 || !recordHistory[0] || task.LastRun.IsZero() || task.LastStatus == "" {
		return nil
	}
	started, finished := task.LastRun.Unix(), time.Now().Unix()
	duration := int64(time.Since(task.LastRun).Milliseconds())
	historyQuery := `INSERT INTO scheduler_history (task_id, started_at, finished_at, status, error, duration_ms) VALUES (?, ?, ?, ?, ?, ?)`
	if s.db.Driver() == "pgx" {
		for i := 1; i <= 6; i++ {
			historyQuery = strings.Replace(historyQuery, "?", fmt.Sprintf("$%d", i), 1)
		}
	}
	if _, err := s.db.WriteServerExec(ctx, historyQuery, persistedID, started, finished, task.LastStatus, nullableString(task.LastError), duration); err != nil {
		return fmt.Errorf("saving scheduler history %s: %w", task.ID, err)
	}
	trimQuery := `DELETE FROM scheduler_history WHERE task_id = ? AND id NOT IN (SELECT id FROM scheduler_history WHERE task_id = ? ORDER BY started_at DESC LIMIT 100)`
	if s.db.Driver() == "pgx" {
		trimQuery = strings.Replace(trimQuery, "?", "$2", 1)
		trimQuery = strings.Replace(trimQuery, "?", "$1", 1)
	}
	_, err := s.db.WriteServerExec(ctx, trimQuery, persistedID, persistedID)
	return err
}

func callTask(handler TaskHandler, ctx context.Context) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("task panic: %v\n%s", recovered, debug.Stack())
		}
	}()
	return handler(ctx)
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func taskType(id string) string {
	switch id {
	case "backup_daily", "backup_hourly", "session_cleanup", "public_ip_refresh", "token_cleanup", "log_rotation", "healthcheck_self", "health_probe", "database_check", "disk_check", "tor_health", "i2p_health", "cluster_heartbeat", "cluster_prune", "custom_domain_verification", "custom_domain_ssl_renewal", "custom_domain_cleanup":
		return "local"
	default:
		return "global"
	}
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

// Built-in task handlers per AI.md PART 19

func (s *Scheduler) taskSessionCleanup(ctx context.Context) error {
	cutoff := time.Now().UTC().Unix()
	for _, target := range []struct {
		table string
		exec  func(context.Context, string, ...any) (sql.Result, error)
	}{
		{"admin_sessions", func(ctx context.Context, query string, args ...any) (sql.Result, error) {
			return s.db.WriteServerExec(ctx, query, args...)
		}},
		{"user_sessions", func(ctx context.Context, query string, args ...any) (sql.Result, error) {
			return s.db.WriteUsersExec(ctx, query, args...)
		}},
	} {
		result, err := target.exec(ctx, "DELETE FROM "+target.table+" WHERE expires_at < ?", cutoff)
		if err != nil {
			return fmt.Errorf("cleaning expired %s: %w", target.table, err)
		}
		if rows, err := result.RowsAffected(); err == nil && rows != 0 {
			logger.Debugf("Removed %d expired rows from %s", rows, target.table)
		}
	}
	return nil
}

func (s *Scheduler) taskTokenCleanup(ctx context.Context) error {
	cutoff := time.Now().UTC().Unix()
	for _, store := range []struct {
		exec func(context.Context, string, ...any) (sql.Result, error)
	}{
		{exec: func(ctx context.Context, query string, args ...any) (sql.Result, error) {
			return s.db.WriteUsersExec(ctx, query, args...)
		}},
		{exec: func(ctx context.Context, query string, args ...any) (sql.Result, error) {
			return s.db.WriteServerExec(ctx, query, args...)
		}},
	} {
		for _, table := range []string{"tokens", "password_resets", "email_verifications", "delivery_views"} {
			query := "DELETE FROM " + table + " WHERE expires_at IS NOT NULL AND expires_at < ?"
			if _, err := store.exec(ctx, query, cutoff); err != nil && !isMissingTable(err) {
				return fmt.Errorf("cleaning expired %s: %w", table, err)
			}
		}
	}
	return nil
}

func (s *Scheduler) taskHealthCheck(ctx context.Context) error {
	result := CoreHealth{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok", UpdatedAt: time.Now().UTC()}
	if s.db == nil || s.db.HealthCheck(ctx) != nil {
		result.Database = "error"
	}
	s.mu.RLock()
	cacheClient := s.cache
	dataDirectory := ""
	if s.paths != nil {
		dataDirectory = s.paths.Data
	}
	s.mu.RUnlock()
	if cacheClient == nil {
		result.Cache = "error"
	} else {
		cacheCtx, cancel := context.WithTimeout(ctx, time.Second)
		if err := cacheClient.Check(cacheCtx); err != nil {
			result.Cache = "error"
		}
		cancel()
	}
	if !probeHealthDisk(ctx, dataDirectory) {
		result.Disk = "error"
	}
	s.healthMu.Lock()
	s.health = result
	s.healthMu.Unlock()
	return nil
}

func (s *Scheduler) taskSelfHealthCheck(ctx context.Context) error {
	s.mu.RLock()
	check := s.selfHealthCheck
	s.mu.RUnlock()
	if check == nil {
		return errors.New("self-health HTTP check is unavailable")
	}
	return check(ctx)
}

func probeHealthDisk(ctx context.Context, directory string) bool {
	if directory == "" {
		return false
	}
	probe, err := os.CreateTemp(directory, ".health-probe-*")
	if err != nil {
		return false
	}
	name := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(name)
		return false
	}
	if err := os.Remove(name); err != nil {
		return false
	}
	select {
	case <-ctx.Done():
		return false
	default:
	}
	_, _, availableBytes, err := common.FilesystemCapacity(directory)
	if err != nil {
		return false
	}
	return availableBytes >= 64*1024*1024
}

func isMissingTable(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "no such table") || strings.Contains(message, "does not exist") || strings.Contains(message, "unknown table")
}

func (s *Scheduler) taskSSLRenewal(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.RLock()
	manager := s.domains
	globalRenewal := s.globalSSLRenewal
	s.mu.RUnlock()
	var failures []error
	if manager != nil {
		if err := manager.RenewExpiring(ctx); err != nil {
			failures = append(failures, fmt.Errorf("renew custom-domain certificates: %w", err))
		}
	}
	if globalRenewal != nil {
		if err := globalRenewal(ctx); err != nil {
			failures = append(failures, fmt.Errorf("renew server FQDN certificate: %w", err))
		}
	}
	return errors.Join(failures...)
}

func (s *Scheduler) taskPublicIPRefresh(ctx context.Context) error {
	return s.RefreshPublicIP(ctx)
}

func (s *Scheduler) taskCustomDomainVerification(ctx context.Context) error {
	s.mu.RLock()
	manager := s.domains
	s.mu.RUnlock()
	if manager == nil {
		return fmt.Errorf("custom-domain manager is unavailable")
	}
	return manager.RetryPending(ctx)
}

func (s *Scheduler) taskCustomDomainCleanup(ctx context.Context) error {
	s.mu.RLock()
	manager := s.domains
	s.mu.RUnlock()
	if manager == nil {
		return fmt.Errorf("custom-domain manager is unavailable")
	}
	_, err := manager.CleanupExpired(ctx)
	return err
}

func (s *Scheduler) taskGeoIPUpdate(ctx context.Context) error {
	s.mu.RLock()
	manager := s.geoIP
	s.mu.RUnlock()
	if manager == nil {
		return fmt.Errorf("GeoIP manager is unavailable")
	}
	return manager.Update(ctx)
}

func (s *Scheduler) taskLogRotation(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return logger.Rotate()
}

func (s *Scheduler) taskBackupDaily(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg := config.Get()
	if cfg == nil {
		return fmt.Errorf("scheduled backup cannot run before configuration is loaded")
	}
	if s.db == nil || !s.db.HasServerStore() || !s.db.HasUsersStore() {
		return fmt.Errorf("scheduled backup cannot run without initialized databases")
	}
	configFile := config.GetConfigPath()
	if strings.TrimSpace(configFile) == "" {
		return fmt.Errorf("scheduled backup cannot run without an initialized configuration path")
	}
	complianceMode, err := configuredComplianceMode(configFile)
	if err != nil {
		return err
	}
	password, err := readBackupPassword(filepath.Join(filepath.Dir(configFile), "secrets.yml"), cfg.Server.Security.EncryptionKey)
	if err != nil {
		return err
	}
	if complianceMode && password == "" {
		return fmt.Errorf("scheduled backup skipped: compliance mode requires an encryption password")
	}
	s.mu.RLock()
	configuredPaths := s.paths
	version := s.version
	s.mu.RUnlock()
	if configuredPaths == nil {
		configuredPaths = paths.GetDefaultPaths()
	}
	if configuredPaths == nil {
		return fmt.Errorf("scheduled backup cannot resolve application paths")
	}
	appPaths := *configuredPaths
	appPaths.Config = filepath.Dir(configFile)
	appPaths.SSL = filepath.Join(appPaths.Config, "ssl")
	cert, key := externalTLSPaths(&appPaths, cfg)
	if version == "" {
		version = "devel"
	}
	if err := os.MkdirAll(appPaths.Backup, 0700); err != nil {
		return fmt.Errorf("create scheduled backup directory: %w", err)
	}
	backupInfo, err := os.Lstat(appPaths.Backup)
	if err != nil || !backupInfo.IsDir() || backupInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("scheduled backup directory is unavailable or unsafe")
	}
	if err := os.Chmod(appPaths.Backup, 0700); err != nil {
		return fmt.Errorf("protect scheduled backup directory: %w", err)
	}
	retention, err := configuredBackupRetention(configFile)
	if err != nil {
		return err
	}
	if deleted, err := backup.ApplyRetention(ctx, appPaths.Backup, password, retention); err != nil {
		logger.Warnf("Scheduled backup pre-run retention failed: %v", err)
	} else if len(deleted) > 0 {
		logger.Audit("backup.retention_cleanup", "scheduler", map[string]interface{}{"deleted_files": deleted, "reason": "pre-run sweep"})
	}
	latestPath, latestSize, err := mostRecentBackup(appPaths.Backup)
	if err != nil {
		return err
	}
	basePath, err := mostRecentFullBackup(ctx, appPaths.Backup, password)
	if err != nil {
		return err
	}
	freeBytes, usedPercent, err := backupDiskUsage(appPaths.Backup)
	if err != nil {
		return fmt.Errorf("check scheduled backup disk capacity: %w", err)
	}
	threshold := configuredBackupDiskThreshold(configFile)
	if (latestPath != "" && freeBytes < uint64(latestSize)*2) || usedPercent > float64(threshold) {
		logger.Errorf("Scheduled backup skipped: insufficient disk capacity (free=%d usage=%.1f%% threshold=%d%%)", freeBytes, usedPercent, threshold)
		logger.Audit("backup.skipped_disk_full", "scheduler", map[string]interface{}{"free_bytes": freeBytes, "disk_usage_percent": usedPercent, "threshold_percent": threshold})
		return fmt.Errorf("scheduled backup skipped because disk capacity is below the configured safety threshold")
	}
	snapshotAt := time.Now().UTC()
	options := backup.Options{
		Paths: &appPaths, ProjectName: "postelyra", AppVersion: version, CreatedBy: "scheduler",
		ConfigFile: configFile, Driver: s.db.Driver(), Database: s.db,
		Password: password, ComplianceMode: complianceMode, IncludeSSL: bool(cfg.Server.SSL.Enabled),
		ExternalCert: cert, ExternalKey: key, SnapshotAt: snapshotAt,
	}
	snapshot, err := backup.Capture(ctx, options)
	if err != nil {
		logger.Audit("backup.failed", "scheduler", map[string]interface{}{"error": err.Error()})
		return fmt.Errorf("capture scheduled backup: %w", err)
	}
	if basePath != "" {
		matches, headerErr := backup.PasswordMatchesArchive(basePath, password)
		if headerErr != nil {
			logger.Warnf("Scheduled backup skipped incremental because the latest base header is invalid: %v", headerErr)
		} else if !matches {
			logger.Infof("Scheduled backup password changed or differs from the latest base; starting a new full backup")
		} else {
			manifest, verifyErr := backup.Verify(ctx, basePath, password, backup.Limits{})
			if verifyErr != nil || manifest.Type != "full" {
				logger.Warnf("Scheduled backup skipped incremental because the latest full base is corrupt")
			} else if _, err := snapshot.CreateIncremental(ctx, filepath.Base(basePath), "postelyra-daily.tar.gz"); err != nil {
				logger.Audit("backup.failed", "scheduler", map[string]interface{}{"error": err.Error(), "stage": "daily_incremental"})
				return fmt.Errorf("create and verify scheduled daily incremental: %w", err)
			} else {
				logger.Audit("backup.daily_updated", "scheduler", map[string]interface{}{"filename": "postelyra-daily.tar.gz", "base": filepath.Base(basePath)})
			}
		}
	}
	filename := "postelyra_backup_" + snapshotAt.Format("2006-01-02") + ".tar.gz"
	created, err := snapshot.CreateFull(ctx, filename)
	if err != nil {
		logger.Audit("backup.failed", "scheduler", map[string]interface{}{"error": err.Error(), "stage": "full"})
		return fmt.Errorf("create and verify scheduled full backup: %w", err)
	}
	info, err := os.Stat(created)
	if err != nil {
		return fmt.Errorf("inspect created scheduled backup: %w", err)
	}
	logger.Audit("backup.created", "scheduler", map[string]interface{}{"filename": filepath.Base(created), "size": info.Size(), "encrypted": password != "", "verified": true})
	if deleted, err := backup.ApplyRetention(ctx, appPaths.Backup, password, retention); err != nil {
		logger.Warnf("Scheduled backup post-run retention failed: %v", err)
	} else if len(deleted) > 0 {
		logger.Audit("backup.retention_cleanup", "scheduler", map[string]interface{}{"deleted_files": deleted, "reason": "post-run retention"})
	}
	logger.Debugf("Scheduled full backup created and verified: %s", created)
	return nil
}

func (s *Scheduler) taskBackupHourly(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg := config.Get()
	if cfg == nil || s.db == nil || !s.db.HasServerStore() || !s.db.HasUsersStore() {
		return fmt.Errorf("hourly backup cannot run before configuration and databases are ready")
	}
	configFile := config.GetConfigPath()
	if strings.TrimSpace(configFile) == "" {
		return fmt.Errorf("hourly backup cannot run without an initialized configuration path")
	}
	complianceMode, err := configuredComplianceMode(configFile)
	if err != nil {
		return err
	}
	password, err := readBackupPassword(filepath.Join(filepath.Dir(configFile), "secrets.yml"), cfg.Server.Security.EncryptionKey)
	if err != nil {
		return err
	}
	if complianceMode && password == "" {
		return fmt.Errorf("hourly backup skipped: compliance mode requires an encryption password")
	}
	s.mu.RLock()
	configuredPaths, version := s.paths, s.version
	s.mu.RUnlock()
	if configuredPaths == nil {
		configuredPaths = paths.GetDefaultPaths()
	}
	if configuredPaths == nil {
		return fmt.Errorf("hourly backup cannot resolve application paths")
	}
	appPaths := *configuredPaths
	appPaths.Config = filepath.Dir(configFile)
	appPaths.SSL = filepath.Join(appPaths.Config, "ssl")
	if version == "" {
		version = "devel"
	}
	if err := os.MkdirAll(appPaths.Backup, 0700); err != nil {
		return fmt.Errorf("create hourly backup directory: %w", err)
	}
	backupInfo, err := os.Lstat(appPaths.Backup)
	if err != nil || !backupInfo.IsDir() || backupInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("hourly backup directory is unavailable or unsafe")
	}
	if err := os.Chmod(appPaths.Backup, 0700); err != nil {
		return fmt.Errorf("protect hourly backup directory: %w", err)
	}
	basePath, err := mostRecentFullBackup(ctx, appPaths.Backup, password)
	if err != nil {
		return err
	}
	if basePath == "" {
		return fmt.Errorf("hourly backup skipped: no verified full backup is available")
	}
	if matched, err := backup.PasswordMatchesArchive(basePath, password); err != nil || !matched {
		if err != nil {
			return fmt.Errorf("hourly backup skipped: full backup cannot be verified")
		}
		return fmt.Errorf("hourly backup skipped: encryption password does not match the full backup")
	}
	if _, err := backup.Verify(ctx, basePath, password, backup.Limits{}); err != nil {
		return fmt.Errorf("hourly backup skipped: full backup failed verification")
	}
	cert, key := externalTLSPaths(&appPaths, cfg)
	options := backup.Options{
		Paths: &appPaths, ProjectName: "postelyra", AppVersion: version, CreatedBy: "scheduler",
		ConfigFile: configFile, Driver: s.db.Driver(), Database: s.db,
		Password: password, ComplianceMode: complianceMode, IncludeSSL: bool(cfg.Server.SSL.Enabled),
		ExternalCert: cert, ExternalKey: key, SnapshotAt: time.Now().UTC(),
	}
	snapshot, err := backup.Capture(ctx, options)
	if err != nil {
		return fmt.Errorf("capture hourly backup: %w", err)
	}
	filename := "postelyra-hourly.tar.gz"
	created, err := snapshot.CreateIncremental(ctx, filepath.Base(basePath), filename)
	if err != nil {
		logger.Audit("backup.failed", "scheduler", map[string]interface{}{"error": err.Error(), "stage": "hourly_incremental"})
		return fmt.Errorf("create and verify hourly incremental: %w", err)
	}
	info, err := os.Stat(created)
	if err != nil {
		return fmt.Errorf("inspect created hourly backup: %w", err)
	}
	logger.Audit("backup.created", "scheduler", map[string]interface{}{"filename": filepath.Base(created), "size": info.Size(), "encrypted": password != "", "verified": true, "type": "hourly_incremental"})
	return nil
}

func configuredBackupRetention(configFile string) (backup.RetentionPolicy, error) {
	data, err := os.ReadFile(configFile)
	if err != nil {
		return backup.RetentionPolicy{}, fmt.Errorf("read backup retention configuration: %w", err)
	}
	var root struct {
		Server struct {
			Backup struct {
				Retention map[string]any `yaml:"retention"`
			} `yaml:"backup"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &root); err != nil {
		return backup.RetentionPolicy{}, fmt.Errorf("parse backup retention configuration: %w", err)
	}
	return backup.ParseRetentionPolicy(root.Server.Backup.Retention), nil
}

func configuredBackupDiskThreshold(configFile string) int {
	data, err := os.ReadFile(configFile)
	if err != nil {
		return 90
	}
	var root struct {
		Server struct {
			Backup struct {
				DiskThreshold int `yaml:"disk_threshold"`
			} `yaml:"backup"`
		} `yaml:"server"`
	}
	if yaml.Unmarshal(data, &root) != nil || root.Server.Backup.DiskThreshold < 1 || root.Server.Backup.DiskThreshold > 100 {
		return 90
	}
	return root.Server.Backup.DiskThreshold
}

func mostRecentBackup(directory string) (string, int64, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return "", 0, fmt.Errorf("read backup directory: %w", err)
	}
	var newestPath string
	var newestSize int64
	var newestTime time.Time
	for _, entry := range entries {
		if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".tar.gz") && !strings.HasSuffix(entry.Name(), ".tar.gz.enc")) {
			continue
		}
		filename := filepath.Join(directory, entry.Name())
		info, err := os.Lstat(filename)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if newestPath == "" || info.ModTime().After(newestTime) {
			newestPath, newestSize, newestTime = filename, info.Size(), info.ModTime()
		}
	}
	return newestPath, newestSize, nil
}

func mostRecentFullBackup(ctx context.Context, directory, password string) (string, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return "", fmt.Errorf("read backup directory: %w", err)
	}
	type candidate struct {
		path string
		name string
		mod  time.Time
	}
	files := make([]candidate, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || (!strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc")) || strings.Contains(name, "-daily") || strings.Contains(name, "-hourly") {
			continue
		}
		filename := filepath.Join(directory, name)
		info, err := os.Lstat(filename)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		files = append(files, candidate{path: filename, name: name, mod: info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.After(files[j].mod) })
	for _, file := range files {
		matches, err := backup.PasswordMatchesArchive(file.path, password)
		if err == nil && matches {
			manifest, verifyErr := backup.Verify(ctx, file.path, password, backup.Limits{})
			if verifyErr == nil && manifest.Type == "full" {
				return file.path, nil
			}
		}
		if strings.HasPrefix(file.name, "postelyra_backup_") && (err != nil || !matches) {
			return file.path, nil
		}
	}
	return "", nil
}

func backupDiskUsage(directory string) (uint64, float64, error) {
	totalBytes, freeBytes, availableBytes, err := common.FilesystemCapacity(directory)
	if err != nil {
		return 0, 0, err
	}
	if totalBytes == 0 {
		return 0, 0, fmt.Errorf("filesystem reports no capacity")
	}
	if freeBytes > totalBytes {
		freeBytes = totalBytes
	}
	usedPercent := float64(totalBytes-freeBytes) * 100 / float64(totalBytes)
	return availableBytes, usedPercent, nil
}

func configuredComplianceMode(configFile string) (bool, error) {
	data, err := os.ReadFile(configFile)
	if err != nil {
		return false, fmt.Errorf("read configuration for backup compliance mode: %w", err)
	}
	var root struct {
		Server struct {
			Compliance map[string]any `yaml:"compliance"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &root); err != nil {
		return false, fmt.Errorf("parse configuration for backup compliance mode: %w", err)
	}
	for standard, raw := range root.Server.Compliance {
		value, err := config.ParseBool(fmt.Sprint(raw), false)
		if err != nil {
			return false, fmt.Errorf("invalid server.compliance.%s value: %w", standard, err)
		}
		if value {
			return true, nil
		}
	}
	return false, nil
}

func readBackupPassword(filename, encryptionKey string) (string, error) {
	data, err := os.ReadFile(filename)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read backup encryption secret: %w", err)
	}
	info, err := os.Stat(filename)
	if err != nil {
		return "", fmt.Errorf("stat backup encryption secret: %w", err)
	}
	if info.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf("backup encryption secret permissions must be 0600")
	}
	var root struct {
		Server struct {
			Backup struct {
				EncryptionPassword string `yaml:"encryption_password"`
			} `yaml:"backup"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &root); err != nil {
		return "", fmt.Errorf("parse backup encryption secret: %w", err)
	}
	if root.Server.Backup.EncryptionPassword == "" {
		return "", nil
	}
	return config.DecryptSecret(encryptionKey, root.Server.Backup.EncryptionPassword)
}

func externalTLSPaths(appPaths *paths.Paths, cfg *config.Config) (string, string) {
	resolve := func(value string) string {
		value = strings.TrimSpace(value)
		if value == "" {
			return ""
		}
		if !filepath.IsAbs(value) {
			value = filepath.Join(appPaths.Config, value)
		}
		value = filepath.Clean(value)
		relative, err := filepath.Rel(appPaths.SSL, value)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative) {
			return ""
		}
		return value
	}
	return resolve(cfg.Server.SSL.CertFile), resolve(cfg.Server.SSL.KeyFile)
}
