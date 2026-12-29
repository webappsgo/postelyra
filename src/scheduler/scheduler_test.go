package scheduler

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/webappsgo/postelyra/src/backup"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/paths"
	appmetrics "github.com/webappsgo/postelyra/src/server/metrics"
)

func TestCalculateNextRunIntervalsAndSpecialSchedules(t *testing.T) {
	scheduler := &Scheduler{}
	before := time.Now()
	for _, schedule := range []struct {
		value string
		want  time.Duration
	}{{"@every 15m", 15 * time.Minute}, {"@hourly", time.Hour}, {"@daily", 24 * time.Hour}, {"@weekly", 7 * 24 * time.Hour}} {
		next := scheduler.calculateNextRun(schedule.value)
		if next.Before(before) || next.After(before.Add(schedule.want+time.Minute)) {
			t.Errorf("calculateNextRun(%q) = %v, outside expected range", schedule.value, next.Sub(before))
		}
	}
	monthly := scheduler.calculateNextRun("@monthly")
	if monthly.Day() != 1 || monthly.Hour() != 0 || monthly.Minute() != 0 {
		t.Fatalf("monthly run = %v, want first day at midnight", monthly)
	}
}

func TestSSLRenewalRunsGlobalFQDNHandler(t *testing.T) {
	s := &Scheduler{}
	calls := 0
	s.SetGlobalSSLRenewal(func(context.Context) error {
		calls++
		return nil
	})
	if err := s.taskSSLRenewal(context.Background()); err != nil || calls != 1 {
		t.Fatalf("global SSL renewal = calls %d, err %v", calls, err)
	}
	s.SetGlobalSSLRenewal(func(context.Context) error { return errors.New("renew failed") })
	if err := s.taskSSLRenewal(context.Background()); err == nil || !strings.Contains(err.Error(), "server FQDN certificate") {
		t.Fatalf("global SSL renewal error = %v", err)
	}
}

func TestRegisterTaskAndUpdateNextRun(t *testing.T) {
	s := &Scheduler{tasks: make(map[string]*Task)}
	s.RegisterTask("cleanup", "Cleanup", "@every 30m", func(context.Context) error { return nil }, true)
	task, ok := s.tasks["cleanup"]
	if !ok || task.Handler == nil || !task.Enabled || task.ID != "cleanup" {
		t.Fatalf("registered task = %#v, want enabled handler", task)
	}
	first := task.NextRun
	s.updateNextRun("cleanup")
	if !s.tasks["cleanup"].NextRun.After(first) {
		t.Fatal("updateNextRun did not move the next run forward")
	}
	if _, ok := s.tasks["unknown"]; ok {
		t.Fatal("unexpected task was registered")
	}
}

func TestTaskStatusesAndRunNow(t *testing.T) {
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
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	runFinished := make(chan struct{})
	s.RegisterTask("manual", "Manual Task", "@every 1h", func(context.Context) error {
		close(runFinished)
		return nil
	}, false)

	statuses := s.TaskStatuses()
	if len(statuses) != 1 || statuses[0].ID != "manual" || statuses[0].Enabled || statuses[0].Running {
		t.Fatalf("TaskStatuses() = %#v", statuses)
	}
	if err := s.RunNow("unknown"); err == nil {
		t.Fatal("RunNow accepted an unknown task")
	}
	if err := s.RunNow("manual"); err != nil {
		t.Fatalf("RunNow(manual): %v", err)
	}
	select {
	case <-runFinished:
	case <-time.After(5 * time.Second):
		t.Fatal("manual task did not run")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		statuses = s.TaskStatuses()
		if len(statuses) == 1 && !statuses[0].Running && statuses[0].RunCount == 1 && statuses[0].LastStatus == "success" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("manual task did not finish successfully: %#v", statuses)
}

func TestRequiredBuiltInTaskCannotBeDisabled(t *testing.T) {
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
	s := &Scheduler{tasks: make(map[string]*Task), state: make(map[string]*Task), db: db}
	s.RegisterTask("session_cleanup", "Session Cleanup", "@every 15m", func(context.Context) error { return nil }, true)
	disabled := false
	if err := s.UpdateTask("session_cleanup", "", &disabled); err == nil {
		t.Fatal("required built-in task was disabled")
	}
	skippable := &Scheduler{tasks: make(map[string]*Task), state: make(map[string]*Task), db: db}
	skippable.RegisterTask("backup_daily", "Daily Backup", "0 2 * * *", func(context.Context) error { return nil }, true)
	if err := skippable.UpdateTask("backup_daily", "", &disabled); err != nil {
		t.Fatalf("disable skippable built-in task: %v", err)
	}
}

func TestSecurityCleanupExpiresLocalPremigrationSnapshots(t *testing.T) {
	root := t.TempDir()
	backupDir := filepath.Join(root, "backups")
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(root, "server.db")
	cfg.Paths.Backup = backupDir
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	snapshotDir := filepath.Join(backupDir, "premigration")
	if err := os.MkdirAll(snapshotDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UTC().Add(-8 * 24 * time.Hour).Format("20060102T150405Z")
	expired := filepath.Join(snapshotDir, "users.db."+stamp+".db")
	unrelated := filepath.Join(snapshotDir, "unrelated.db")
	for _, path := range []string{expired, unrelated} {
		if err := os.WriteFile(path, []byte("snapshot"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &Scheduler{db: db}
	if err := s.taskSecurityCleanup(context.Background()); err != nil {
		t.Fatalf("security cleanup: %v", err)
	}
	if _, err := os.Stat(expired); !os.IsNotExist(err) {
		t.Fatalf("expired snapshot stat error = %v, want not exist", err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatalf("unrelated file was changed: %v", err)
	}
}

func TestClusterTasksUseSharedLocksAndNodeScopedLocalRows(t *testing.T) {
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
	first, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Stop)
	second, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(second.Stop)
	first.SetClusterIdentity("cluster-1", "node-1")
	second.SetClusterIdentity("cluster-1", "node-1")
	first.RegisterTask("shared_global", "Shared", "@every 1h", func(context.Context) error { return nil }, true)
	second.RegisterTask("shared_global", "Shared", "@every 1h", func(context.Context) error { return nil }, true)
	firstTask, secondTask := first.tasks["shared_global"], second.tasks["shared_global"]
	acquired, err := first.acquireTaskLock(t.Context(), firstTask)
	if err != nil || !acquired {
		t.Fatalf("first acquire = %t, %v", acquired, err)
	}
	acquired, err = second.acquireTaskLock(t.Context(), secondTask)
	if err != nil || acquired {
		t.Fatalf("duplicate acquire = %t, %v, want false without error", acquired, err)
	}
	first.releaseTaskLock(firstTask)
	acquired, err = second.acquireTaskLock(t.Context(), secondTask)
	if err != nil || !acquired {
		t.Fatalf("acquire after release = %t, %v", acquired, err)
	}
	second.releaseTaskLock(secondTask)
	second.SetClusterIdentity("cluster-1", "node-2")
	second.RegisterTask("backup_daily", "Backup", "@every 1h", func(context.Context) error { return nil }, true)
	if got := second.persistedTaskID(second.tasks["backup_daily"]); got != "backup_daily@node-2" {
		t.Fatalf("local task row id = %q", got)
	}
}

func TestClusterGlobalTaskRunsOnlyOnCachedPrimary(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !db.ClusterConfigEnabled() {
		t.Skip("requires a shared remote cluster database")
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateClusterPrimary(context.Background(), "node-1"); err != nil {
		t.Fatal(err)
	}
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	s.SetClusterIdentity("cluster-1", "node-2")
	calls := 0
	s.RegisterTask("shared_global", "Shared", "@every 1h", func(context.Context) error { calls++; return nil }, true)
	task := s.tasks["shared_global"]
	task.running = true
	s.runTask(task)
	if calls != 0 || task.LastStatus != "skipped" || task.running {
		t.Fatalf("non-primary task execution: calls=%d status=%q running=%t", calls, task.LastStatus, task.running)
	}
}

func TestUpdateTaskPersistsValidatedScheduleAndEnabledState(t *testing.T) {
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
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	s.RegisterTask("editable", "Editable task", "@every 1h", func(context.Context) error { return nil }, true)
	enabled := false
	if err := s.UpdateTask("editable", "0 4 * * *", &enabled); err != nil {
		t.Fatalf("UpdateTask() = %v", err)
	}
	if err := s.UpdateTask("editable", "invalid schedule", nil); !errors.Is(err, ErrInvalidSchedule) {
		t.Fatalf("UpdateTask(invalid) = %v, want invalid schedule", err)
	}
	updated, err := s.TaskStatus("editable")
	if err != nil || updated.Schedule != "0 4 * * *" || updated.Enabled {
		t.Fatalf("updated task = %#v, error %v", updated, err)
	}
	restarted, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Stop)
	restarted.RegisterTask("editable", "Editable task", "@every 1h", func(context.Context) error { return nil }, true)
	restored, err := restarted.TaskStatus("editable")
	if err != nil || restored.Schedule != "0 4 * * *" || restored.Enabled {
		t.Fatalf("restored task = %#v, error %v", restored, err)
	}
}

func TestOperationalBuiltInTasksAndDatabaseFailureThreshold(t *testing.T) {
	s := &Scheduler{tasks: make(map[string]*Task), state: make(map[string]*Task), taskSettings: make(map[string]config.SchedulerTaskConfig)}
	s.registerBuiltInTasks()
	databaseTask := s.tasks["database_check"]
	if databaseTask == nil || databaseTask.Schedule != "@every 1m" || !databaseTask.Enabled || databaseTask.CanDisable || databaseTask.Type != "local" {
		t.Fatalf("database_check task = %#v, want required local one-minute task", databaseTask)
	}
	diskTask := s.tasks["disk_check"]
	if diskTask == nil || diskTask.Schedule != "@every 5m" || !diskTask.Enabled || !diskTask.CanDisable || diskTask.Type != "local" {
		t.Fatalf("disk_check task = %#v, want disableable local five-minute task", diskTask)
	}
	enabled := config.Boolean(true)
	s.SetNotificationSettings(config.NotifyConfig{DatabaseError: config.NotificationDatabaseErrorConfig{Enabled: &enabled, Failures: 2, Repeat: "24h"}})
	var notified []map[string]string
	s.SetNotificationHandler(func(_ context.Context, event string, values map[string]string) error {
		if event != "database_error" {
			t.Fatalf("notification event = %q, want database_error", event)
		}
		notified = append(notified, values)
		return nil
	})
	for attempt := 0; attempt < 3; attempt++ {
		if err := s.taskDatabaseCheck(context.Background()); err != nil {
			t.Fatalf("database check %d: %v", attempt+1, err)
		}
	}
	if len(notified) != 1 || notified[0]["since"] == "" || notified[0]["error"] == "" {
		t.Fatalf("database notifications = %#v, want one threshold alert with since and error", notified)
	}
}

func TestDiskCheckHonorsDisabledNotificationSettingOnRegistration(t *testing.T) {
	disabled := config.Boolean(false)
	s := &Scheduler{
		tasks:              make(map[string]*Task),
		state:              make(map[string]*Task),
		taskSettings:       make(map[string]config.SchedulerTaskConfig),
		notificationConfig: config.NotifyConfig{DiskLow: config.NotificationDiskLowConfig{Enabled: &disabled}},
	}
	s.registerBuiltInTasks()
	diskTask := s.tasks["disk_check"]
	if diskTask == nil || diskTask.Enabled {
		t.Fatalf("disk_check task = %#v, want disabled with notify.disk_low.enabled=false", diskTask)
	}

	enabled := config.Boolean(true)
	s.SetNotificationSettings(config.NotifyConfig{DiskLow: config.NotificationDiskLowConfig{Enabled: &enabled}})
	if !s.tasks["disk_check"].Enabled {
		t.Fatal("disk_check did not enable after notify.disk_low.enabled became true")
	}
}

func TestDiskCheckDeduplicatesVolumesRepeatsAndRecovers(t *testing.T) {
	enabled := config.Boolean(true)
	usedPercent := uint64(90)
	measurements := 0
	s := &Scheduler{
		paths:              &paths.Paths{Data: "/data", Log: "/logs", Backup: "/backups"},
		diskAlerts:         make(map[string]time.Time),
		notificationConfig: config.NotifyConfig{DiskLow: config.NotificationDiskLowConfig{Enabled: &enabled, ThresholdPercent: 85, Repeat: "24h"}},
		filesystemIdentity: func(string) (string, error) { return "volume-1", nil },
		filesystemCapacity: func(string) (uint64, uint64, uint64, error) {
			measurements++
			free := uint64(100) - usedPercent
			return 100, free, free, nil
		},
	}
	var notified []map[string]string
	s.SetNotificationHandler(func(_ context.Context, event string, values map[string]string) error {
		if event != "disk_low" {
			t.Fatalf("notification event = %q, want disk_low", event)
		}
		notified = append(notified, values)
		return nil
	})

	if err := s.taskDiskCheck(context.Background()); err != nil {
		t.Fatalf("first disk check: %v", err)
	}
	if len(notified) != 1 || notified[0]["path"] != "/data" || notified[0]["used_percent"] != "90" || notified[0]["threshold_percent"] != "85" {
		t.Fatalf("first disk notification = %#v, want one alert for the first path on the shared volume", notified)
	}
	if measurements != 1 {
		t.Fatalf("measured %d paths on one volume, want one", measurements)
	}
	if err := s.taskDiskCheck(context.Background()); err != nil {
		t.Fatalf("repeated disk check: %v", err)
	}
	if len(notified) != 1 {
		t.Fatalf("repeat interval sent %d alerts, want one", len(notified))
	}

	s.notificationMu.Lock()
	s.diskAlerts["volume-1"] = time.Now().UTC().Add(-25 * time.Hour)
	s.notificationMu.Unlock()
	if err := s.taskDiskCheck(context.Background()); err != nil {
		t.Fatalf("expired repeat disk check: %v", err)
	}
	if len(notified) != 2 {
		t.Fatalf("expired repeat interval sent %d alerts, want two", len(notified))
	}

	usedPercent = 80
	if err := s.taskDiskCheck(context.Background()); err != nil {
		t.Fatalf("recovery disk check: %v", err)
	}
	if _, active := s.diskAlerts["volume-1"]; active {
		t.Fatal("disk alert state remained active at the recovery threshold")
	}
	usedPercent = 90
	if err := s.taskDiskCheck(context.Background()); err != nil {
		t.Fatalf("post-recovery disk check: %v", err)
	}
	if len(notified) != 3 {
		t.Fatalf("post-recovery disk check sent %d alerts, want a fresh alert", len(notified))
	}
}

func TestDatabaseCheckRepeatsAndResetsAfterRecovery(t *testing.T) {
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
	enabled := config.Boolean(true)
	s := &Scheduler{db: db, notificationConfig: config.NotifyConfig{DatabaseError: config.NotificationDatabaseErrorConfig{Enabled: &enabled, Failures: 2, Repeat: "24h"}}}
	var notified []map[string]string
	s.SetNotificationHandler(func(_ context.Context, event string, values map[string]string) error {
		if event != "database_error" {
			t.Fatalf("notification event = %q, want database_error", event)
		}
		notified = append(notified, values)
		return nil
	})

	s.db = nil
	for attempt := 0; attempt < 3; attempt++ {
		if err := s.taskDatabaseCheck(context.Background()); err != nil {
			t.Fatalf("database failure check %d: %v", attempt+1, err)
		}
	}
	if len(notified) != 1 || notified[0]["since"] == "" || notified[0]["error"] == "" {
		t.Fatalf("database alerts before repeat deadline = %#v, want one threshold alert", notified)
	}

	s.notificationMu.Lock()
	s.databaseLastAlert = time.Now().UTC().Add(-25 * time.Hour)
	s.notificationMu.Unlock()
	if err := s.taskDatabaseCheck(context.Background()); err != nil {
		t.Fatalf("database repeat check: %v", err)
	}
	if len(notified) != 2 {
		t.Fatalf("database alerts after repeat deadline = %d, want two", len(notified))
	}

	s.db = db
	if err := s.taskDatabaseCheck(context.Background()); err != nil {
		t.Fatalf("database recovery check: %v", err)
	}
	if s.databaseFailures != 0 || !s.databaseSince.IsZero() || !s.databaseLastAlert.IsZero() {
		t.Fatalf("database alert state after recovery = failures %d, since %v, last alert %v", s.databaseFailures, s.databaseSince, s.databaseLastAlert)
	}
	if len(notified) != 2 {
		t.Fatalf("database recovery sent an email; total alerts = %d", len(notified))
	}

	s.db = nil
	if err := s.taskDatabaseCheck(context.Background()); err != nil {
		t.Fatalf("database check after recovery: %v", err)
	}
	if s.databaseFailures != 1 || len(notified) != 2 {
		t.Fatalf("new database failure run = %d failures, %d alerts; want one failure and no new alert", s.databaseFailures, len(notified))
	}
}

func TestOperationalNotificationRepeatAndDisabledState(t *testing.T) {
	enabled := config.Boolean(false)
	s := &Scheduler{notificationConfig: config.NotifyConfig{DatabaseError: config.NotificationDatabaseErrorConfig{Enabled: &enabled, Failures: 1}}}
	calls := 0
	s.SetNotificationHandler(func(context.Context, string, map[string]string) error {
		calls++
		return nil
	})
	if err := s.taskDatabaseCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("disabled database notification made %d deliveries", calls)
	}
	if got := notificationRepeat("bad", 24*time.Hour); got != 24*time.Hour {
		t.Fatalf("invalid repeat fallback = %s", got)
	}
}

func TestInvalidScheduleFallsBackToHourlyAndMissingUpdateIsSafe(t *testing.T) {
	s := &Scheduler{tasks: make(map[string]*Task)}
	before := time.Now()
	next := s.calculateNextRun("not a cron schedule")
	if next.Before(before.Add(59*time.Minute)) || next.After(before.Add(61*time.Minute)) {
		t.Fatalf("invalid schedule fallback = %v, want about one hour", next.Sub(before))
	}
	s.updateNextRun("missing")
}

func TestCronScheduleHandlesListsRangesAndWeekdays(t *testing.T) {
	from := time.Date(2026, time.November, 23, 2, 59, 0, 0, time.UTC)
	next := nextCron("0 3 * * 1-5", from, time.UTC)
	want := time.Date(2026, time.November, 23, 3, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("next cron run = %v, want %v", next, want)
	}
	from = time.Date(2026, time.November, 23, 3, 1, 0, 0, time.UTC)
	next = nextCron("0 3 * * 1-5", from, time.UTC)
	want = time.Date(2026, time.November, 24, 3, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("next weekday run = %v, want %v", next, want)
	}
	if _, ok := cronField("1-10/3,20", 0, 59); !ok {
		t.Fatal("valid range, step, and list were rejected")
	}
}

func TestCronScheduleUsesConfiguredTimezoneAndFirstDSTOccurrence(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, time.November, 1, 4, 0, 0, 0, time.UTC)
	next := nextCron("30 1 * * *", from, location)
	want := time.Date(2026, time.November, 1, 5, 30, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("overlap cron run = %v, want first occurrence %v", next, want)
	}
}

func TestCronScheduleRunsAtFirstValidInstantForDSTGap(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, time.March, 8, 6, 59, 0, 0, time.UTC)
	next := nextCron("30 2 * * *", from, location)
	want := time.Date(2026, time.March, 8, 7, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("gap cron run = %v, want first valid instant %v", next, want)
	}
}

func TestCronScheduleUsesLocalWeekdayAcrossUTCDateBoundary(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, time.November, 23, 1, 30, 0, 0, time.UTC)
	next := nextCron("0 22 * * 1", from, location)
	want := time.Date(2026, time.November, 24, 3, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("Monday evening local cron = %v, want %v", next, want)
	}
}

func TestCallTaskContainsPanics(t *testing.T) {
	err := callTask(func(context.Context) error { panic("failure") }, context.Background())
	if err == nil || !strings.Contains(err.Error(), "failure") {
		t.Fatalf("panic result = %v, want recovered error", err)
	}
}

func TestConfiguredTaskRetryBackoff(t *testing.T) {
	attempts := 0
	waits := 0
	err := callTaskWithRetryPolicy(context.Background(), func(ctx context.Context) error {
		attempts++
		if attempts < 3 {
			return errors.New("transient")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("retry attempt has no configured timeout deadline")
		}
		return nil
	}, true, time.Hour, time.Hour, func(_ context.Context, delay time.Duration) error {
		waits++
		if delay != time.Hour*time.Duration(1<<uint(waits-1)) {
			t.Fatalf("retry delay = %v, wait %d", delay, waits)
		}
		return nil
	})
	if err != nil || attempts != 3 || waits != 2 {
		t.Fatalf("retry result = attempts %d, waits %d, error %v", attempts, waits, err)
	}
}

func TestConfiguredComplianceMode(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "server.yml")
	for _, test := range []struct {
		name string
		body string
		want bool
	}{
		{name: "disabled", body: "server:\n  compliance:\n    gdpr: false\n", want: false},
		{name: "enabled with boolean", body: "server:\n  compliance:\n    hipaa: true\n", want: true},
		{name: "enabled with supported truthy string", body: "server:\n  compliance:\n    gdpr: yes\n", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.WriteFile(filename, []byte(test.body), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := configuredComplianceMode(filename)
			if err != nil || got != test.want {
				t.Fatalf("configuredComplianceMode() = (%v, %v), want (%v, nil)", got, err, test.want)
			}
		})
	}
	if err := os.WriteFile(filename, []byte("server:\n  compliance:\n    gdpr: maybe\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := configuredComplianceMode(filename); err == nil {
		t.Fatal("configuredComplianceMode accepted an invalid compliance boolean")
	}
}

func TestReadBackupPasswordRequiresPrivateSecretsFile(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "secrets.yml")
	key := "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	encrypted, err := config.EncryptSecret(key, "secret-value")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte("server:\n  backup:\n    encryption_password: "+encrypted+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	password, err := readBackupPassword(filename, key)
	if err != nil || password != "secret-value" {
		t.Fatalf("readBackupPassword() = (%q, %v), want configured password", password, err)
	}
	if err := os.Chmod(filename, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readBackupPassword(filename, key); err == nil {
		t.Fatal("readBackupPassword accepted a group/world-readable secrets file")
	}
	if _, err := readBackupPassword(filepath.Join(t.TempDir(), "missing.yml"), key); err != nil {
		t.Fatalf("missing optional secrets file returned error: %v", err)
	}
}

func TestScheduledBackupWritesFullThenDailyIncremental(t *testing.T) {
	directory := schedulerProjectTempDir(t)
	configPath := filepath.Join(directory, "server.yml")
	databasePath := filepath.Join(directory, "server.db")
	contents := "server:\n  app_name: postelyra\n  admin_path: administration\n  backup:\n    disk_threshold: 100\ndb:\n  driver: sqlite\n  name: " + databasePath + "\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFiles(configPath)
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	appPaths := &paths.Paths{
		Config: filepath.Dir(configPath), Data: filepath.Join(directory, "data"),
		SSL: filepath.Join(directory, "ssl"), Backup: filepath.Join(directory, "backups"),
	}
	s.SetPaths(appPaths)
	s.SetAppVersion("1.2.3")
	s.registerBuiltInTasks()
	hourlyTask, err := s.TaskStatus("backup_hourly")
	if err != nil || hourlyTask.Enabled || hourlyTask.Schedule != "@hourly" {
		t.Fatalf("hourly task registration = %#v, %v", hourlyTask, err)
	}
	if err := s.taskBackupDaily(context.Background()); err != nil {
		t.Fatalf("first scheduled backup: %v", err)
	}
	fullFiles, err := filepath.Glob(filepath.Join(appPaths.Backup, "postelyra_backup_*.tar.gz"))
	if err != nil || len(fullFiles) != 1 {
		t.Fatalf("full backups = %v, err=%v", fullFiles, err)
	}
	previousFull := filepath.Join(appPaths.Backup, "postelyra_backup_2000-01-01.tar.gz")
	if err := os.Rename(fullFiles[0], previousFull); err != nil {
		t.Fatalf("move first full backup to prior-day name: %v", err)
	}
	if err := s.taskBackupDaily(context.Background()); err != nil {
		t.Fatalf("second scheduled backup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(appPaths.Backup, "postelyra-daily.tar.gz")); err != nil {
		t.Fatalf("daily incremental was not written: %v", err)
	}
	manifest, err := backup.Verify(context.Background(), filepath.Join(appPaths.Backup, "postelyra-daily.tar.gz"), "", backup.Limits{})
	if err != nil || manifest.Type != "incremental" || filepath.Base(manifest.BaseBackup) != filepath.Base(previousFull) {
		t.Fatalf("daily incremental manifest = %#v err=%v", manifest, err)
	}
	if err := s.taskBackupHourly(context.Background()); err != nil {
		t.Fatalf("hourly scheduled backup: %v", err)
	}
	hourly := filepath.Join(appPaths.Backup, "postelyra-hourly.tar.gz")
	hourlyManifest, err := backup.Verify(context.Background(), hourly, "", backup.Limits{})
	latestFull, latestErr := mostRecentFullBackup(context.Background(), appPaths.Backup, "")
	if err != nil || latestErr != nil || hourlyManifest.Type != "incremental" || filepath.Base(hourlyManifest.BaseBackup) != filepath.Base(latestFull) {
		t.Fatalf("hourly incremental manifest = %#v err=%v", hourlyManifest, err)
	}
}

func schedulerProjectTempDir(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(base, 0755); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(base, "postelyra-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}

func TestExternalTLSPathsExcludeFilesUnderSSLDirectory(t *testing.T) {
	appPaths := &paths.Paths{Config: "/etc/mail", SSL: "/etc/mail/ssl"}
	cfg := &config.Config{}
	cfg.Server.SSL.CertFile = "ssl/cert.pem"
	cfg.Server.SSL.KeyFile = "/etc/mail/private/key.pem"
	cert, key := externalTLSPaths(appPaths, cfg)
	if cert != "" || key != "/etc/mail/private/key.pem" {
		t.Fatalf("externalTLSPaths() = (%q, %q), want empty cert and external key", cert, key)
	}
}

func TestSchedulerStateAndHistoryPersistAcrossRestart(t *testing.T) {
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

	s, err := New(db)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	s.RegisterTask("test", "Test task", "@every 1h", func(context.Context) error { return nil }, true)
	task := s.tasks["test"]
	task.LastRun = time.Now().Add(-time.Minute)
	task.LastStatus = "success"
	task.RunCount = 3
	if err := s.saveTaskState(task, true); err != nil {
		t.Fatalf("saveTaskState: %v", err)
	}

	restarted, err := New(db)
	if err != nil {
		t.Fatalf("New after save: %v", err)
	}
	restarted.RegisterTask("test", "Test task", "@every 1h", func(context.Context) error { return nil }, true)
	got := restarted.tasks["test"]
	if got.RunCount != 3 || got.LastStatus != "success" || got.LastRun.Unix() != task.LastRun.Unix() {
		t.Fatalf("restored task state = %#v", got)
	}
	var count int
	if err := db.ReadServerRow(context.Background(), `SELECT COUNT(*) FROM scheduler_history WHERE task_id = 'test'`, nil, &count); err != nil || count != 1 {
		t.Fatalf("history count = %d, err = %v", count, err)
	}
}

func TestBuiltInTaskHandlersAndRegistration(t *testing.T) {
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
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	cveUpdated := false
	s.SetCVEUpdate(func(context.Context) error { cveUpdated = true; return nil })
	s.registerBuiltInTasks()
	for _, id := range []string{"session_cleanup", "token_cleanup", "healthcheck_self", "health_probe", "public_ip_refresh", "ssl_renewal", "geoip_update", "cve_update", "log_rotation", "backup_daily"} {
		if s.tasks[id] == nil {
			t.Errorf("required task %q was not registered", id)
		}
	}
	if s.tasks["health_probe"].Schedule != "@every 30s" || s.tasks["healthcheck_self"].Schedule != "@every 5m" {
		t.Fatalf("health task schedules = probe %q, self-check %q", s.tasks["health_probe"].Schedule, s.tasks["healthcheck_self"].Schedule)
	}
	if s.tasks["geoip_update"].Enabled {
		t.Fatal("GeoIP task should be disabled without a manager")
	}
	if err := s.taskCVEUpdate(context.Background()); err != nil || !cveUpdated {
		t.Fatalf("taskCVEUpdate invoked = %v, err = %v", cveUpdated, err)
	}
	if err := s.taskGeoIPUpdate(context.Background()); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("taskGeoIPUpdate error = %v, want unavailable manager", err)
	}
	if err := s.taskHealthCheck(context.Background()); err != nil {
		t.Fatalf("taskHealthCheck: %v", err)
	}
	checked := false
	s.SetSelfHealthCheck(func(context.Context) error { checked = true; return nil })
	if err := s.taskSelfHealthCheck(context.Background()); err != nil || !checked {
		t.Fatalf("taskSelfHealthCheck invoked = %v, err = %v", checked, err)
	}
	var refreshed bool
	s.refreshPublicIP = func(context.Context) error { refreshed = true; return nil }
	if err := s.taskPublicIPRefresh(context.Background()); err != nil {
		t.Fatalf("taskPublicIPRefresh: %v", err)
	}
	if !refreshed {
		t.Fatal("public IP refresh task did not invoke its manager")
	}
}

func TestRunTaskPersistsSuccessAndFailureAndCleanupHandlers(t *testing.T) {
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
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	metrics, err := appmetrics.New(appmetrics.Options{ProjectName: "postelyra"})
	if err != nil {
		t.Fatal(err)
	}
	s.SetMetrics(metrics)
	successObserved := false
	s.SetTaskSuccessHandler(func(_ context.Context, task Task) {
		successObserved = task.ID == "successful" && task.LastStatus == "success"
	})
	s.RegisterTask("successful", "Successful", "@every 1h", func(context.Context) error { return nil }, true)
	s.runTask(s.tasks["successful"])
	if task := s.tasks["successful"]; task.LastStatus != "success" || task.RunCount != 1 || task.FailCount != 0 {
		t.Fatalf("successful task state = %#v", task)
	}
	if !successObserved {
		t.Fatal("successful task handler was not notified")
	}
	failureObserved := false
	s.SetTaskFailureHandler(func(_ context.Context, task Task, err error) {
		failureObserved = task.ID == "failed" && errors.Is(err, context.DeadlineExceeded)
	})
	s.RegisterTask("failed", "Failed", "@every 1h", func(context.Context) error { return context.DeadlineExceeded }, true)
	s.runTask(s.tasks["failed"])
	if task := s.tasks["failed"]; task.LastStatus != "failed" || task.FailCount != 1 || task.LastError == "" {
		t.Fatalf("failed task state = %#v", task)
	}
	if !failureObserved {
		t.Fatal("failed task handler was not notified")
	}
	if got := testutil.ToFloat64(metrics.SchedulerTasks.WithLabelValues("successful", "success")); got != 1 {
		t.Errorf("successful scheduler metric = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.SchedulerTasks.WithLabelValues("failed", "error")); got != 1 {
		t.Errorf("failed scheduler metric = %v, want 1", got)
	}

	cutoff := time.Now().Add(-time.Hour).Unix()
	if _, err := db.WriteServerExec(context.Background(), `INSERT INTO admin_sessions (id, admin_id, ip_address, expires_at) VALUES ('expired-admin', 1, '127.0.0.1', ?)`, cutoff); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO user_sessions (id, user_id, ip_address, expires_at) VALUES ('expired-user', 1, '127.0.0.1', ?)`, cutoff); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, expires_at) VALUES ('user', 1, 'expired', 'hash', 'prefix', ?)`, cutoff); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO password_resets (token_hash, user_type, user_id, expires_at) VALUES ('reset-hash', 'user', 1, ?)`, cutoff); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteUsersExec(context.Background(), `INSERT INTO email_verifications (token_hash, user_type, user_id, email, expires_at) VALUES ('email-hash', 'user', 1, 'u@example.test', ?)`, cutoff); err != nil {
		t.Fatal(err)
	}
	if err := s.taskSessionCleanup(context.Background()); err != nil {
		t.Fatalf("taskSessionCleanup: %v", err)
	}
	if err := s.taskTokenCleanup(context.Background()); err != nil {
		t.Fatalf("taskTokenCleanup: %v", err)
	}
	for _, query := range []struct {
		server bool
		table  string
	}{{true, "admin_sessions"}, {false, "user_sessions"}, {false, "tokens"}, {false, "password_resets"}, {false, "email_verifications"}} {
		var count int
		statement := "SELECT COUNT(*) FROM " + query.table
		var err error
		if query.server {
			err = db.ReadServerRow(context.Background(), statement, nil, &count)
		} else {
			err = db.ReadUsersRow(context.Background(), statement, nil, &count)
		}
		if err != nil || count != 0 {
			t.Errorf("%s remaining rows = %d, err = %v", query.table, count, err)
		}
	}
}
