package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestDefaultDailyMailReportUsesAdministratorAtOneAM(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Scheduler.Timezone = "UTC"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	settings := s.readMailReportSettings(context.Background())
	if !settings.Enabled || settings.Hour != 1 || settings.Minute != 0 || settings.Timezone != "UTC" || settings.MetricsRetentionDays != 365 || len(settings.Recipients) != 1 || settings.Recipients[0] != "administrator" {
		t.Fatalf("default daily mail report settings = %#v", settings)
	}
}

func TestDailyMailReportRejectsMalformedScheduleFormValues(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Scheduler.Timezone = "UTC"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	cases := []struct {
		name string
		form string
	}{
		{name: "invalid enabled value", form: "enabled=perhaps&hour=1&minute=0"},
		{name: "invalid hour", form: "enabled=on&hour=invalid&minute=0"},
		{name: "invalid minute", form: "enabled=on&hour=1&minute=invalid"},
		{name: "invalid metrics retention", form: "enabled=on&hour=1&minute=0&metrics_retention_days=29"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/server/administration/mail/reports", strings.NewReader("csrf_token=csrf&"+test.form+"&timezone=UTC&recipients=administrator"))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			response := httptest.NewRecorder()
			s.handleAdminMailReports(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("malformed schedule form status = %d, want %d", response.Code, http.StatusBadRequest)
			}
		})
	}
}

func TestDailyMailReportPersistsAggregatesAndPendingRecipients(t *testing.T) {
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
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.Timezone = location.String()
	day := time.Date(2026, time.December, 10, 0, 0, 0, 0, location)
	if _, err := usersExec(context.Background(), db, `INSERT INTO mail_stats_hourly(mail_server_id,hour_timestamp,sent_count,received_count,delivered_count,rejected_count,bounced_count,deferred_count,spam_count,virus_count,total_size_bytes) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, 1, day.Add(12*time.Hour).Unix(), 4, 5, 6, 7, 1, 2, 3, 1, 4096); err != nil {
		t.Fatal(err)
	}
	for _, event := range []struct {
		typeName string
		count    int
		bytes    int64
	}{{"accepted", 4, 1024}, {"delivered", 6, 0}, {"rejected", 7, 0}, {"bounced", 1, 0}, {"deferred", 2, 0}} {
		for i := 0; i < event.count; i++ {
			id := event.typeName + "_report_" + strconv.Itoa(i)
			if _, err := usersExec(context.Background(), db, `INSERT INTO mail_delivery_events(event_id,message_id,org_id,type,recipient,byte_count,occurred_at) VALUES(?,?,?,?,?,?,?)`, id, "message_"+id, 1, event.typeName, "recipient@example.test", event.bytes, day.Add(12*time.Hour).Unix()); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, outside := range []time.Time{day.Add(-time.Hour), day.AddDate(0, 0, 1)} {
		if _, err := usersExec(context.Background(), db, `INSERT INTO mail_stats_hourly(mail_server_id,hour_timestamp,sent_count,total_size_bytes) VALUES(1,?,999,999999)`, outside.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	for _, sample := range []struct {
		at, depth, bytes, age int64
	}{{day.Add(time.Hour).Unix(), 4, 1024, 120}, {day.Add(12 * time.Hour).Unix(), 9, 3072, 300}, {day.AddDate(0, 0, 1).Unix(), 100, 100000, 9999}} {
		if _, err := usersExec(context.Background(), db, `INSERT INTO mail_queue_samples(sampled_at,queue_depth,queued_bytes,oldest_age_seconds) VALUES(?,?,?,?)`, sample.at, sample.depth, sample.bytes, sample.age); err != nil {
			t.Fatal(err)
		}
	}
	for _, sample := range []struct {
		at                          int64
		databaseStatus, cacheStatus string
		diskStatus, schedulerStatus string
	}{{day.Add(time.Hour).Unix(), "ok", "ok", "ok", "ok"}, {day.Add(12 * time.Hour).Unix(), "error", "ok", "ok", "error"}, {day.AddDate(0, 0, 1).Unix(), "error", "error", "error", "error"}} {
		if _, err := usersExec(context.Background(), db, `INSERT INTO mail_service_health_samples(node_id,sampled_at,database_status,cache_status,disk_status,scheduler_status) VALUES(?,?,?,?,?,?)`, "mail-1", sample.at, sample.databaseStatus, sample.cacheStatus, sample.diskStatus, sample.schedulerStatus); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.storeMailReportSettings(context.Background(), mailReportSettings{Enabled: true, Hour: 1, Timezone: location.String(), Recipients: []string{"administrator", "ops@example.test"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.storeDailyMailReport(context.Background(), day, location); err != nil {
		t.Fatal(err)
	}
	if _, err := usersExec(context.Background(), db, `INSERT INTO mail_stats_hourly(mail_server_id,hour_timestamp,sent_count) VALUES(1,?,1000)`, day.Add(13*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := s.storeDailyMailReport(context.Background(), day, location); err != nil {
		t.Fatal(err)
	}
	var reportDate string
	var sent, received, delivered, rejected, bounced, deferred, spam, virus, bytes, queueSamples, queueDepthMaximum, queuedBytesMaximum, oldestQueueAgeMaximum, healthSamples, databaseErrors, cacheErrors, diskErrors, schedulerErrors int64
	var queueDepthAverage, queuedBytesAverage float64
	if err := usersRow(context.Background(), db, `SELECT report_date,JSON_EXTRACT(stats_json,'$.Sent'),JSON_EXTRACT(stats_json,'$.Received'),JSON_EXTRACT(stats_json,'$.Delivered'),JSON_EXTRACT(stats_json,'$.Rejected'),JSON_EXTRACT(stats_json,'$.Bounced'),JSON_EXTRACT(stats_json,'$.Deferred'),JSON_EXTRACT(stats_json,'$.Spam'),JSON_EXTRACT(stats_json,'$.Virus'),JSON_EXTRACT(stats_json,'$.Bytes'),JSON_EXTRACT(stats_json,'$.QueueSamples'),JSON_EXTRACT(stats_json,'$.QueueDepthAverage'),JSON_EXTRACT(stats_json,'$.QueueDepthMaximum'),JSON_EXTRACT(stats_json,'$.QueuedBytesAverage'),JSON_EXTRACT(stats_json,'$.QueuedBytesMaximum'),JSON_EXTRACT(stats_json,'$.OldestQueueAgeSecondsMaximum'),JSON_EXTRACT(stats_json,'$.HealthSamples'),JSON_EXTRACT(stats_json,'$.DatabaseErrorSamples'),JSON_EXTRACT(stats_json,'$.CacheErrorSamples'),JSON_EXTRACT(stats_json,'$.DiskErrorSamples'),JSON_EXTRACT(stats_json,'$.SchedulerErrorSamples') FROM mail_daily_reports`).Scan(&reportDate, &sent, &received, &delivered, &rejected, &bounced, &deferred, &spam, &virus, &bytes, &queueSamples, &queueDepthAverage, &queueDepthMaximum, &queuedBytesAverage, &queuedBytesMaximum, &oldestQueueAgeMaximum, &healthSamples, &databaseErrors, &cacheErrors, &diskErrors, &schedulerErrors); err != nil {
		t.Fatal(err)
	}
	if reportDate != "2026-12-10" || sent != 4 || received != 5 || delivered != 6 || rejected != 7 || bounced != 1 || deferred != 2 || spam != 3 || virus != 1 || bytes != 4096 || queueSamples != 2 || queueDepthAverage != 6.5 || queueDepthMaximum != 9 || queuedBytesAverage != 2048 || queuedBytesMaximum != 3072 || oldestQueueAgeMaximum != 300 || healthSamples != 2 || databaseErrors != 1 || cacheErrors != 0 || diskErrors != 0 || schedulerErrors != 1 {
		t.Fatalf("report date=%q sent=%d received=%d delivered=%d rejected=%d bounced=%d deferred=%d spam=%d virus=%d bytes=%d queue_samples=%d queue_depth_average=%f queue_depth_maximum=%d queued_bytes_average=%f queued_bytes_maximum=%d oldest_queue_age_maximum=%d health_samples=%d database_errors=%d cache_errors=%d disk_errors=%d scheduler_errors=%d", reportDate, sent, received, delivered, rejected, bounced, deferred, spam, virus, bytes, queueSamples, queueDepthAverage, queueDepthMaximum, queuedBytesAverage, queuedBytesMaximum, oldestQueueAgeMaximum, healthSamples, databaseErrors, cacheErrors, diskErrors, schedulerErrors)
	}
	var deliveryCount int
	if err := usersRow(context.Background(), db, `SELECT COUNT(*) FROM mail_daily_report_deliveries WHERE report_date=? AND status='pending'`, reportDate).Scan(&deliveryCount); err != nil {
		t.Fatal(err)
	}
	if deliveryCount != 2 {
		t.Fatalf("pending delivery count = %d, want 2", deliveryCount)
	}
}

func TestDailyMailReportUsesDSTAwareLocalDayBoundaries(t *testing.T) {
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
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.storeMailReportSettings(context.Background(), mailReportSettings{Enabled: true, Hour: 1, Timezone: location.String(), Recipients: []string{"administrator"}}); err != nil {
		t.Fatal(err)
	}
	for _, day := range []time.Time{
		time.Date(2026, time.March, 8, 0, 0, 0, 0, location),
		time.Date(2026, time.November, 1, 0, 0, 0, 0, location),
	} {
		boundary := time.Date(day.Year(), day.Month(), day.Day()+1, 0, 0, 0, 0, location)
		for index, row := range []struct {
			timestamp time.Time
			count     int64
		}{{boundary.Add(-time.Hour), 2}, {boundary, 1}} {
			for count := int64(0); count < row.count; count++ {
				id := day.Format("20060102") + "_" + strconv.Itoa(index) + "_" + strconv.Itoa(int(count))
				if _, err := usersExec(context.Background(), db, `INSERT INTO mail_delivery_events(event_id,message_id,org_id,type,recipient,occurred_at) VALUES(?,?,?,?,?,?)`, id, "message_"+id, 1, "accepted", "recipient@example.test", row.timestamp.Unix()); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := usersExec(context.Background(), db, `INSERT INTO mail_stats_hourly(mail_server_id,hour_timestamp,sent_count) VALUES(1,?,?)`, row.timestamp.Unix(), row.count); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.storeDailyMailReport(context.Background(), day, location); err != nil {
			t.Fatal(err)
		}
		var sent int64
		if err := usersRow(context.Background(), db, `SELECT JSON_EXTRACT(stats_json,'$.Sent') FROM mail_daily_reports WHERE report_date=?`, day.Format("2006-01-02")).Scan(&sent); err != nil {
			t.Fatal(err)
		}
		if sent != 2 {
			t.Fatalf("report for %s sent count = %d, want 2", day.Format("2006-01-02"), sent)
		}
	}
}

func TestMailGraphsAggregateClusterNodesByHour(t *testing.T) {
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
	hour := time.Now().UTC().Truncate(time.Hour).Unix()
	for _, row := range []struct {
		serverID, sent, received, delivered, rejected, bounced, deferred, spam, virus, bytes int64
	}{{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, {2, 11, 12, 13, 14, 15, 16, 17, 18, 19}} {
		if _, err := usersExec(context.Background(), db, `INSERT INTO mail_stats_hourly(mail_server_id,hour_timestamp,sent_count,received_count,delivered_count,rejected_count,bounced_count,deferred_count,spam_count,virus_count,total_size_bytes) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, row.serverID, hour, row.sent, row.received, row.delivered, row.rejected, row.bounced, row.deferred, row.spam, row.virus, row.bytes); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	points, err := s.readMailGraphPoints(context.Background(), hour-7*24*60*60)
	if err != nil {
		t.Fatal(err)
	}
	if len(points) != 1 {
		t.Fatalf("cluster graph points = %d, want one hourly aggregate", len(points))
	}
	want := mailStatsGraphPoint{Timestamp: hour, Sent: 13, Received: 15, Delivered: 17, Rejected: 19, Bounced: 21, Deferred: 23, Spam: 25, Virus: 27, Bytes: 29}
	if points[0] != want {
		t.Fatalf("cluster graph point = %#v, want %#v", points[0], want)
	}
}

func TestDailyMailReportUsesEventTimeForFractionalTimezoneBoundary(t *testing.T) {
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
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	location, err := time.LoadLocation("Asia/Kathmandu")
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, time.January, 2, 0, 0, 0, 0, location)
	boundary := time.Date(day.Year(), day.Month(), day.Day()+1, 0, 0, 0, 0, location)
	for _, event := range []struct {
		id string
		at time.Time
	}{{"fractional_inside", boundary.Add(-time.Minute)}, {"fractional_outside", boundary}} {
		if _, err := usersExec(context.Background(), db, `INSERT INTO mail_delivery_events(event_id,message_id,org_id,type,recipient,occurred_at) VALUES(?,?,?,?,?,?)`, event.id, "message_"+event.id, 1, "accepted", "recipient@example.test", event.at.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.storeDailyMailReport(context.Background(), day, location); err != nil {
		t.Fatal(err)
	}
	var sent int64
	if err := usersRow(context.Background(), db, `SELECT JSON_EXTRACT(stats_json,'$.Sent') FROM mail_daily_reports WHERE report_date=?`, day.Format("2006-01-02")).Scan(&sent); err != nil {
		t.Fatal(err)
	}
	if sent != 1 {
		t.Fatalf("report for fractional-offset timezone sent count = %d, want 1", sent)
	}
}

func TestDailyMailReportRunRequiresStoreAndQueuesBeforeSMTPFailure(t *testing.T) {
	if err := (&Server{}).runDailyMailReport(context.Background()); err == nil || !strings.Contains(err.Error(), "store is unavailable") {
		t.Fatalf("report without a store error = %v", err)
	}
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
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	err = s.runDailyMailReport(context.Background())
	if err == nil || !strings.Contains(err.Error(), "SMTP transport is unavailable") {
		t.Fatalf("report without SMTP transport error = %v", err)
	}
	var reports, pending int
	if err := usersRow(context.Background(), db, `SELECT COUNT(*) FROM mail_daily_reports`).Scan(&reports); err != nil {
		t.Fatal(err)
	}
	if err := usersRow(context.Background(), db, `SELECT COUNT(*) FROM mail_daily_report_deliveries WHERE status='pending'`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if reports != 1 || pending != 1 {
		t.Fatalf("durable report/delivery counts = %d/%d, want 1/1", reports, pending)
	}
}

func TestMailReportsAPIListsAndLooksUpReports(t *testing.T) {
	s := &Server{}
	response := httptest.NewRecorder()
	s.handleMailReportsAPI(response, httptest.NewRequest(http.MethodGet, "/reports", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing store status = %d", response.Code)
	}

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
	s = NewWithAuthenticator(cfg, db, panelTestAuth{})
	requestWithDate := func(date string) *http.Request {
		request := httptest.NewRequest(http.MethodGet, "/reports/"+date, nil)
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("date", date)
		return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	}
	response = httptest.NewRecorder()
	s.handleMailReportsAPI(response, requestWithDate("2026-13-99"))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid date status = %d, want %d", response.Code, http.StatusBadRequest)
	}
	response = httptest.NewRecorder()
	s.handleMailReportsAPI(response, requestWithDate("2026-12-10"))
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing date status = %d, want %d", response.Code, http.StatusNotFound)
	}
	if err := s.storeDailyMailReport(context.Background(), time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), time.UTC); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	s.handleMailReportsAPI(response, httptest.NewRequest(http.MethodGet, "/reports", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "2026-12-10") {
		t.Fatalf("report list response = %d %q", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	s.handleMailReportsAPI(response, requestWithDate("2026-12-10"))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "2026-12-10") {
		t.Fatalf("report detail response = %d %q", response.Code, response.Body.String())
	}
	page := httptest.NewRecorder()
	s.handleAdminMailReports(page, httptest.NewRequest(http.MethodGet, "/server/administration/mail/reports", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Daily mail reports") || !strings.Contains(page.Body.String(), "2026-12-10") {
		t.Fatalf("daily reports page = %d %q", page.Code, page.Body.String())
	}
	graphs := httptest.NewRecorder()
	s.handleAdminMailGraphs(graphs, httptest.NewRequest(http.MethodGet, "/server/administration/mail/graphs", nil))
	if graphs.Code != http.StatusOK || !strings.Contains(graphs.Body.String(), "Mail graphs") {
		t.Fatalf("mail graphs page = %d %q", graphs.Code, graphs.Body.String())
	}
}
