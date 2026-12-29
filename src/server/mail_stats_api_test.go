package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestMailStatsAPIReturnsRequestedPeriodAndOperatorOnlyData(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.AdminPath = "administration"
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Unix()
	for _, row := range []struct {
		stamp, sent, received, delivered, rejected, bounced, deferred, spam, virus, size int64
	}{
		{now, 5, 7, 8, 9, 1, 2, 3, 4, 4096},
		{now - int64(40*24*time.Hour/time.Second), 50, 70, 80, 90, 10, 20, 30, 40, 40960},
	} {
		if _, err := testUsersStore(t, db).Exec(`INSERT INTO mail_stats_hourly (mail_server_id,hour_timestamp,sent_count,received_count,delivered_count,rejected_count,bounced_count,deferred_count,spam_count,virus_count,total_size_bytes) VALUES (1,?,?,?,?,?,?,?,?,?,?)`, row.stamp, row.sent, row.received, row.delivered, row.rejected, row.bounced, row.deferred, row.spam, row.virus, row.size); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	s.mailQueue = &testMailQueue{entries: []MailQueueEntry{{ID: "ABC123"}, {ID: "DEF456"}}}
	request := func(path, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Authorization", token)
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, r)
		return w
	}
	response := request("/api/v1/mail/stats?period=7d", "Bearer adm_test-token")
	if response.Code != http.StatusOK {
		t.Fatalf("mail stats = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var body struct {
		Data struct {
			Period    string    `json:"period"`
			QueueSize int       `json:"queue_size"`
			Delivery  mailStats `json:"delivery"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data.Period != "7d" || body.Data.QueueSize != 2 || body.Data.Delivery.SentCount != 5 || body.Data.Delivery.DeliveredCount != 8 || body.Data.Delivery.RejectedCount != 9 || body.Data.Delivery.SpamCount != 3 || body.Data.Delivery.VirusCount != 4 {
		t.Fatalf("mail stats data = %#v", body.Data)
	}
	spam := request("/api/v1/mail/stats/spam?period=7d", "Bearer adm_test-token")
	if spam.Code != http.StatusOK || !strings.Contains(compactJSONBody(spam.Body.Bytes()), `"spam_count":3`) || !strings.Contains(compactJSONBody(spam.Body.Bytes()), `"virus_count":4`) {
		t.Fatalf("spam stats = %d %s", spam.Code, compactJSONBody(spam.Body.Bytes()))
	}
	if defaultPeriod := request("/api/v1/mail/stats", "Bearer adm_test-token"); defaultPeriod.Code != http.StatusOK || !strings.Contains(compactJSONBody(defaultPeriod.Body.Bytes()), `"period":"24h"`) {
		t.Fatalf("default stats period = %d %s", defaultPeriod.Code, compactJSONBody(defaultPeriod.Body.Bytes()))
	}
	if invalid := request("/api/v1/mail/stats?period=all", "Bearer adm_test-token"); invalid.Code != http.StatusBadRequest {
		t.Fatalf("unsupported stats period = %d %s", invalid.Code, compactJSONBody(invalid.Body.Bytes()))
	}
	if denied := request("/api/v1/mail/stats?period=all", "Bearer usr_rw-token"); denied.Code != http.StatusForbidden {
		t.Fatalf("user-token stats access = %d %s", denied.Code, compactJSONBody(denied.Body.Bytes()))
	}
}

func TestRequestedMailStatsPeriodBounds(t *testing.T) {
	now := time.Date(2026, time.November, 26, 12, 0, 0, 0, time.UTC)
	for periodValue, duration := range map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour} {
		period, since, err := requestedMailStatsPeriod(periodValue, now)
		if err != nil || period != periodValue || since != now.Add(-duration).Unix() {
			t.Errorf("requestedMailStatsPeriod(%s) = %q, %d, %v", periodValue, period, since, err)
		}
	}
	if period, since, err := requestedMailStatsPeriod("", now); err != nil || period != "24h" || since != now.Add(-24*time.Hour).Unix() {
		t.Fatalf("requestedMailStatsPeriod(default) = %q, %d, %v", period, since, err)
	}
	for _, invalid := range []string{"all", "1d", "366d", "not-a-period"} {
		if _, _, err := requestedMailStatsPeriod(invalid, now); err == nil {
			t.Errorf("requestedMailStatsPeriod(%q) unexpectedly succeeded", invalid)
		}
	}
}

func TestAdminMailStatsPageRequiresPeriodAndRendersTotals(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.AdminPath = "administration"
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO mail_stats_hourly (mail_server_id,hour_timestamp,sent_count,received_count,delivered_count,rejected_count,bounced_count,deferred_count,spam_count,virus_count,total_size_bytes) VALUES (1,?,?,?,?,?,?,?,?,?,?)`, time.Now().UTC().Unix(), 8, 9, 987654, 654321, 1, 2, 3, 4, 5120); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	s.mailQueue = &testMailQueue{entries: []MailQueueEntry{{ID: "ABC123"}}}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/mail/stats?period=30d", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	for _, value := range []string{"Mail statistics", "8", "9", "987,654", "654,321", "5,120", "1"} {
		if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), value) {
			t.Fatalf("mail stats page missing %q: %d %s", value, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
	defaultPageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/mail/stats", nil)
	defaultPageRequest.Header.Set("X-Test-Identity", "admin")
	defaultPageRequest.Header.Set("Accept", "text/html")
	defaultPageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(defaultPageResponse, defaultPageRequest)
	if defaultPageResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(defaultPageResponse.Body.Bytes()), "<option value=\"24h\" selected") || !strings.Contains(compactJSONBody(defaultPageResponse.Body.Bytes()), "<dt>Period</dt>") || !strings.Contains(compactJSONBody(defaultPageResponse.Body.Bytes()), "<dd>24h</dd>") {
		t.Fatalf("default mail stats page = %d %s", defaultPageResponse.Code, compactJSONBody(defaultPageResponse.Body.Bytes()))
	}
	textRequest := httptest.NewRequest(http.MethodGet, "/server/administration/mail/stats?period=30d", nil)
	textRequest.Header.Set("X-Test-Identity", "admin")
	textRequest.Header.Set("Accept", "text/plain")
	textResponse := httptest.NewRecorder()
	s.router.ServeHTTP(textResponse, textRequest)
	if textResponse.Code != http.StatusOK || !strings.Contains(textResponse.Header().Get("Content-Type"), "text/html") ||
		!strings.Contains(compactJSONBody(textResponse.Body.Bytes()), "<dd>8</dd>") || !strings.Contains(compactJSONBody(textResponse.Body.Bytes()), "<dd>1</dd>") {
		t.Fatalf("admin mail stats page for text client = %d %s %s", textResponse.Code, textResponse.Header().Get("Content-Type"), compactJSONBody(textResponse.Body.Bytes()))
	}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/mail/stats", strings.NewReader("csrf_token=csrf&period=7d"))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	redirect := httptest.NewRecorder()
	s.router.ServeHTTP(redirect, post)
	if redirect.Code != http.StatusSeeOther || !strings.Contains(redirect.Header().Get("Location"), "period=7d") {
		t.Fatalf("mail stats period form redirect = %d %q", redirect.Code, redirect.Header().Get("Location"))
	}
}
