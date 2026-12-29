package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestAdminMaintenancePageReportsDetectedFailureAndRecovery(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.setMaintenanceFailure("file_write", "Required application directory cannot be written", false)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/maintenance", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	body := compactJSONBody(response.Body.Bytes())
	if response.Code != http.StatusOK || !strings.Contains(body, "Critical failure detected: Database connection is unavailable") || !strings.Contains(body, "background health monitor retries on the configured interval") {
		t.Fatalf("GET maintenance page = %d %s", response.Code, body)
	}
}

func TestDatabaseMaintenanceStartupExposesOnlyHealthAndReadOnlyDashboard(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	s := NewDatabaseMaintenanceServer(cfg)
	dashboard := httptest.NewRequest(http.MethodGet, "/server/administration/maintenance", nil)
	dashboard.Header.Set("Accept", "text/html")
	dashboardResponse := httptest.NewRecorder()
	s.router.ServeHTTP(dashboardResponse, dashboard)
	if dashboardResponse.Code != http.StatusOK || !strings.Contains(dashboardResponse.Body.String(), "Database connection is unavailable") {
		t.Fatalf("database maintenance dashboard = %d %s", dashboardResponse.Code, compactJSONBody(dashboardResponse.Body.Bytes()))
	}
	health := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	healthResponse := httptest.NewRecorder()
	s.router.ServeHTTP(healthResponse, health)
	if healthResponse.Code != http.StatusServiceUnavailable || !strings.Contains(compactJSONBody(healthResponse.Body.Bytes()), `"reason":"database_connection"`) {
		t.Fatalf("database maintenance health = %d %s", healthResponse.Code, compactJSONBody(healthResponse.Body.Bytes()))
	}
	blocked := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/settings", strings.NewReader(`{}`))
	blockedResponse := httptest.NewRecorder()
	s.router.ServeHTTP(blockedResponse, blocked)
	if blockedResponse.Code != http.StatusServiceUnavailable || blockedResponse.Header().Get("X-Maintenance-Mode") != "true" {
		t.Fatalf("database maintenance mutation = %d headers=%v body=%s", blockedResponse.Code, blockedResponse.Header(), compactJSONBody(blockedResponse.Body.Bytes()))
	}
}

func TestDatabaseMaintenanceRecoveryRequestsSupervisedRestart(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "1ms"
	s := NewDatabaseMaintenanceServer(cfg)
	s.SetDatabaseRecoveryCheck(func(ctx context.Context) error { return nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.monitorCriticalComponents(ctx)
	deadline := time.After(time.Second)
	for !s.ServiceRestartRequested() {
		select {
		case <-deadline:
			t.Fatal("database recovery did not request a supervised restart")
		case <-time.After(time.Millisecond):
		}
	}
}

func TestMaintenanceDiagnosticsRemainAvailableWhenDatabaseIsUnavailable(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.setMaintenanceFailure("users_database_connection", "Users database connection is unavailable", false)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/maintenance", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Database connection is unavailable") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Automatic database health checks") {
		t.Fatalf("maintenance diagnostics during database outage = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestMaintenanceDashboardRemainsReadOnlyWhenDatabaseAuthenticationIsUnavailable(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.setMaintenanceFailure("database_connection", "Database connection is unavailable", false)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/maintenance", nil)
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(compactJSONBody(response.Body.Bytes()), "server.yml") {
		t.Fatalf("read-only dashboard during database failure = %d, body %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestDatabaseUnavailableMaintenanceAllowsOnlyHealthAndUserDatabaseDashboard(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := New(cfg, nil)
	s.setMaintenanceFailure("users_database_connection", "Users database connection is unavailable", false)
	for _, path := range []string{"/server/healthz", "/api/v1/server/healthz"} {
		s = New(cfg, nil)
		s.setMaintenanceFailure("users_database_connection", "Users database connection is unavailable", false)
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET %s during database outage = %d, want health response 503", path, response.Code)
		}
	}
	s = New(cfg, nil)
	s.setMaintenanceFailure("users_database_connection", "Users database connection is unavailable", false)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("X-Maintenance-Reason") != "users_database_connection" {
		t.Fatalf("public API read during user database outage = %d, headers %#v", response.Code, response.Header())
	}
}

func TestMaintenanceKeepsReadRoutesAvailableWhenOneDatabaseRemainsHealthy(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	if err := db.CloseUsers(); err != nil {
		t.Fatal(err)
	}
	s.setMaintenanceFailure("users_database_connection", "Users database connection is unavailable", false)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/help", nil)
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code == http.StatusServiceUnavailable {
		t.Fatalf("public read route was blocked while server database remained healthy: %s", compactJSONBody(response.Body.Bytes()))
	}
}

func TestDetectedMaintenanceRejectsWriteRequests(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.setMaintenanceFailure("database_connection", "Database connection is unavailable", false)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mail/domains", strings.NewReader(`{"domain":"example.test"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Retry-After") != "30" || response.Header().Get("X-Maintenance-Mode") != "true" {
		t.Fatalf("POST during maintenance = status %d headers %#v", response.Code, response.Header())
	}
	if got := compactJSONBody(response.Body.Bytes()); !strings.Contains(got, `"error":"MAINTENANCE"`) || !strings.Contains(got, `"details"`) {
		t.Fatalf("maintenance response = %s", got)
	}
}

func TestDetectedDatabaseFailureRejectsWritesAndExposesReason(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.setMaintenanceFailure("database_connection", "Database connection is unavailable", false)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mail/domains", strings.NewReader(`{"domain":"example.test"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("X-Maintenance-Reason") != "database_connection" {
		t.Fatalf("POST during detected database failure = status %d headers %#v", response.Code, response.Header())
	}
	if body := compactJSONBody(response.Body.Bytes()); !strings.Contains(body, "database_connection") || !strings.Contains(body, `"self_healing":true`) {
		t.Fatalf("maintenance response = %s", body)
	}
}

func TestExhaustedMaintenanceReportsSelfHealingDisabledOnWrites(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Maintenance.SelfHealing.MaxAttempts = 1
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.setMaintenanceFailure("database_connection", "Database connection is unavailable", true)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mail/domains", strings.NewReader(`{"domain":"example.test"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"self_healing":false`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"exhausted":true`) {
		t.Fatalf("write during exhausted maintenance = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestMaintenanceRetryLimitStopsFurtherAttempts(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Maintenance.SelfHealing.MaxAttempts = 1
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.setMaintenanceFailure("database_connection", "Database connection is unavailable", false)
	s.setMaintenanceFailure("database_connection", "Database connection is unavailable", true)
	s.setMaintenanceFailure("database_connection", "Database connection is unavailable", true)
	state := s.maintenanceSnapshot()
	if state.Attempts != 1 || !state.Exhausted || !state.NextAttempt.IsZero() {
		t.Fatalf("maintenance state after reaching retry limit = %#v", state)
	}
	s.clearMaintenanceFailure()
	if recovered := s.maintenanceSnapshot(); !recovered.Exhausted || recovered.Attempts != 1 {
		t.Fatalf("maintenance exhaustion cleared without restart: %#v", recovered)
	}
	if summary := maintenanceRecoverySummary(state, cfg, "en"); !strings.Contains(summary, "stopped after 1 failed attempt") || !strings.Contains(summary, "restart the service") {
		t.Fatalf("maintenance recovery summary = %q", summary)
	}
}

func TestMaintenanceHealthIncludesNullRetryTimestampsBeforeFirstAttempt(t *testing.T) {
	s := New(&config.Config{}, nil)
	s.maintenance = maintenanceState{Reason: "database_connection", Message: "Database is unavailable", Since: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	response := s.buildHealthResponse(context.Background(), "maintenance", "error", "ok", "ok", "ok", false, nil, "en")
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	if !strings.Contains(body, `"maintenance"`) || !strings.Contains(body, `"last_attempt":null`) || !strings.Contains(body, `"next_attempt":null`) {
		t.Fatalf("maintenance health response = %s", body)
	}
}

func TestMaintenanceHealthReportsSelfHealingDisabledWhenExhausted(t *testing.T) {
	s := New(&config.Config{}, nil)
	s.maintenance = maintenanceState{Reason: "database_connection", Message: "Database is unavailable", Since: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Attempts: 3, Exhausted: true}
	response := s.buildHealthResponse(context.Background(), "maintenance", "error", "ok", "ok", "ok", false, nil, "en")
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	if !strings.Contains(body, `"enabled":false`) || !strings.Contains(body, `"exhausted":true`) || !strings.Contains(body, `"next_attempt":null`) {
		t.Fatalf("exhausted maintenance health response = %s", body)
	}
}

func TestMaintenanceExhaustionEmailsConfiguredContactOnceWithoutAdminLookup(t *testing.T) {
	useEmailTemplateConfig(t)
	s, _ := newRecoveryTestServer(t)
	port, messages := startRegistrationSMTP(t)
	s.cfg.Server.FQDN = "mail.example.test"
	s.setEmailTransportAvailable(true)
	s.cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	s.cfg.Server.Notifications.Email.SMTP.Port = port
	s.cfg.Server.Notifications.Email.SMTP.TLS = "none"
	s.cfg.Server.Notifications.Email.From.Name = "Postelyra"
	s.cfg.Server.Notifications.Email.From.Email = "no-reply@mail.example.test"
	s.cfg.Server.Contact.Admin.Email = "operator@example.test"
	if err := s.notifyMaintenanceExhausted(context.Background(), 3); err != nil {
		t.Fatalf("notifyMaintenanceExhausted: %v", err)
	}
	message := receiveSMTPMessage(t, messages)
	message = strings.ReplaceAll(message, "=\r\n", "")
	if !strings.Contains(message, "operator@example.test") || !strings.Contains(message, "Self-healing stopped after 3 failed attempts") || !strings.Contains(message, "restart the service") {
		t.Fatalf("maintenance exhaustion email is incomplete: %s", message)
	}
	select {
	case extra := <-messages:
		t.Fatalf("unexpected duplicate maintenance exhaustion email: %s", extra)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestExhaustedDatabaseMaintenanceShowsMissingContactNotice(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.cfg.Server.Contact.Admin.Email = ""
	s.maintenance = maintenanceState{Reason: "database_connection", Message: "Database connection is unavailable", Attempts: 2, Exhausted: true}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/maintenance", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "No maintenance notification was sent because contact.admin.email is empty") {
		t.Fatalf("exhausted maintenance notice = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
