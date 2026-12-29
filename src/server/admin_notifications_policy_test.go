package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestAdminNotificationPolicyPageAndAPI(t *testing.T) {
	server := newRateLimitAdminTestServer(t)
	databaseEnabled := config.Boolean(true)
	diskEnabled := config.Boolean(true)
	server.cfg.Server.Notify = config.NotifyConfig{RetentionDays: 30, DatabaseError: config.NotificationDatabaseErrorConfig{Enabled: &databaseEnabled, Failures: 3, Repeat: "24h"}, DiskLow: config.NotificationDiskLowConfig{Enabled: &diskEnabled, ThresholdPercent: 85, Repeat: "24h"}}
	server.cfg.Server.Notifications.Policy.SSLExpiringDays = 7
	page := httptest.NewRequest(http.MethodGet, "/server/administration/notifications", nil)
	page.Header.Set("X-Test-Identity", "admin")
	page.Header.Set("Accept", "text/html")
	pageResponse := httptest.NewRecorder()
	server.router.ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), `name="notify.email.ssl_expiring_days"`) || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), `name="notify.database_error.failures"`) || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), `name="notify.disk_low.threshold_percent"`) || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), `value="7" selected`) {
		t.Fatalf("notification policy page = %d %s", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}
	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/notifications", nil)
	get.Header.Set("Authorization", "Bearer adm_test-token")
	get.Header.Set("Accept", "application/json")
	getResponse := httptest.NewRecorder()
	server.router.ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(getResponse.Body.Bytes()), `"ok":true`) || !strings.Contains(compactJSONBody(getResponse.Body.Bytes()), `"notify.email.ssl_expiring_days":7`) || strings.Contains(compactJSONBody(getResponse.Body.Bytes()), `"notifications"`) {
		t.Fatalf("notification policy API GET = %d %s", getResponse.Code, compactJSONBody(getResponse.Body.Bytes()))
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"notify.email.ssl_expiring_days":3,"notify.email.events_backup_complete":true,"notify.retention_days":45,"notify.webui.duration":0,"notify.database_error.enabled":false,"notify.database_error.failures":5,"notify.disk_low.threshold_percent":90,"notify.disk_low.repeat":"12h"}`))
	patch.Header.Set("Authorization", "Bearer adm_test-token")
	patch.Header.Set("Content-Type", "application/json")
	patch.Header.Set("Accept", "application/json")
	patchResponse := httptest.NewRecorder()
	server.router.ServeHTTP(patchResponse, patch)
	if patchResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(patchResponse.Body.Bytes()), `"notify.email.ssl_expiring_days":3`) || !strings.Contains(compactJSONBody(patchResponse.Body.Bytes()), `"notify.retention_days":45`) {
		t.Fatalf("notification policy API PATCH = %d %s", patchResponse.Code, compactJSONBody(patchResponse.Body.Bytes()))
	}
	if server.cfg.Server.Notifications.Policy.SSLExpiringDays != 3 || !bool(server.cfg.Server.Notifications.Policy.BackupSuccess) || server.cfg.Server.Notify.RetentionDays != 45 || server.cfg.Server.Notifications.WebUI.Duration != 0 || notificationSettingEnabled(server.cfg.Server.Notify.DatabaseError.Enabled) || server.cfg.Server.Notify.DatabaseError.Failures != 5 || server.cfg.Server.Notify.DiskLow.ThresholdPercent != 90 || server.cfg.Server.Notify.DiskLow.Repeat != "12h" {
		t.Fatalf("notification policy not applied: policy=%#v notify=%#v webui=%#v", server.cfg.Server.Notifications.Policy, server.cfg.Server.Notify, server.cfg.Server.Notifications.WebUI)
	}
	invalid := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"notify.email.ssl_expiring_days":5}`))
	invalid.Header.Set("Authorization", "Bearer adm_test-token")
	invalid.Header.Set("Content-Type", "application/json")
	invalid.Header.Set("Accept", "application/json")
	invalidResponse := httptest.NewRecorder()
	server.router.ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusUnprocessableEntity || server.cfg.Server.Notifications.Policy.SSLExpiringDays != 3 {
		t.Fatalf("unsupported SSL expiration notification threshold = %d, status %d", server.cfg.Server.Notifications.Policy.SSLExpiringDays, invalidResponse.Code)
	}
	unknown := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"notify.email.smtp_host":"mail.example.test"}`))
	unknown.Header.Set("Authorization", "Bearer adm_test-token")
	unknown.Header.Set("Content-Type", "application/json")
	unknown.Header.Set("Accept", "application/json")
	unknownResponse := httptest.NewRecorder()
	server.router.ServeHTTP(unknownResponse, unknown)
	if unknownResponse.Code != http.StatusUnprocessableEntity || server.cfg.Server.Notifications.Email.SMTP.Host != "" {
		t.Fatalf("Email-page key accepted through notifications API: status %d", unknownResponse.Code)
	}
}

func TestUpdateAvailablePolicyOnlyControlsEmail(t *testing.T) {
	server := testServer()
	server.cfg.Server.Notifications.Policy.UpdateAvailable = false
	if server.notificationPolicyAllows("update_available") {
		t.Fatal("disabled update email policy allowed the email event")
	}
	if !server.webUINotificationPolicyAllows("update_available") {
		t.Fatal("update_available WebUI notification was disabled by the email policy")
	}
	if !server.defaultNotificationPreferences().WebUI["update_available"] {
		t.Fatal("update_available WebUI notifications must default to on")
	}
}
