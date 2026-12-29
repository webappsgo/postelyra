package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestAdminUpdatesPageShowsPolicyAndStatus(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Update.Branch = "beta"
	cfg.Server.Update.AutoInstall = config.Boolean(true)
	cfg.Server.Update.DeferDays = 30
	cfg.Server.Update.CLIMinVersion = "2.1.0"
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/updates", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET updates = %d, want 200", response.Code)
	}
	for _, expected := range []string{"Update management", "beta", "Enabled", "30", "2.1.0", "Unknown", "not registered", `name="branch"`, `name="auto_install"`, `name="defer_days"`, `name="confirm"`} {
		if !strings.Contains(compactJSONBody(response.Body.Bytes()), expected) {
			t.Errorf("updates page is missing %q in %s", expected, compactJSONBody(response.Body.Bytes()))
		}
	}
}

func TestAdminUpdateDismissalIsScopedToCurrentAdmin(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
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
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins(id,username,password,enabled) VALUES(7,'panel-user','hashed',1)`); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	ctx := context.Background()
	checkedAt := time.Now().UTC()
	if err := s.saveUpdateCheck(ctx, "stable", currentBuild.Version, "v2.0.0", true, checkedAt); err != nil {
		t.Fatal(err)
	}
	if version, available := s.updateCheckBanner(ctx, 7); !available || version != "v2.0.0" {
		t.Fatalf("update banner before dismissal = (%q, %v)", version, available)
	}
	if err := s.dismissAdminUpdate(ctx, 7, "v2.0.0"); err != nil {
		t.Fatalf("dismissAdminUpdate: %v", err)
	}
	if version, available := s.updateCheckBanner(ctx, 7); available || version != "" {
		t.Fatalf("update banner after dismissal = (%q, %v)", version, available)
	}
	if version, available := s.updateCheckBanner(ctx, 8); !available || version != "v2.0.0" {
		t.Fatalf("another admin's update banner = (%q, %v)", version, available)
	}
}

func TestAdminRestartRequiresTypedConfirmationForWebAndAPI(t *testing.T) {
	t.Setenv("INVOCATION_ID", "test-supervisor")
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	webForm := url.Values{"csrf_token": {"csrf"}, "confirm": {"RESTART"}}
	webRequest := httptest.NewRequest(http.MethodPost, "/server/administration/restart", strings.NewReader(webForm.Encode()))
	webRequest.Header.Set("X-Test-Identity", "admin")
	webRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	webResponse := httptest.NewRecorder()
	s.router.ServeHTTP(webResponse, webRequest)
	if webResponse.Code != http.StatusSeeOther || webResponse.Header().Get("Location") != "/server/administration/updates?restart=1" || !s.ServiceRestartRequested() {
		t.Fatalf("web restart = %d location=%q requested=%v", webResponse.Code, webResponse.Header().Get("Location"), s.ServiceRestartRequested())
	}
	s.restartMu.Lock()
	s.restartNeeded = false
	s.restartMu.Unlock()
	apiRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/restart", strings.NewReader(`{"confirm":"RESTART"}`))
	apiRequest.Header.Set("Authorization", "Bearer adm_test-token")
	apiRequest.Header.Set("Accept", "application/json")
	apiRequest.Header.Set("Content-Type", "application/json")
	apiResponse := httptest.NewRecorder()
	s.router.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusAccepted || compactJSONBody(apiResponse.Body.Bytes()) != `{"restarting":true}` || !s.ServiceRestartRequested() {
		t.Fatalf("API restart = %d body=%s requested=%v", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()), s.ServiceRestartRequested())
	}
}

func TestAdminRestartAPIRequiresSupervisor(t *testing.T) {
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("RC_SVCNAME", "")
	t.Setenv("SVDIR", "")
	t.Setenv("S6_LOGGING", "")
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/restart", strings.NewReader(`{"confirm":"RESTART"}`))
	request.Header.Set("Authorization", "Bearer adm_test-token")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"NO_SUPERVISOR"`) || s.ServiceRestartRequested() {
		t.Fatalf("unsupervised restart = %d body=%s requested=%v", response.Code, compactJSONBody(response.Body.Bytes()), s.ServiceRestartRequested())
	}
}

func TestAdminUpdateApplyRejectsMissingTypedConfirmation(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	form := url.Values{"csrf_token": {"csrf"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/updates/apply", strings.NewReader(form.Encode()))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || s.ServiceRestartRequested() {
		t.Fatalf("POST apply without typed confirmation = %d body=%s requested=%v", response.Code, compactJSONBody(response.Body.Bytes()), s.ServiceRestartRequested())
	}
}

func TestAdminUpdatesPageAndAPIUpdatePersistedPolicy(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  app_name: postelyra\n  admin_path: administration\n  update:\n    branch: stable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFiles(configPath)
	if err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	form := url.Values{"csrf_token": {"csrf"}, "branch": {"devel"}, "auto_install": {"true"}, "defer_days": {"14"}, "cli_min_version": {"2.1.0"}, "agent_min_version": {"devel"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/updates", strings.NewReader(form.Encode()))
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/updates?saved=1" {
		t.Fatalf("POST updates = %d location=%q body=%s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
	if cfg.Server.Update.Branch != "devel" || !bool(cfg.Server.Update.AutoInstall) || cfg.Server.Update.DeferDays != 14 || cfg.Server.Update.CLIMinVersion != "2.1.0" || cfg.Server.Update.AgentMinVersion != "devel" {
		t.Fatalf("runtime update settings = %#v", cfg.Server.Update)
	}
	apiRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/updates", strings.NewReader(`{"branch":"devel","auto_install":false,"defer_days":0,"cli_min_version":"20261201120000-beta"}`))
	apiRequest.Header.Set("Authorization", "Bearer adm_test-token")
	apiRequest.Header.Set("Content-Type", "application/json")
	apiRequest.Header.Set("Accept", "application/json")
	apiResponse := httptest.NewRecorder()
	s.router.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), `"branch":"devel"`) || !strings.Contains(compactJSONBody(apiResponse.Body.Bytes()), `"defer_days":0`) {
		t.Fatalf("PATCH updates API = %d %s", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()))
	}
	getRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/updates", nil)
	getRequest.Header.Set("Authorization", "Bearer adm_test-token")
	getRequest.Header.Set("Accept", "application/json")
	getResponse := httptest.NewRecorder()
	s.router.ServeHTTP(getResponse, getRequest)
	if getResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(getResponse.Body.Bytes()), `"current_version"`) || !strings.Contains(compactJSONBody(getResponse.Body.Bytes()), `"pending_update":false`) {
		t.Fatalf("GET updates API = %d %s", getResponse.Code, compactJSONBody(getResponse.Body.Bytes()))
	}
	applyRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/updates/apply", strings.NewReader(`{"confirm":"UPDATE"}`))
	applyRequest.Header.Set("Authorization", "Bearer adm_test-token")
	applyRequest.Header.Set("Accept", "application/json")
	applyResponse := httptest.NewRecorder()
	s.router.ServeHTTP(applyResponse, applyRequest)
	if applyResponse.Code != http.StatusConflict || !strings.Contains(compactJSONBody(applyResponse.Body.Bytes()), `"NOT_ELEVATED"`) {
		t.Fatalf("POST apply without elevated startup = %d %s", applyResponse.Code, compactJSONBody(applyResponse.Body.Bytes()))
	}
}
