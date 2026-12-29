package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestSystemMailAliasesAPIDefaultAndUpdate(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Contact.Admin.Email = "admin@example.test"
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
	call := func(method, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/v1/server/administration/mail/aliases", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer adm_test-token")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, r)
		return w
	}
	initial := call(http.MethodGet, "")
	if initial.Code != http.StatusOK || !strings.Contains(initial.Body.String(), `"administrator"`) || !strings.Contains(initial.Body.String(), "admin@example.test") {
		t.Fatalf("default aliases = %d %s", initial.Code, compactJSONBody(initial.Body.Bytes()))
	}
	updated := call(http.MethodPut, `[{"name":"administrator","destinations":["ops@example.test"],"enabled":true},{"name":"postmaster","destinations":["ops@example.test"],"enabled":true}]`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "ops@example.test") {
		t.Fatalf("update aliases = %d %s", updated.Code, compactJSONBody(updated.Body.Bytes()))
	}
	invalid := call(http.MethodPut, `[{"name":"postmaster","destinations":["ops@example.test"],"enabled":false}]`)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("disabled postmaster = %d %s", invalid.Code, compactJSONBody(invalid.Body.Bytes()))
	}
	var aliasesResponse struct {
		Data []systemMailAlias `json:"data"`
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &aliasesResponse); err != nil || len(aliasesResponse.Data) != 2 {
		t.Fatalf("updated aliases response = %#v, %v", aliasesResponse, err)
	}
}

func TestSystemMailAliasesPageOffersSafeImportForm(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Contact.Admin.Email = "admin@example.test"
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
	request := httptest.NewRequest(http.MethodGet, "/server/administration/mail/aliases", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("aliases page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	for _, value := range []string{"Import /etc/aliases", `name="source"`, `name="operation" value="import_aliases"`, "nothing is executed"} {
		if !strings.Contains(response.Body.String(), value) {
			t.Errorf("aliases page missing %q", value)
		}
	}

	post := func(source string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {"csrf"}, "operation": {"import_aliases"}, "source": {source}}
		r := httptest.NewRequest(http.MethodPost, "/server/administration/mail/aliases", strings.NewReader(form.Encode()))
		r.Header.Set("X-Test-Identity", "admin")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, r)
		return w
	}
	imported := post("root: ops@example.test\npostmaster: ops@example.test\n")
	if imported.Code != http.StatusSeeOther {
		t.Fatalf("safe alias import = %d %s", imported.Code, compactJSONBody(imported.Body.Bytes()))
	}
	getAliases := func() *httptest.ResponseRecorder {
		get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/mail/aliases", nil)
		get.Header.Set("Authorization", "Bearer adm_test-token")
		apiResponse := httptest.NewRecorder()
		s.router.ServeHTTP(apiResponse, get)
		return apiResponse
	}
	apiResponse := getAliases()
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), "ops@example.test") || !strings.Contains(apiResponse.Body.String(), "admin@example.test") {
		t.Fatalf("imported aliases did not replace matches and preserve administrator: %d %s", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()))
	}
	unsafe := post("root: |/bin/sh\n")
	if unsafe.Code != http.StatusBadRequest {
		t.Fatalf("unsafe alias import = %d %s, want 400", unsafe.Code, compactJSONBody(unsafe.Body.Bytes()))
	}
	apiResponse = getAliases()
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), "ops@example.test") {
		t.Fatalf("rejected alias import changed stored aliases: %d %s", apiResponse.Code, compactJSONBody(apiResponse.Body.Bytes()))
	}
}

func TestMailDiagnosticResultPersistsAndExpires(t *testing.T) {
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
	now := time.Now().UTC()
	want := mailDiagnosticResult{ID: "dns-0123456789abcdef0123456789abcdef", Domain: "example.test", CheckedAt: now, MXRecords: 2, Addresses: 1, MXOK: true, DNSOK: true, ExpiresAt: now.Add(time.Hour).Unix()}
	if err := s.saveMailDiagnosticResult(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	got, err := s.loadMailDiagnosticResult(context.Background(), want.ID, now)
	if err != nil || got.Domain != want.Domain || got.MXRecords != 2 || got.Addresses != 1 {
		t.Fatalf("stored diagnostic = %#v, %v", got, err)
	}
	if _, err := s.loadMailDiagnosticResult(context.Background(), want.ID, now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired diagnostic remained readable")
	}
}

func TestMailReportSettingsRejectInvalidTimeZoneAndRecipient(t *testing.T) {
	for _, settings := range []mailReportSettings{
		{Enabled: true, Hour: 1, Timezone: "Invalid/Zone", Recipients: []string{"admin@example.test"}},
		{Enabled: true, Hour: 1, Timezone: "UTC", Recipients: []string{"not an address"}},
		{Enabled: true, Hour: 1, Timezone: "UTC", MetricsRetentionDays: 29, Recipients: []string{"admin@example.test"}},
		{Enabled: true, Hour: 1, Timezone: "UTC", MetricsRetentionDays: 3651, Recipients: []string{"admin@example.test"}},
	} {
		if err := validateMailReportSettings(settings); err == nil {
			t.Fatalf("invalid report settings accepted: %#v", settings)
		}
	}
	if err := validateMailReportSettings(mailReportSettings{Enabled: true, Hour: 1, Timezone: "UTC", MetricsRetentionDays: 30, Recipients: []string{"admin@example.test"}}); err != nil {
		t.Fatalf("valid report settings rejected: %v", err)
	}
}
