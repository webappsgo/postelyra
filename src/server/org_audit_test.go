package server

import (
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

func TestOrganizationAuditAPIListFiltersPaginationAndRetention(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "org-audit.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(7,'owner','owner@example.test','hash',1,1)`,
		`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(8,'member','member@example.test','hash',1,1)`,
		`INSERT INTO orgs(id,slug,name,owner_id) VALUES(3,'acme','Acme',7)`,
		`INSERT INTO org_members(org_id,user_id,role) VALUES(3,7,'owner')`,
		`INSERT INTO org_members(org_id,user_id,role) VALUES(3,8,'member')`,
		`INSERT INTO org_audit_events(id,org_id,org_slug,event_type,actor_type,actor_id,target_type,target_id,details,created_at) VALUES(1,3,'acme','org.member_joined','user',8,'member','8','{"role":"member"}',1000)`,
		`INSERT INTO org_audit_events(id,org_id,org_slug,event_type,actor_type,actor_id,target_type,target_id,details,created_at) VALUES(2,3,'acme','org.token_created','user',7,'token','21','{"name":"deploy key"}',2000)`,
		`INSERT INTO org_audit_events(id,org_id,org_slug,event_type,actor_type,actor_id,target_type,target_id,details,created_at) VALUES(3,3,'acme','org.settings_updated','user',7,'settings','profile','{"name":"Acme"}',3000)`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithDependencies(cfg, db, panelTestAuth{}, NewSQLPanelStore(db))
	request := func(method, path, body, bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	first := request(http.MethodGet, "/api/v1/orgs/acme/security/audit?limit=2", "", "usr_rw-token")
	if first.Code != http.StatusOK {
		t.Fatalf("list organization audit events = %d %s", first.Code, compactJSONBody(first.Body.Bytes()))
	}
	var page struct {
		Data organizationAuditListResponse `json:"data"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Data.Items) != 2 || page.Data.Items[0].ID != 3 || page.Data.Items[1].ID != 2 || page.Data.NextCursor == "" {
		t.Fatalf("first audit page = %#v", page.Data)
	}
	second := request(http.MethodGet, "/api/v1/orgs/acme/security/audit?limit=2&cursor="+page.Data.NextCursor, "", "usr_rw-token")
	if second.Code != http.StatusOK || !strings.Contains(compactJSONBody(second.Body.Bytes()), `"id":1`) {
		t.Fatalf("next audit page = %d %s", second.Code, compactJSONBody(second.Body.Bytes()))
	}
	filtered := request(http.MethodGet, "/api/v1/orgs/acme/security/audit?event_type=org.token_created&actor=7&q=deploy", "", "usr_rw-token")
	if filtered.Code != http.StatusOK || !strings.Contains(compactJSONBody(filtered.Body.Bytes()), `"id":2`) || strings.Contains(compactJSONBody(filtered.Body.Bytes()), `"id":1`) {
		t.Fatalf("filtered audit listing = %d %s", filtered.Code, compactJSONBody(filtered.Body.Bytes()))
	}
	if denied := request(http.MethodGet, "/api/v1/orgs/acme/security/audit", "", "org_rw-token"); denied.Code != http.StatusForbidden {
		t.Fatalf("organization bearer audit listing = %d %s", denied.Code, compactJSONBody(denied.Body.Bytes()))
	}
	if invalid := request(http.MethodGet, "/api/v1/orgs/acme/security/audit?cursor=bad", "", "usr_rw-token"); invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid audit cursor = %d %s", invalid.Code, compactJSONBody(invalid.Body.Bytes()))
	}
	defaultRetention := request(http.MethodGet, "/api/v1/orgs/acme/security/audit/retention", "", "usr_rw-token")
	if defaultRetention.Code != http.StatusOK || !strings.Contains(compactJSONBody(defaultRetention.Body.Bytes()), `"retention_days":730`) {
		t.Fatalf("default audit retention = %d %s", defaultRetention.Code, compactJSONBody(defaultRetention.Body.Bytes()))
	}
	if invalid := request(http.MethodPatch, "/api/v1/orgs/acme/security/audit/retention", `{"retention_days":30}`, "usr_rw-token"); invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid audit retention update = %d %s", invalid.Code, compactJSONBody(invalid.Body.Bytes()))
	}
	updated := request(http.MethodPatch, "/api/v1/orgs/acme/security/audit/retention", `{"retention_days":365}`, "usr_rw-token")
	if updated.Code != http.StatusOK || !strings.Contains(compactJSONBody(updated.Body.Bytes()), `"retention_days":365`) {
		t.Fatalf("update audit retention = %d %s", updated.Code, compactJSONBody(updated.Body.Bytes()))
	}
	reloaded := request(http.MethodGet, "/api/v1/orgs/acme/security/audit/retention", "", "usr_rw-token")
	if reloaded.Code != http.StatusOK || !strings.Contains(compactJSONBody(reloaded.Body.Bytes()), `"retention_days":365`) {
		t.Fatalf("reload audit retention = %d %s", reloaded.Code, compactJSONBody(reloaded.Body.Bytes()))
	}
	if memberUpdate := request(http.MethodPatch, "/api/v1/orgs/acme/security/audit/retention", `{"retention_days":120}`, "org_rw-token"); memberUpdate.Code != http.StatusForbidden {
		t.Fatalf("organization token retention update = %d %s", memberUpdate.Code, compactJSONBody(memberUpdate.Body.Bytes()))
	}
}

func TestOrganizationAuditExportFormatsAreDurableAndScoped(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "org-audit-export.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(7,'owner','owner@example.test','hash',1,1)`,
		`INSERT INTO orgs(id,slug,name,owner_id) VALUES(3,'acme','Acme',7)`,
		`INSERT INTO org_members(org_id,user_id,role) VALUES(3,7,'owner')`,
		`INSERT INTO org_audit_events(org_id,org_slug,event_type,actor_type,actor_id,target_type,target_id,details,created_at) VALUES(3,'acme','org.member_joined','user',7,'member','7','{"role":"owner"}',1000)`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithDependencies(cfg, db, panelTestAuth{}, NewSQLPanelStore(db))
	request := func(method, path, body, bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	for _, format := range []string{"json", "csv", "pdf"} {
		created := request(http.MethodPost, "/api/v1/orgs/acme/security/audit/export", `{"format":"`+format+`","from":"1970-01-01","to":"1970-01-01"}`, "usr_rw-token")
		if created.Code != http.StatusCreated {
			t.Fatalf("create %s export = %d %s", format, created.Code, compactJSONBody(created.Body.Bytes()))
		}
		var payload struct {
			Data organizationAuditExportResponse `json:"data"`
		}
		if err := json.Unmarshal(created.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if payload.Data.ID == "" || payload.Data.Format != format || !strings.HasPrefix(payload.Data.Hash, "sha256:") {
			t.Fatalf("create %s export response = %#v", format, payload.Data)
		}
		download := request(http.MethodGet, payload.Data.DownloadURL, "", "usr_rw-token")
		if download.Code != http.StatusOK || download.Header().Get("X-Export-SHA256") != payload.Data.Hash {
			t.Fatalf("download %s export = %d headers=%v body=%q", format, download.Code, download.Header(), compactJSONBody(download.Body.Bytes()))
		}
		switch format {
		case "json":
			body := compactJSONBody(download.Body.Bytes())
			exportInfo := strings.SplitN(body, `"events":`, 2)[0]
			if !strings.Contains(body, `"org_slug":"acme"`) || !strings.Contains(body, `"total_events":1`) || strings.Contains(exportInfo, `"org_id"`) || !strings.Contains(body, `"exported_by":"panel-user"`) {
				t.Fatalf("JSON audit export = %s", body)
			}
		case "csv":
			if !strings.HasPrefix(compactJSONBody(download.Body.Bytes()), "id,org_id,org_slug,event_type") || !strings.Contains(compactJSONBody(download.Body.Bytes()), "org.member_joined") {
				t.Fatalf("CSV audit export = %s", compactJSONBody(download.Body.Bytes()))
			}
		case "pdf":
			if !strings.HasPrefix(compactJSONBody(download.Body.Bytes()), "%PDF-1.4") {
				t.Fatalf("PDF audit export signature = %q", compactJSONBody(download.Body.Bytes())[:min(16, download.Body.Len())])
			}
		}
		if missing := request(http.MethodGet, strings.Replace(payload.Data.DownloadURL, "/acme/", "/other/", 1), "", "usr_rw-token"); missing.Code != http.StatusNotFound {
			t.Fatalf("cross-organization export download = %d %s", missing.Code, compactJSONBody(missing.Body.Bytes()))
		}
	}
	if invalid := request(http.MethodPost, "/api/v1/orgs/acme/security/audit/export", `{"format":"xml"}`, "usr_rw-token"); invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid export format = %d %s", invalid.Code, compactJSONBody(invalid.Body.Bytes()))
	}
	if invalid := request(http.MethodPost, "/api/v1/orgs/acme/security/audit/export", `{"format":"json","from":"2025-02-01","to":"2025-01-01"}`, "usr_rw-token"); invalid.Code != http.StatusBadRequest {
		t.Fatalf("inverted export date range = %d %s", invalid.Code, compactJSONBody(invalid.Body.Bytes()))
	}
}

func TestOrganizationAuditCleanupUsesPerOrganizationRetention(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "org-audit-cleanup.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().AddDate(0, 0, -800).Unix()
	now := time.Now().UTC().Unix()
	for _, statement := range []string{
		`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(7,'owner','owner@example.test','hash',1,1)`,
		`INSERT INTO orgs(id,slug,name,owner_id) VALUES(3,'acme','Acme',7)`,
		`INSERT INTO org_members(org_id,user_id,role) VALUES(3,7,'owner')`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	for _, event := range []struct {
		id int
		ts int64
	}{{1, old}, {2, now}} {
		if _, err := testUsersStore(t, db).Exec(`INSERT INTO org_audit_events(id,org_id,org_slug,event_type,actor_type,details,created_at) VALUES(?,3,'acme','org.settings_updated','user','{}',?)`, event.id, event.ts); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithDependencies(cfg, db, panelTestAuth{}, NewSQLPanelStore(db))
	if err := s.cleanupOrganizationAuditEvents(t.Context()); err != nil {
		t.Fatalf("cleanup organization audit events: %v", err)
	}
	var remaining int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM org_audit_events WHERE org_id=3 AND event_type='org.settings_updated'`).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("remaining audit events = %d, %v", remaining, err)
	}
}

func TestOrganizationAuditPageFiltersAndNoJavaScriptExport(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "org-audit-page.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(7,'owner','owner@example.test','hash',1,1)`,
		`INSERT INTO orgs(id,slug,name,owner_id) VALUES(3,'acme','Acme',7)`,
		`INSERT INTO org_members(org_id,user_id,role) VALUES(3,7,'owner')`,
		`INSERT INTO org_audit_events(org_id,org_slug,event_type,actor_type,actor_id,target_type,target_id,details,created_at) VALUES(3,'acme','org.member_joined','user',7,'member','7','{"role":"owner"}',1000)`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithDependencies(cfg, db, panelTestAuth{}, NewSQLPanelStore(db))
	getRequest := httptest.NewRequest(http.MethodGet, "/orgs/acme/security/audit?event_type=org.member_joined", nil)
	getRequest.Header.Set("Accept", "text/html")
	getRequest.Header.Set("X-Test-Identity", "user")
	getResponse := httptest.NewRecorder()
	s.router.ServeHTTP(getResponse, getRequest)
	if getResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(getResponse.Body.Bytes()), "org.member_joined") || !strings.Contains(compactJSONBody(getResponse.Body.Bytes()), `name="event_type"`) {
		t.Fatalf("organization audit page with filters = %d %s", getResponse.Code, compactJSONBody(getResponse.Body.Bytes()))
	}
	if !strings.Contains(getResponse.Body.String(), `href="/orgs/acme/security"`) || !strings.Contains(getResponse.Body.String(), `<h1 class="page-title">Organization audit log</h1>`) || strings.Contains(getResponse.Body.String(), `<h2 id="org-audit-heading">Organization audit log</h2>`) || !strings.Contains(getResponse.Body.String(), `<h2 id="org-audit-heading">Events</h2>`) {
		t.Fatalf("organization audit page has an incorrect parent link or repeated heading: %s", getResponse.Body.String())
	}
	form := url.Values{"csrf_token": {"csrf"}, "format": {"csv"}, "from": {"1970-01-01"}, "to": {"1970-01-01"}, "event_type": {"org.member_joined"}}
	postRequest := httptest.NewRequest(http.MethodPost, "/orgs/acme/security/audit/export", strings.NewReader(form.Encode()))
	postRequest.Header.Set("Accept", "text/html")
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRequest.Header.Set("X-Test-Identity", "user")
	postResponse := httptest.NewRecorder()
	s.router.ServeHTTP(postResponse, postRequest)
	if postResponse.Code != http.StatusOK || postResponse.Header().Get("Content-Type") != "text/csv; charset=utf-8" || !strings.Contains(compactJSONBody(postResponse.Body.Bytes()), "org.member_joined") {
		t.Fatalf("organization audit no-JS export = %d headers=%v body=%s", postResponse.Code, postResponse.Header(), compactJSONBody(postResponse.Body.Bytes()))
	}
}

func TestServerAdminCanReadDeletedOrganizationAuditBySlugSnapshot(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "org-audit-deleted.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users(id,username,email,password,enabled,verified) VALUES(7,'owner','owner@example.test','hash',1,1)`,
		`INSERT INTO orgs(id,slug,name,owner_id) VALUES(3,'acme','Acme',7)`,
		`INSERT INTO org_members(org_id,user_id,role) VALUES(3,7,'owner')`,
		`INSERT INTO org_audit_events(org_id,org_slug,event_type,actor_type,actor_id,details,created_at) VALUES(3,'acme','org.deleted','user',7,'{}',1000)`,
		`DELETE FROM org_members WHERE org_id=3`,
		`DELETE FROM orgs WHERE id=3`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithDependencies(cfg, db, panelTestAuth{}, NewSQLPanelStore(db))
	request := func(bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/acme/security/audit", nil)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	adminResponse := request("adm_test-token")
	if adminResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(adminResponse.Body.Bytes()), `"org_slug":"acme"`) || !strings.Contains(compactJSONBody(adminResponse.Body.Bytes()), `"event_type":"org.deleted"`) {
		t.Fatalf("deleted organization admin audit view = %d %s", adminResponse.Code, compactJSONBody(adminResponse.Body.Bytes()))
	}
	userResponse := request("usr_rw-token")
	if userResponse.Code != http.StatusNotFound {
		t.Fatalf("deleted organization user audit view = %d %s", userResponse.Code, compactJSONBody(userResponse.Body.Bytes()))
	}
}
