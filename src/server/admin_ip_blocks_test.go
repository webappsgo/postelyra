package server

import (
	"context"
	"database/sql"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/config"
)

func TestNormalizeBlockCIDR(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "192.0.2.9", want: "192.0.2.9/32"},
		{input: "192.0.2.129/24", want: "192.0.2.0/24"},
		{input: "2001:db8::1", want: "2001:db8::1/128"},
		{input: "2001:db8::1234/64", want: "2001:db8::/64"},
	}
	for _, test := range tests {
		got, err := normalizeBlockCIDR(test.input)
		if err != nil || got != test.want {
			t.Errorf("normalizeBlockCIDR(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
}

func TestNormalizeBlockCIDRRejectsBroadOrInvalidRanges(t *testing.T) {
	for _, input := range []string{"0.0.0.0/0", "192.0.0.0/7", "2001:db8::/15", "not-an-ip"} {
		if got, err := normalizeBlockCIDR(input); err == nil {
			t.Errorf("normalizeBlockCIDR(%q) = %q, want an error", input, got)
		}
	}
}

func TestAdminIPBlockAPIManagesBlocksAndExpiredEntries(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	enabled := config.Boolean(true)
	server.cfg.Server.Security.IPBlock.Enabled = &enabled
	base := "/api/v1/server/administration/security/blocked-ips"
	response := allowlistAPIRequest(server, http.MethodGet, base, "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"pagination"`) {
		t.Fatalf("GET blocked IPs = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodPost, base, `{"cidr":"198.51.100.24","type":"temporary","reason":"incident review"}`)
	if response.Code != http.StatusCreated || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"cidr":"198.51.100.24/32"`) {
		t.Fatalf("POST blocked IP = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if blocked, err := server.isIPBlocked(net.ParseIP("198.51.100.24")); err != nil || !blocked {
		t.Fatalf("isIPBlocked = (%v, %v), want true", blocked, err)
	}
	response = allowlistAPIRequest(server, http.MethodGet, base+"/198.51.100.24_32", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "incident review") {
		t.Fatalf("GET blocked IP details = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodPatch, base+"/198.51.100.24_32", `{"extend":"24h"}`)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"type":"extended"`) {
		t.Fatalf("PATCH blocked IP extension = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodPatch, base+"/198.51.100.24_32", `{"permanent":true}`)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"type":"permanent"`) {
		t.Fatalf("PATCH blocked IP permanent = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodPatch, base+"/198.51.100.24_32", `{"extend":"24h","permanent":true}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH blocked IP ambiguous update = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodDelete, base+"/198.51.100.24_32", "")
	if response.Code != http.StatusOK {
		t.Fatalf("DELETE blocked IP = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodPost, base+"/bulk", `{"action":"unblock","ips":["198.51.100.24","203.0.113.19/32"]}`)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"unblocked":0`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"203.0.113.19/32"`) {
		t.Fatalf("POST bulk unblock = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodPost, base, `{"cidr":"203.0.113.7","type":"permanent"}`)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("POST allowlisted IP block = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if _, err := testServerStore(t, db).Exec(`INSERT INTO security_ip_blocks(cidr,ip,block_type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by) VALUES(?,?,?,?,?,?,?,?,?)`, "198.51.100.25/32", "198.51.100.25", "temporary", "expired", time.Now().Add(-2*time.Hour).Unix(), time.Now().Add(-time.Hour).Unix(), 1, false, "test"); err != nil {
		t.Fatal(err)
	}
	response = allowlistAPIRequest(server, http.MethodGet, base+"/expired", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "expired") {
		t.Fatalf("GET expired blocks = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodDelete, base+"/expired", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"removed":1`) {
		t.Fatalf("DELETE expired blocks = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodGet, base, "")
	if response.Code != http.StatusOK || strings.Contains(compactJSONBody(response.Body.Bytes()), "expired") {
		t.Fatalf("GET blocks after purge = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminIPBlockBulkPageUnblocksSelectedAddresses(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	for _, ip := range []string{"198.51.100.41", "198.51.100.42"} {
		if _, err := server.insertIPBlock(t.Context(), nil, ip, "permanent", "bulk test", "panel-user", "7"); err != nil {
			t.Fatal(err)
		}
	}
	page := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/blocked-ips", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("X-Test-Identity", "admin")
	server.router.ServeHTTP(page, request)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `action="/server/administration/security/blocked-ips/bulk"`) || !strings.Contains(page.Body.String(), `name="ip"`) {
		t.Fatalf("blocked IP page bulk form = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	form := url.Values{"csrf_token": {"csrf"}, "action": {"unblock"}, "ip": {"198.51.100.41", "198.51.100.42", "203.0.113.20"}}
	request = httptest.NewRequest(http.MethodPost, "/server/administration/security/blocked-ips/bulk", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "unblocked=2") {
		t.Fatalf("bulk unblock form = %d %q %s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
	var remaining int
	if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM security_ip_blocks WHERE cidr IN ('198.51.100.41/32','198.51.100.42/32') AND released_at IS NULL`).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("active bulk-unblocked entries = %d, %v", remaining, err)
	}
}

func TestAdminIPBlockAndLockedAccountPagesRenderAndProcessForms(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	if _, err := server.insertIPBlock(t.Context(), nil, "198.51.100.31", "permanent", "operator review", "panel-user", "7"); err != nil {
		t.Fatal(err)
	}
	blockedPage := httptest.NewRecorder()
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/blocked-ips", nil)
	pageRequest.Header.Set("Accept", "text/html")
	server.handleAdminIPBlocksPage(blockedPage, pageRequest)
	if blockedPage.Code != http.StatusOK || !strings.Contains(compactJSONBody(blockedPage.Body.Bytes()), "198.51.100.31") {
		t.Fatalf("blocked IP page = %d %s", blockedPage.Code, compactJSONBody(blockedPage.Body.Bytes()))
	}
	if !strings.Contains(blockedPage.Body.String(), "/security/blocked-ips/expired/delete") {
		t.Fatalf("blocked IP page is missing the expired-block purge action: %s", compactJSONBody(blockedPage.Body.Bytes()))
	}
	store := testServerStore(t, db)
	now := time.Now().UTC().Unix()
	for _, item := range []struct {
		cidr, ip string
		expires  int64
	}{{"198.51.100.32/32", "198.51.100.32", now - 3600}, {"198.51.100.33/32", "198.51.100.33", now + 3600}} {
		if _, err := store.Exec(`INSERT INTO security_ip_blocks(cidr,ip,block_type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by) VALUES(?,?,?,?,?,?,?,?,?)`, item.cidr, item.ip, "temporary", "route test", now-7200, item.expires, 1, false, "test"); err != nil {
			t.Fatal(err)
		}
	}
	purge := httptest.NewRequest(http.MethodPost, "/server/administration/security/blocked-ips/expired/delete", strings.NewReader("csrf_token=csrf"))
	purge.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	purge.Header.Set("X-Test-Identity", "admin")
	purgeResponse := httptest.NewRecorder()
	server.router.ServeHTTP(purgeResponse, purge)
	if purgeResponse.Code != http.StatusSeeOther {
		t.Fatalf("purge expired blocks = %d %s", purgeResponse.Code, compactJSONBody(purgeResponse.Body.Bytes()))
	}
	var remaining int
	if err := store.QueryRow(`SELECT COUNT(*) FROM security_ip_blocks WHERE cidr IN (?,?)`, "198.51.100.32/32", "198.51.100.33/32").Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("remaining blocks after purge = %d, %v; want active block preserved", remaining, err)
	}
	server.logDirectory = t.TempDir()
	if err := os.WriteFile(filepath.Join(server.logDirectory, "audit.log"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	detailPage := httptest.NewRecorder()
	detailRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/blocked-ips/198.51.100.31_32", nil)
	detailRequest.Header.Set("Accept", "text/html")
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("ip", "198.51.100.31_32")
	detailRequest = detailRequest.WithContext(context.WithValue(detailRequest.Context(), chi.RouteCtxKey, routeContext))
	server.handleAdminIPBlockDetailPage(detailPage, detailRequest)
	detailHTML := strings.ToLower(detailPage.Body.String())
	if detailPage.Code != http.StatusOK || !strings.Contains(detailHTML, "offense count") || !strings.Contains(detailHTML, "related events") || !strings.Contains(detailHTML, "/logs/audit?search=") {
		t.Fatalf("blocked IP detail page = %d %s", detailPage.Code, compactJSONBody(detailPage.Body.Bytes()))
	}
	form := "csrf_token=csrf&operation=unblock&cidr=198.51.100.31_32"
	request := httptest.NewRequest(http.MethodPost, "/server/administration/security/blocked-ips", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("X-Test-Identity", "admin")
	blockedPage = httptest.NewRecorder()
	server.handleAdminIPBlocksPage(blockedPage, request)
	if blockedPage.Code != http.StatusSeeOther {
		t.Fatalf("unblock page form = %d %s", blockedPage.Code, compactJSONBody(blockedPage.Body.Bytes()))
	}

	var userID, adminID int64
	if err := db.WriteUsers(t.Context(), func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(t.Context(), db.Bind(`INSERT INTO users(username,password,locked_until,failed_attempts) VALUES('locked-user','hash',?,3) RETURNING id`), math.MaxInt64).Scan(&userID); err != nil {
			return err
		}
		return tx.QueryRowContext(t.Context(), db.Bind(`INSERT INTO admins(username,password,locked_until,failed_attempts) VALUES('locked-admin','hash',?,3) RETURNING id`), math.MaxInt64).Scan(&adminID)
	}); err != nil {
		t.Fatal(err)
	}
	lockedPage := httptest.NewRecorder()
	lockedPageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/locked-accounts", nil)
	lockedPageRequest.Header.Set("Accept", "text/html")
	server.handleAdminLockedAccountsPage(lockedPage, lockedPageRequest)
	if lockedPage.Code != http.StatusOK || !strings.Contains(compactJSONBody(lockedPage.Body.Bytes()), "locked-user") || !strings.Contains(compactJSONBody(lockedPage.Body.Bytes()), "locked-admin") || !strings.Contains(compactJSONBody(lockedPage.Body.Bytes()), "Permanent") {
		t.Fatalf("locked accounts page = %d %s", lockedPage.Code, compactJSONBody(lockedPage.Body.Bytes()))
	}
	if !strings.Contains(lockedPage.Body.String(), "/security/locked-accounts/user/"+strconv.FormatInt(userID, 10)+"/unlock") || !strings.Contains(lockedPage.Body.String(), "/security/locked-accounts/admin/"+strconv.FormatInt(adminID, 10)+"/unlock") {
		t.Fatal("locked accounts page is missing per-account unlock actions")
	}
	unlockForm := "csrf_token=csrf"
	request = httptest.NewRequest(http.MethodPost, "/server/administration/security/locked-accounts/user/"+strconv.FormatInt(userID, 10)+"/unlock", strings.NewReader(unlockForm))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("X-Test-Identity", "admin")
	lockedPage = httptest.NewRecorder()
	server.router.ServeHTTP(lockedPage, request)
	if lockedPage.Code != http.StatusSeeOther {
		t.Fatalf("unlock page form = %d %s", lockedPage.Code, compactJSONBody(lockedPage.Body.Bytes()))
	}
	var failedAttempts int
	var lockedUntil sql.NullInt64
	if err := testUsersStore(t, db).QueryRow(`SELECT failed_attempts,locked_until FROM users WHERE id=?`, userID).Scan(&failedAttempts, &lockedUntil); err != nil || failedAttempts != 0 || lockedUntil.Valid {
		t.Fatalf("unlocked user state = (%d, %v), %v", failedAttempts, lockedUntil, err)
	}
	response := allowlistAPIRequest(server, http.MethodGet, "/api/v1/server/administration/security/locked-accounts", "")
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"kind":"admin"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"locked_until":"Permanent"`) {
		t.Fatalf("GET locked accounts API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = allowlistAPIRequest(server, http.MethodDelete, "/api/v1/server/administration/security/locked-accounts/admin/"+strconv.FormatInt(adminID, 10), "")
	if response.Code != http.StatusOK {
		t.Fatalf("DELETE locked admin API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminBlockedIPExportProvidesCurrentCSVAndJSONAttachments(t *testing.T) {
	server, _ := newAllowlistTestServer(t)
	if _, err := server.insertIPBlock(t.Context(), nil, "198.51.100.71", "permanent", "operator review", "panel-user", "7"); err != nil {
		t.Fatal(err)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/blocked-ips", nil)
	pageRequest.Header.Set("X-Test-Identity", "admin")
	pageRequest.Header.Set("Accept", "text/html")
	page := httptest.NewRecorder()
	server.router.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "/security/blocked-ips/export?format=csv") || !strings.Contains(page.Body.String(), "/security/blocked-ips/export?format=json") {
		t.Fatalf("blocked IP page export links = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	for _, format := range []string{"csv", "json"} {
		request := httptest.NewRequest(http.MethodGet, "/server/administration/security/blocked-ips/export?format="+format, nil)
		request.Header.Set("X-Test-Identity", "admin")
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Header().Get("Content-Disposition"), "attachment; filename=") || !strings.Contains(response.Body.String(), "198.51.100.71") {
			t.Fatalf("blocked IP %s export = %d headers=%v body=%s", format, response.Code, response.Header(), compactJSONBody(response.Body.Bytes()))
		}
		wantType := "text/csv; charset=utf-8"
		if format == "json" {
			wantType = "application/json; charset=utf-8"
		}
		if response.Header().Get("Content-Type") != wantType {
			t.Fatalf("blocked IP %s export content type = %q, want %q", format, response.Header().Get("Content-Type"), wantType)
		}
	}
	invalid := httptest.NewRequest(http.MethodGet, "/server/administration/security/blocked-ips/export?format=xml", nil)
	invalid.Header.Set("X-Test-Identity", "admin")
	bad := httptest.NewRecorder()
	server.router.ServeHTTP(bad, invalid)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid blocked IP export format = %d, want 400", bad.Code)
	}
}

func TestIPBlockHistoryRetentionPreservesRecentAndPermanentBlocks(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	server.cfg.Server.Security.IPBlock.HistoryRetentionDays = 30
	store := testServerStore(t, db)
	now := time.Now().UTC()
	items := []struct {
		cidr     string
		typeName string
		expires  int64
		released int64
	}{
		{"198.51.100.61/32", "temporary", now.Add(-31 * 24 * time.Hour).Unix(), 0},
		{"198.51.100.62/32", "temporary", now.Add(-29 * 24 * time.Hour).Unix(), 0},
		{"198.51.100.63/32", "temporary", 0, now.Add(-31 * 24 * time.Hour).Unix()},
		{"198.51.100.64/32", "permanent", 0, now.Add(-31 * 24 * time.Hour).Unix()},
		{"198.51.100.65/32", "permanent", 0, 0},
	}
	for _, item := range items {
		var expires any
		if item.expires != 0 {
			expires = item.expires
		}
		var released any
		if item.released != 0 {
			released = item.released
		}
		if _, err := store.Exec(`INSERT INTO security_ip_blocks(cidr,ip,block_type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by,released_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, item.cidr, strings.TrimSuffix(item.cidr, "/32"), item.typeName, "retention test", now.Add(-60*24*time.Hour).Unix(), expires, 0, false, "test", released); err != nil {
			t.Fatal(err)
		}
	}
	deleted, retention, err := server.cleanupIPBlockHistory(t.Context(), now)
	if err != nil || deleted != 2 || retention != 30 {
		t.Fatalf("cleanupIPBlockHistory = (%d, %d, %v), want (2, 30, nil)", deleted, retention, err)
	}
	var remaining int
	if err := store.QueryRow(`SELECT COUNT(*) FROM security_ip_blocks`).Scan(&remaining); err != nil || remaining != 3 {
		t.Fatalf("remaining block history = %d, %v; want 3", remaining, err)
	}
}

func TestManualIPUnblockPreservesHistory(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	if _, err := server.insertIPBlock(t.Context(), nil, "198.51.100.66", "permanent", "manual release test", "admin", "1"); err != nil {
		t.Fatal(err)
	}
	count, missing, err := server.unblockIPBlocks(t.Context(), nil, "operator", []string{"198.51.100.66"})
	if err != nil || count != 1 || len(missing) != 0 {
		t.Fatalf("unblockIPBlocks = (%d, %v, %v), want (1, [], nil)", count, missing, err)
	}
	var releasedAt int64
	var releasedBy string
	if err := testServerStore(t, db).QueryRow(`SELECT released_at,released_by FROM security_ip_blocks WHERE cidr=?`, "198.51.100.66/32").Scan(&releasedAt, &releasedBy); err != nil {
		t.Fatalf("manual release history was deleted: %v", err)
	}
	if releasedAt == 0 || releasedBy != "operator" {
		t.Fatalf("release metadata = (%d, %q), want a timestamp and operator", releasedAt, releasedBy)
	}
}

func TestReblockingCIDRArchivesRetainedReleaseHistory(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	store := testServerStore(t, db)
	if _, err := server.insertIPBlock(t.Context(), nil, "198.51.100.67", "temporary", "first block", "admin", "1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := server.unblockIPBlocks(t.Context(), nil, "operator", []string{"198.51.100.67"}); err != nil {
		t.Fatal(err)
	}
	if _, err := server.insertIPBlock(t.Context(), nil, "198.51.100.67", "permanent", "second block", "admin", "1"); err != nil {
		t.Fatal(err)
	}
	var archivedReason, archivedBy string
	var archivedRelease sql.NullInt64
	if err := store.QueryRow(`SELECT reason,released_by,released_at FROM security_ip_block_history WHERE cidr=?`, "198.51.100.67/32").Scan(&archivedReason, &archivedBy, &archivedRelease); err != nil {
		t.Fatalf("retained release was not archived: %v", err)
	}
	if archivedReason != "first block" || archivedBy != "operator" || !archivedRelease.Valid {
		t.Fatalf("archived release = (%q, %q, %v), want first block/operator/released", archivedReason, archivedBy, archivedRelease.Valid)
	}
	var activeReason string
	var activeReleased sql.NullInt64
	if err := store.QueryRow(`SELECT reason,released_at FROM security_ip_blocks WHERE cidr=?`, "198.51.100.67/32").Scan(&activeReason, &activeReleased); err != nil {
		t.Fatalf("new active block was not stored: %v", err)
	}
	if activeReason != "second block" || activeReleased.Valid {
		t.Fatalf("active block = (%q, %v), want second block/unreleased", activeReason, activeReleased.Valid)
	}
	expiredCIDR := "198.51.100.68/32"
	if _, err := store.Exec(`INSERT INTO security_ip_blocks(cidr,ip,block_type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by) VALUES(?,?,?,?,?,?,?,?,?)`, expiredCIDR, "198.51.100.68", "temporary", "expired before scheduler", time.Now().Add(-48*time.Hour).Unix(), time.Now().Add(-24*time.Hour).Unix(), 0, false, "automatic"); err != nil {
		t.Fatal(err)
	}
	if _, err := server.insertIPBlock(t.Context(), nil, "198.51.100.68", "temporary", "replacement", "admin", "1"); err != nil {
		t.Fatal(err)
	}
	var expiredReason string
	if err := store.QueryRow(`SELECT reason FROM security_ip_block_history WHERE cidr=?`, expiredCIDR).Scan(&expiredReason); err != nil || expiredReason != "expired before scheduler" {
		t.Fatalf("expired history reason = %q, err %v", expiredReason, err)
	}
}
