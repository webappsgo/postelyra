package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestOrganizationEmailSettingsVerificationAndAudit(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "org-email.db")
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
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	s := NewWithDependencies(cfg, db, panelTestAuth{}, NewSQLPanelStore(db))
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/orgs/acme/email", strings.NewReader(body))
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer usr_rw-token")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	prefsRequest := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/orgs/acme/email/preferences", strings.NewReader(body))
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer usr_rw-token")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	initial := request(http.MethodGet, "")
	initialBody := compactJSONBody(initial.Body.Bytes())
	if initial.Code != http.StatusOK || !strings.Contains(initialBody, `"email":""`) || !strings.Contains(initialBody, `"verified":false`) || !strings.Contains(initialBody, `"pending_email":""`) || strings.Contains(initialBody, "uses_owner_email") || strings.Contains(initialBody, "effective_address") || strings.Contains(initialBody, "smtp_enabled") || strings.Contains(initialBody, "notifications") {
		t.Fatalf("initial organization email settings = %d %s", initial.Code, compactJSONBody(initial.Body.Bytes()))
	}
	if obsolete := request(http.MethodPatch, `{"notify_member_left":false}`); obsolete.Code != http.StatusMethodNotAllowed {
		t.Fatalf("obsolete organization email PATCH = %d %s", obsolete.Code, compactJSONBody(obsolete.Body.Bytes()))
	}
	if mixed := request(http.MethodPut, `{"email":"org-alerts@example.test","use_owner_email":true}`); mixed.Code != http.StatusBadRequest {
		t.Fatalf("email mutation accepted preference fields = %d %s", mixed.Code, compactJSONBody(mixed.Body.Bytes()))
	}
	preferences := prefsRequest(http.MethodGet, "")
	if preferences.Code != http.StatusOK || !strings.Contains(compactJSONBody(preferences.Body.Bytes()), `"use_owner_email":false`) {
		t.Fatalf("initial organization notification preferences = %d %s", preferences.Code, compactJSONBody(preferences.Body.Bytes()))
	}
	if incomplete := prefsRequest(http.MethodPut, `{"use_owner_email":false}`); incomplete.Code != http.StatusBadRequest {
		t.Fatalf("incomplete organization preferences = %d %s", incomplete.Code, compactJSONBody(incomplete.Body.Bytes()))
	}
	if unknown := prefsRequest(http.MethodPut, `{"use_owner_email":false,"notify_new_member":true,"notify_member_leave":true,"notify_role_change":true,"notify_token_activity":true,"notify_activity_summary":false,"notify_security":false}`); unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown organization preference accepted = %d %s", unknown.Code, compactJSONBody(unknown.Body.Bytes()))
	}
	if billing := prefsRequest(http.MethodPut, `{"use_owner_email":false,"notify_new_member":true,"notify_member_leave":true,"notify_role_change":true,"notify_token_activity":true,"notify_activity_summary":false,"notify_billing":true}`); billing.Code != http.StatusBadRequest {
		t.Fatalf("undefined organization billing preference accepted = %d %s", billing.Code, compactJSONBody(billing.Body.Bytes()))
	}
	preferenceUpdate := prefsRequest(http.MethodPut, `{"use_owner_email":true,"notify_new_member":false,"notify_member_leave":true,"notify_role_change":false,"notify_token_activity":true,"notify_activity_summary":false}`)
	if preferenceUpdate.Code != http.StatusOK || !strings.Contains(compactJSONBody(preferenceUpdate.Body.Bytes()), `"use_owner_email":true`) || strings.Contains(compactJSONBody(preferenceUpdate.Body.Bytes()), `notify_billing`) {
		t.Fatalf("organization notification preferences update = %d %s", preferenceUpdate.Code, compactJSONBody(preferenceUpdate.Body.Bytes()))
	}
	deliveryUnavailable := request(http.MethodPut, `{"email":"org-alerts@example.test"}`)
	if deliveryUnavailable.Code != http.StatusServiceUnavailable {
		t.Fatalf("email change without SMTP = %d %s", deliveryUnavailable.Code, compactJSONBody(deliveryUnavailable.Body.Bytes()))
	}
	var pending string
	var verified int
	if err := testUsersStore(t, db).QueryRow(`SELECT pending_email,email_verified FROM org_email_settings WHERE org_id=3`).Scan(&pending, &verified); err != nil || pending != "" || verified != 0 {
		t.Fatalf("pending email state = %q, %d, %v", pending, verified, err)
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE org_email_settings SET pending_email='org-alerts@example.test' WHERE org_id=3`); err != nil {
		t.Fatal(err)
	}
	pending = "org-alerts@example.test"
	token := "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(token))
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO org_email_verifications(token_hash,org_id,email,created_at,expires_at) VALUES(?,?,?,?,?)`, hex.EncodeToString(digest[:]), 3, pending, 1, 9999999999); err != nil {
		t.Fatal(err)
	}
	verificationPath := "/orgs/acme/email/verify/" + token
	verificationGETRequest := httptest.NewRequest(http.MethodGet, verificationPath, nil)
	verificationGETRequest.Header.Set("Accept", "text/html")
	verificationGET := httptest.NewRecorder()
	s.router.ServeHTTP(verificationGET, verificationGETRequest)
	if verificationGET.Code != http.StatusOK || verificationGET.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(verificationGET.Body.String(), "Confirm email address") {
		t.Fatalf("organization email verification GET = %d %s", verificationGET.Code, compactJSONBody(verificationGET.Body.Bytes()))
	}
	mismatchPath := "/orgs/other/email/verify/" + token
	mismatchPOST := httptest.NewRequest(http.MethodPost, mismatchPath, strings.NewReader("csrf_token=csrf"))
	mismatchPOST.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mismatchPOST.Header.Set("Accept", "text/html")
	mismatch := httptest.NewRecorder()
	s.router.ServeHTTP(mismatch, mismatchPOST)
	if mismatch.Code != http.StatusNotFound {
		t.Fatalf("organization email verification accepted mismatched slug: %d", mismatch.Code)
	}
	verificationPOST := httptest.NewRequest(http.MethodPost, verificationPath, strings.NewReader("csrf_token=csrf"))
	verificationPOST.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	verificationPOST.Header.Set("Accept", "text/html")
	verifiedResponse := httptest.NewRecorder()
	s.router.ServeHTTP(verifiedResponse, verificationPOST)
	if verifiedResponse.Code != http.StatusOK {
		t.Fatalf("organization email verification POST = %d %s", verifiedResponse.Code, compactJSONBody(verifiedResponse.Body.Bytes()))
	}
	if valid, err := s.organizationEmailVerificationPending(context.Background(), "acme", token); err != nil || valid {
		t.Fatalf("verified organization email token remains pending: valid=%v err=%v", valid, err)
	}
	replayRequest := httptest.NewRequest(http.MethodPost, verificationPath, strings.NewReader("csrf_token=csrf"))
	replayRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayRequest.Header.Set("Accept", "text/html")
	replayResponse := httptest.NewRecorder()
	s.router.ServeHTTP(replayResponse, replayRequest)
	if replayResponse.Code != http.StatusNotFound {
		t.Fatalf("replayed organization verification = %d", replayResponse.Code)
	}
	if err := s.verifyOrganizationEmail(context.Background(), nil, token); !errors.Is(err, ErrResourceNotFound) {
		t.Fatalf("replayed organization verification = %v", err)
	}
	var email string
	if err := testUsersStore(t, db).QueryRow(`SELECT email FROM org_email_settings WHERE org_id=3 AND email_verified=1`).Scan(&email); err != nil || email != pending {
		t.Fatalf("verified email = %q, %v", email, err)
	}
	var events int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM org_audit_events WHERE org_id=3 AND event_type='org.email_changed' AND details LIKE '%verified%'`).Scan(&events); err != nil || events != 1 {
		t.Fatalf("organization email verification audit events = %d, %v", events, err)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/orgs/acme/email", nil)
	pageRequest.Header.Set("X-Test-Identity", "user")
	pageRequest.Header.Set("Accept", "text/html")
	pageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), "org-alerts@example.test") || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), "Verified") {
		t.Fatalf("organization email SSR page = %d %s", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}
	form := "csrf_token=csrf&email=org-alerts%40example.test"
	preferencesRequest := httptest.NewRequest(http.MethodPost, "/orgs/acme/email", strings.NewReader(form))
	preferencesRequest.Header.Set("X-Test-Identity", "user")
	preferencesRequest.Header.Set("Accept", "text/html")
	preferencesRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	preferencesResponse := httptest.NewRecorder()
	s.router.ServeHTTP(preferencesResponse, preferencesRequest)
	if preferencesResponse.Code != http.StatusSeeOther {
		t.Fatalf("organization email preferences save = %d %s", preferencesResponse.Code, compactJSONBody(preferencesResponse.Body.Bytes()))
	}
	preferencesForm := "csrf_token=csrf&use_owner_email=1&notify_new_member=0&notify_member_leave=1&notify_role_change=1&notify_token_activity=1&notify_activity_summary=0"
	preferencesRequest = httptest.NewRequest(http.MethodPost, "/orgs/acme/email/preferences", strings.NewReader(preferencesForm))
	preferencesRequest.Header.Set("X-Test-Identity", "user")
	preferencesRequest.Header.Set("Accept", "text/html")
	preferencesRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	preferencesResponse = httptest.NewRecorder()
	s.router.ServeHTTP(preferencesResponse, preferencesRequest)
	if preferencesResponse.Code != http.StatusSeeOther {
		t.Fatalf("organization preferences form save = %d %s", preferencesResponse.Code, compactJSONBody(preferencesResponse.Body.Bytes()))
	}
	preferencesRequest = httptest.NewRequest(http.MethodPost, "/orgs/acme/email/preferences", strings.NewReader(preferencesForm+"&notify_billing=1"))
	preferencesRequest.Header.Set("X-Test-Identity", "user")
	preferencesRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	preferencesRequest.Header.Set("Accept", "text/html")
	preferencesResponse = httptest.NewRecorder()
	s.router.ServeHTTP(preferencesResponse, preferencesRequest)
	if preferencesResponse.Code != http.StatusBadRequest {
		t.Fatalf("organization preferences accepted undefined billing field = %d", preferencesResponse.Code)
	}
	var memberJoined, useOwnerEmail int
	if err := testUsersStore(t, db).QueryRow(`SELECT notify_new_member,use_owner_email FROM org_preferences WHERE org_id=3`).Scan(&memberJoined, &useOwnerEmail); err != nil || memberJoined != 0 || useOwnerEmail != 1 {
		t.Fatalf("organization notification preferences = %d,%d, %v", memberJoined, useOwnerEmail, err)
	}
	dashboardRequest := httptest.NewRequest(http.MethodGet, "/orgs/acme", nil)
	dashboardRequest.Header.Set("X-Test-Identity", "user")
	dashboardRequest.Header.Set("Accept", "text/html")
	dashboardResponse := httptest.NewRecorder()
	s.router.ServeHTTP(dashboardResponse, dashboardRequest)
	if dashboardResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(dashboardResponse.Body.Bytes()), "Recent activity") || !strings.Contains(compactJSONBody(dashboardResponse.Body.Bytes()), "An organization security setting changed") {
		t.Fatalf("organization dashboard activity = %d %s", dashboardResponse.Code, compactJSONBody(dashboardResponse.Body.Bytes()))
	}
	removed := request(http.MethodPut, `{"email":null}`)
	removedBody := compactJSONBody(removed.Body.Bytes())
	if removed.Code != http.StatusOK || !strings.Contains(removedBody, `"email":null`) || strings.Contains(removedBody, "verified") || strings.Contains(removedBody, "pending_email") {
		t.Fatalf("organization email removal = %d %s", removed.Code, compactJSONBody(removed.Body.Bytes()))
	}
}

func TestOrganizationEmailEventCategories(t *testing.T) {
	for _, test := range []struct {
		event    string
		category string
	}{
		{event: "org.email_verified", category: "security"},
		{event: "org.member_added", category: "member_joined"},
		{event: "org.member_removed", category: "member_left"},
		{event: "org.member_role_changed", category: "role_changed"},
		{event: "org.token_created", category: "token_activity"},
	} {
		category, title, enabled := organizationEmailEvent(test.event)
		if category != test.category || strings.TrimSpace(title) == "" || !enabled {
			t.Errorf("organization email event %q = (%q, %q, %v)", test.event, category, title, enabled)
		}
	}
	if category, title, enabled := organizationEmailEvent("org.payment_failed"); category != "" || title != "" || enabled {
		t.Errorf("undefined organization billing notification = (%q, %q, %v)", category, title, enabled)
	}
	if category, _, _ := organizationEmailEvent("org.unrecognized"); category != "" {
		t.Errorf("unknown organization email event category = %q", category)
	}
}

func TestParseOrganizationNotificationPreferencesForm(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/orgs/acme/email/preferences", strings.NewReader("use_owner_email=1&notify_new_member=1&notify_member_leave=0&notify_role_change=true&notify_token_activity=false&notify_activity_summary=yes"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	prefs, err := parseOrganizationNotificationPreferencesForm(request)
	if err != nil {
		t.Fatalf("parse valid organization notification preferences: %v", err)
	}
	if !prefs.UseOwnerEmail || !prefs.NotifyNewMember || prefs.NotifyMemberLeave || !prefs.NotifyRoleChange || prefs.NotifyTokenActivity || !prefs.NotifyActivitySummary {
		t.Fatalf("parsed organization notification preferences = %#v", prefs)
	}
	request = httptest.NewRequest(http.MethodPost, "/orgs/acme/email/preferences", strings.NewReader("notify_new_member=invalid"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	if _, err := parseOrganizationNotificationPreferencesForm(request); err == nil {
		t.Fatal("invalid boolean preference was accepted")
	}
}
