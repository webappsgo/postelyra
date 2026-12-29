package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/paths"
)

func TestParseConsentPatchOnlyAcceptsOptionalBooleanCategories(t *testing.T) {
	valid := userPrivacyConsentPatch{Consents: map[string]json.RawMessage{"preferences": json.RawMessage(`true`), "analytics": json.RawMessage(`false`)}}
	values, err := parseConsentPatch(valid)
	if err != nil || !values["preferences"] || values["analytics"] {
		t.Fatalf("parse valid consent patch = %#v, err=%v", values, err)
	}
	for name, input := range map[string]userPrivacyConsentPatch{
		"essential":  {Consents: map[string]json.RawMessage{"essential": json.RawMessage(`true`)}},
		"wrong type": {Consents: map[string]json.RawMessage{"analytics": json.RawMessage(`1`)}},
		"empty":      {},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseConsentPatch(input); err == nil {
				t.Fatal("invalid consent patch was accepted")
			}
		})
	}
}

func TestDecodeCookieConsentImportRequiresExactSchema(t *testing.T) {
	valid := url.QueryEscape(`{"essential":true,"preferences":false,"analytics":true,"timestamp":1234}`)
	consent, err := decodeCookieConsentImport(valid)
	if err != nil || !consent.Essential || consent.Preferences || !consent.Analytics || consent.Timestamp != 1234 {
		t.Fatalf("decode valid cookie consent = %+v, err=%v", consent, err)
	}
	for name, encoded := range map[string]string{
		"missing field":         url.QueryEscape(`{"essential":true,"preferences":false,"timestamp":1234}`),
		"extra field":           url.QueryEscape(`{"essential":true,"preferences":false,"analytics":true,"timestamp":1234,"user_id":1}`),
		"null boolean":          url.QueryEscape(`{"essential":true,"preferences":null,"analytics":true,"timestamp":1234}`),
		"essential declined":    url.QueryEscape(`{"essential":false,"preferences":false,"analytics":true,"timestamp":1234}`),
		"noncanonical encoding": strings.ReplaceAll(valid, "%7B", "%7b"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeCookieConsentImport(encoded); err == nil {
				t.Fatal("invalid cookie consent was accepted")
			}
		})
	}
}

func TestValidatedPrivacyArchivePathRestrictsCleanupToDataFiles(t *testing.T) {
	dataDir := t.TempDir()
	s := &Server{applicationPaths: &paths.Paths{Data: dataDir}}
	archiveDir := filepath.Join(dataDir, "mail-archive")
	if err := os.Mkdir(archiveDir, 0700); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(archiveDir, "message.eml")
	if err := os.WriteFile(archivePath, []byte("archived message"), 0600); err != nil {
		t.Fatal(err)
	}

	validated, err := s.validatedPrivacyArchivePath(archivePath)
	if err != nil || validated != archivePath {
		t.Fatalf("validate in-root archive = %q, %v", validated, err)
	}
	missingPath := filepath.Join(archiveDir, "already-removed.eml")
	validated, err = s.validatedPrivacyArchivePath(missingPath)
	if err != nil || validated != missingPath {
		t.Fatalf("validate missing in-root archive = %q, %v", validated, err)
	}

	outsidePath := filepath.Join(t.TempDir(), "outside.eml")
	if err := os.WriteFile(outsidePath, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	outsideParent := filepath.Join(dataDir, "outside-parent")
	if err := os.Symlink(filepath.Dir(outsidePath), outsideParent); err != nil {
		t.Fatal(err)
	}

	for name, reference := range map[string]string{
		"empty":            "",
		"data root":        dataDir,
		"traversal":        filepath.Join(dataDir, "..", filepath.Base(outsidePath)),
		"outside absolute": outsidePath,
		"symlinked parent": filepath.Join(outsideParent, filepath.Base(outsidePath)),
	} {
		t.Run(name, func(t *testing.T) {
			if validated, err := s.validatedPrivacyArchivePath(reference); err == nil {
				t.Fatalf("unsafe archive reference validated as %q", validated)
			}
		})
	}

	directoryPath := filepath.Join(dataDir, "archive-directory")
	if err := os.Mkdir(directoryPath, 0700); err != nil {
		t.Fatal(err)
	}
	if validated, err := s.validatedPrivacyArchivePath(directoryPath); err == nil {
		t.Fatalf("directory archive reference validated as %q", validated)
	}
}

func TestPrivacyReauthFormPreservesPasskeyAssertionObject(t *testing.T) {
	assertion := `{"id":"credential","response":{"clientDataJSON":"e30=","authenticatorData":"AQ==","signature":"Ag=="},"type":"public-key"}`
	values := url.Values{"password": {"password"}, "second_factor_type": {"passkey"}, "second_factor_proof": {assertion}, "challenge_id": {"challenge"}}
	r := httptest.NewRequest(http.MethodPost, "/users/data/export", strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	input := privacyReauthInputFromForm(r)
	if input.SecondFactor == nil || input.SecondFactor.Type != "passkey" || input.SecondFactor.ChallengeID == nil || *input.SecondFactor.ChallengeID != "challenge" || !jsonRawObject(input.SecondFactor.Proof) {
		t.Fatalf("passkey form proof was not preserved as an assertion object: %+v", input.SecondFactor)
	}
	var decoded map[string]any
	if err := json.Unmarshal(input.SecondFactor.Proof, &decoded); err != nil || decoded["id"] != "credential" {
		t.Fatalf("decoded passkey assertion = %#v, err=%v", decoded, err)
	}

	totp := url.Values{"second_factor_type": {"totp"}, "second_factor_proof": {"123456"}, "challenge_id": {""}}
	r = httptest.NewRequest(http.MethodPost, "/users/data/export", strings.NewReader(totp.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	input = privacyReauthInputFromForm(r)
	if input.SecondFactor == nil || input.SecondFactor.ChallengeID != nil || !jsonRawString(input.SecondFactor.Proof) {
		t.Fatalf("TOTP form included an invalid passkey challenge: %+v", input.SecondFactor)
	}
}

func TestDeletePrivacySubjectRowsRemovesUserOwnedResourcesTransactionally(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(username,password,role) VALUES('privacy-cleanup-user','hash','user')`); err != nil {
		t.Fatal(err)
	}
	var userID int64
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM users WHERE username='privacy-cleanup-user'`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	statements := []string{
		`INSERT INTO user_org_names(name,identity_type) VALUES('privacy-cleanup-user','user')`,
		`INSERT INTO mail_domains(org_id,domain,owner_type,owner_id) VALUES(0,'privacy-cleanup.example','user',?)`,
		`INSERT INTO cal_calendars(owner_type,owner_id,name) VALUES('user',?,'Private calendar')`,
		`INSERT INTO card_addressbooks(owner_type,owner_id,name) VALUES('user',?,'Private address book')`,
		`INSERT INTO list_lists(owner_type,owner_id,name,email) VALUES('user',?,'Private list','privacy-cleanup@example.test')`,
		`INSERT INTO custom_domains(owner_type,owner_id,domain,verification_token) VALUES('user',?,'privacy-cleanup.example.net','token')`,
	}
	for index, statement := range statements {
		var args []any
		if index > 0 {
			args = []any{userID}
		}
		if _, err := testUsersStore(t, db).Exec(statement, args...); err != nil {
			t.Fatalf("seed owned resource %d: %v", index, err)
		}
	}
	var ownedDomainID int64
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM custom_domains WHERE domain='privacy-cleanup.example.net'`).Scan(&ownedDomainID); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO custom_domain_audit(domain_id,domain_name,action,actor_type,actor_id,details) VALUES(?,?,'verified','user',?,'')`, ownedDomainID, "privacy-cleanup.example.net", userID); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO custom_domains(owner_type,owner_id,domain,verification_token) VALUES('org',88,'other-audit.example.net','token')`); err != nil {
		t.Fatal(err)
	}
	var otherDomainID int64
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM custom_domains WHERE domain='other-audit.example.net'`).Scan(&otherDomainID); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO custom_domain_audit(domain_id,domain_name,action,actor_type,actor_id,details) VALUES(?,?,'reviewed','user',?,'')`, otherDomainID, "other-audit.example.net", userID); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO custom_domain_audit(domain_id,domain_name,action,actor_type,actor_id,details) VALUES(?,?,'reviewed','admin',?,'')`, ownedDomainID, "privacy-cleanup.example.net", userID); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO custom_domain_audit(domain_id,domain_name,action,actor_type,actor_id,details) VALUES(?,?,'reviewed','org',?,'')`, ownedDomainID, "privacy-cleanup.example.net", userID); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO custom_domain_audit_archive(domain_id,domain_name,action,actor_type,actor_id,details) VALUES(?,?,'legacy','user',?,'')`, ownedDomainID, "privacy-cleanup.example.net", userID); err != nil {
		t.Fatal(err)
	}
	result, err := testUsersStore(t, db).Exec(`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,agent_id) VALUES('user',?,'agent:privacy-agent','privacy-agent-hash','privacy','hash','agent','privacy-agent')`, userID)
	if err != nil {
		t.Fatal(err)
	}
	tokenID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO agents(id,name,scope,owner_id,token_id,config_json) VALUES('privacy-agent','Private Agent','user',?,?, '{}')`, userID, tokenID); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO agent_metrics(agent_id,recorded_at) VALUES('privacy-agent',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO agent_instructions(agent_id,seq,envelope,expires_at) VALUES('privacy-agent',1,'{}',2)`); err != nil {
		t.Fatal(err)
	}
	if err := db.WriteUsers(context.Background(), func(tx *sql.Tx) error {
		return s.deletePrivacySubjectRows(context.Background(), tx, "privacy-delete-test", "privacy-subject-test", userID)
	}); err != nil {
		t.Fatalf("delete user-owned rows: %v", err)
	}
	var userAuditCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM custom_domain_audit WHERE actor_type='user' AND actor_id=?`, userID).Scan(&userAuditCount); err != nil || userAuditCount != 0 {
		t.Fatalf("deleted user audit events = %d, %v", userAuditCount, err)
	}
	for _, actorType := range []string{"admin", "org"} {
		var count int
		if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM custom_domain_audit WHERE action='reviewed' AND actor_type=?`, actorType).Scan(&count); err != nil || count != 1 {
			t.Fatalf("unrelated %s audit events = %d, %v", actorType, count, err)
		}
	}
	var archivedCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM custom_domain_audit_archive WHERE action='legacy'`).Scan(&archivedCount); err != nil || archivedCount != 0 {
		t.Fatalf("deleted user archived audit events = %d, %v", archivedCount, err)
	}
	for _, table := range []string{"users", "user_org_names", "mail_domains", "cal_calendars", "card_addressbooks", "list_lists", "custom_domains", "agents", "agent_metrics", "agent_instructions"} {
		var count int
		query := `SELECT COUNT(*) FROM ` + table
		var err error
		switch table {
		case "users":
			err = testUsersStore(t, db).QueryRow(query+` WHERE id=?`, userID).Scan(&count)
		case "user_org_names":
			err = testUsersStore(t, db).QueryRow(query+` WHERE name=?`, "privacy-cleanup-user").Scan(&count)
		case "agents":
			err = testUsersStore(t, db).QueryRow(query+` WHERE scope='user' AND owner_id=CAST(? AS TEXT)`, userID).Scan(&count)
		case "agent_metrics":
			err = testUsersStore(t, db).QueryRow(query + ` WHERE agent_id='privacy-agent'`).Scan(&count)
		case "agent_instructions":
			err = testUsersStore(t, db).QueryRow(query + ` WHERE agent_id='privacy-agent'`).Scan(&count)
		default:
			err = testUsersStore(t, db).QueryRow(query+` WHERE owner_type='user' AND owner_id=?`, userID).Scan(&count)
		}
		if err != nil || count != 0 {
			t.Errorf("remaining %s rows = %d, err=%v", table, count, err)
		}
	}
}

func TestPrivacyUUIDIsRFC4122VersionFour(t *testing.T) {
	value, err := privacyUUID()
	if err != nil {
		t.Fatal(err)
	}
	if len(value) != 36 || value[14] != '4' || !strings.ContainsRune("89ab", rune(value[19])) {
		t.Fatalf("UUID has invalid RFC 4122 version or variant: %q", value)
	}
}

func TestPrivacyResponseAndErrorHelpers(t *testing.T) {
	request := database.PrivacyRequest{ID: "request", Kind: "export", State: "ready", CreatedAt: 1, AvailableAt: 2, ReadyAt: 3, TerminalAt: 4, FileSize: 5, ErrorCode: ""}
	response := privacyRequestResponse(request)
	if response["request_id"] != request.ID || response["kind"] != request.Kind || response["ready_at"] != time.Unix(3, 0).UTC().Format(time.RFC3339) || response["terminal_at"] != time.Unix(4, 0).UTC().Format(time.RFC3339) {
		t.Fatalf("privacy request response = %#v", response)
	}
	if unixTimeString(0) != "" || unixTimeString(-1) != "" {
		t.Fatal("nonpositive timestamp should be omitted")
	}
	if history := consentHistoryResponse([]database.UserConsent{{Category: "analytics", Consented: true}, {Category: "analytics", Consented: false}}); history["current"].(map[string]bool)["analytics"] {
		t.Fatal("latest consent value did not replace older value")
	}

	for _, test := range []struct {
		name string
		err  error
		want int
	}{
		{name: "not found", err: database.ErrPrivacyRequestNotFound, want: http.StatusNotFound},
		{name: "conflict", err: database.ErrPrivacyRequestConflict, want: http.StatusConflict},
		{name: "unexpected", err: context.DeadlineExceeded, want: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			writePrivacyRequestError(w, test.err)
			if w.Code != test.want {
				t.Fatalf("status = %d, want %d", w.Code, test.want)
			}
		})
	}
}

func TestPrivacyExportPathValidatesRequestID(t *testing.T) {
	s := &Server{}
	if _, err := s.privacyExportPath("../invalid"); err == nil {
		t.Fatal("path traversal request ID was accepted")
	}
	path, err := s.privacyExportPath("12345678-1234-4234-8234-123456789012")
	if err != nil || !strings.HasSuffix(path, "12345678-1234-4234-8234-123456789012.json.enc") {
		t.Fatalf("privacy export path = %q, err=%v", path, err)
	}
}

func TestUserPrivacyConsentAPIUpdatesReadsAndImportsHistory(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.cfg.Server.Privacy.Consent.Policy.Version = "policy-v2"
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(username,email,password,role,enabled) VALUES('privacy-consent-user','privacy-consent@example.test','test-hash','user',1)`); err != nil {
		t.Fatal(err)
	}
	var userID int64
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM users WHERE username='privacy-consent-user'`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	principal := Principal{ID: userID, Kind: "user"}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(context.WithValue(r.Context(), apiPrincipalContextKey{}, principal))
		w := httptest.NewRecorder()
		s.handleUserPrivacyAPI(w, r)
		return w
	}
	if response := request(http.MethodPatch, "/api/v1/users/consents", `{"consents":{"analytics":1}}`); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid consent update status = %d: %s", response.Code, response.Body.String())
	}
	updated := request(http.MethodPatch, "/api/v1/users/consents", `{"consents":{"preferences":true,"analytics":false}}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "policy-v2") {
		t.Fatalf("consent update response = %d: %s", updated.Code, updated.Body.String())
	}
	encoded := url.QueryEscape(`{"essential":true,"preferences":false,"analytics":true,"timestamp":1700000000}`)
	imported := request(http.MethodPost, "/api/v1/users/consents/import", `{"cookie_consent":"`+encoded+`"}`)
	if imported.Code != http.StatusCreated {
		t.Fatalf("consent import response = %d: %s", imported.Code, imported.Body.String())
	}
	history := request(http.MethodGet, "/api/v1/users/consents", "")
	if history.Code != http.StatusOK || !strings.Contains(history.Body.String(), "user_import") {
		t.Fatalf("consent history response = %d: %s", history.Code, history.Body.String())
	}
	items, err := db.ListUserConsents(context.Background(), principal.ID)
	if err != nil || len(items) != 5 {
		t.Fatalf("consent history items = %d, err=%v", len(items), err)
	}
}

func TestUserPrivacyAPIRequestsAndCancelsExportAndDeletion(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(username,email,password,role,enabled) VALUES('privacy-request-user','privacy-request@example.test','test-hash','user',1)`); err != nil {
		t.Fatal(err)
	}
	var userID int64
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM users WHERE username='privacy-request-user'`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	principal := Principal{ID: userID, Kind: "user"}
	newRequest := func(method, path, body string) *http.Request {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer privacy-test-token")
		r.Header.Set("Content-Type", "application/json")
		routeContext := chi.NewRouteContext()
		if strings.Contains(path, "/requests/") {
			parts := strings.Split(strings.Trim(path, "/"), "/")
			for index := 0; index+1 < len(parts); index++ {
				if parts[index] == "requests" {
					routeContext.URLParams.Add("request_id", parts[index+1])
					break
				}
			}
		}
		return r.WithContext(context.WithValue(context.WithValue(r.Context(), apiPrincipalContextKey{}, principal), chi.RouteCtxKey, routeContext))
	}
	issueProof := func(r *http.Request) {
		t.Helper()
		fingerprint, err := privacyPrincipalFingerprint(r, s.cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.IssueReauthProof(context.Background(), userID, fingerprint, time.Now().Add(time.Minute).Unix()); err != nil {
			t.Fatal(err)
		}
	}
	parseRequestID := func(t *testing.T, response *httptest.ResponseRecorder) string {
		t.Helper()
		var envelope struct {
			Data struct {
				RequestID string `json:"request_id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		if envelope.Data.RequestID == "" {
			t.Fatalf("response omitted request ID: %s", response.Body.String())
		}
		return envelope.Data.RequestID
	}
	invoke := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleUserPrivacyAPI(w, r)
		return w
	}

	exportRequest := newRequest(http.MethodPost, "/api/v1/users/data/export", `{}`)
	issueProof(exportRequest)
	exportResponse := invoke(exportRequest)
	if exportResponse.Code != http.StatusAccepted {
		t.Fatalf("export request status = %d: %s", exportResponse.Code, exportResponse.Body.String())
	}
	exportID := parseRequestID(t, exportResponse)
	statusRequest := newRequest(http.MethodGet, "/api/v1/users/data/requests/"+exportID, "")
	statusResponse := invoke(statusRequest)
	if statusResponse.Code != http.StatusOK || !strings.Contains(statusResponse.Body.String(), exportID) {
		t.Fatalf("export status response = %d: %s", statusResponse.Code, statusResponse.Body.String())
	}

	deleteRequest := newRequest(http.MethodPost, "/api/v1/users/data/delete", `{"confirm":true}`)
	issueProof(deleteRequest)
	deleteResponse := invoke(deleteRequest)
	if deleteResponse.Code != http.StatusAccepted {
		t.Fatalf("deletion request status = %d: %s", deleteResponse.Code, deleteResponse.Body.String())
	}
	deleteID := parseRequestID(t, deleteResponse)
	cancelRequest := newRequest(http.MethodPost, "/api/v1/users/data/requests/"+deleteID+"/cancel", `{}`)
	issueProof(cancelRequest)
	cancelResponse := invoke(cancelRequest)
	if cancelResponse.Code != http.StatusOK || !strings.Contains(cancelResponse.Body.String(), "cancelled") {
		t.Fatalf("deletion cancellation response = %d: %s", cancelResponse.Code, cancelResponse.Body.String())
	}
}

func TestPrivacyWorkerBuildsEncryptedExportAndCompletesDeletion(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(username,email,password,role,enabled) VALUES('privacy-worker-user','privacy-worker@example.test','test-hash','user',1)`); err != nil {
		t.Fatal(err)
	}
	var userID int64
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM users WHERE username='privacy-worker-user'`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	usersStore := testUsersStore(t, db)
	if _, err := usersStore.Exec(`INSERT INTO privacy_aliases(owner_user_id,org_id,mailbox_id,relay_domain_id,address,label,trackers_removed,enabled,created_at,updated_at) VALUES(?,0,0,0,'worker-alias@relay.example.test','Personal alias',1,1,1,1)`, userID); err != nil {
		t.Fatalf("insert privacy alias: %v", err)
	}
	if _, err := usersStore.Exec(`INSERT INTO privacy_alias_reply_routes(token_hash,alias_id,original_sender,expires_at,created_at) SELECT 'reply-hash',id,'sender@example.test',9999999999,1 FROM privacy_aliases WHERE owner_user_id=?`, userID); err != nil {
		t.Fatalf("insert privacy alias reply route: %v", err)
	}
	if _, err := usersStore.Exec(`INSERT INTO mail_domains(org_id,domain,description,owner_type,owner_id,max_mailboxes,max_aliases,max_quota_mb,enabled) VALUES(0,'owner.example.test','Owned domain','user',?,5,10,1024,1)`, userID); err != nil {
		t.Fatalf("insert owned mail domain: %v", err)
	}
	var domainID int64
	if err := usersStore.QueryRow(`SELECT id FROM mail_domains WHERE domain='owner.example.test'`).Scan(&domainID); err != nil {
		t.Fatal(err)
	}
	if _, err := usersStore.Exec(`INSERT INTO mail_mailboxes(org_id,domain_id,local_part,password,name,quota_mb,vacation_message,enabled) VALUES(0,?,'person','not-exported','Primary mailbox',500,'Away message',1)`, domainID); err != nil {
		t.Fatalf("insert owned mailbox: %v", err)
	}
	if _, err := usersStore.Exec(`INSERT INTO cal_calendars(owner_type,owner_id,name,description) VALUES('user',?,'Personal calendar','Calendar description')`, userID); err != nil {
		t.Fatalf("insert owned calendar: %v", err)
	}
	var calendarID int64
	if err := usersStore.QueryRow(`SELECT id FROM cal_calendars WHERE owner_type='user' AND owner_id=?`, userID).Scan(&calendarID); err != nil {
		t.Fatal(err)
	}
	if _, err := usersStore.Exec(`INSERT INTO cal_events(calendar_id,uid,summary,start_time,end_time,ical_data,etag) VALUES(?,?, 'Project planning',100,200,'BEGIN:VEVENT','etag-1')`, calendarID, "event-"+strconv.FormatInt(userID, 10)); err != nil {
		t.Fatalf("insert owned calendar event: %v", err)
	}
	if _, err := usersStore.Exec(`INSERT INTO card_addressbooks(owner_type,owner_id,name) VALUES('user',?,'Personal contacts')`, userID); err != nil {
		t.Fatalf("insert owned address book: %v", err)
	}
	var addressbookID int64
	if err := usersStore.QueryRow(`SELECT id FROM card_addressbooks WHERE owner_type='user' AND owner_id=?`, userID).Scan(&addressbookID); err != nil {
		t.Fatal(err)
	}
	if _, err := usersStore.Exec(`INSERT INTO card_contacts(addressbook_id,uid,full_name,email,vcard_data,etag) VALUES(?,'contact-1','Personal contact','contact@example.test','BEGIN:VCARD','etag-2')`, addressbookID); err != nil {
		t.Fatalf("insert owned contact: %v", err)
	}
	if _, err := usersStore.Exec(`INSERT INTO list_lists(owner_type,owner_id,name,email) VALUES('user',?,'Personal list','personal-list@example.test')`, userID); err != nil {
		t.Fatalf("insert owned mailing list: %v", err)
	}
	var listID int64
	if err := usersStore.QueryRow(`SELECT id FROM list_lists WHERE owner_type='user' AND owner_id=?`, userID).Scan(&listID); err != nil {
		t.Fatal(err)
	}
	if _, err := usersStore.Exec(`INSERT INTO list_members(list_id,email,name) VALUES(?,'member@example.test','List member')`, listID); err != nil {
		t.Fatalf("insert owned list member: %v", err)
	}
	if _, err := usersStore.Exec(`INSERT INTO list_archives(list_id,message_id,sender,subject,body) VALUES(?,'message-1','sender@example.test','List archive subject','List archive body')`, listID); err != nil {
		t.Fatalf("insert owned list archive: %v", err)
	}
	dataDir := t.TempDir()
	s.applicationPaths = &paths.Paths{Data: dataDir}
	avatarReference := fmt.Sprintf("/uploads/avatars/user_%d_original.png", userID)
	if _, err := usersStore.Exec(`UPDATE users SET avatar_type='upload',avatar_url=? WHERE id=?`, avatarReference, userID); err != nil {
		t.Fatalf("set uploaded profile avatar: %v", err)
	}
	avatarDirectory := filepath.Join(dataDir, "avatars")
	if err := os.MkdirAll(avatarDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	for _, size := range []string{"original", "256", "128", "64", "32"} {
		filename := filepath.Join(avatarDirectory, fmt.Sprintf("user_%d_%s.png", userID, size))
		if err := os.WriteFile(filename, []byte(size), 0600); err != nil {
			t.Fatalf("create avatar variant %s: %v", size, err)
		}
	}
	var mailboxID int64
	if err := usersStore.QueryRow(`SELECT id FROM mail_mailboxes WHERE domain_id=? AND local_part='person'`, domainID).Scan(&mailboxID); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(dataDir, "mail-archive", "message.eml")
	if err := os.MkdirAll(filepath.Dir(archivePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archivePath, []byte("archived message content"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := usersStore.Exec(`INSERT INTO mail_archived_messages(mailbox_id,message_id,subject,sender,recipient,size_bytes,storage_path) VALUES(?,'archive-1','Archive message subject','sender@example.test','person@owner.example.test',25,?)`, mailboxID, archivePath); err != nil {
		t.Fatalf("insert owned archived message: %v", err)
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	s.cfg.Server.Security.EncryptionKey = key
	ctx := context.Background()
	now := time.Now().UTC().Unix()
	exportID := "12345678-1234-4234-8234-123456789012"
	export, _, err := db.CreatePrivacyRequest(ctx, database.PrivacyRequestInput{ID: exportID, UserID: userID, SubjectID: "privacy-worker-user", Kind: "export", CreatedAt: now, AvailableAt: now})
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimPrivacyRequests(ctx, "privacy-worker", now, 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim export request = %d, %v", len(claimed), err)
	}
	if err := s.processPrivacyRequest(ctx, "privacy-worker", claimed[0]); err != nil {
		t.Fatalf("process export request: %v", err)
	}
	ready, err := db.GetPrivacyRequestByID(ctx, export.ID)
	if err != nil || ready.State != "ready" || ready.FileSize <= 0 {
		t.Fatalf("export completion = %+v, %v", ready, err)
	}
	if info, err := os.Stat(ready.ExportPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("export file info = %v, %v", info, err)
	}
	encoded, err := os.ReadFile(ready.ExportPath)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := config.DecryptSecret(key, string(encoded))
	for _, value := range []string{"privacy-worker-user", "worker-alias@relay.example.test", "Personal alias", "Primary mailbox", "Project planning", "Personal contact", "List archive subject", "Archive message subject"} {
		if err != nil || !strings.Contains(plain, value) {
			t.Fatalf("decrypted export omitted %q or failed to build: %v", value, err)
		}
	}
	if strings.Contains(plain, "not-exported") {
		t.Fatal("decrypted export included the mailbox credential")
	}
	previousKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("p", 32)))
	wrappedPreviousKey, err := config.EncryptSecret(key, previousKey)
	if err != nil {
		t.Fatalf("wrap previous key: %v", err)
	}
	rotationTime := time.Now().UTC()
	for name, value := range map[string]string{
		"encryption_key_previous":       wrappedPreviousKey,
		"encryption_key_previous_until": rotationTime.Add(time.Hour).Format(time.RFC3339Nano),
	} {
		if _, err := db.WriteServerExec(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, name, value, rotationTime.Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("store previous-key state: %v", err)
		}
	}
	previousCiphertext, err := config.EncryptSecret(previousKey, plain)
	if err != nil {
		t.Fatalf("encrypt export with previous key: %v", err)
	}
	if err := os.WriteFile(ready.ExportPath, []byte(previousCiphertext), 0600); err != nil {
		t.Fatalf("stage previous-key export: %v", err)
	}
	response := httptest.NewRecorder()
	s.writePrivacyExport(response, httptest.NewRequest(http.MethodGet, "/export", nil), ready)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "privacy-worker-user") {
		t.Fatalf("previous-key export download = %d %s", response.Code, response.Body.String())
	}
	migratedCiphertext, err := os.ReadFile(ready.ExportPath)
	if err != nil {
		t.Fatalf("read migrated export: %v", err)
	}
	if migrated, err := config.DecryptSecret(key, string(migratedCiphertext)); err != nil || migrated != plain {
		t.Fatalf("privacy export file was not migrated to the current key: %v", err)
	}
	if _, err := usersStore.Exec(`INSERT INTO custom_domain_audit(domain_name,action,actor_type,actor_id) VALUES('user.example.test','created','user',?)`, userID); err != nil {
		t.Fatalf("insert user custom-domain audit event: %v", err)
	}
	if _, err := usersStore.Exec(`INSERT INTO custom_domain_audit(domain_name,action,actor_type,actor_id) VALUES('admin.example.test','verified','admin',500)`); err != nil {
		t.Fatalf("insert admin custom-domain audit event: %v", err)
	}
	if _, err := usersStore.Exec(`INSERT INTO custom_domain_audit_archive(domain_id,domain_name,action,actor_type,actor_id) VALUES(0,'user.example.test','legacy','user',?)`, userID); err != nil {
		t.Fatalf("insert archived user custom-domain audit event: %v", err)
	}

	deleteID := "22345678-1234-4234-8234-123456789012"
	delete, _, err := db.CreatePrivacyRequest(ctx, database.PrivacyRequestInput{ID: deleteID, UserID: userID, SubjectID: "privacy-worker-user", Kind: "delete", CreatedAt: now, AvailableAt: now, StatusCapabilityHash: strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	claimed, err = db.ClaimPrivacyRequests(ctx, "privacy-worker", now+1, 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim deletion request = %d, %v", len(claimed), err)
	}
	if err := s.processPrivacyRequest(ctx, "privacy-worker", claimed[0]); err != nil {
		t.Fatalf("process deletion request: %v", err)
	}
	completed, err := db.GetPrivacyRequestByID(ctx, delete.ID)
	if err != nil || completed.State != "processing" {
		t.Fatalf("deletion completion = %+v, %v", completed, err)
	}
	if err := s.runPrivacyCleanupOutbox(ctx); err != nil {
		t.Fatalf("drain deletion cleanup outbox: %v", err)
	}
	completed, err = db.GetPrivacyRequestByID(ctx, delete.ID)
	if err != nil || completed.State != "completed" {
		t.Fatalf("deletion completion after cleanup = %+v, %v", completed, err)
	}
	var remaining int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM users WHERE id=?`, userID).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("deleted user count = %d, %v", remaining, err)
	}
	if err := usersStore.QueryRow(`SELECT COUNT(*) FROM custom_domain_audit WHERE actor_type='user' AND actor_id=?`, userID).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("deleted user custom-domain audit events = %d, %v", remaining, err)
	}
	if err := usersStore.QueryRow(`SELECT COUNT(*) FROM custom_domain_audit_archive WHERE actor_type='user' AND actor_id=?`, userID).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("deleted user archived custom-domain audit events = %d, %v", remaining, err)
	}
	if err := usersStore.QueryRow(`SELECT COUNT(*) FROM custom_domain_audit WHERE actor_type='admin' AND actor_id=500`).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("unrelated admin custom-domain audit events = %d, %v", remaining, err)
	}
	if _, err := os.Lstat(archivePath); !os.IsNotExist(err) {
		t.Fatalf("archived message file remains after deletion: %v", err)
	}
	for _, size := range []string{"original", "256", "128", "64", "32"} {
		filename := filepath.Join(avatarDirectory, fmt.Sprintf("user_%d_%s.png", userID, size))
		if _, err := os.Lstat(filename); !os.IsNotExist(err) {
			t.Fatalf("avatar variant %s remains after deletion: %v", size, err)
		}
	}
	for _, table := range []string{"privacy_aliases", "privacy_alias_reply_routes"} {
		if err := usersStore.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&remaining); err != nil || remaining != 0 {
			t.Fatalf("deleted %s count = %d, %v", table, remaining, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, "privacy-exports", exportID+".json.enc")); !os.IsNotExist(err) {
		t.Fatalf("export artifact remains after deletion: %v", err)
	}
}
