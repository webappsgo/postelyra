package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

type transactionalMailTestAuth struct{ panelTestAuth }

func (transactionalMailTestAuth) AuthenticateAPI(r *http.Request) (Principal, bool) {
	if r.Header.Get("Authorization") == "Bearer usr_mail-send" {
		return Principal{ID: 7, Username: "sender", Kind: "user", OrgID: 3, Scope: "mail:send"}, true
	}
	return panelTestAuth{}.AuthenticateAPI(r)
}

func TestTransactionalMailAPIUsesSendScopeAndIdempotency(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cfg.Server.Security.EncryptionKeyVersion = 1
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "transactional-mail.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO mail_domains (id,org_id,domain,description,owner_type,owner_id,enabled,verification_status) VALUES (1,3,'example.test','','org',3,1,'verified')`); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, transactionalMailTestAuth{})
	request := func(path, method, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer usr_mail-send")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json")
		if method == http.MethodPost {
			r.Header.Set("Idempotency-Key", "request-123")
		}
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, r)
		return w
	}
	body := `{"from":"noreply@example.test","to":"person@example.net","subject":"Welcome","text":"Hello"}`
	first := request("/api/v1/mail/send", http.MethodPost, body)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first message submission = %d %s", first.Code, compactJSONBody(first.Body.Bytes()))
	}
	if replay := request("/api/v1/mail/send", http.MethodPost, body); replay.Code != http.StatusAccepted {
		t.Fatalf("idempotent replay = %d", replay.Code)
	}
	conflict := request("/api/v1/mail/send", http.MethodPost, `{"from":"noreply@example.test","to":"person@example.net","subject":"Different","text":"Hello"}`)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("conflicting idempotency key = %d", conflict.Code)
	}
	var response struct {
		Data struct {
			MessageID string `json:"message_id"`
			State     string `json:"state"`
		} `json:"data"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &response); err != nil || response.Data.MessageID == "" || response.Data.State != "queued" {
		t.Fatalf("submission response = %s, err=%v", compactJSONBody(first.Body.Bytes()), err)
	}
	var encryptedMessage string
	if err := testUsersStore(t, db).QueryRow(`SELECT encrypted_message FROM mail_native_queue WHERE id=? AND org_id=3`, response.Data.MessageID).Scan(&encryptedMessage); err != nil {
		t.Fatalf("native queue entry is missing: %v", err)
	}
	if encryptedMessage == "" || strings.Contains(encryptedMessage, "Hello") {
		t.Fatal("native queue did not encrypt the message body at rest")
	}
	var nativeQueueCount, acceptedEventCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM mail_native_queue WHERE id=?`, response.Data.MessageID).Scan(&nativeQueueCount); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM mail_delivery_events WHERE message_id=? AND type='accepted'`, response.Data.MessageID).Scan(&acceptedEventCount); err != nil {
		t.Fatal(err)
	}
	if nativeQueueCount != 1 || acceptedEventCount != 1 {
		t.Fatalf("durable queue/event counts = %d/%d; want one each", nativeQueueCount, acceptedEventCount)
	}
	decryptedMessage, err := config.DecryptSecret(cfg.Server.Security.EncryptionKey, encryptedMessage)
	if err != nil || !strings.Contains(decryptedMessage, "Hello") {
		t.Fatalf("native queue payload decrypt = %q, err=%v", decryptedMessage, err)
	}
	status := request(fmt.Sprintf("/api/v1/mail/messages/%s", response.Data.MessageID), http.MethodGet, "")
	if status.Code != http.StatusOK || !strings.Contains(compactJSONBody(status.Body.Bytes()), `"sender":"noreply@example.test"`) {
		t.Fatalf("message status = %d %s", status.Code, compactJSONBody(status.Body.Bytes()))
	}
	events := request(fmt.Sprintf("/api/v1/mail/messages/%s/events", response.Data.MessageID), http.MethodGet, "")
	if events.Code != http.StatusOK || !strings.Contains(compactJSONBody(events.Body.Bytes()), `"type":"accepted"`) || !strings.Contains(compactJSONBody(events.Body.Bytes()), `"envelope_from":"noreply@example.test"`) {
		t.Fatalf("message events = %d %s", events.Code, compactJSONBody(events.Body.Bytes()))
	}
	complaintPath := fmt.Sprintf("/api/v1/mail/messages/%s/complaints", response.Data.MessageID)
	if complaint := request(complaintPath, http.MethodPost, `{}`); complaint.Code != http.StatusAccepted {
		t.Fatalf("complaint report = %d %s", complaint.Code, compactJSONBody(complaint.Body.Bytes()))
	}
	if repeated := request(complaintPath, http.MethodPost, `{}`); repeated.Code != http.StatusAccepted {
		t.Fatalf("repeated complaint report = %d %s", repeated.Code, compactJSONBody(repeated.Body.Bytes()))
	}
	status = request(fmt.Sprintf("/api/v1/mail/messages/%s", response.Data.MessageID), http.MethodGet, "")
	if status.Code != http.StatusOK || !strings.Contains(compactJSONBody(status.Body.Bytes()), `"state":"complaint"`) {
		t.Fatalf("complaint message state = %d %s", status.Code, compactJSONBody(status.Body.Bytes()))
	}
	var suppressionCount, complaintEventCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM mail_suppressions WHERE org_id=3 AND recipient='person@example.net'`).Scan(&suppressionCount); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM mail_delivery_events WHERE org_id=3 AND message_id=? AND type='complaint'`, response.Data.MessageID).Scan(&complaintEventCount); err != nil {
		t.Fatal(err)
	}
	if suppressionCount != 1 || complaintEventCount != 1 {
		t.Fatalf("complaint records = %d, recipient suppressions = %d; want one each", complaintEventCount, suppressionCount)
	}
	denied := httptest.NewRequest(http.MethodPost, "/api/v1/mail/send", strings.NewReader(body))
	denied.Header.Set("Authorization", "Bearer usr_rw-token")
	deniedW := httptest.NewRecorder()
	s.router.ServeHTTP(deniedW, denied)
	if deniedW.Code != http.StatusForbidden {
		t.Fatalf("read-write token submission = %d", deniedW.Code)
	}
}

func TestTransactionalMailRejectsUnverifiedSenderDomain(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cfg.Server.Security.EncryptionKeyVersion = 1
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "transactional-mail-unverified.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO mail_domains (id,org_id,domain,description,owner_type,owner_id,enabled,verification_status) VALUES (1,3,'example.test','','org',3,1,'pending')`); err != nil {
		t.Fatal(err)
	}
	server := NewWithAuthenticator(cfg, db, transactionalMailTestAuth{})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mail/send", strings.NewReader(`{"from":"noreply@example.test","to":"person@example.net","subject":"Welcome","text":"Hello"}`))
	request.Header.Set("Authorization", "Bearer usr_mail-send")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("submission from an unverified domain = %d %s, want 403", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var queuedCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM mail_native_queue`).Scan(&queuedCount); err != nil {
		t.Fatal(err)
	}
	if queuedCount != 0 {
		t.Fatalf("unverified sender queued %d messages, want none", queuedCount)
	}
}

func TestTransactionalMailAPIRejectsWhenNativeQueueAcceptanceCannotCommit(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cfg.Server.Security.EncryptionKeyVersion = 1
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "transactional-mail-atomic.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO mail_domains (id,org_id,domain,description,owner_type,owner_id,enabled,verification_status) VALUES (1,3,'example.test','','org',3,1,'verified')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`CREATE TRIGGER fail_native_acceptance BEFORE INSERT ON mail_delivery_events WHEN NEW.type='accepted' BEGIN SELECT RAISE(FAIL, 'injected acceptance event failure'); END`); err != nil {
		t.Fatal(err)
	}
	server := NewWithAuthenticator(cfg, db, transactionalMailTestAuth{})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mail/send", strings.NewReader(`{"from":"noreply@example.test","to":"person@example.net","subject":"Welcome","text":"Hello"}`))
	request.Header.Set("Authorization", "Bearer usr_mail-send")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Idempotency-Key", "atomic-acceptance")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("submission with failed queue/event transaction = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var queuedCount, acceptedCount, rejectedCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM mail_native_queue`).Scan(&queuedCount); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM mail_delivery_events WHERE type='accepted'`).Scan(&acceptedCount); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM mail_delivery_events WHERE type='rejected'`).Scan(&rejectedCount); err != nil {
		t.Fatal(err)
	}
	if queuedCount != 0 || acceptedCount != 0 || rejectedCount != 1 {
		t.Fatalf("failed queue acceptance persisted queue/accepted/rejected=%d/%d/%d; want 0/0/1", queuedCount, acceptedCount, rejectedCount)
	}
}
