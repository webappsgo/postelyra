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

func TestMailLogsAPIIsOperatorScopedFilteredAndPaginated(t *testing.T) {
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
	for _, row := range []struct {
		queueID, sender, recipient, status, dsn string
		timestamp                               int64
	}{
		{"Q1", "alice@example.test", "one@outside.test", "delivered", "2.0.0 delivered", 100},
		{"Q2", "bob@outside.test", "two@example.test", "bounced", "5.1.1 rejected", 300},
		{"Q3", "carol@outside.test", "three@outside.test", "delivered", "2.0.0 delivered", 200},
	} {
		if _, err := testUsersStore(t, db).Exec(`INSERT INTO mail_delivery_log (queue_id,sender,recipient,status,dsn,timestamp) VALUES (?,?,?,?,?,?)`, row.queueID, row.sender, row.recipient, row.status, row.dsn, row.timestamp); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	request := func(path, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Authorization", token)
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, r)
		return w
	}
	response := request("/api/v1/mail/logs?q=example.test&limit=1&offset=1", "Bearer adm_test-token")
	if response.Code != http.StatusOK {
		t.Fatalf("list mail logs = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var body struct {
		Data       []mailLogEntry `json:"data"`
		Pagination struct {
			Limit  int `json:"limit"`
			Offset int `json:"offset"`
			Total  int `json:"total"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Data) != 1 || body.Data[0].QueueID != "Q1" || body.Data[0].Status != "delivered" || body.Pagination.Total != 2 || body.Pagination.Offset != 1 {
		t.Fatalf("filtered mail log page = %#v, pagination %#v", body.Data, body.Pagination)
	}
	if strings.Contains(compactJSONBody(response.Body.Bytes()), "message_body") || strings.Contains(compactJSONBody(response.Body.Bytes()), "secret") {
		t.Fatalf("mail log response contains message content: %s", compactJSONBody(response.Body.Bytes()))
	}
	if denied := request("/api/v1/mail/logs", "Bearer usr_rw-token"); denied.Code != http.StatusForbidden {
		t.Fatalf("user-token mail log access = %d %s", denied.Code, compactJSONBody(denied.Body.Bytes()))
	}
	if invalid := request("/api/v1/mail/logs?limit=101", "Bearer adm_test-token"); invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid mail log pagination = %d %s", invalid.Code, compactJSONBody(invalid.Body.Bytes()))
	}
}

func TestAdminMailLogsPageRendersFilteredEnvelopeMetadata(t *testing.T) {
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
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO mail_delivery_log (queue_id,sender,recipient,status,dsn,timestamp) VALUES (?,?,?,?,?,?)`, "QUEUE-1", "sender@example.test", "recipient@outside.test", "delivered", "2.0.0", time.Now().UTC().Unix()); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/mail/logs?q=example&limit=10", nil)
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "QUEUE-1") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Mail delivery logs") || strings.Contains(compactJSONBody(response.Body.Bytes()), "message body") {
		t.Fatalf("mail log page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	anonymous := httptest.NewRecorder()
	s.router.ServeHTTP(anonymous, httptest.NewRequest(http.MethodGet, "/server/administration/mail/logs", nil))
	if anonymous.Code != http.StatusSeeOther {
		t.Fatalf("anonymous mail log page status = %d, want redirect", anonymous.Code)
	}
}
