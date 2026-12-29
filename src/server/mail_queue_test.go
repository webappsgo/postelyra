package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

type testMailQueue struct {
	entries   []MailQueueEntry
	flushed   bool
	deleted   string
	retried   string
	heldID    string
	heldValue bool
}

func (q *testMailQueue) List(context.Context) ([]MailQueueEntry, error) { return q.entries, nil }
func (q *testMailQueue) Flush(context.Context) error                    { q.flushed = true; return nil }
func (q *testMailQueue) SetHeld(_ context.Context, id string, held bool) error {
	q.heldID, q.heldValue = id, held
	return nil
}
func (q *testMailQueue) Delete(_ context.Context, id string) error { q.deleted = id; return nil }
func (q *testMailQueue) Retry(_ context.Context, id string) error  { q.retried = id; return nil }

func TestMailQueueAPIAuthorizationPaginationAndActions(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithDependencies(cfg, nil, panelTestAuth{}, panelTestStore{})
	queue := &testMailQueue{entries: []MailQueueEntry{{ID: "A1B2C3", Status: "active", ArrivalTime: 2, Sender: "a@example.test", Recipients: []string{"b@example.test"}}, {ID: "D4E5F6", Status: "deferred", ArrivalTime: 1, Sender: "c@example.test"}}}
	s.mailQueue = queue
	do := func(method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Authorization", "Bearer adm_test-token")
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	list := do(http.MethodGet, "/api/v1/mail/queue?limit=1", "")
	if list.Code != http.StatusOK || !strings.Contains(compactJSONBody(list.Body.Bytes()), `"total":2`) || !strings.Contains(compactJSONBody(list.Body.Bytes()), `"id":"A1B2C3"`) {
		t.Fatalf("queue list = %d %s", list.Code, compactJSONBody(list.Body.Bytes()))
	}
	if response := do(http.MethodPatch, "/api/v1/mail/queue/A1B2C3", `{"held":true}`); response.Code != http.StatusOK || queue.heldID != "A1B2C3" || !queue.heldValue {
		t.Fatalf("hold queue message = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := do(http.MethodDelete, "/api/v1/mail/queue/D4E5F6", ""); response.Code != http.StatusNoContent || queue.deleted != "D4E5F6" {
		t.Fatalf("delete queue message = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := do(http.MethodPost, "/api/v1/mail/queue/flushes", "{}"); response.Code != http.StatusOK || !queue.flushed {
		t.Fatalf("flush queue = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	unauthorized := httptest.NewRecorder()
	s.router.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/api/v1/mail/queue", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated queue read = %d %s", unauthorized.Code, compactJSONBody(unauthorized.Body.Bytes()))
	}
}

func TestMailQueueAdminPageRequiresCSRFAndConfirmation(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithDependencies(cfg, nil, panelTestAuth{}, panelTestStore{})
	queue := &testMailQueue{entries: []MailQueueEntry{{ID: "A1B2C3", Status: "active", Sender: "a@example.test"}}}
	s.mailQueue = queue
	get := httptest.NewRequest(http.MethodGet, "/server/administration/mail/queue", nil)
	get.Header.Set("X-Test-Identity", "admin")
	page := httptest.NewRecorder()
	s.router.ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), "A1B2C3") || strings.Contains(compactJSONBody(page.Body.Bytes()), "message body") {
		t.Fatalf("GET queue page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	post := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/server/administration/mail/queue", strings.NewReader(body))
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	if response := post("operation=delete&queue_id=A1B2C3&confirm=yes"); response.Code != http.StatusForbidden {
		t.Fatalf("queue mutation without CSRF = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := post("csrf_token=csrf&operation=delete&queue_id=A1B2C3&confirm=no"); response.Code != http.StatusBadRequest {
		t.Fatalf("queue deletion without confirmation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := post("csrf_token=csrf&operation=delete&queue_id=A1B2C3&confirm=yes"); response.Code != http.StatusSeeOther || queue.deleted != "A1B2C3" {
		t.Fatalf("confirmed queue deletion = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
