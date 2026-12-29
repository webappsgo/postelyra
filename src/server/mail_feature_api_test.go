package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func newMailFeatureAPITestServer(t *testing.T) *Server {
	t.Helper()
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Users.Enabled = config.Boolean(true)
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "mail-features.db")
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	return NewWithDependencies(cfg, db, panelTestAuth{}, panelTestStore{})
}

func TestPrivacyAliasAPILifecycle(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	for _, statement := range []string{
		`INSERT INTO users (id,username,email,password) VALUES (7,'member','member@example.test','hash')`,
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO org_members (org_id,user_id,role) VALUES (3,7,'owner')`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id) VALUES (1,3,'example.test','org',3)`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password) VALUES (1,3,1,'member','hash')`,
		`INSERT INTO privacy_relay_domains (id,domain,verified,enabled,created_at,updated_at) VALUES (1,'relay.example.test',1,1,1,1)`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer usr_rw-token")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	created := request(http.MethodPost, "/api/v1/users/aliases", `{"label":"shopping","relay_domain_id":1}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create alias = %d %s", created.Code, compactJSONBody(created.Body.Bytes()))
	}
	var payload struct {
		Data privacyAliasAPIView `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &payload); err != nil || payload.Data.ID < 1 || !strings.HasSuffix(payload.Data.Address, "@relay.example.test") {
		t.Fatalf("created alias = %#v, err=%v", payload.Data, err)
	}
	id := formatInt(payload.Data.ID)
	if response := request(http.MethodGet, "/api/v1/users/aliases", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), payload.Data.Address) {
		t.Fatalf("list aliases = %d %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPatch, "/api/v1/users/aliases/"+id, `{"label":"disabled","enabled":false}`); response.Code != http.StatusNoContent {
		t.Fatalf("disable alias = %d %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodDelete, "/api/v1/users/aliases/"+id, ""); response.Code != http.StatusNoContent {
		t.Fatalf("delete alias = %d %s", response.Code, response.Body.String())
	}
}

func TestMailEventWebhookAPILifecycle(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	if _, err := testUsersStore(t, s.db).Exec(`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`); err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer org_rw-token")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	created := request(http.MethodPost, "/api/v1/orgs/acme/mail/webhooks", `{"url":"https://hooks.example.net/events","event_types":["delivered","bounced"]}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create webhook = %d %s", created.Code, compactJSONBody(created.Body.Bytes()))
	}
	var creation struct {
		Data struct {
			SigningSecret string `json:"signing_secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &creation); err != nil || creation.Data.SigningSecret == "" {
		t.Fatalf("webhook creation secret missing: %s, err=%v", created.Body.String(), err)
	}
	var id int64
	if err := testUsersStore(t, s.db).QueryRow(`SELECT id FROM mail_event_webhooks WHERE org_id=3`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/orgs/acme/mail/webhooks/" + formatInt(id)
	if response := request(http.MethodGet, "/api/v1/orgs/acme/mail/webhooks", ""); response.Code != http.StatusOK || strings.Contains(response.Body.String(), creation.Data.SigningSecret) {
		t.Fatalf("list webhooks = %d %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPatch, path, `{"rotate_secret":true}`); response.Code != http.StatusOK || response.Body.String() == "" {
		t.Fatalf("rotate webhook secret = %d %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPatch, path, `{"url":"https://hooks.example.net/updated","event_types":["accepted"],"enabled":false}`); response.Code != http.StatusNoContent {
		t.Fatalf("update webhook = %d %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodGet, path, ""); response.Code != http.StatusOK || strings.Contains(response.Body.String(), "signing_secret") {
		t.Fatalf("get webhook = %d %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodDelete, path, ""); response.Code != http.StatusNoContent {
		t.Fatalf("delete webhook = %d %s", response.Code, response.Body.String())
	}
}

func TestOrganizationTrustedRelayIPRequiresDNSMatchAndOwnerScope(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	for _, statement := range []string{
		`INSERT INTO users (id,username,email,password) VALUES (7,'owner','owner@example.test','hash')`,
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO org_members (org_id,user_id,role) VALUES (3,7,'owner')`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id,verification_status) VALUES (1,3,'localhost','org',3,'verified')`,
	} {
		if _, err := testUsersStore(t, s.db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer usr_rw-token")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	if response := request(http.MethodPost, "/api/v1/orgs/acme/mail/relay-ips", `{"ip":"192.0.2.10","domain_id":1}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched relay IP = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	created := request(http.MethodPost, "/api/v1/orgs/acme/mail/relay-ips", `{"ip":"127.0.0.1","domain_id":1}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create trusted relay IP = %d %s", created.Code, compactJSONBody(created.Body.Bytes()))
	}
	if exists, err := trustedRelayIPExists(context.Background(), s, 3, "127.0.0.1"); err != nil || !exists {
		t.Fatalf("persisted trusted relay IP lookup = %t, %v", exists, err)
	}
	listed := request(http.MethodGet, "/api/v1/orgs/acme/mail/relay-ips", "")
	if listed.Code != http.StatusOK || !strings.Contains(compactJSONBody(listed.Body.Bytes()), `"domain":"localhost"`) {
		t.Fatalf("list trusted relay IPs = %d %s", listed.Code, compactJSONBody(listed.Body.Bytes()))
	}
	if exists, err := trustedRelayIPExists(context.Background(), s, 3, "127.0.0.1"); err != nil || !exists {
		t.Fatalf("trusted relay IP lookup after list = %t, %v", exists, err)
	}
	if duplicate := request(http.MethodPost, "/api/v1/orgs/acme/mail/relay-ips", `{"ip":"127.0.0.1","domain_id":1}`); duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate trusted relay IP = %d %s", duplicate.Code, compactJSONBody(duplicate.Body.Bytes()))
	}
	if revoked := request(http.MethodDelete, "/api/v1/orgs/acme/mail/relay-ips/1", ""); revoked.Code != http.StatusNoContent {
		t.Fatalf("revoke trusted relay IP = %d %s", revoked.Code, compactJSONBody(revoked.Body.Bytes()))
	}
}

func TestValidateMailEventWebhookInput(t *testing.T) {
	for _, input := range []mailEventWebhookAPIInput{
		{URL: "https://hooks.example.test/events", EventTypes: []string{"delivered"}},
	} {
		if _, events, ok := validateMailEventWebhookInput(input); !ok || len(events) != 1 || events[0] != "delivered" {
			t.Fatalf("valid webhook input rejected: %#v", input)
		}
	}
	for _, input := range []mailEventWebhookAPIInput{
		{URL: "http://hooks.example.test/events", EventTypes: []string{"delivered"}},
		{URL: "https://hooks.example.test/events", EventTypes: []string{"unknown"}},
		{URL: "https://hooks.example.test/events", EventTypes: []string{"accepted", "accepted"}},
		{URL: "https://user:pass@hooks.example.test/events", EventTypes: []string{"accepted"}},
	} {
		if _, _, ok := validateMailEventWebhookInput(input); ok {
			t.Fatalf("invalid webhook input accepted: %#v", input)
		}
	}
}

func TestMailFeatureAPIsRejectInvalidAndUnownedResources(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	if _, err := testUsersStore(t, s.db).Exec(`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`); err != nil {
		t.Fatal(err)
	}
	request := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	for _, test := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/users/aliases", `{}`},
		{http.MethodGet, "/api/v1/users/aliases/invalid", ""},
		{http.MethodPatch, "/api/v1/users/aliases/999", `{}`},
		{http.MethodDelete, "/api/v1/users/aliases/999", ""},
	} {
		response := request(test.method, test.path, "usr_rw-token", test.body)
		if response.Code != http.StatusBadRequest && response.Code != http.StatusNotFound {
			t.Errorf("%s %s = %d %s", test.method, test.path, response.Code, response.Body.String())
		}
	}
	for _, test := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/orgs/acme/mail/webhooks", `{"url":"http://hooks.example.test","event_types":["delivered"]}`},
		{http.MethodGet, "/api/v1/orgs/acme/mail/webhooks/invalid", ""},
		{http.MethodPatch, "/api/v1/orgs/acme/mail/webhooks/999", `{"rotate_secret":true}`},
		{http.MethodDelete, "/api/v1/orgs/acme/mail/webhooks/999", ""},
	} {
		response := request(test.method, test.path, "org_rw-token", test.body)
		if response.Code != http.StatusBadRequest && response.Code != http.StatusNotFound {
			t.Errorf("%s %s = %d %s", test.method, test.path, response.Code, response.Body.String())
		}
	}
}

func TestTransactionalMailOrganizationPages(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	store := testUsersStore(t, s.db)
	for _, statement := range []string{
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO mail_messages (id,org_id,token_owner_type,token_owner_id,request_hash,sender,recipient,state,created_at,updated_at) VALUES ('msg_test_12345678901234567890',3,'org',3,'hash','noreply@example.test','person@example.net','queued',100,100)`,
		`INSERT INTO mail_delivery_events (event_id,message_id,org_id,type,recipient,occurred_at) VALUES ('evt_test','msg_test_12345678901234567890',3,'accepted','person@example.net',101)`,
	} {
		if _, err := store.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	request := func(method, path string, values url.Values) *httptest.ResponseRecorder {
		var body strings.Reader
		if values != nil {
			body = *strings.NewReader(values.Encode())
		}
		req := httptest.NewRequest(method, path, &body)
		req.Header.Set("X-Test-Identity", "user")
		req.Header.Set("Accept", "text/html")
		if values != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	for _, path := range []string{
		"/orgs/acme/mail/messages",
		"/orgs/acme/mail/messages/msg_test_12345678901234567890",
		"/orgs/acme/mail/webhooks",
		"/orgs/acme/mail/webhooks/new",
	} {
		if response := request(http.MethodGet, path, nil); response.Code != http.StatusOK {
			t.Errorf("GET %s = %d %s", path, response.Code, response.Body.String())
		}
	}
	messageList := request(http.MethodGet, "/orgs/acme/mail/messages", nil)
	if strings.Count(messageList.Body.String(), "noreply@example.test") != 1 || !strings.Contains(messageList.Body.String(), `href="/orgs/acme/mail/messages/msg_test_12345678901234567890"`) {
		t.Fatalf("transactional message list should render one navigable card per result: %s", messageList.Body.String())
	}
	messageDetail := request(http.MethodGet, "/orgs/acme/mail/messages/msg_test_12345678901234567890", nil)
	if strings.Count(messageDetail.Body.String(), "Message metadata") != 1 || !strings.Contains(messageDetail.Body.String(), "Delivery events") {
		t.Fatalf("transactional message detail headings are not distinct: %s", messageDetail.Body.String())
	}
	form := url.Values{"csrf_token": {"csrf"}, "operation": {"create"}, "url": {"https://hooks.example.net/events"}, "event_types": {"delivered,bounced"}}
	createResponse := request(http.MethodPost, "/orgs/acme/mail/webhooks/new", form)
	if createResponse.Code != http.StatusSeeOther || createResponse.Header().Get("Location") != "/orgs/acme/mail/webhooks/new" {
		t.Fatalf("create webhook redirect status = %d: %s", createResponse.Code, compactJSONBody(createResponse.Body.Bytes()))
	}
	secretRequest := httptest.NewRequest(http.MethodGet, "/orgs/acme/mail/webhooks/new", nil)
	secretRequest.Header.Set("X-Test-Identity", "user")
	secretRequest.Header.Set("Accept", "text/html")
	for _, cookie := range createResponse.Result().Cookies() {
		secretRequest.AddCookie(cookie)
	}
	secretResponse := httptest.NewRecorder()
	s.router.ServeHTTP(secretResponse, secretRequest)
	if secretResponse.Code != http.StatusOK || !strings.Contains(secretResponse.Body.String(), "Signing secret") || !strings.Contains(secretResponse.Body.String(), "Save this signing secret now") || strings.Contains(secretResponse.Body.String(), "Copy and store this token securely") || !strings.Contains(secretResponse.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("create webhook delivery page status = %d: %s", secretResponse.Code, compactJSONBody(secretResponse.Body.Bytes()))
	}
	var id int64
	if err := store.QueryRow(`SELECT id FROM mail_event_webhooks WHERE org_id=3`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	webhookList := request(http.MethodGet, "/orgs/acme/mail/webhooks", nil)
	if !strings.Contains(webhookList.Body.String(), `href="/orgs/acme/mail/webhooks/`+formatInt(id)+`"`) || strings.Contains(webhookList.Body.String(), "data-table") {
		t.Fatalf("webhook list should have one navigable card per result: %s", webhookList.Body.String())
	}
	itemPath := "/orgs/acme/mail/webhooks/" + formatInt(id)
	for _, test := range []struct {
		values url.Values
		status int
	}{
		{url.Values{"csrf_token": {"csrf"}, "operation": {"update"}, "url": {"https://hooks.example.net/updated"}, "event_types": {"accepted"}, "enabled": {"false"}}, http.StatusSeeOther},
		{url.Values{"csrf_token": {"csrf"}, "operation": {"rotate"}}, http.StatusSeeOther},
		{url.Values{"csrf_token": {"csrf"}, "operation": {"delete"}, "confirm_delete": {"yes"}}, http.StatusSeeOther},
	} {
		if response := request(http.MethodPost, itemPath, test.values); response.Code != test.status {
			t.Errorf("POST webhook item status = %d, want %d", response.Code, test.status)
		}
	}
}

func TestPrivacyAliasSelfServicePages(t *testing.T) {
	s := newMailFeatureAPITestServer(t)
	store := testUsersStore(t, s.db)
	for _, statement := range []string{
		`INSERT INTO users (id,username,email,password) VALUES (7,'member','member@example.test','hash')`,
		`INSERT INTO orgs (id,slug,name,visibility,owner_id) VALUES (3,'acme','Acme','private',7)`,
		`INSERT INTO org_members (org_id,user_id,role) VALUES (3,7,'owner')`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id) VALUES (1,3,'example.test','org',3)`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password) VALUES (1,3,1,'member','hash')`,
		`INSERT INTO privacy_relay_domains (id,domain,verified,enabled,created_at,updated_at) VALUES (1,'relay.example.test',1,1,1,1)`,
	} {
		if _, err := store.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	request := func(method, path string, values url.Values) *httptest.ResponseRecorder {
		var body strings.Reader
		if values != nil {
			body = *strings.NewReader(values.Encode())
		}
		req := httptest.NewRequest(method, path, &body)
		req.Header.Set("X-Test-Identity", "user")
		if values != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, req)
		return response
	}
	for _, path := range []string{"/users/aliases", "/users/aliases/new"} {
		if response := request(http.MethodGet, path, nil); response.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, response.Code, response.Body.String())
		}
	}
	form := url.Values{"csrf_token": {"csrf"}, "operation": {"create"}, "label": {"shopping"}, "relay_domain_id": {"1"}}
	if response := request(http.MethodPost, "/users/aliases/new", form); response.Code != http.StatusSeeOther {
		t.Fatalf("create alias page = %d %s", response.Code, response.Body.String())
	}
	var id int64
	if err := store.QueryRow(`SELECT id FROM privacy_aliases WHERE owner_user_id=7`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	itemPath := "/users/aliases/" + formatInt(id)
	if response := request(http.MethodGet, itemPath, nil); response.Code != http.StatusOK {
		t.Fatalf("GET alias item = %d %s", response.Code, response.Body.String())
	}
	for _, values := range []url.Values{
		{"csrf_token": {"csrf"}, "operation": {"update"}, "label": {"shopping"}, "enabled": {"false"}},
		{"csrf_token": {"csrf"}, "operation": {"enable"}},
		{"csrf_token": {"csrf"}, "operation": {"delete"}, "confirm_delete": {"yes"}},
	} {
		if response := request(http.MethodPost, itemPath, values); response.Code != http.StatusSeeOther {
			t.Errorf("POST alias item = %d %s", response.Code, response.Body.String())
		}
	}
}
