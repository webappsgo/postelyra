package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestNodeBootstrapTokenIDIsNullForAPIKeyJoins(t *testing.T) {
	var payload NodeBootstrap
	payload.Cluster.ID = "cluster_123456789abc"
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"token_id":null`) {
		t.Fatalf("API key bootstrap token_id = %s, want null", encoded)
	}

	tokenID := "token-row"
	payload.TokenID = &tokenID
	encoded, err = json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"token_id":"token-row"`) {
		t.Fatalf("join token bootstrap token_id = %s", encoded)
	}
}

func TestStandaloneNodeIdentityValidationDoesNotQueryClusterRegistry(t *testing.T) {
	server, db := newAllowlistTestServer(t)
	if db == nil || db.ClusterConfigEnabled() {
		t.Skip("requires a standalone SQLite server database")
	}
	identity := config.ClusterIdentityConfig{ID: "node-joining", DisplayName: "Joining node"}
	if err := server.validateNodeIdentity(httptest.NewRequest(http.MethodPost, "/", nil).Context(), identity); err != nil {
		t.Fatalf("standalone node identity validation failed: %v", err)
	}
}

func TestClusterAPIKeyIsHashedAndProtectsIdentityRoute(t *testing.T) {
	s, db := newAllowlistTestServer(t)
	if db == nil || !db.ClusterConfigEnabled() {
		t.Skip("requires a shared remote cluster database")
	}
	key := strings.Repeat("k", 64)
	keyPath := "/api/v1/server/administration/nodes/api-key"
	set := allowlistAPIRequest(s, http.MethodPut, keyPath, `{"key":"`+key+`"}`)
	if set.Code != http.StatusOK || strings.Contains(set.Body.String(), key) {
		t.Fatalf("set cluster API key = %d %s", set.Code, set.Body.String())
	}
	var stored string
	if err := testServerStore(t, db).QueryRow(`SELECT value FROM srv_cluster_state WHERE key='cluster.api_key_hash' AND node_id=''`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == key || stored == "" || len(stored) != 64 {
		t.Fatalf("stored cluster API key hash = %q", stored)
	}
	s = NewWithDependencies(s.cfg, db, nil, nil)
	keyRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes", nil)
	keyRequest.Header.Set("Authorization", "Bearer "+key)
	keyResponse := httptest.NewRecorder()
	s.router.ServeHTTP(keyResponse, keyRequest)
	if keyResponse.Code != http.StatusOK {
		t.Fatalf("cluster API key admin request = %d %s", keyResponse.Code, keyResponse.Body.String())
	}
	principalRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes", nil)
	principalRequest.Header.Set("Authorization", "Bearer "+key)
	principal, ok := s.apiPrincipalForRequest(principalRequest)
	if !ok || principal.Username != "cluster_api_key" || principal.ID != 0 {
		t.Fatalf("cluster API key principal = %#v, authenticated=%t", principal, ok)
	}
	var actorID string
	if err := testServerStore(t, db).QueryRow(`SELECT actor_id FROM audit_log WHERE action='cluster.api_key_set' ORDER BY id DESC LIMIT 1`).Scan(&actorID); err != nil {
		t.Fatal(err)
	}
	if actorID != "7" {
		t.Fatalf("cluster key audit actor = %q, want authenticated administrator ID 7", actorID)
	}
	identityPath := "/api/v1/server/cluster/identity"
	unauthorized := httptest.NewRecorder()
	s.router.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, identityPath, nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("identity without key status = %d", unauthorized.Code)
	}
	request := httptest.NewRequest(http.MethodGet, identityPath, nil)
	request.Header.Set("Authorization", "Bearer "+key)
	first := httptest.NewRecorder()
	s.router.ServeHTTP(first, request)
	secondRequest := httptest.NewRequest(http.MethodGet, identityPath, nil)
	secondRequest.Header.Set("Authorization", "Bearer "+key)
	second := httptest.NewRecorder()
	s.router.ServeHTTP(second, secondRequest)
	firstJSON := compactJSONBody(first.Body.Bytes())
	secondJSON := compactJSONBody(second.Body.Bytes())
	if first.Code != http.StatusOK || !strings.Contains(firstJSON, `"role":"standalone"`) || !strings.Contains(firstJSON, `"cluster_id":null`) {
		t.Fatalf("authenticated identity = %d %s", first.Code, first.Body.String())
	}
	if !strings.Contains(firstJSON, `"instance_id":"`+s.clusterInstanceID+`"`) || !strings.Contains(secondJSON, `"instance_id":"`+s.clusterInstanceID+`"`) {
		t.Fatalf("identity instance id is not stable: first=%s second=%s", first.Body.String(), second.Body.String())
	}
	removeRequest := httptest.NewRequest(http.MethodDelete, keyPath, nil)
	removeRequest.Header.Set("Authorization", "Bearer "+key)
	removed := httptest.NewRecorder()
	s.router.ServeHTTP(removed, removeRequest)
	if removed.Code != http.StatusOK {
		t.Fatalf("remove cluster API key = %d %s", removed.Code, removed.Body.String())
	}
	after := httptest.NewRecorder()
	afterRequest := httptest.NewRequest(http.MethodGet, identityPath, nil)
	afterRequest.Header.Set("Authorization", "Bearer "+key)
	s.router.ServeHTTP(after, afterRequest)
	if after.Code != http.StatusUnauthorized {
		t.Fatalf("identity after key removal status = %d", after.Code)
	}
}

func TestClusterAutomationURLTransportRules(t *testing.T) {
	for _, test := range []struct {
		name    string
		value   string
		allowed bool
	}{
		{name: "https public", value: "https://primary.example.test", allowed: true},
		{name: "http loopback", value: "http://127.0.0.1:8443", allowed: true},
		{name: "http private", value: "http://10.0.0.2", allowed: true},
		{name: "http service name", value: "http://primary:8080", allowed: true},
		{name: "http public", value: "http://primary.example.test", allowed: false},
		{name: "path", value: "https://primary.example.test/api", allowed: false},
		{name: "credentials", value: "https://user:pass@primary.example.test", allowed: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := parseClusterAutomationURL(test.value, false)
			if (err == nil) != test.allowed {
				t.Fatalf("parseClusterAutomationURL(%q) error = %v", test.value, err)
			}
		})
	}
}
