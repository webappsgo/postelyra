package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/paths"
	"golang.org/x/crypto/argon2"
)

func TestEffectiveNodeStatusThresholds(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name, status string
		age          time.Duration
		want         string
	}{
		{name: "fresh", status: "healthy", age: 89 * time.Second, want: "healthy"},
		{name: "degraded", status: "healthy", age: 90 * time.Second, want: "degraded"},
		{name: "offline", status: "healthy", age: 5 * time.Minute, want: "offline"},
		{name: "stale secrets", status: "stale", age: 30 * time.Second, want: "stale"},
		{name: "future timestamp", status: "healthy", age: -time.Second, want: "degraded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			heartbeat := now.Add(-test.age)
			if got := effectiveNodeStatus(test.status, &heartbeat, now); got != test.want {
				t.Fatalf("status=%q want %q", got, test.want)
			}
		})
	}
	if got := effectiveNodeStatus("healthy", nil, now); got != "offline" {
		t.Fatalf("missing heartbeat status=%q", got)
	}
}

func TestClusterNodePagesRenderForAuthenticatedServerAdmin(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !db.ClusterConfigEnabled() {
		t.Skip("requires a shared remote cluster database")
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	configureServerAuditMirrorForTest(t, db)
	if _, err := testServerStore(t, db).Exec(`INSERT INTO nodes (id,hostname,display_name,public_url,status,last_heartbeat,joined_at) VALUES ('node-1','mail.example.test','Mail node','https://member.example.test','healthy',?,?)`, time.Now().UTC(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	s.router.Group(func(r chi.Router) {
		r.Use(s.requireAdmin)
		r.Get("/server/administration/nodes", s.handleAdminNodesPage)
		r.Get("/server/administration/nodes/add", s.handleAdminNodesAddPage)
		r.Get("/server/administration/nodes/remove", s.handleAdminNodesRemovePage)
		r.Get("/server/administration/nodes/settings", s.handleAdminNodesSettingsPage)
		r.Get("/server/administration/nodes/{node}", s.handleAdminNodeDetailPage)
	})
	key := strings.Repeat("k", 64)
	if err := s.persistClusterAPIKey(t.Context(), nil, key, "test cluster key setup"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/server/administration/nodes",
		"/server/administration/nodes/add",
		"/server/administration/nodes/remove",
		"/server/administration/nodes/settings",
		"/server/administration/nodes/node-1",
	} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Header.Set("X-Test-Identity", "admin")
			request.Header.Set("Accept", "text/html")
			response := httptest.NewRecorder()
			s.router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s = %d %s", path, response.Code, compactJSONBody(response.Body.Bytes()))
			}
			if path == "/server/administration/nodes" {
				if !strings.Contains(response.Body.String(), nodeText(request, "cluster_api_key_warning")) || strings.Contains(response.Body.String(), key) {
					t.Fatalf("nodes page did not safely show the global key warning: %s", response.Body.String())
				}
			}
			if path == "/server/administration/nodes/add" {
				body := response.Body.String()
				if !strings.Contains(body, `action="/server/administration/nodes/add/join"`) || !strings.Contains(body, `name="primary_url"`) || strings.Contains(body, `name="join_url"`) {
					t.Fatalf("node join form does not follow the AI.md field and action contract: %s", body)
				}
			}
		})
	}
}

func TestClusterNodeAdminPagesRemainAvailableWhenStandalone(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	for _, path := range []string{
		"/server/administration/nodes",
		"/server/administration/nodes/add",
		"/server/administration/nodes/remove",
		"/server/administration/nodes/settings",
	} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Header.Set("X-Test-Identity", "admin")
			request.Header.Set("Accept", "text/html")
			response := httptest.NewRecorder()
			s.router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s = %d %s", path, response.Code, compactJSONBody(response.Body.Bytes()))
			}
			if !strings.Contains(response.Body.String(), "<title>") {
				t.Fatalf("GET %s did not render an HTML document", path)
			}
		})
	}

	post := func(confirm string) *httptest.ResponseRecorder {
		values := url.Values{"csrf_token": {"csrf"}, "confirm": {confirm}}
		request := httptest.NewRequest(http.MethodPost, "/server/administration/nodes/remove", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Accept", "text/html")
		request.Header.Set("X-Test-Identity", "admin")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	if response := post("REMOVE"); response.Code != http.StatusBadRequest {
		t.Fatalf("legacy REMOVE confirmation status=%d", response.Code)
	}
	if response := post("LEAVE"); response.Code != http.StatusConflict {
		t.Fatalf("LEAVE confirmation on a standalone server status=%d", response.Code)
	}
}

func TestNodeJoinTokenDeliveryCookieIsSingleUse(t *testing.T) {
	s, _ := newAllowlistTestServer(t, true)
	issued := httptest.NewRecorder()
	post := httptest.NewRequest(http.MethodPost, "/server/administration/nodes/add", nil)
	post.Header.Set("X-Test-Identity", "admin")
	principal, ok := s.auth.Authenticate(post)
	if !ok || !s.storeDeliveryView(issued, post, "admin", principal.ID, post.URL.Path, "node_test-secret") {
		t.Fatal("storeDeliveryView returned false")
	}
	cookies := issued.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != deliveryCookieName || !cookies[0].HttpOnly || cookies[0].MaxAge != 60 || cookies[0].Path != "/server/administration/nodes/add" {
		t.Fatalf("one-time delivery cookie = %#v", cookies)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/nodes/add", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.AddCookie(cookies[0])
	response := httptest.NewRecorder()
	otherNode := NewWithAuthenticator(s.cfg, s.db, s.auth)
	token, ok := otherNode.consumeDeliveryView(response, request, "admin", principal.ID, request.URL.Path)
	if !ok || token != "node_test-secret" {
		t.Fatalf("consumeDeliveryView = (%q, %t)", token, ok)
	}
	if _, ok := otherNode.consumeDeliveryView(httptest.NewRecorder(), request, "admin", principal.ID, request.URL.Path); ok {
		t.Fatal("one-time token delivery cookie was accepted more than once")
	}
}

func TestDeliveryViewRejectsWrongOwnerWithoutConsuming(t *testing.T) {
	s, _ := newAllowlistTestServer(t, true)
	issued := httptest.NewRecorder()
	post := httptest.NewRequest(http.MethodPost, "/server/administration/nodes/add", nil)
	post.Header.Set("X-Test-Identity", "admin")
	principal, ok := s.auth.Authenticate(post)
	if !ok || !s.storeDeliveryView(issued, post, "admin", principal.ID, post.URL.Path, "node_test-secret") {
		t.Fatal("storeDeliveryView returned false")
	}
	request := httptest.NewRequest(http.MethodGet, post.URL.Path, nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.AddCookie(issued.Result().Cookies()[0])
	if _, ok := s.consumeDeliveryView(httptest.NewRecorder(), request, "admin", principal.ID+1, request.URL.Path); ok {
		t.Fatal("delivery view was available to a different owner")
	}
	value, ok := s.consumeDeliveryView(httptest.NewRecorder(), request, "admin", principal.ID, request.URL.Path)
	if !ok || value != "node_test-secret" {
		t.Fatalf("delivery view after wrong-owner attempt = (%q, %t)", value, ok)
	}
}

func TestDeliveryViewExpiresAndCannotBeReplayed(t *testing.T) {
	s, _ := newAllowlistTestServer(t, true)
	issued := httptest.NewRecorder()
	post := httptest.NewRequest(http.MethodPost, "/server/administration/nodes/add", nil)
	post.Header.Set("X-Test-Identity", "admin")
	principal, ok := s.auth.Authenticate(post)
	if !ok || !s.storeDeliveryView(issued, post, "admin", principal.ID, post.URL.Path, "node_test-secret") {
		t.Fatal("storeDeliveryView returned false")
	}
	if _, err := testServerStore(t, s.db).Exec(`UPDATE delivery_views SET expires_at=? WHERE owner_type=? AND owner_id=? AND page_path=?`, time.Now().UTC().Add(-time.Second).Unix(), "admin", principal.ID, post.URL.Path); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, post.URL.Path, nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.AddCookie(issued.Result().Cookies()[0])
	if _, ok := s.consumeDeliveryView(httptest.NewRecorder(), request, "admin", principal.ID, request.URL.Path); ok {
		t.Fatal("expired delivery view was accepted")
	}
	if _, ok := s.consumeDeliveryView(httptest.NewRecorder(), request, "admin", principal.ID, request.URL.Path); ok {
		t.Fatal("expired delivery view could be replayed")
	}
}

func TestClusterNodeHeartbeatRefreshesTelemetryAndDetectsRemovedRegistration(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Cluster.ID = "node-1"
	cfg.Server.Cluster.ClusterID = "cluster-1"
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !db.ClusterConfigEnabled() {
		t.Skip("requires a shared remote cluster database")
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testServerStore(t, db).Exec(`INSERT INTO nodes (id,hostname,display_name,public_url,status,last_heartbeat,joined_at) VALUES ('node-1','mail.example.test','Mail node','https://member.example.test','healthy',?,?)`, time.Now().UTC(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := testServerStore(t, db).Exec(`INSERT INTO nodes (id,hostname,display_name,public_url,status,last_heartbeat,joined_at) VALUES ('node-0','mail-primary.example.test','Primary node','https://primary.example.test','healthy',?,?)`, time.Now().UTC(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateClusterPrimary(t.Context(), "node-0"); err != nil {
		t.Fatal(err)
	}
	s := NewWithDependencies(cfg, db, nil, nil)
	if err := s.updateClusterHeartbeat(t.Context()); err != nil {
		t.Fatalf("updateClusterHeartbeat: %v", err)
	}
	node, err := s.getClusterNode(t.Context(), "node-1")
	if err != nil {
		t.Fatalf("getClusterNode after heartbeat: %v", err)
	}
	if node.LastHeartbeat == nil || node.Status != "healthy" || node.System == nil || node.Database == nil || node.Tor == nil {
		t.Fatalf("heartbeat telemetry was not saved: %#v", node)
	}
	health := s.clusterHealthSnapshot()
	if !health.Enabled || health.Status != "connected" || health.Primary != "https://primary.example.test" || health.NodeCount != 2 || health.Role != "member" || len(health.Nodes) != 2 {
		t.Fatalf("cluster health snapshot = %#v", health)
	}
	if _, err := testServerStore(t, db).Exec(`UPDATE nodes SET status='offline',last_heartbeat=? WHERE id='node-0'`, time.Now().Add(-6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	s.refreshClusterHealth(t.Context())
	if got := s.clusterHealthSnapshot().Primary; got != "https://member.example.test" {
		t.Fatalf("primary after node-0 went offline = %q", got)
	}
	if _, err := testServerStore(t, db).Exec(`UPDATE nodes SET status='healthy',last_heartbeat=? WHERE id='node-0'`, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	s.refreshClusterHealth(t.Context())
	if got := s.clusterHealthSnapshot().Primary; got != "https://member.example.test" {
		t.Fatalf("returning former primary preempted current primary: %q", got)
	}
	if _, err := testServerStore(t, db).Exec(`DELETE FROM nodes WHERE id='node-1'`); err != nil {
		t.Fatal(err)
	}
	if err := s.updateClusterHeartbeat(t.Context()); err == nil {
		t.Fatal("heartbeat succeeded after the cluster registration was deleted")
	}
	s.restartMu.Lock()
	removed := s.clusterRemoved
	s.restartMu.Unlock()
	if !removed {
		t.Fatal("missing cluster registration did not disable the node")
	}
}

func TestPruneClusterNodesRemovesOnlyStaleNodesAndRecordsRevocations(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Cluster = config.ClusterIdentityConfig{ID: "node-primary", ClusterID: "cluster-1"}
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !db.ClusterConfigEnabled() {
		t.Skip("requires a shared remote cluster database")
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	configureServerAuditMirrorForTest(t, db)
	now := time.Now().UTC()
	for _, node := range []struct {
		id        string
		heartbeat time.Time
	}{
		{id: "node-primary", heartbeat: now.Add(-2 * time.Hour)},
		{id: "node-stale", heartbeat: now.Add(-2 * time.Hour)},
		{id: "node-live", heartbeat: now.Add(-10 * time.Minute)},
	} {
		if _, err := testServerStore(t, db).Exec(`INSERT INTO nodes (id,hostname,status,last_heartbeat,joined_at,installation_secret_version,cookie_signing_key_version,csrf_token_secret_version,server_security_encryption_key_version) VALUES (?,?, 'offline', ?, ?, 2, 3, 4, 5)`, node.id, node.id+".example.test", node.heartbeat, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := db.CreateClusterPrimary(t.Context(), "node-primary"); err != nil {
		t.Fatal(err)
	}
	s := NewWithDependencies(cfg, db, nil, nil)
	if err := s.pruneClusterNodes(t.Context()); err != nil {
		t.Fatalf("pruneClusterNodes: %v", err)
	}
	var count int
	if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM nodes WHERE id='node-stale'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("stale node count=%d, err=%v", count, err)
	}
	for _, id := range []string{"node-primary", "node-live"} {
		if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM nodes WHERE id=?`, id).Scan(&count); err != nil || count != 1 {
			t.Fatalf("preserved node %q count=%d, err=%v", id, count, err)
		}
	}
	if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM app_secret_revocations WHERE node_id='node-stale'`).Scan(&count); err != nil || count != 3 {
		t.Fatalf("stale node revocation count=%d, err=%v", count, err)
	}
	if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='cluster.node_pruned' AND target_id='node-stale'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("prune audit count=%d, err=%v", count, err)
	}
}

func TestClusterPrimaryElectionUsesEpochCASAndDoesNotPreempt(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "cluster-primary.db")
	cfg.Server.Cluster = config.ClusterIdentityConfig{ID: "node-b", ClusterID: "cluster-test"}
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteServerExec(t.Context(), `CREATE TABLE srv_cluster_state (key VARCHAR(255) NOT NULL,node_id VARCHAR(255) NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`); err != nil {
		t.Fatal(err)
	}
	s := NewWithDependencies(cfg, db, nil, nil)
	nodes := []clusterNodeView{{ID: "node-b", Status: "healthy"}, {ID: "node-a", Status: "healthy"}}
	if primary, err := s.electClusterPrimary(t.Context(), nodes); err != nil || primary != "" {
		t.Fatalf("non-candidate initialized primary: primary=%q err=%v", primary, err)
	}
	if _, err := db.ReadClusterPrimary(t.Context()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("primary row created by non-candidate: err=%v", err)
	}
	cfg.Server.Cluster.ID = "node-a"
	if primary, err := s.electClusterPrimary(t.Context(), nodes); err != nil || primary != "node-a" {
		t.Fatalf("initial primary election: primary=%q err=%v", primary, err)
	}
	state, err := db.ReadClusterPrimary(t.Context())
	if err != nil || state.NodeID != "node-a" || state.Epoch != 1 {
		t.Fatalf("initial primary state = %#v err=%v", state, err)
	}
	cfg.Server.Cluster.ID = "node-b"
	nodes = []clusterNodeView{{ID: "node-a", Status: "offline"}, {ID: "node-b", Status: "healthy"}}
	if primary, err := s.electClusterPrimary(t.Context(), nodes); err != nil || primary != "node-b" {
		t.Fatalf("failed-primary promotion: primary=%q err=%v", primary, err)
	}
	state, err = db.ReadClusterPrimary(t.Context())
	if err != nil || state.NodeID != "node-b" || state.Epoch != 2 {
		t.Fatalf("promoted primary state = %#v err=%v", state, err)
	}
	nodes = []clusterNodeView{{ID: "node-a", Status: "healthy"}, {ID: "node-b", Status: "healthy"}}
	if primary, err := s.electClusterPrimary(t.Context(), nodes); err != nil || primary != "node-b" {
		t.Fatalf("returning primary was preempted: primary=%q err=%v", primary, err)
	}
	state, err = db.ReadClusterPrimary(t.Context())
	if err != nil || state.NodeID != "node-b" || state.Epoch != 2 {
		t.Fatalf("no-preemption changed primary state = %#v err=%v", state, err)
	}
}

func TestClusterPruneThreshold(t *testing.T) {
	for _, test := range []struct {
		value   string
		want    time.Duration
		enabled bool
	}{
		{value: "", want: time.Hour, enabled: true},
		{value: "2", want: 2 * time.Hour, enabled: true},
		{value: "60m", want: time.Hour, enabled: true},
		{value: "2d", want: 48 * time.Hour, enabled: true},
		{value: "30m", want: 30 * time.Minute, enabled: true},
		{value: "30s", want: time.Hour, enabled: true},
		{value: "bad", want: time.Hour, enabled: true},
		{value: "0", enabled: false},
	} {
		got, enabled := clusterPruneThreshold(test.value)
		if got != test.want || enabled != test.enabled {
			t.Errorf("clusterPruneThreshold(%q) = %s, %t; want %s, %t", test.value, got, enabled, test.want, test.enabled)
		}
	}
}

func TestRemovedNodeHeartbeatCleansLocalClusterState(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	databaseDir := filepath.Join(root, "data", "db")
	if err := os.MkdirAll(filepath.Join(configDir, "security"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(databaseDir, 0700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  cluster:\n    id: node-1\n    cluster_id: cluster-1\n  cache:\n    type: memory\ndb:\n  driver: sqlite\n  url: "+filepath.Join(databaseDir, "server.db")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server:\n  cache:\n    password: cluster-cache-password\nsecurity:\n  encryption_key: cluster-encryption-key\n  encryption_key_version: 3\ndb:\n  password: cluster-db-password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	privateKeyPath := filepath.Join(configDir, "security", "pgp.priv.asc.enc")
	if err := os.WriteFile(privateKeyPath, []byte("encrypted-cluster-private-key"), 0600); err != nil {
		t.Fatal(err)
	}
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(databaseDir, "server.db")
	cfg.Server.Cache = config.CacheConfig{Type: "memory"}
	cfg.Server.Cluster = config.ClusterIdentityConfig{ID: "node-1", ClusterID: "cluster-1"}
	cfg.Server.Security.EncryptionKey = "cluster-encryption-key"
	cfg.Server.Security.EncryptionKeyVersion = 3
	cfg.Server.Metrics.Auth.Tokens = map[string]string{"prometheus": "cluster-metrics-token"}
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	s := NewWithDependencies(cfg, db, nil, nil)
	s.applicationPaths = &paths.Paths{DBDir: databaseDir}
	if err := s.cleanupRemovedClusterNode(t.Context(), "node-1"); err != nil {
		t.Fatalf("cleanupRemovedClusterNode: %v", err)
	}
	if !s.clusterRemoved || cfg.Server.Cluster.ID != "" || !cfg.Server.StandaloneAfterClusterRemoval {
		t.Fatalf("removed node state: removed=%t cluster=%#v standalone=%t", s.clusterRemoved, cfg.Server.Cluster, cfg.Server.StandaloneAfterClusterRemoval)
	}
	if cfg.Server.Security.EncryptionKey != "" || cfg.Server.Security.EncryptionKeyVersion != 0 || len(cfg.Server.Metrics.Auth.Tokens) != 0 {
		t.Fatal("cluster credentials remained in the live configuration")
	}
	if _, err := os.Stat(privateKeyPath); !os.IsNotExist(err) {
		t.Fatalf("cluster private key remains: %v", err)
	}
	secretData, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"cluster-db-password", "cluster-cache-password", "cluster-encryption-key"} {
		if strings.Contains(string(secretData), secret) {
			t.Errorf("cluster secret %q remained on disk", secret)
		}
	}
	if _, err := os.Stat(filepath.Join(databaseDir, "server.db")); err != nil {
		t.Fatalf("fresh standalone database was not initialized: %v", err)
	}
	archives, err := filepath.Glob(filepath.Join(databaseDir, "server.db.cluster-removed-*"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("removed cluster database archive count=%d, err=%v", len(archives), err)
	}
}

func TestNodeMetricFormattingAndStrictJSONDecoder(t *testing.T) {
	metrics := map[string]any{
		"status": "healthy", "cpu_percent": float64(12.34),
		"memory_used_bytes": float64(1024), "memory_total_bytes": float64(4096),
	}
	if got := nodeMetricValue(metrics, "status", "unknown"); got != "healthy" {
		t.Fatalf("nodeMetricValue = %q", got)
	}
	if got := nodeMetricPercent(metrics, "cpu_percent", "unknown"); got != "12.3%" {
		t.Fatalf("nodeMetricPercent = %q", got)
	}
	for _, value := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		metrics["cpu_percent"] = value
		if got := nodeMetricPercent(metrics, "cpu_percent", "unknown"); got != "unknown" {
			t.Errorf("nodeMetricPercent(%v) = %q, want unknown", value, got)
		}
	}
	metrics["cpu_percent"] = float64(12.34)
	if got := nodeMetricBytes(metrics, "memory_used_bytes", "memory_total_bytes", "unknown"); got != "1 KiB / 4 KiB" {
		t.Fatalf("nodeMetricBytes = %q", got)
	}
	if got := nodeMetricValue(nil, "status", "unknown"); got != "unknown" {
		t.Fatalf("missing node metric = %q", got)
	}
	if got := decodeNodeJSON(sql.NullString{}); got.(map[string]any)["status"] != "degraded" {
		t.Fatalf("missing node JSON = %#v", got)
	}
	if got := decodeNodeJSON(sql.NullString{String: "{", Valid: true}); got.(map[string]any)["status"] != "degraded" {
		t.Fatalf("malformed node JSON = %#v", got)
	}
	if got := decodeNodeJSON(sql.NullString{String: `{"status":"healthy"}`, Valid: true}); got.(map[string]any)["status"] != "healthy" {
		t.Fatalf("valid node JSON = %#v", got)
	}
}

func TestArchiveStandaloneDatabasesPreservesOldFilesAndSidecars(t *testing.T) {
	directory := t.TempDir()
	for _, name := range []string{"server.db", "server.db-wal", "users.db", "users.db-shm"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	_, err := archiveStandaloneDatabases(directory)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Fatalf("archived file count=%d, want 4", len(entries))
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".cluster-removed-") {
			continue
		}
		t.Fatalf("old database file remained at active path: %s", entry.Name())
	}
}

func TestArchiveStandaloneDatabasesRefusesSymlinks(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside.db")
	if err := os.WriteFile(target, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(directory, "server.db")); err != nil {
		t.Fatal(err)
	}
	if _, err := archiveStandaloneDatabases(directory); err == nil {
		t.Fatal("database symlink was archived")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("symlink target was changed: %v", err)
	}
}

func TestNodeIdentityValidationRejectsNonPublicOrigins(t *testing.T) {
	s := NewWithDependencies(&config.Config{}, nil, nil, nil)
	identity := config.ClusterIdentityConfig{ID: "mail-2", DisplayName: "Mail node", PublicURL: "https://127.0.0.1"}
	if err := s.validateNodeIdentity(httptest.NewRequest("GET", "/", nil).Context(), identity); err == nil {
		t.Fatal("private IP public URL was accepted")
	}
	identity.PublicURL = "https://localhost"
	if err := s.validateNodeIdentity(httptest.NewRequest("GET", "/", nil).Context(), identity); err == nil {
		t.Fatal("localhost public URL was accepted")
	}
	identity.PublicURL = "https://node.example.test/path"
	if err := s.validateNodeIdentity(httptest.NewRequest("GET", "/", nil).Context(), identity); err == nil {
		t.Fatal("URL with a path was accepted")
	}
}

func TestJoinSecretEncryptionUsesTokenDerivedAuthenticatedEncryption(t *testing.T) {
	const token = "node_abcdefghijklmnopqrstuvwxyz123456"
	const secret = "database-password-value"
	first, err := encryptJoinSecret(secret, token)
	if err != nil {
		t.Fatal(err)
	}
	second, err := encryptJoinSecret(secret, token)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("two encryptions reused the same nonce")
	}
	if strings.Contains(first, secret) {
		t.Fatal("encrypted bootstrap contains plaintext secret")
	}
	decoded, err := base64.StdEncoding.DecodeString(first)
	if err != nil {
		t.Fatal(err)
	}
	salt := sha256.Sum256([]byte("cluster_join_" + token))
	key := argon2.IDKey([]byte(token), salt[:16], 3, 64*1024, 4, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) < gcm.NonceSize() {
		t.Fatal("encrypted payload is shorter than its nonce")
	}
	plain, err := gcm.Open(nil, decoded[:gcm.NonceSize()], decoded[gcm.NonceSize():], nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != secret {
		t.Fatalf("decrypted payload=%q", plain)
	}
	decoded[len(decoded)-1] ^= 1
	if _, err := gcm.Open(nil, decoded[:gcm.NonceSize()], decoded[gcm.NonceSize():], nil); err == nil {
		t.Fatal("tampered bootstrap payload authenticated")
	}
}

func TestNodeJoinConnectionSecretsOnlyContainConnectionCredentials(t *testing.T) {
	tests := []struct {
		name string
		cfg  *config.Config
		want map[string]string
	}{
		{
			name: "password connections",
			cfg: &config.Config{Server: config.ServerSettings{
				Database: config.DatabaseConfig{Password: "database-password"},
				Cache:    config.CacheConfig{Password: "cache-password"},
			}},
			want: map[string]string{"db.password": "database-password", "server.cache.password": "cache-password"},
		},
		{
			name: "URL connections replace password entries",
			cfg: &config.Config{Server: config.ServerSettings{
				Database: config.DatabaseConfig{URL: "postgres://db.example.test/mail", Password: "ignored-database-password"},
				Cache:    config.CacheConfig{URL: "redis://cache.example.test/0", Password: "ignored-cache-password"},
			}},
			want: map[string]string{"db.url": "postgres://db.example.test/mail", "server.cache.url": "redis://cache.example.test/0"},
		},
		{
			name: "empty credentials still clear first-run values",
			cfg:  &config.Config{},
			want: map[string]string{"db.password": "", "server.cache.password": ""},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := nodeJoinConnectionSecrets(test.cfg)
			if len(got) != len(test.want) {
				t.Fatalf("nodeJoinConnectionSecrets = %#v, want only %#v", got, test.want)
			}
			for name, want := range test.want {
				if got[name] != want {
					t.Errorf("secret %q = %q, want %q", name, got[name], want)
				}
			}
		})
	}
}

func TestClusterNodeRoutesRemainAvailableWithoutClusterDatabase(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	for _, path := range []string{
		"/server/administration/nodes",
		"/server/administration/nodes/add",
		"/server/administration/nodes/remove",
		"/server/administration/nodes/settings",
	} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("X-Test-Identity", "admin")
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Errorf("standalone node page %s = %d, want 200", path, response.Code)
		}
	}
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("standalone node API without credentials status=%d want %d", response.Code, http.StatusUnauthorized)
	}
}

func TestAdminNodeAPIRoutesEnforceAuthorizationAndHandleInvalidClusterRequests(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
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
	for _, path := range []struct {
		path string
		want int
	}{
		{path: "/api/v1/server/administration/nodes", want: http.StatusOK},
		{path: "/api/v1/server/administration/nodes/settings", want: http.StatusOK},
		{path: "/api/v1/server/administration/nodes/join", want: http.StatusNotFound},
		{path: "/api/v1/server/administration/nodes/tokens", want: http.StatusNotFound},
		{path: "/api/v1/server/administration/nodes/leave", want: http.StatusNotFound},
	} {
		request := httptest.NewRequest(http.MethodGet, path.path, nil)
		request.Header.Set("Authorization", "Bearer adm_test-token")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != path.want {
			t.Errorf("standalone node API %s = %d, want %d", path.path, response.Code, path.want)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes", nil)
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("standalone node listing without credentials = %d, want 401", response.Code)
	}
}

func TestNodeCPUCountsParseLinuxAndFreeBSDFormats(t *testing.T) {
	for _, test := range []struct {
		name    string
		data    string
		freeBSD bool
		total   uint64
		idle    uint64
	}{
		{name: "linux", data: "cpu 10 2 3 20 5 1 4 0\ncpu0 1 1 1 1", total: 45, idle: 25},
		{name: "freebsd", data: "10, 2, 3, 4, 20", freeBSD: true, total: 39, idle: 20},
	} {
		t.Run(test.name, func(t *testing.T) {
			total, idle, ok := parseNodeCPUCounts([]byte(test.data), test.freeBSD)
			if !ok || total != test.total || idle != test.idle {
				t.Fatalf("parsed CPU counts=(%d,%d,%v), want (%d,%d,true)", total, idle, ok, test.total, test.idle)
			}
		})
	}
	if _, _, ok := parseNodeCPUCounts([]byte("kern.cp_time: invalid"), true); ok {
		t.Fatal("invalid FreeBSD CPU counters were accepted")
	}
}

func TestPersistNodeIdentityReturnsUnavailableWhenClusterDatabaseIsMissing(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Cluster = config.ClusterIdentityConfig{ID: "node-1", DisplayName: "Node 1", ClusterID: "cluster-1"}
	s := NewWithDependencies(cfg, nil, nil, nil)
	err := s.persistNodeIdentity(httptest.NewRequest(http.MethodPatch, "/", nil).Context(), cfg.Server.Cluster)
	if !errors.Is(err, errClusterDatabaseUnavailable) {
		t.Fatalf("persistNodeIdentity error=%v, want cluster database unavailable", err)
	}
}

func TestClusterNodeFormsAndIdentityAPIValidateAndPersist(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousConfigPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousConfigPath) })
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(directory, "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !db.ClusterConfigEnabled() {
		t.Skip("requires a shared remote cluster database")
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	s.router.Group(func(r chi.Router) {
		r.Use(s.requireAdmin)
		r.Post("/server/administration/nodes/settings", s.handleAdminNodesSettingsPage)
		r.Post("/server/administration/nodes/add/join", s.handleAdminNodeJoinPage)
		r.Post("/server/administration/nodes/remove", s.handleAdminNodesRemovePage)
	})
	registerAdminNodeRoutes(s.apiRoutes, s)
	postPage := func(path string, values url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Accept", "text/html")
		request.Header.Set("X-Test-Identity", "admin")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	if response := postPage("/server/administration/nodes/settings", url.Values{"csrf_token": {"bad"}}); response.Code != http.StatusForbidden {
		t.Fatalf("settings page invalid CSRF status=%d", response.Code)
	}
	settings := url.Values{"csrf_token": {"csrf"}, "id": {"node-primary"}, "display_name": {"Primary node"}, "public_url": {""}}
	if response := postPage("/server/administration/nodes/settings", settings); response.Code != http.StatusSeeOther {
		t.Fatalf("settings page save status=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if cfg.Server.Cluster.ID != "node-primary" || cfg.Server.Cluster.DisplayName != "Primary node" {
		t.Fatalf("persisted node identity = %#v", cfg.Server.Cluster)
	}
	join := url.Values{"csrf_token": {"csrf"}, "primary_url": {"https://127.0.0.1"}, "join_token": {"invalid"}}
	if response := postPage("/server/administration/nodes/add/join", join); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "invalid") {
		t.Fatalf("invalid join form status=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := postPage("/server/administration/nodes/remove", url.Values{"csrf_token": {"csrf"}, "confirm": {"no"}}); response.Code != http.StatusBadRequest {
		t.Fatalf("unconfirmed remove status=%d", response.Code)
	}
	api := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/nodes/settings", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer adm_test-token")
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	if response := api(`{"display_name":"Renamed node"}`); response.Code != http.StatusOK {
		t.Fatalf("identity API update status=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if cfg.Server.Cluster.DisplayName != "Renamed node" {
		t.Fatalf("identity API did not update config: %#v", cfg.Server.Cluster)
	}
	if response := api(`{"id":"invalid id"}`); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid identity API status=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	cfg.Server.Cluster.ClusterID = "cluster-existing"
	if response := api(`{"id":"node-other"}`); response.Code != http.StatusConflict {
		t.Fatalf("joined node ID mutation status=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestNodeBootstrapValidationAndClusterConfigurationHelpers(t *testing.T) {
	s := NewWithDependencies(&config.Config{}, nil, nil, nil)
	ctx := httptest.NewRequest(http.MethodPost, "/", nil).Context()
	if err := s.ApplyNodeBootstrap(ctx, NodeBootstrap{}, ""); err == nil || !strings.Contains(err.Error(), "identity is incomplete") {
		t.Fatalf("incomplete bootstrap error = %v", err)
	}
	payload := NodeBootstrap{}
	tokenID := "token-row"
	payload.TokenID = &tokenID
	payload.Cluster.ID = "cluster-1"
	if err := s.ApplyNodeBootstrap(ctx, payload, "join-token"); err == nil || !strings.Contains(err.Error(), "secrets are missing") {
		t.Fatalf("missing bootstrap secrets error = %v", err)
	}
	payload.Secrets = map[string]any{"encrypted": "not-base64"}
	if err := s.ApplyNodeBootstrap(ctx, payload, "join-token"); err == nil {
		t.Fatal("bootstrap accepted malformed encrypted secrets")
	}

	const token = "node_abcdefghijklmnopqrstuvwxyz123456"
	secretBlob, err := encryptJoinSecret(`{"db.password":"shared"}`, token)
	if err != nil {
		t.Fatal(err)
	}
	keyBlob, err := encryptJoinSecret("shared-encryption-key", token)
	if err != nil {
		t.Fatal(err)
	}
	tlsBlob, err := encryptJoinSecret("{}", token)
	if err != nil {
		t.Fatal(err)
	}
	payload.Secrets = map[string]any{"encrypted": secretBlob}
	payload.Encryption = map[string]any{"key_encrypted": keyBlob, "key_version": float64(1)}
	payload.TLSFiles = map[string]any{"encrypted": tlsBlob}
	s.cfg.Server.Cluster.ID = "invalid id"
	if err := s.ApplyNodeBootstrap(ctx, payload, token); err == nil || !strings.Contains(err.Error(), "node ID") {
		t.Fatalf("valid encrypted bootstrap with invalid identity error = %v", err)
	}
	s.cfg.Server.Cluster.ID = "node-2"
	s.cfg.Server.Cluster.DisplayName = "Node 2"
	if err := s.ApplyNodeBootstrap(ctx, payload, token+"wrong"); err == nil {
		t.Fatal("bootstrap secrets decrypted with a different join token")
	}
	if _, err := decryptJoinSecret("", ""); err == nil {
		t.Fatal("decryptJoinSecret accepted an empty token")
	}
	if _, err := decryptJoinSecret("%%%", token); err == nil {
		t.Fatal("decryptJoinSecret accepted invalid base64")
	}
	if _, err := decryptJoinSecret(base64.StdEncoding.EncodeToString([]byte("short")), token); err == nil {
		t.Fatal("decryptJoinSecret accepted a truncated payload")
	}
	if _, err := encryptJoinSecretMap(map[string]string{"db.password": "secret"}, token); err != nil {
		t.Fatalf("encryptJoinSecretMap: %v", err)
	}
	if bootstrapString(nil) != "" || bootstrapString(42) != "42" {
		t.Fatal("bootstrapString did not preserve empty and scalar values")
	}
	if !isSharedCacheConfig(config.CacheConfig{Type: "redis", Host: "cache.internal"}) || !isSharedCacheConfig(config.CacheConfig{Type: "valkey", URL: "rediss://cache"}) || isSharedCacheConfig(config.CacheConfig{Type: "memory", Host: "cache"}) || isSharedCacheConfig(config.CacheConfig{Type: "redis"}) {
		t.Fatal("shared cache configuration detection is incorrect")
	}
	if got := nodeIDForHostname("mail.example.test"); got != "mail" {
		t.Fatalf("nodeIDForHostname = %q", got)
	}
	if got := nodeIDForHostname("bad_name.example.test"); !strings.HasPrefix(got, "node-") {
		t.Fatalf("invalid hostname label did not receive a safe node ID: %q", got)
	}
	if got := defaultNodeID(); !nodeIDPattern.MatchString(got) {
		t.Fatalf("default node ID is not a valid slug: %q", got)
	}
	if files, err := s.clusterTLSFiles(); err != nil || len(files) != 0 {
		t.Fatalf("empty TLS file set = %#v, %v", files, err)
	}
	s.cfg.Server.Database.SSLCA = "../outside.pem"
	if _, err := s.clusterTLSFiles(); err == nil {
		t.Fatal("cluster TLS loader accepted a path traversal reference")
	}
}

func TestRecordJoinedNodeRegistersHealthyWithoutSyntheticToken(t *testing.T) {
	directory := t.TempDir()
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(directory, "cluster.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testServerStore(t, db).Exec(`CREATE TABLE nodes (id TEXT PRIMARY KEY, hostname TEXT NOT NULL, display_name TEXT NOT NULL, public_url TEXT NOT NULL, version TEXT NOT NULL, commit_hash TEXT NOT NULL, status TEXT NOT NULL, joined_at TIMESTAMP NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := testServerStore(t, db).Exec(`CREATE TABLE cluster_join_tokens (id TEXT PRIMARY KEY, used_at TIMESTAMP, used_by TEXT)`); err != nil {
		t.Fatal(err)
	}
	server := NewWithDependencies(cfg, db, nil, nil)
	identity := config.ClusterIdentityConfig{ID: "node-joined", DisplayName: "Joined node", PublicURL: "https://joined.example.test"}
	if err := server.recordJoinedNode(context.Background(), cfg.Server.Database, identity, ""); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := testServerStore(t, db).QueryRow(`SELECT status FROM nodes WHERE id=?`, identity.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "healthy" {
		t.Fatalf("joined node status = %q, want healthy", status)
	}
	var tokenRows int
	if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM cluster_join_tokens`).Scan(&tokenRows); err != nil {
		t.Fatal(err)
	}
	if tokenRows != 0 {
		t.Fatalf("API-key join created %d token rows, want none", tokenRows)
	}
}

func TestRollbackJoinedNodeRemovesRegistrationAndTokenAssociation(t *testing.T) {
	directory := t.TempDir()
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(directory, "cluster.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testServerStore(t, db).Exec(`CREATE TABLE nodes (id TEXT PRIMARY KEY, hostname TEXT NOT NULL, display_name TEXT NOT NULL, public_url TEXT NOT NULL, version TEXT NOT NULL, commit_hash TEXT NOT NULL, status TEXT NOT NULL, joined_at TIMESTAMP NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := testServerStore(t, db).Exec(`CREATE TABLE cluster_join_tokens (id TEXT PRIMARY KEY, used_at TIMESTAMP, used_by TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := testServerStore(t, db).Exec(`INSERT INTO cluster_join_tokens(id,used_at) VALUES(?,?)`, "token-row", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	server := NewWithDependencies(cfg, db, nil, nil)
	identity := config.ClusterIdentityConfig{ID: "node-joined", DisplayName: "Joined node", PublicURL: "https://joined.example.test"}
	if err := server.recordJoinedNode(context.Background(), cfg.Server.Database, identity, "token-row"); err != nil {
		t.Fatal(err)
	}
	if err := rollbackJoinedNode(context.Background(), cfg.Server.Database, identity.ID, "token-row"); err != nil {
		t.Fatal(err)
	}
	var nodeRows int
	if err := testServerStore(t, db).QueryRow(`SELECT COUNT(*) FROM nodes WHERE id=?`, identity.ID).Scan(&nodeRows); err != nil {
		t.Fatal(err)
	}
	var usedBy sql.NullString
	if err := testServerStore(t, db).QueryRow(`SELECT used_by FROM cluster_join_tokens WHERE id=?`, "token-row").Scan(&usedBy); err != nil {
		t.Fatal(err)
	}
	if nodeRows != 0 || usedBy.Valid {
		t.Fatalf("rollback left node rows=%d token used_by=%v", nodeRows, usedBy)
	}
}

func TestValidJoinAdminPath(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{value: "administration", valid: true},
		{value: "ops_1", valid: true},
		{value: "", valid: false},
		{value: "../admin", valid: false},
		{value: "admin/path", valid: false},
		{value: strings.Repeat("a", 65), valid: false},
	} {
		if got := validJoinAdminPath(test.value); got != test.valid {
			t.Errorf("validJoinAdminPath(%q) = %t, want %t", test.value, got, test.valid)
		}
	}
}
