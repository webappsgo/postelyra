package database

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestClusterPrimaryCompareAndSwapHasOneWinner(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "cluster-primary.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteServerExec(context.Background(), `CREATE TABLE srv_cluster_state (key VARCHAR(255) NOT NULL,node_id VARCHAR(255) NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ReadClusterPrimary(context.Background()); err == nil {
		t.Fatal("new schema unexpectedly initialized a cluster primary")
	}
	initial, created, err := db.CreateClusterPrimary(context.Background(), "node-a")
	if err != nil || !created || initial.NodeID != "node-a" || initial.Epoch != 1 {
		t.Fatalf("initial primary = %#v created=%t err=%v", initial, created, err)
	}
	next := ClusterPrimary{NodeID: "node-b", Epoch: 2}
	var winners int
	var failures []error
	var mu sync.Mutex
	var wait sync.WaitGroup
	for range 8 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			changed, casErr := db.CompareAndSwapClusterPrimary(context.Background(), initial, next)
			mu.Lock()
			defer mu.Unlock()
			if casErr != nil {
				failures = append(failures, casErr)
			} else if changed {
				winners++
			}
		}()
	}
	wait.Wait()
	if len(failures) != 0 || winners != 1 {
		t.Fatalf("CAS winners=%d failures=%v", winners, failures)
	}
	stored, err := db.ReadClusterPrimary(context.Background())
	if err != nil || stored != next {
		t.Fatalf("stored primary = %#v err=%v", stored, err)
	}
	if changed, err := db.CompareAndSwapClusterPrimary(context.Background(), initial, ClusterPrimary{NodeID: "node-c", Epoch: 2}); err != nil || changed {
		t.Fatalf("stale CAS changed=%t err=%v", changed, err)
	}
	if changed, err := db.CompareAndSwapClusterPrimary(context.Background(), next, ClusterPrimary{NodeID: "node-c", Epoch: 4}); err == nil || changed {
		t.Fatalf("invalid epoch transition changed=%t err=%v", changed, err)
	}
}

func TestAgentMailHandoffRejectsStalePrimaryFence(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "agent-primary-fence.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteServerExec(context.Background(), `CREATE TABLE srv_cluster_state (key VARCHAR(255) NOT NULL,node_id VARCHAR(255) NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`); err != nil {
		t.Fatal(err)
	}
	initial, created, err := db.CreateClusterPrimary(context.Background(), "node-a")
	if err != nil || !created {
		t.Fatalf("create initial primary = %#v created=%t err=%v", initial, created, err)
	}
	current := ClusterPrimary{NodeID: "node-b", Epoch: 2}
	if changed, err := db.CompareAndSwapClusterPrimary(context.Background(), initial, current); err != nil || !changed {
		t.Fatalf("promote primary = changed %t err=%v", changed, err)
	}
	db.usersStore = db.serverStore
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	_, err = db.AcceptAgentMailHandoff(context.Background(), AgentMailHandoffInput{
		AgentID: "agent-1", QueueID: "queue_12345678901234567890", RequestHash: strings.Repeat("a", 64),
		Message: []byte("message"), EncryptionKey: key, EncryptionKeyVersion: 1,
		Disposition: "dsn_suppressed", DSNFailures: []string{"missing@example.test"},
		ExpectedPrimary: &initial,
	})
	if !errors.Is(err, ErrClusterPrimaryChanged) {
		t.Fatalf("stale primary handoff error = %v", err)
	}
	if _, err := db.ConfirmAgentMailHandoff(context.Background(), &initial, "agent-1", "queue_12345678901234567890", strings.Repeat("a", 64)); !errors.Is(err, ErrClusterPrimaryChanged) {
		t.Fatalf("stale primary acknowledgement error = %v", err)
	}
}

func TestInitializeClusterStateStoresIdentityAndPrimaryTogether(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "cluster-state-init.db")
	db, err := Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteServerExec(context.Background(), `CREATE TABLE srv_cluster_state (key VARCHAR(255) NOT NULL,node_id VARCHAR(255) NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteServerExec(context.Background(), `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, "cluster_id", "cluster_012345abcdef", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	clusterID, initialized, err := db.InitializeClusterState(context.Background(), "cluster_012345abcdef", "Postelyra cluster", strings.Repeat("a", 64), "node-a")
	if err != nil || !initialized || clusterID != "cluster_012345abcdef" {
		t.Fatalf("initialize cluster state = %q initialized=%t err=%v", clusterID, initialized, err)
	}
	for key, want := range map[string]string{"cluster.id": clusterID, "cluster.name": "Postelyra cluster", "cluster.api_key_hash": strings.Repeat("a", 64)} {
		got, err := db.ReadClusterState(context.Background(), key)
		if err != nil || got != want {
			t.Fatalf("cluster state %s = %q, want %q, err=%v", key, got, want, err)
		}
	}
	primary, err := db.ReadClusterPrimary(context.Background())
	if err != nil || primary != (ClusterPrimary{NodeID: "node-a", Epoch: 1}) {
		t.Fatalf("initial cluster primary = %#v, err=%v", primary, err)
	}
	var legacyCount int
	if err := db.ReadServerRow(context.Background(), `SELECT COUNT(*) FROM app_secrets WHERE name=?`, []any{"cluster_id"}, &legacyCount); err != nil || legacyCount != 0 {
		t.Fatalf("legacy cluster ID rows = %d, err=%v", legacyCount, err)
	}
	otherID, initialized, err := db.InitializeClusterState(context.Background(), "cluster_fedcba654321", "Changed name", strings.Repeat("b", 64), "node-b")
	if err != nil || initialized || otherID != clusterID {
		t.Fatalf("second initializer = %q initialized=%t err=%v", otherID, initialized, err)
	}
	if _, err := db.WriteServerExec(context.Background(), `DELETE FROM srv_cluster_state WHERE key IN (?,?,?)`, "cluster.name", "cluster.primary", "cluster.api_key_hash"); err != nil {
		t.Fatal(err)
	}
	repairedID, initialized, err := db.InitializeClusterState(context.Background(), clusterID, "Postelyra cluster", strings.Repeat("b", 64), "node-b")
	if err != nil || initialized || repairedID != clusterID {
		t.Fatalf("repair partial cluster state = %q initialized=%t err=%v", repairedID, initialized, err)
	}
	for key, want := range map[string]string{"cluster.name": "Postelyra cluster", "cluster.api_key_hash": strings.Repeat("b", 64)} {
		got, err := db.ReadClusterState(context.Background(), key)
		if err != nil || got != want {
			t.Fatalf("repaired cluster state %s = %q, want %q, err=%v", key, got, want, err)
		}
	}
	primary, err = db.ReadClusterPrimary(context.Background())
	if err != nil || primary != (ClusterPrimary{NodeID: "node-b", Epoch: 1}) {
		t.Fatalf("repaired cluster primary = %#v, err=%v", primary, err)
	}
}
