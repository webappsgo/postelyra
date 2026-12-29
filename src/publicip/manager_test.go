package publicip

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestRefreshPersistsSnapshotForHealthEndpoint(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "public-ip.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(db)
	if err != nil {
		t.Fatal(err)
	}
	manager.discover = func(context.Context) (Snapshot, error) {
		return Snapshot{IPv4: "203.0.113.8", IPv6: "2001:db8::8"}, nil
	}
	if err := manager.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := manager.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.IPv4 != "203.0.113.8" || snapshot.IPv6 != "2001:db8::8" || snapshot.CheckedAt == nil || snapshot.CheckedAt.IsZero() {
		t.Fatalf("Snapshot = %#v, want persisted public addresses and check time", snapshot)
	}
	cached := manager.CachedSnapshot()
	if cached.IPv4 != snapshot.IPv4 || cached.IPv6 != snapshot.IPv6 || cached.CheckedAt == nil || !cached.CheckedAt.Equal(*snapshot.CheckedAt) {
		t.Fatalf("CachedSnapshot = %#v, want the persisted snapshot", cached)
	}
}

func TestDiscoverPublicIPv4ValidatesAndTriesConfiguredEndpoints(t *testing.T) {
	responses := map[string]struct {
		status int
		body   string
	}{
		"/private": {status: http.StatusOK, body: "10.0.0.1"},
		"/error":   {status: http.StatusServiceUnavailable, body: "203.0.113.8"},
		"/public":  {status: http.StatusOK, body: "8.8.8.8\n"},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := responses[r.URL.Path]
		w.WriteHeader(response.status)
		_, _ = fmt.Fprint(w, response.body)
	}))
	defer server.Close()

	manager := &Manager{
		ipv4Client:    server.Client(),
		ipv4Endpoints: []string{server.URL + "/private", server.URL + "/error", server.URL + "/public"},
	}
	if got := manager.lookupIPv4(context.Background()); got != "8.8.8.8" {
		t.Fatalf("lookupIPv4 = %q, want the first valid public address", got)
	}
	manager.ipv4Endpoints = []string{server.URL + "/private", server.URL + "/error"}
	if got := manager.lookupIPv4(context.Background()); got != "" {
		t.Fatalf("lookupIPv4 accepted only invalid responses: %q", got)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	manager.ipv4Endpoints = []string{server.URL + "/public"}
	if got := manager.lookupIPv4(canceled); got != "" {
		t.Fatalf("lookupIPv4 ignored cancellation: %q", got)
	}
}

func TestDiscoverPublicIPsRequiresAtLeastOneAddress(t *testing.T) {
	manager := &Manager{
		ipv4Endpoints: []string{"://invalid"},
		ipv6Lookup:    func() string { return "" },
	}
	if snapshot, err := manager.discoverPublicIPs(context.Background()); err == nil || snapshot != (Snapshot{}) {
		t.Fatalf("discoverPublicIPs = %#v, %v; want empty snapshot and error", snapshot, err)
	}
}

func TestRefreshRejectsEmptyDiscoveryAndSnapshotToleratesMissingValues(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "empty-public-ip.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(db)
	if err != nil {
		t.Fatal(err)
	}
	manager.discover = func(context.Context) (Snapshot, error) { return Snapshot{}, context.DeadlineExceeded }
	if err := manager.Refresh(context.Background()); err == nil {
		t.Fatal("Refresh accepted a failed discovery")
	}
	snapshot, err := manager.Snapshot(context.Background())
	if err != nil || snapshot.IPv4 != "" || snapshot.IPv6 != "" || snapshot.CheckedAt != nil {
		t.Fatalf("Snapshot without addresses = %#v, %v", snapshot, err)
	}
}

func TestValidPublicIPv4RejectsNonPublicAddresses(t *testing.T) {
	for _, value := range []string{"10.0.0.1", "127.0.0.1", "169.254.1.1", "::1"} {
		if validPublicIPv4(net.ParseIP(value)) {
			t.Errorf("validPublicIPv4(%q) = true", value)
		}
	}
	if !validPublicIPv4(net.ParseIP("8.8.8.8")) {
		t.Fatal("validPublicIPv4 rejected a public IPv4 address")
	}
}
