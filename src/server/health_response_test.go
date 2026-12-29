package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	i2pservice "github.com/webappsgo/postelyra/src/i2p"
	torservice "github.com/webappsgo/postelyra/src/tor"
)

func TestHealthResponseGeoIPIsAlwaysActiveString(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	response := s.buildHealthResponse(context.Background(), "healthy", "ok", "ok", "ok", "ok", false, nil, "en")
	if response.Features.GeoIP != "active" {
		t.Fatalf("features.geoip = %q, want active", response.Features.GeoIP)
	}
	body, err := json.MarshalIndent(response, "", "  ")
	if err != nil {
		t.Fatalf("marshal health response: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	features, ok := decoded["features"].(map[string]any)
	if !ok || features["geoip"] != "active" {
		t.Fatalf("serialized features.geoip = %#v, want string active", features["geoip"])
	}
}

func TestHealthResponseJSONUsesSpecificationOrder(t *testing.T) {
	response := healthResponse{
		Project: projectInfo{Name: "postelyra"}, Status: "maintenance", DegradedReasons: []string{"server_token_invalid"},
		PendingRestart: true, RestartReason: []string{"db.url"},
		Maintenance: &maintenanceHealth{Reason: "database_connection"},
		Version:     "1.0.0", GoVersion: "go1.27.4", Build: buildInfo{Commit: "1234567"},
		Uptime: "1m", Mode: "production", Cluster: clusterInfo{Enabled: true},
		Features: featuresInfo{GeoIP: "active"}, Checks: checksInfo{Database: "error"},
	}
	body, err := json.MarshalIndent(response, "", "  ")
	if err != nil {
		t.Fatalf("marshal health response: %v", err)
	}
	orderedKeys := []string{
		"\n  \"project\":", "\n  \"status\":", "\n  \"degraded_reasons\":", "\n  \"pending_restart\":", "\n  \"restart_reason\":",
		"\n  \"maintenance\":", "\n  \"version\":", "\n  \"go_version\":", "\n  \"build\":",
		"\n  \"uptime\":", "\n  \"mode\":", "\n  \"timestamp\":", "\n  \"cluster\":",
		"\n  \"features\":", "\n  \"checks\":", "\n  \"stats\":", "\n  \"public_ips\":",
	}
	previous := -1
	for _, key := range orderedKeys {
		index := strings.Index(string(body), key)
		if index <= previous {
			t.Fatalf("health JSON key %s is not in specification order in %s", key, body)
		}
		previous = index
	}
}

func TestCredentialHealthDegradationIsReportedWithoutSecrets(t *testing.T) {
	cfg := &config.Config{OperatorTokenInvalid: true, SecretsUnreadable: true}
	status, reasons := credentialHealthState(cfg, "healthy")
	if status != "degraded" {
		t.Fatalf("credential health status = %q, want degraded", status)
	}
	wantReasons := []string{"server_token_invalid", "secrets_unreadable"}
	if !reflect.DeepEqual(reasons, wantReasons) {
		t.Fatalf("degraded reasons = %#v, want %#v", reasons, wantReasons)
	}
	response := healthResponse{Project: projectInfo{Name: "postelyra"}, Status: status, DegradedReasons: reasons}
	jsonBody, err := json.Marshal(response)
	if err != nil {
		t.Fatalf("marshal health response: %v", err)
	}
	for _, code := range wantReasons {
		if !strings.Contains(string(jsonBody), code) {
			t.Errorf("JSON health response does not contain reason %q: %s", code, jsonBody)
		}
	}
	if strings.Contains(string(jsonBody), "secret-value") || strings.Contains(string(jsonBody), "token-value") {
		t.Fatalf("JSON health response exposed a credential value: %s", jsonBody)
	}
	request := httptest.NewRequest("GET", "/healthz", nil)
	plain := (&Server{cfg: cfg}).healthText(request, response)
	apiText := healthAPIText(response)
	for _, output := range []string{plain, apiText} {
		for _, code := range wantReasons {
			if !strings.Contains(output, code) {
				t.Errorf("health text does not contain reason %q: %s", code, output)
			}
		}
		if strings.Contains(output, "secret-value") || strings.Contains(output, "token-value") {
			t.Errorf("health text exposed a credential value: %s", output)
		}
	}
}

func TestConfigurationConflictDegradesHealth(t *testing.T) {
	status, reasons := credentialHealthStateWithConfigConflict(&config.Config{}, "healthy", true)
	if status != "degraded" {
		t.Fatalf("configuration conflict health status = %q, want degraded", status)
	}
	if !reflect.DeepEqual(reasons, []string{"config_conflict"}) {
		t.Fatalf("degraded reasons = %#v, want config_conflict", reasons)
	}
}

func TestCredentialHealthReasonsDoNotOverrideHigherPriorityStates(t *testing.T) {
	cfg := &config.Config{OperatorTokenInvalid: true, SecretsUnreadable: true}
	for _, state := range []string{"unhealthy", "maintenance", "shutting_down"} {
		got, reasons := credentialHealthState(cfg, state)
		if got != state {
			t.Errorf("credential health changed %q to %q", state, got)
		}
		if !reflect.DeepEqual(reasons, []string{"server_token_invalid", "secrets_unreadable"}) {
			t.Errorf("reasons for %q = %#v", state, reasons)
		}
	}
}

func TestExternalCacheFailureReportsFallbackAndDegradedStatus(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Cache.Type = "redis"
	s := &Server{cfg: cfg}
	status := cacheFallbackHealthState(s, "healthy", "error")
	if status != "degraded" {
		t.Fatalf("external cache failure status = %q, want degraded", status)
	}
	response := s.buildHealthResponse(context.Background(), status, "ok", "error", "ok", "ok", false, nil, "en")
	if response.Checks.Cache != "error" {
		t.Fatalf("cache check = %q, want error", response.Checks.Cache)
	}
	if !response.Features.Cache.Fallback {
		t.Fatal("cache fallback = false, want true")
	}
}

func TestHealthResponseChecksUseSpecificationOrder(t *testing.T) {
	response := healthResponse{Checks: checksInfo{
		Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok", Cluster: "ok",
		Tor: "ok", I2P: "ok", GeoIPASN: "ok", Datasets: map[string]string{"blocklist_custom": "ok", "data_geoip": "ok"},
	}}
	body, err := json.Marshal(response)
	if err != nil {
		t.Fatalf("marshal health response: %v", err)
	}
	orderedKeys := []string{
		`"database":"ok"`, `"cache":"ok"`, `"disk":"ok"`, `"scheduler":"ok"`,
		`"cluster":"ok"`, `"tor":"ok"`, `"i2p":"ok"`, `"geoip_asn":"ok"`,
		`"blocklist_custom":"ok"`, `"data_geoip":"ok"`,
	}
	previous := -1
	for _, key := range orderedKeys {
		index := strings.Index(string(body), key)
		if index <= previous {
			t.Fatalf("health check key %s is not in specification order in %s", key, body)
		}
		previous = index
	}
}

func TestHealthResponseUsesCachedClusterSnapshot(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Cluster.ClusterID = "cluster-1"
	s := &Server{cfg: cfg}
	if health := s.clusterHealthSnapshot(); !health.Enabled || health.Status != "disconnected" {
		t.Fatalf("initial cluster health = %#v", health)
	}
	s.storeClusterHealth(clusterInfo{
		Enabled: true, Status: "connected", Primary: "https://primary.example.test",
		Nodes:     []string{"https://primary.example.test", "https://member.example.test"},
		NodeCount: 2, Role: "member",
	})
	response := s.buildHealthResponse(context.Background(), "healthy", "ok", "ok", "ok", "ok", false, nil, "en")
	if response.Cluster.Status != "connected" || response.Cluster.Primary != "https://primary.example.test" || response.Cluster.NodeCount != 2 || response.Cluster.Role != "member" {
		t.Fatalf("health cluster = %#v", response.Cluster)
	}
}

func TestTorHealthUsesFixedPublicStatusContract(t *testing.T) {
	for _, test := range []struct {
		name, lifecycle, wantStatus, wantCheck string
		wantEnabled, wantRunning               bool
		withService                            bool
	}{
		{name: "disabled", lifecycle: "disabled", wantStatus: "disabled"},
		{name: "missing provider", lifecycle: "no_provider", wantStatus: "disabled"},
		{name: "starting", lifecycle: "starting", wantStatus: "starting", wantEnabled: true, wantCheck: "ok"},
		{name: "building", lifecycle: "building", wantStatus: "starting", wantEnabled: true, wantCheck: "ok"},
		{name: "healthy", lifecycle: "running", wantStatus: "healthy", wantEnabled: true, wantRunning: true, wantCheck: "ok", withService: true},
		{name: "service missing", lifecycle: "running", wantStatus: "unavailable", wantEnabled: true, wantCheck: "degraded"},
		{name: "failed", lifecycle: "error", wantStatus: "unavailable", wantEnabled: true, wantCheck: "degraded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := New(&config.Config{}, nil)
			server.setTorState(test.lifecycle)
			if test.withService {
				server.torService = &torservice.Service{}
			}
			network, check := server.torHealthSnapshot()
			if network.Status != test.wantStatus || network.Enabled != test.wantEnabled || network.Running != test.wantRunning || check != test.wantCheck {
				t.Fatalf("Tor health = %+v check=%q", network, check)
			}
			if network.Hostname != "" {
				t.Fatalf("Tor hostname exposed while exposure is disabled: %q", network.Hostname)
			}
			if test.wantCheck == "degraded" && resolveHealthStatus("degraded", false, false, false) != "degraded" {
				t.Fatal("unavailable Tor did not degrade overall health")
			}
		})
	}
}

func TestI2PHealthUsesFixedPublicStatusContract(t *testing.T) {
	enabled := config.Boolean(true)
	for _, test := range []struct {
		name, lifecycle, wantStatus, wantCheck string
		wantProvider                           string
		configured, wantEnabled, wantRunning   bool
		withService                            bool
	}{
		{name: "disabled", lifecycle: "disabled", wantStatus: "disabled"},
		{name: "no provider", lifecycle: "no_provider", wantStatus: "disabled", configured: true},
		{name: "starting", lifecycle: "starting", wantStatus: "starting", wantProvider: "i2pd", wantEnabled: true, wantCheck: "ok", configured: true},
		{name: "building", lifecycle: "building", wantStatus: "starting", wantProvider: "i2pd", wantEnabled: true, wantCheck: "ok", configured: true},
		{name: "healthy", lifecycle: "running", wantStatus: "healthy", wantEnabled: true, wantRunning: true, wantCheck: "ok", configured: true, withService: true},
		{name: "service missing", lifecycle: "running", wantStatus: "unavailable", wantProvider: "i2pd", wantEnabled: true, wantCheck: "degraded", configured: true},
		{name: "failed", lifecycle: "error", wantStatus: "unavailable", wantProvider: "i2pd", wantEnabled: true, wantCheck: "degraded", configured: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{}
			if test.configured {
				cfg.Server.I2P.Enabled = &enabled
			}
			server := New(cfg, nil)
			server.setI2PState(test.lifecycle)
			if test.wantProvider != "" {
				server.i2pProvider = test.wantProvider
			}
			if test.withService {
				server.i2pService = &i2pservice.Service{}
			}
			network, check := server.i2pHealthSnapshot()
			if network.Status != test.wantStatus || network.Enabled != test.wantEnabled || network.Running != test.wantRunning || network.Provider != test.wantProvider && test.wantProvider != "" || check != test.wantCheck {
				t.Fatalf("I2P health = %+v check=%q", network, check)
			}
			if network.Hostname != "" {
				t.Fatalf("I2P hostname exposed while exposure is disabled: %q", network.Hostname)
			}
			if test.wantCheck == "degraded" && resolveHealthStatus("degraded", false, false, false) != "degraded" {
				t.Fatal("unavailable I2P did not degrade overall health")
			}
		})
	}
}

func TestHealthResponseReportsClusterCheckWhenEnabled(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Cluster.ClusterID = "cluster-1"
	s := &Server{cfg: cfg}
	response := s.buildHealthResponse(context.Background(), "degraded", "ok", "ok", "ok", "ok", false, nil, "en")
	if response.Checks.Cluster != "error" {
		t.Fatalf("disconnected cluster check = %q, want error", response.Checks.Cluster)
	}
	s.storeClusterHealth(clusterInfo{Enabled: true, Status: "connected"})
	response = s.buildHealthResponse(context.Background(), "healthy", "ok", "ok", "ok", "ok", false, nil, "en")
	if response.Checks.Cluster != "ok" {
		t.Fatalf("connected cluster check = %q, want ok", response.Checks.Cluster)
	}
}
