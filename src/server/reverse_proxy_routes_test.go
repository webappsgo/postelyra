package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/logger"
)

func TestReverseProxyHostnameConflictsWithConfiguredPanelHosts(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.FQDN = "panel.example.net"
	cfg.Server.PublicOrigin = "https://public.example.net/base"
	server := &Server{
		cfg:                cfg,
		globalACMEDomains:  []string{"*.certificate.example.net"},
		urlResolverLoaded:  true,
		urlResolverDomains: []string{"learned.example.net"},
	}
	for _, host := range []string{
		"panel.example.net",
		"public.example.net",
		"node.certificate.example.net",
		"learned.example.net",
	} {
		if !server.reverseProxyHostnameConflicts(host) {
			t.Errorf("reverseProxyHostnameConflicts(%q) = false, want true", host)
		}
	}
}

func TestAdminReverseProxyStorageErrorUsesSelectedLocale(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	request := httptest.NewRequest("GET", "/server/administration/proxy/routes?lang=fr", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)

	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "Le stockage des routes de proxy inverse est indisponible.") {
		t.Fatalf("French reverse proxy storage error = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestReverseProxyAuditRecordsExcludeUpstreamURLs(t *testing.T) {
	if err := logger.Init(logger.Config{LogDir: t.TempDir()}); err != nil {
		t.Fatalf("initialize test logger: %v", err)
	}
	var mu sync.Mutex
	var records []logger.AuditRecord
	logger.ConfigureAuditMirror(func(record logger.AuditRecord) error {
		if !strings.HasPrefix(record.Event, "proxy_route_") {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		records = append(records, record)
		return nil
	})
	t.Cleanup(func() {
		logger.ConfigureAuditMirror(func(logger.AuditRecord) error { return nil })
	})

	server := testServer()
	request := httptest.NewRequest("PATCH", "/api/v1/server/administration/proxy/routes/proxy_123", nil)
	for _, operation := range []struct {
		event         string
		includeEnable bool
	}{
		{event: "proxy_route_created"},
		{event: "proxy_route_updated", includeEnable: true},
		{event: "proxy_route_deleted"},
	} {
		server.auditReverseProxyRoute(request, operation.event, database.ReverseProxyRoute{
			ID: "proxy_123", DomainID: 42, Upstream: "https://private.example:8443/path?credential=must-not-log", Enabled: true,
		}, operation.includeEnable)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(records) != 3 {
		t.Fatalf("record count = %d, want 3", len(records))
	}
	for index, expectedEvent := range []string{"proxy_route_created", "proxy_route_updated", "proxy_route_deleted"} {
		record := records[index]
		if record.Event != expectedEvent || record.Details["route_id"] != "proxy_123" || record.Details["domain_id"] != int64(42) {
			t.Errorf("audit record %d = %#v", index, record)
		}
		encoded, err := json.Marshal(record)
		if err != nil {
			t.Fatalf("marshal audit record: %v", err)
		}
		if strings.Contains(string(encoded), "private.example") || strings.Contains(string(encoded), "credential=must-not-log") {
			t.Errorf("audit record %s contains upstream data: %s", expectedEvent, encoded)
		}
	}
	if records[1].Details["enabled"] != true {
		t.Errorf("update audit event enabled field = %#v, want true", records[1].Details["enabled"])
	}
	for _, event := range []int{0, 2} {
		if _, exists := records[event].Details["enabled"]; exists {
			t.Errorf("audit record %s unexpectedly contains enabled state", records[event].Event)
		}
	}
}
