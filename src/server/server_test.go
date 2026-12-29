package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/geoip"
	"github.com/webappsgo/postelyra/src/logger"
)

func configureServerAuditMirrorForTest(t *testing.T, db *database.DB) {
	t.Helper()
	if err := logger.Init(logger.Config{LogDir: t.TempDir()}); err != nil {
		t.Fatalf("initialize test logger: %v", err)
	}
	logger.ConfigureAuditMirror(func(record logger.AuditRecord) error {
		return db.MirrorAuditRecord(context.Background(), record)
	})
	t.Cleanup(func() {
		logger.ConfigureAuditMirror(func(logger.AuditRecord) error { return nil })
	})
}

func compactJSONBody(body []byte) string {
	var compact bytes.Buffer
	if err := json.Compact(&compact, body); err != nil {
		return string(body)
	}
	return compact.String()
}

func countVisibleHeadings(body, tag string) int {
	if start := strings.Index(body, `<template id="offline-recovery-template"`); start >= 0 {
		if end := strings.Index(body[start:], `</template>`); end >= 0 {
			body = body[:start] + body[start+end+len(`</template>`):]
		}
	}
	return strings.Count(body, "<"+tag)
}

const testServerEncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func testServer() *Server {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	return New(cfg, nil)
}

func TestServerStartsHTTPAndHTTPSListenersFromDualPortSpec(t *testing.T) {
	t.Setenv("MODE", "development")
	t.Setenv("DOMAIN", "localhost")
	certificatePath, keyPath := writeTestCertificate(t)
	httpPort := freeTCPPort(t)
	httpsPort := freeTCPPort(t)
	s := testServer()
	s.cfg.Server.Address = "127.0.0.1"
	s.cfg.Server.FQDN = "localhost"
	s.cfg.Server.Port = httpPort
	s.cfg.Server.HTTPSPort = httpsPort
	s.cfg.Server.SSL.Enabled = config.Boolean(true)
	s.cfg.Server.SSL.CertFile = certificatePath
	s.cfg.Server.SSL.KeyFile = keyPath
	s.cfg.Server.SSL.LetsEncryptSettings = &config.LetsEncryptConfig{Domains: []string{"localhost"}}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	defer func() {
		if err := s.Shutdown(ctx); err != nil {
			t.Errorf("shutdown dual listener server: %v", err)
		}
	}()
	response, err := http.Get("http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort)) + "/server/about")
	if err != nil {
		t.Fatalf("HTTP listener request: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("HTTP listener status = %d", response.StatusCode)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	response, err = client.Get("https://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(httpsPort)) + "/server/about")
	if err != nil {
		t.Fatalf("HTTPS listener request: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS listener status = %d", response.StatusCode)
	}
}

func writeTestCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certificatePath := filepath.Join(t.TempDir(), "server.crt")
	keyPath := filepath.Join(filepath.Dir(certificatePath), "server.key")
	if err := os.WriteFile(certificatePath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return certificatePath, keyPath
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func TestServerStartServesAndShutsDownGracefully(t *testing.T) {
	s := testServer()
	s.cfg.Server.Address = "127.0.0.1"
	s.cfg.Server.Port = 0
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err == nil {
		t.Fatal("starting an active server unexpectedly succeeded")
	}
	response, err := http.Get("http://" + s.listener.Addr().String() + "/server/about")
	if err != nil {
		t.Fatalf("GET server page: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET server page = %d", response.StatusCode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown server: %v", err)
	}
}

func TestCreateListenerAndShutdownBeforeStart(t *testing.T) {
	listener, err := CreateListener("127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if listener.Addr().Network() != "tcp" {
		t.Fatalf("listener network = %q", listener.Addr().Network())
	}
	_ = listener.Close()
	if err := testServer().Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown before start: %v", err)
	}
}

func TestServerRejectsTLSWithoutCertificateSource(t *testing.T) {
	s := testServer()
	s.cfg.Server.Address = "127.0.0.1"
	s.cfg.Server.Port = 443
	if err := s.Start(); err == nil || !strings.Contains(err.Error(), "without a certificate source") {
		t.Fatalf("TLS startup error = %v", err)
	}
}

func TestTrustedProxyAndGeoIPMiddlewareFailOpen(t *testing.T) {
	s := testServer()
	s.cfg.Server.TrustedProxies = []string{"10.0.0.0/8"}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "10.0.0.2:1234"
	request.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.5")
	var clientIP string
	s.trustedRealIP(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { clientIP = r.RemoteAddr })).ServeHTTP(httptest.NewRecorder(), request)
	if clientIP != "198.51.100.7" {
		t.Fatalf("trusted proxy client IP = %q", clientIP)
	}
	if !addressTrusted(net.ParseIP("10.1.2.3"), []string{"10.0.0.0/8"}) || addressTrusted(net.ParseIP("192.0.2.1"), []string{"10.0.0.0/8"}) {
		t.Fatal("CIDR allowlist matching is incorrect")
	}
	manager, err := geoip.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.SetGeoIPManager(manager)
	s.cfg.Server.GeoIP.DenyCountries = []string{"CN"}
	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "8.8.8.8:53"
	response := httptest.NewRecorder()
	s.geoIPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("missing GeoIP database should fail open, got %d", response.Code)
	}
}

func TestPublicPagesRenderAndSetSecurityHeaders(t *testing.T) {
	useEmptyPageContentConfig(t)
	s := testServer()
	s.cfg.Server.FQDN = "postelyra.example.test"
	for _, path := range []string{"/", "/server/about", "/server/help", "/server/privacy", "/server/terms"} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Accept", "text/html")
		s.router.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK || !strings.Contains(recorder.Header().Get("Content-Type"), "text/html") {
			t.Errorf("GET %s = %d %q", path, recorder.Code, recorder.Header().Get("Content-Type"))
		}
		if recorder.Header().Get("X-Content-Type-Options") != "nosniff" || recorder.Header().Get("X-Frame-Options") != "SAMEORIGIN" || recorder.Header().Get("X-XSS-Protection") != "1; mode=block" || recorder.Header().Get("X-Permitted-Cross-Domain-Policies") != "none" || recorder.Header().Get("Origin-Agent-Cluster") != "?1" || recorder.Header().Get("Cross-Origin-Opener-Policy") != "unsafe-none" || recorder.Header().Get("Cross-Origin-Embedder-Policy") != "unsafe-none" || recorder.Header().Get("Cross-Origin-Resource-Policy") != "cross-origin" || recorder.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("GET %s missing security headers", path)
		}
		if got := recorder.Header().Get("Permissions-Policy"); got != "accelerometer=(), autoplay=(self), camera=(), display-capture=(), encrypted-media=(self), fullscreen=(self), geolocation=(), gyroscope=(), hid=(), idle-detection=(), magnetometer=(), microphone=(), midi=(), payment=(self), picture-in-picture=(self), publickey-credentials-get=(self), screen-wake-lock=(), serial=(), storage-access=(self), usb=(), xr-spatial-tracking=()" {
			t.Errorf("GET %s Permissions-Policy = %q", path, got)
		}
		if recorder.Header().Get("Reporting-Endpoints") != `default="https://postelyra.example.test/api/v1/server/reports/default", nel="https://postelyra.example.test/api/v1/server/reports/nel"` || recorder.Header().Get("NEL") != `{"report_to":"nel","max_age":2592000,"include_subdomains":true,"failure_fraction":1}` || recorder.Header().Get("X-Request-ID") == "" {
			t.Errorf("GET %s missing reporting or request ID headers", path)
		}
		if body := compactJSONBody(recorder.Body.Bytes()); !strings.HasSuffix(body, "\n") {
			t.Errorf("GET %s response does not end with newline", path)
		}
	}
	preflight := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodOptions, "/api/v1/unknown", nil)
	request.Header.Set("Origin", "https://client.example.test")
	cors := "*"
	s.cfg.Web.CORS = &cors
	s.router.ServeHTTP(preflight, request)
	if preflight.Code != http.StatusNoContent || preflight.Header().Get("X-Request-ID") == "" || preflight.Header().Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Fatalf("CORS preflight = %d with incomplete security headers: %#v", preflight.Code, preflight.Header())
	}
	maxAge := 63072000
	s.cfg.Web.HSTS.MaxAgeSeconds = &maxAge
	secureResponse := httptest.NewRecorder()
	secureRequest := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	secureRequest.TLS = &tls.ConnectionState{}
	s.router.ServeHTTP(secureResponse, secureRequest)
	if got := secureResponse.Header().Get("Strict-Transport-Security"); got != "max-age=63072000; includeSubDomains; preload" {
		t.Fatalf("Strict-Transport-Security = %q", got)
	}
}

func TestAPIMetadataHealthAndNegotiation(t *testing.T) {
	s := testServer()
	for _, path := range []string{"/api/v1/server/about", "/api/v1/server/version", "/api/v1/server/healthz"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Accept", "application/json")
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, r)
		if !strings.Contains(w.Header().Get("Content-Type"), "application/json") {
			t.Errorf("%s content type = %q", path, w.Header().Get("Content-Type"))
		}
		var payload map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Errorf("%s invalid JSON %q: %v", path, compactJSONBody(w.Body.Bytes()), err)
		}
		if path == "/api/v1/server/healthz" && w.Code != http.StatusServiceUnavailable {
			t.Errorf("health without database status = %d, want 503", w.Code)
		}
		if path == "/api/v1/server/healthz" {
			features, _ := payload["features"].(map[string]any)
			checks, _ := payload["checks"].(map[string]any)
			if _, ok := features["metrics"]; ok {
				t.Error("public health features must not include internal metrics")
			}
			if _, ok := checks["cluster"]; ok {
				t.Error("disabled cluster check must be omitted")
			}
		}
	}
}

func TestHealthHTMLIncludesLocalizedOperationalSections(t *testing.T) {
	s := testServer()
	r := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("health HTML status = %d, want 503", w.Code)
	}
	for _, content := range []string{"postelyra", "Maintenance in progress", "role=\"status\"", "class=\"feature-list\"", "class=\"data-table\"", "class=\"info-list\"", "Version", "Runtime", "Cluster", "Features", "Component status", "Server statistics"} {
		if !strings.Contains(compactJSONBody(w.Body.Bytes()), content) {
			t.Errorf("health HTML missing %q", content)
		}
	}
	if count := strings.Count(compactJSONBody(w.Body.Bytes()), "class=\"section-card\""); count != 7 {
		t.Fatalf("health HTML has %d section cards, want 7", count)
	}
	last := -1
	for _, section := range []string{`id="maintenance"`, `id="version"`, `id="runtime"`, `id="cluster"`, `id="features"`, `id="checks"`, `id="stats"`} {
		position := strings.Index(compactJSONBody(w.Body.Bytes()), section)
		if position <= last {
			t.Fatalf("health section %q appears out of order", section)
		}
		last = position
	}
}

func TestHealthTextNegotiationSeparatesFrontendAndAPIFormats(t *testing.T) {
	s := testServer()
	frontend := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept", "text/plain")
	s.router.ServeHTTP(frontend, request)
	if !strings.Contains(compactJSONBody(frontend.Body.Bytes()), "Project: postelyra") || strings.Contains(compactJSONBody(frontend.Body.Bytes()), "project.name:") {
		t.Fatalf("frontend health text is not human-readable: %s", compactJSONBody(frontend.Body.Bytes()))
	}
	api := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "text/plain")
	s.router.ServeHTTP(api, request)
	if !strings.Contains(compactJSONBody(api.Body.Bytes()), "project.name: postelyra") || !strings.Contains(compactJSONBody(api.Body.Bytes()), "stats.requests_total:") {
		t.Fatalf("API health text is not machine-readable: %s", compactJSONBody(api.Body.Bytes()))
	}
	for _, feature := range []string{"features.cache.fallback: false", "features.multi_user: true", "features.organizations: true", "features.custom_domains: true"} {
		if !strings.Contains(api.Body.String(), feature) {
			t.Errorf("machine health text is missing raw boolean %q", feature)
		}
	}
	if strings.Contains(api.Body.String(), "features.multi_user: enabled") || strings.Contains(api.Body.String(), "features.cache.fallback: disabled") {
		t.Error("machine health text used human-readable boolean words")
	}
	apiText := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz.txt", nil)
	request.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(apiText, request)
	if !strings.Contains(compactJSONBody(apiText.Body.Bytes()), "project.name: postelyra") || !strings.Contains(apiText.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("API .txt response did not override JSON negotiation: %s (%s)", compactJSONBody(apiText.Body.Bytes()), apiText.Header().Get("Content-Type"))
	}
	assertOrder := func(label, body string, markers []string) {
		t.Helper()
		previous := -1
		for _, marker := range markers {
			position := strings.Index(body, marker)
			if position <= previous {
				t.Errorf("%s health field %q is missing or out of order", label, marker)
				return
			}
			previous = position
		}
	}
	assertOrder("frontend text", frontend.Body.String(), []string{
		"Project: postelyra", "Status:", "Version:", "Go version:", "Commit:", "Build date:",
		"Uptime:", "Mode:", "Timestamp:", "Cluster:", "Features", "Component status", "Server statistics",
	})
	assertOrder("API text", api.Body.String(), []string{
		"project.name:", "project.tagline:", "project.description:", "status:", "version:",
		"go_version:", "build.commit:", "build.date:", "uptime:", "mode:", "timestamp:",
		"cluster.enabled:", "features.tor:", "features.geoip:", "features.cache.fallback:",
		"checks.database:", "stats.requests_total:", "stats.requests_24h:", "stats.active_connections:",
	})
}

func TestHealthProjectIdentityUsesBrandingConfiguration(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AppName = "legacy name"
	cfg.Server.Branding.Title = "Mail Operations"
	cfg.Server.Branding.Tagline = "Reliable mail services"
	cfg.Server.Branding.Description = "Manage mail infrastructure."
	s := New(cfg, nil)
	response := s.buildHealthResponse(context.Background(), "healthy", "ok", "ok", "ok", "ok", false, nil, "en")
	if response.Project.Name != "Mail Operations" || response.Project.Tagline != "Reliable mail services" || response.Project.Description != "Manage mail infrastructure." {
		t.Fatalf("health project identity = %#v", response.Project)
	}
}

func TestAPIRoutesNegotiateJSONAndTextForEveryHandler(t *testing.T) {
	s := testServer()
	browser := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
	request.Header.Set("Accept", "text/html,application/xhtml+xml")
	request.Header.Set("User-Agent", "Mozilla/5.0")
	s.router.ServeHTTP(browser, request)
	if browser.Code != http.StatusOK || !strings.Contains(browser.Header().Get("Content-Type"), "application/json") || !json.Valid(browser.Body.Bytes()) {
		t.Fatalf("browser API response = %d %s %s", browser.Code, browser.Header().Get("Content-Type"), compactJSONBody(browser.Body.Bytes()))
	}

	text := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/about.txt", nil)
	request.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(text, request)
	if text.Code != http.StatusOK || !strings.Contains(text.Header().Get("Content-Type"), "text/plain") || !strings.Contains(compactJSONBody(text.Body.Bytes()), "postelyra") {
		t.Fatalf("API .txt response = %d %s %s", text.Code, text.Header().Get("Content-Type"), compactJSONBody(text.Body.Bytes()))
	}

	tool := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/api/v1/mail/services", nil)
	request.Header.Set("User-Agent", "curl/8.0")
	s.router.ServeHTTP(tool, request)
	if tool.Code != http.StatusUnauthorized || !strings.Contains(tool.Header().Get("Content-Type"), "text/plain") || !strings.HasPrefix(compactJSONBody(tool.Body.Bytes()), "ERROR:") {
		t.Fatalf("HTTP tool error response = %d %s %s", tool.Code, tool.Header().Get("Content-Type"), compactJSONBody(tool.Body.Bytes()))
	}
}

func TestClientTypeDetectionKeepsInteractiveClientsDistinct(t *testing.T) {
	for _, test := range []struct {
		name           string
		userAgent      string
		omitUserAgent  bool
		ourClient      bool
		textBrowser    bool
		nonInteractive bool
	}{
		{name: "postelyra client", userAgent: "postelyra-cli/1.0", ourClient: true},
		{name: "text browser", userAgent: "Lynx/2.9", textBrowser: true},
		{name: "http client", userAgent: "curl/8.0", nonInteractive: true},
		{name: "empty user agent"},
		{name: "missing user agent", omitUserAgent: true},
		{name: "web browser", userAgent: "Mozilla/5.0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
			if !test.omitUserAgent {
				request.Header.Set("User-Agent", test.userAgent)
			}
			if got := isOurCliClient(request); got != test.ourClient {
				t.Errorf("isOurCliClient() = %t, want %t", got, test.ourClient)
			}
			if got := isTextBrowser(request); got != test.textBrowser {
				t.Errorf("isTextBrowser() = %t, want %t", got, test.textBrowser)
			}
			if got := isNonInteractiveClient(request); got != test.nonInteractive {
				t.Errorf("isNonInteractiveClient() = %t, want %t", got, test.nonInteractive)
			}
		})
	}
}

func TestFormatHealthUptimeUsesCompactUnits(t *testing.T) {
	for _, test := range []struct {
		duration time.Duration
		want     string
	}{{45 * time.Second, "45s"}, {24 * time.Minute, "24m"}, {2*time.Hour + 16*time.Minute, "2h 16m"}, {25*time.Hour + 4*time.Minute, "1d 1h 4m"}} {
		if got := formatUptime(test.duration); got != test.want {
			t.Errorf("formatUptime(%s) = %q, want %q", test.duration, got, test.want)
		}
	}
}

func TestCheckDiskHealthUsesExistingDataDirectoryOrAncestor(t *testing.T) {
	if got := checkDiskHealth(t.TempDir()); got != "ok" {
		t.Fatalf("checkDiskHealth(existing directory) = %q, want ok", got)
	}
	missing := filepath.Join(t.TempDir(), "missing", "nested")
	if got := checkDiskHealth(missing); got != "ok" {
		t.Fatalf("checkDiskHealth(missing data path with available ancestor) = %q, want ok", got)
	}
	if got := checkDiskHealth(""); got != "error" {
		t.Fatalf("checkDiskHealth(empty path) = %q, want error", got)
	}
}

func TestResolveHealthStatusUsesSpecifiedPrecedence(t *testing.T) {
	for _, test := range []struct {
		name                               string
		check                              string
		maintenance, shuttingDown, restart bool
		want                               string
	}{
		{name: "shutdown wins", check: "unhealthy", maintenance: true, shuttingDown: true, want: "shutting_down"},
		{name: "maintenance wins", check: "unhealthy", maintenance: true, want: "maintenance"},
		{name: "unhealthy wins", check: "unhealthy", restart: true, want: "unhealthy"},
		{name: "degraded wins", check: "degraded", restart: true, want: "degraded"},
		{name: "restart follows healthy", check: "healthy", restart: true, want: "restart_required"},
		{name: "healthy default", check: "healthy", want: "healthy"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := resolveHealthStatus(test.check, test.maintenance, test.shuttingDown, test.restart); got != test.want {
				t.Fatalf("resolveHealthStatus() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestWriteJSONNormalizesLegacyEnvelopesToCanonicalAPIShape(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		input  map[string]any
		check  func(*testing.T, map[string]any)
	}{
		{
			name:   "success",
			status: http.StatusOK,
			input:  map[string]any{"success": true, "valid": true, "data": map[string]any{"message": "ready"}},
			check: func(t *testing.T, body map[string]any) {
				if body["ok"] != true || body["success"] != nil {
					t.Fatalf("success envelope = %#v", body)
				}
				data, ok := body["data"].(map[string]any)
				if !ok || data["valid"] != true || data["message"] != "ready" {
					t.Fatalf("success data = %#v", body["data"])
				}
			},
		},
		{
			name:   "error",
			status: http.StatusConflict,
			input:  map[string]any{"success": false, "error": map[string]string{"code": "CONFLICT", "message": "Resource conflicts."}},
			check: func(t *testing.T, body map[string]any) {
				if body["ok"] != false || body["error"] != "CONFLICT" || body["message"] != "Resource conflicts." || body["success"] != nil {
					t.Fatalf("error envelope = %#v", body)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			writeJSON(response, test.status, test.input)
			var body map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			test.check(t, body)
		})
	}
}

func TestRootHealthAliasIsOptIn(t *testing.T) {
	response := httptest.NewRecorder()
	testServer().router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled root health alias status = %d, want 404", response.Code)
	}
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Healthz.Root.Enabled = true
	response = httptest.NewRecorder()
	New(cfg, nil).router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("enabled root health alias status = %d, want 503 without database", response.Code)
	}
}

func TestConfiguredAPIVersionMountsCanonicalRoutes(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v2"
	s := New(cfg, nil)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v2/server/about", nil)
	request.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("configured API route = %d %q", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	legacy := httptest.NewRecorder()
	s.router.ServeHTTP(legacy, httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil))
	if legacy.Code != http.StatusNotFound {
		t.Fatalf("unconfigured API version status = %d, want 404", legacy.Code)
	}
}

func TestPathNormalizationSecurityAndAuthorization(t *testing.T) {
	s := testServer()
	trailing := httptest.NewRecorder()
	s.router.ServeHTTP(trailing, httptest.NewRequest(http.MethodGet, "/server/about/?lang=en", nil))
	if trailing.Code != http.StatusMovedPermanently || trailing.Header().Get("Location") != "/server/about?lang=en" {
		t.Fatalf("trailing slash response = %d location %q", trailing.Code, trailing.Header().Get("Location"))
	}
	malicious := httptest.NewRecorder()
	s.router.ServeHTTP(malicious, httptest.NewRequest(http.MethodGet, "http://example.test/a//b", nil))
	if malicious.Code != http.StatusBadRequest {
		t.Fatalf("malformed path status = %d, want 400", malicious.Code)
	}
	protected := httptest.NewRecorder()
	s.router.ServeHTTP(protected, httptest.NewRequest(http.MethodGet, "/server/administration", nil))
	if protected.Code != http.StatusSeeOther || protected.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("admin route without identity = %d %q, want login redirect", protected.Code, protected.Header().Get("Location"))
	}
}

func TestFailureRepresentationsAndStaticResources(t *testing.T) {
	s := testServer()
	jsonReq := httptest.NewRequest(http.MethodGet, "/missing", nil)
	jsonReq.Header.Set("Accept", "application/json")
	jsonRes := httptest.NewRecorder()
	s.router.ServeHTTP(jsonRes, jsonReq)
	if jsonRes.Code != http.StatusNotFound || !strings.Contains(compactJSONBody(jsonRes.Body.Bytes()), `"ok":false`) || !strings.Contains(compactJSONBody(jsonRes.Body.Bytes()), `"error":"NOT_FOUND"`) {
		t.Fatalf("JSON not found = %d %q", jsonRes.Code, compactJSONBody(jsonRes.Body.Bytes()))
	}
	static := httptest.NewRecorder()
	s.router.ServeHTTP(static, httptest.NewRequest(http.MethodGet, "/static/css/common.css", nil))
	if static.Code != http.StatusOK || static.Body.Len() == 0 {
		t.Fatalf("static CSS response = %d with %d bytes", static.Code, static.Body.Len())
	}
}

func TestLocaleEndpointAndRequestLanguageMarkup(t *testing.T) {
	s := testServer()
	request := httptest.NewRequest(http.MethodGet, "/locales/ar.json", nil)
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "application/json") || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"language":"ar"`) {
		t.Fatalf("Arabic locale response = %d %q %s", response.Code, response.Header().Get("Content-Type"), compactJSONBody(response.Body.Bytes()))
	}
	request = httptest.NewRequest(http.MethodGet, "/?lang=ar", nil)
	request.Header.Set("Accept", "text/html")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `<html lang="ar" dir="rtl"`) {
		t.Fatalf("Arabic page markup = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "lang" {
			t.Fatal("request language selection was persisted without preference consent")
		}
	}
}

func TestAuthenticatedPanelPagesAndMutations(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Security.EncryptionKey = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
	authenticator := panelTestAuth{}
	store := panelTestStore{}
	s := NewWithDependencies(cfg, nil, authenticator, store)
	inviteRequest := httptest.NewRequest(http.MethodGet, "/orgs/invite/accept/one-time-secret", nil)
	inviteRequest.Header.Set("X-Test-Identity", "user")
	inviteResponse := httptest.NewRecorder()
	s.router.ServeHTTP(inviteResponse, inviteRequest)
	if inviteResponse.Header().Get("Referrer-Policy") != "no-referrer" || inviteResponse.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("organization invitation headers: Referrer-Policy=%q Cache-Control=%q", inviteResponse.Header().Get("Referrer-Policy"), inviteResponse.Header().Get("Cache-Control"))
	}
	for _, path := range []string{"/users", "/users/security", "/users/security/password", "/users/vacation", "/users/quota", "/orgs", "/orgs/new", "/orgs/acme", "/orgs/acme/mail/domains", "/orgs/acme/mail/domains/1/dns", "/orgs/acme/aliases", "/orgs/acme/members", "/orgs/acme/mailboxes"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("X-Test-Identity", "user")
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/html") {
			t.Errorf("GET %s = %d %s", path, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
	for _, path := range []string{"/server/administration", "/server/administration/settings", "/server/administration/info", "/server/administration/stats", "/server/administration/mail/domains", "/server/administration/mail/domains/1/dkim?org_id=3", "/server/administration/mail/domains/aliases", "/server/administration/mail/users", "/server/administration/orgs"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Errorf("GET %s = %d %s", path, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}

	for _, test := range []struct{ path, form string }{
		{"/users/vacation", "csrf_token=csrf&message=On+vacation"},
		{"/orgs/new", "csrf_token=csrf&name=Acme+Mail&slug=acme-mail"},
		{"/orgs/acme/mail/domains", "csrf_token=csrf&domain=mail.example.test&description=Primary+domain"},
		{"/orgs/acme/mail/domains/1/dns", "csrf_token=csrf&spf=v%3Dspf1+mx+-all&dmarc_policy=none&subdomain_policy=&percentage=100&aggregate_address="},
		{"/orgs/acme/aliases", "csrf_token=csrf&domain_id=1&source=alias%40mail.example.test&destination=member%40example.test"},
		{"/server/administration/mail/domains/aliases", "csrf_token=csrf&org_id=3&domain_id=1&source=alias%40mail.example.test&destination=member%40example.test"},
		{"/server/administration/mail/domains/1/dkim", "csrf_token=csrf&org_id=3&selector=mail-rotate"},
		{"/orgs/acme/mailboxes", "csrf_token=csrf&operation=create&domain_id=1&email=new%40mail.example.test&password=mail-password-123&name=New+Member&quota_mb=100&enabled=true"},
		{"/server/administration/mail/users", "csrf_token=csrf&operation=create&org_id=3&domain_id=1&email=new%40mail.example.test&password=mail-password-123&name=New+Member&quota_mb=100&enabled=true"},
	} {
		request := httptest.NewRequest(http.MethodPost, test.path, strings.NewReader(test.form))
		identity := "user"
		if strings.HasPrefix(test.path, "/server/") {
			identity = "admin"
		}
		request.Header.Set("X-Test-Identity", identity)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != http.StatusSeeOther {
			t.Errorf("POST %s = %d %s", test.path, response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
	for _, test := range []struct {
		path, form, identity string
		want                 int
	}{
		{"/orgs/acme/mail/domains", "csrf_token=csrf&operation=update&domain_id=1&domain=updated.example.test&description=Updated", "user", http.StatusSeeOther},
		{"/orgs/acme/mail/domains", "csrf_token=csrf&operation=delete&domain_id=1&confirm=no", "user", http.StatusBadRequest},
		{"/orgs/acme/mail/domains", "csrf_token=csrf&operation=delete&domain_id=1&confirm=yes", "user", http.StatusSeeOther},
		{"/orgs/acme/aliases", "csrf_token=csrf&operation=update&alias_id=1&domain_id=1&source=alias%40mail.example.test&destination=member%40example.test", "user", http.StatusSeeOther},
		{"/orgs/acme/aliases", "csrf_token=csrf&operation=delete&alias_id=1", "user", http.StatusSeeOther},
		{"/server/administration/mail/domains", "csrf_token=csrf&operation=update&org_id=3&domain_id=1&domain=updated.example.test", "admin", http.StatusSeeOther},
		{"/server/administration/mail/domains", "csrf_token=csrf&operation=delete&org_id=3&domain_id=1&confirm=yes", "admin", http.StatusSeeOther},
	} {
		request := httptest.NewRequest(http.MethodPost, test.path, strings.NewReader(test.form))
		request.Header.Set("X-Test-Identity", test.identity)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		if response.Code != test.want {
			t.Errorf("POST %s form %q = %d %s, want %d", test.path, test.form, response.Code, compactJSONBody(response.Body.Bytes()), test.want)
		}
	}
}

func TestCustomDomainAPIAndNoJavaScriptPageFlow(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "custom-domain-api.db")
	enabled := config.Boolean(true)
	cfg.Server.Features.CustomDomains.AllowApex = &enabled
	cfg.Server.Features.CustomDomains.AllowSubdomain = &enabled
	cfg.Server.Features.CustomDomains.VerificationTTL = "24h"
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (id,username,email,password) VALUES (7,'panel-user','user@example.net','hash')`); err != nil {
		t.Fatal(err)
	}
	s := NewWithDependencies(cfg, db, panelTestAuth{}, NewSQLPanelStore(db))
	page := httptest.NewRecorder()
	pageRequest := httptest.NewRequest(http.MethodGet, "/users/domains", nil)
	pageRequest.Header.Set("X-Test-Identity", "user")
	pageRequest.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), "Add custom domain") {
		t.Fatalf("GET custom domains page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains", strings.NewReader(`{"domain":"panel.example.net"}`))
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer usr_rw-token")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("POST custom domain = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var created struct {
		Data struct {
			Verification struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"verification"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Data.Verification.Name != "_verify.panel.example.net" || !strings.HasPrefix(created.Data.Verification.Value, "verify_") {
		t.Fatalf("verification instructions = %#v", created.Data.Verification)
	}
	s.domains.SetTXTLookup(func(_ context.Context, name string) ([]string, error) {
		if name != created.Data.Verification.Name {
			t.Fatalf("TXT lookup name = %q", name)
		}
		return []string{created.Data.Verification.Value}, nil
	})
	request = httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/panel.example.net/verify", nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer usr_rw-token")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"verification_status":"verified"`) {
		t.Fatalf("POST domain verification = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/users/domains/panel.example.net/ssl", nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer usr_read-token")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"ssl_status":"none"`) {
		t.Fatalf("GET domain SSL status = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/panel.example.net/ssl", strings.NewReader(`{"challenge":"auto"}`))
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer usr_rw-token")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(compactJSONBody(response.Body.Bytes()), "SSL_ISSUANCE_FAILED") {
		t.Fatalf("POST domain SSL without configured encryption = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	sslPage := httptest.NewRecorder()
	sslPageRequest := httptest.NewRequest(http.MethodGet, "/users/domains/panel.example.net/ssl", nil)
	sslPageRequest.Header.Set("X-Test-Identity", "user")
	sslPageRequest.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(sslPage, sslPageRequest)
	if sslPage.Code != http.StatusOK || !strings.Contains(compactJSONBody(sslPage.Body.Bytes()), "Request or renew certificate") {
		t.Fatalf("GET domain SSL page = %d %s", sslPage.Code, compactJSONBody(sslPage.Body.Bytes()))
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/users/domains", nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer usr_read-token")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "panel.example.net") {
		t.Fatalf("GET custom domain list = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/users/domains", strings.NewReader(`{"domain":"another.example.net"}`))
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer usr_read-token")
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("read-only custom-domain creation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminCustomDomainAPIListSuspendRestoreAndDelete(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "admin-custom-domain-api.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	_, err = testUsersStore(t, db).Exec(`INSERT INTO custom_domains (owner_type,owner_id,domain,verification_status,verification_token,status,ssl_enabled,ssl_status) VALUES ('org',3,'panel.example.net','verified','hidden','active',1,'active')`)
	if err != nil {
		t.Fatal(err)
	}
	s := NewWithDependencies(cfg, db, panelTestAuth{}, NewSQLPanelStore(db))
	checked := time.Now().UTC().Format(time.RFC3339Nano)
	for key, value := range map[string]string{"public_ip_ipv4": "203.0.113.10", "public_ip_ipv6": "2001:db8::10", "public_ip_checked_at": checked} {
		if _, err := testServerStore(t, db).Exec(`INSERT INTO app_secrets (name,value,updated_at) VALUES (?,?,?)`, key, value, checked); err != nil {
			t.Fatal(err)
		}
	}
	healthRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	healthRequest.Header.Set("Accept", "application/json")
	healthResponse := httptest.NewRecorder()
	s.router.ServeHTTP(healthResponse, healthRequest)
	if (healthResponse.Code != http.StatusOK && healthResponse.Code != http.StatusServiceUnavailable) || !strings.Contains(compactJSONBody(healthResponse.Body.Bytes()), `"ipv4":"203.0.113.10"`) || !strings.Contains(compactJSONBody(healthResponse.Body.Bytes()), `"ipv6":"2001:db8::10"`) || !strings.Contains(compactJSONBody(healthResponse.Body.Bytes()), `"last_checked":"`+checked+`"`) {
		t.Fatalf("health public IP snapshot = %d %s", healthResponse.Code, compactJSONBody(healthResponse.Body.Bytes()))
	}
	s.clearMaintenanceFailure()
	adminRequest := func(method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Authorization", "Bearer adm_test-token")
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	base := "/api/v1/server/administration/domains"
	if response := adminRequest(http.MethodGet, base+"?page=1&per_page=10", ""); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "panel.example.net") || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"pagination"`) {
		t.Fatalf("GET admin custom domains = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := adminRequest(http.MethodPost, base+"/panel.example.net/suspend", `{"reason":"security"}`); response.Code != http.StatusOK {
		t.Fatalf("POST suspend custom domain = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := adminRequest(http.MethodGet, base+"/panel.example.net", ""); response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"status":"suspended"`) {
		t.Fatalf("GET suspended custom domain = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := adminRequest(http.MethodPost, base+"/panel.example.net/unsuspend", ""); response.Code != http.StatusOK {
		t.Fatalf("POST unsuspend custom domain = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response := adminRequest(http.MethodDelete, base+"/panel.example.net", ""); response.Code != http.StatusOK {
		t.Fatalf("DELETE custom domain = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	auditRequest := httptest.NewRequest(http.MethodGet, "/server/administration/domains/audit", nil)
	auditRequest.Header.Set("X-Test-Identity", "admin")
	auditRequest.Header.Set("Accept", "text/html")
	auditResponse := httptest.NewRecorder()
	s.router.ServeHTTP(auditResponse, auditRequest)
	if auditResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(auditResponse.Body.Bytes()), "panel.example.net") || !strings.Contains(compactJSONBody(auditResponse.Body.Bytes()), "deleted") {
		t.Fatalf("GET custom-domain audit page = %d %s", auditResponse.Code, compactJSONBody(auditResponse.Body.Bytes()))
	}
}

func TestMailUsersAPIUsesBearerAndNeverReturnsHashes(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithDependencies(cfg, nil, panelTestAuth{}, panelTestStore{})
	do := func(token, method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	for _, test := range []struct {
		token, method, path, body string
		want                      int
	}{
		{"adm_test-token", http.MethodGet, "/api/v1/mail/users?org_id=3", "", http.StatusOK},
		{"adm_test-token", http.MethodGet, "/api/v1/mail/users?org_id=3&page=2&limit=1", "", http.StatusOK},
		{"adm_test-token", http.MethodGet, "/api/v1/mail/users?org_id=3&offset=1", "", http.StatusBadRequest},
		{"adm_test-token", http.MethodGet, "/api/v1/mail/users?org_id=3&limit=0", "", http.StatusBadRequest},
		{"adm_test-token", http.MethodGet, "/api/v1/mail/users?org_id=3&page=0", "", http.StatusBadRequest},
		{"adm_test-token", http.MethodPost, "/api/v1/mail/users", `{"org_id":3,"domain_id":1,"email":"new@mail.example.test","password":"mail-password-123","quota_mb":100}`, http.StatusCreated},
		{"adm_test-token", http.MethodPut, "/api/v1/mail/users/1", `{"org_id":3,"domain_id":1,"email":"member@mail.example.test","password":"","quota_mb":100}`, http.StatusOK},
		{"usr_rw-token", http.MethodGet, "/api/v1/mail/users?org_id=3", "", http.StatusOK},
		{"usr_rw-token", http.MethodGet, "/api/v1/mail/users", "", http.StatusBadRequest},
		{"usr_rw-token", http.MethodGet, "/api/v1/mail/users?org_id=4", "", http.StatusForbidden},
		{"org_rw-token", http.MethodGet, "/api/v1/mail/users", "", http.StatusOK},
		{"org_rw-token", http.MethodPost, "/api/v1/mail/users", `{"org_id":4,"domain_id":1,"email":"new@mail.example.test","password":"mail-password-123"}`, http.StatusForbidden},
		{"usr_rw-token", http.MethodDelete, "/api/v1/mail/users/1?org_id=3", "", http.StatusForbidden},
		{"usr_global-token", http.MethodDelete, "/api/v1/mail/users/1?org_id=3", "", http.StatusNoContent},
	} {
		response := do(test.token, test.method, test.path, test.body)
		if response.Code != test.want {
			t.Errorf("%s %s = %d %s, want %d", test.method, test.path, response.Code, compactJSONBody(response.Body.Bytes()), test.want)
		}
		if strings.Contains(strings.ToLower(compactJSONBody(response.Body.Bytes())), "password") || strings.Contains(compactJSONBody(response.Body.Bytes()), "$argon2") {
			t.Errorf("mailbox API exposed credential data: %s", compactJSONBody(response.Body.Bytes()))
		}
	}
	created := do("adm_test-token", http.MethodPost, "/api/v1/mail/users", `{"org_id":3,"domain_id":1,"email":"new@mail.example.test","password":"mail-password-123","name":"New Member","quota_mb":100}`)
	var createdBody struct {
		Data ManagedMailboxView `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdBody); err != nil || created.Code != http.StatusCreated || createdBody.Data.Email != "new@mail.example.test" || createdBody.Data.Name != "New Member" {
		t.Fatalf("mailbox create response = %d %s (decode error: %v)", created.Code, compactJSONBody(created.Body.Bytes()), err)
	}
	page := do("adm_test-token", http.MethodGet, "/api/v1/mail/users?org_id=3&page=2&limit=1", "")
	if body := compactJSONBody(page.Body.Bytes()); page.Code != http.StatusOK || !strings.Contains(body, `"pagination":{"limit":1,"page":2,"pages":1,"total":1}`) || !strings.Contains(body, `"data":[]`) {
		t.Fatalf("mailbox API pagination = %d %s", page.Code, body)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/mail/users", nil)
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("unauthenticated mailbox API = %d", response.Code)
	}
}

func TestMailUserCSVImportExportIsOperatorScopedAndCredentialFree(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithDependencies(cfg, nil, panelTestAuth{}, panelTestStore{})
	importCSV := "org_id,domain_id,email,password,name,quota_mb,enabled\n3,1,alice@mail.example.test,mail-password-123,Alice,250,true\ninvalid,1,bad@mail.example.test,mail-password-123,Bad,250,true\n"
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mail/users/import", strings.NewReader(importCSV))
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Content-Type", "text/csv")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"imported":1`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"failed":1`) || strings.Contains(compactJSONBody(response.Body.Bytes()), "mail-password-123") {
		t.Fatalf("CSV import response = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/mail/users/export", nil)
	request.Header.Set("Authorization", "Bearer adm_test-token")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/csv") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "org_id,domain_id,email,name,quota_mb,enabled") || strings.Contains(strings.ToLower(compactJSONBody(response.Body.Bytes())), "password") {
		t.Fatalf("CSV export = %d headers=%v body=%q", response.Code, response.Header(), compactJSONBody(response.Body.Bytes()))
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/mail/users/export", nil)
	request.Header.Set("Authorization", "Bearer usr_rw-token")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("tenant token CSV export = %d, want 403", response.Code)
	}
	if got := spreadsheetSafe("=HYPERLINK(\"https://example.test\")"); !strings.HasPrefix(got, "'=") {
		t.Fatalf("spreadsheet formula was not neutralized: %q", got)
	}
	columns := map[string]int{"org_id": 1, "domain_id": 2, "email": 3, "password": 4, "name": 5, "quota_mb": 6, "enabled": 7}
	if _, valid := parseMailboxImportRow([]string{"3", "1", "alice@mail.example.test", " mail-password-123", "Alice", "250", "true"}, columns); valid {
		t.Fatal("CSV importer trimmed and accepted a password with leading whitespace")
	}
}

func TestMailAliasesAPIRequiresBearerAndSupportsCRUD(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithDependencies(cfg, nil, panelTestAuth{}, panelTestStore{})
	do := func(token, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	for _, test := range []struct {
		token, method, path, body string
		want                      int
	}{
		{"adm_test-token", http.MethodGet, "/api/v1/mail/aliases?org_id=3&domain_id=1", "", http.StatusOK},
		{"adm_test-token", http.MethodGet, "/api/v1/mail/aliases?org_id=3&page=1&limit=1", "", http.StatusOK},
		{"adm_test-token", http.MethodGet, "/api/v1/mail/aliases?org_id=3&offset=1", "", http.StatusBadRequest},
		{"adm_test-token", http.MethodPost, "/api/v1/mail/aliases", `{"org_id":3,"domain_id":1,"source":"alias@mail.example.test","destination":"member@example.test"}`, http.StatusCreated},
		{"adm_test-token", http.MethodPut, "/api/v1/mail/aliases/1", `{"org_id":3,"domain_id":1,"source":"alias@mail.example.test","destination":"other@example.test"}`, http.StatusOK},
		{"adm_test-token", http.MethodDelete, "/api/v1/mail/aliases/1?org_id=3", "", http.StatusNoContent},
		{"usr_rw-token", http.MethodGet, "/api/v1/mail/aliases?org_id=3", "", http.StatusOK},
		{"usr_rw-token", http.MethodGet, "/api/v1/mail/aliases", "", http.StatusBadRequest},
		{"usr_rw-token", http.MethodGet, "/api/v1/mail/aliases?org_id=4", "", http.StatusForbidden},
		{"usr_rw-token", http.MethodPost, "/api/v1/mail/aliases", `{"org_id":3,"domain_id":1,"source":"alias@mail.example.test","destination":"member@example.test"}`, http.StatusCreated},
		{"usr_rw-token", http.MethodPost, "/api/v1/mail/aliases", `{"org_id":4,"domain_id":2,"source":"alias@other.example.test","destination":"member@example.test"}`, http.StatusForbidden},
		{"usr_rw-token", http.MethodPut, "/api/v1/mail/aliases/1", `{"org_id":4,"domain_id":2,"source":"alias@other.example.test","destination":"member@example.test"}`, http.StatusForbidden},
		{"usr_rw-token", http.MethodDelete, "/api/v1/mail/aliases/1?org_id=3", "", http.StatusForbidden},
		{"usr_global-token", http.MethodDelete, "/api/v1/mail/aliases/1?org_id=3", "", http.StatusNoContent},
		{"usr_global-token", http.MethodDelete, "/api/v1/mail/aliases/1?org_id=4", "", http.StatusForbidden},
		{"usr_read-token", http.MethodPost, "/api/v1/mail/aliases", `{"org_id":3,"domain_id":1,"source":"alias@mail.example.test","destination":"member@example.test"}`, http.StatusForbidden},
		{"org_rw-token", http.MethodGet, "/api/v1/mail/aliases", "", http.StatusOK},
		{"org_rw-token", http.MethodGet, "/api/v1/mail/aliases?org_id=4", "", http.StatusForbidden},
		{"org_rw-token", http.MethodPost, "/api/v1/mail/aliases", `{"org_id":3,"domain_id":1,"source":"alias@mail.example.test","destination":"member@example.test"}`, http.StatusCreated},
		{"org_rw-token", http.MethodPost, "/api/v1/mail/aliases", `{"org_id":4,"domain_id":2,"source":"alias@other.example.test","destination":"member@example.test"}`, http.StatusForbidden},
	} {
		response := do(test.token, test.method, test.path, test.body)
		if response.Code != test.want {
			t.Errorf("%s %s with %s = %d %s, want %d", test.method, test.path, test.token, response.Code, compactJSONBody(response.Body.Bytes()), test.want)
		}
	}
	page := do("adm_test-token", http.MethodGet, "/api/v1/mail/aliases?org_id=3&page=1&limit=1", "")
	if body := compactJSONBody(page.Body.Bytes()); page.Code != http.StatusOK || !strings.Contains(body, `"pagination":{"limit":1,"page":1,"pages":1,"total":1}`) || !strings.Contains(body, `"data":[`) {
		t.Fatalf("alias pagination = %d %s", page.Code, body)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/mail/aliases", nil)
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("unauthenticated alias API = %d, challenge=%q", response.Code, response.Header().Get("WWW-Authenticate"))
	}
}

func TestMailDomainsAPIRequiresBearerAndSupportsTenantScopedCRUD(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithDependencies(cfg, nil, panelTestAuth{}, panelTestStore{})
	do := func(token, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	for _, test := range []struct {
		token, method, path, body string
		want                      int
	}{
		{"adm_test-token", http.MethodGet, "/api/v1/mail/domains?org_id=3", "", http.StatusOK},
		{"adm_test-token", http.MethodGet, "/api/v1/mail/domains/1/dkim/dns?org_id=3", "", http.StatusOK},
		{"adm_test-token", http.MethodPatch, "/api/v1/mail/domains/1/dns?org_id=3", `{"spf":"v=spf1 mx -all","dmarc_policy":"none","subdomain_policy":"","percentage":100,"aggregate_address":""}`, http.StatusOK},
		{"adm_test-token", http.MethodGet, "/api/v1/mail/domains?org_id=3&page=1&limit=1&sort=domain&order=desc", "", http.StatusOK},
		{"adm_test-token", http.MethodGet, "/api/v1/mail/domains?org_id=3&offset=0", "", http.StatusBadRequest},
		{"adm_test-token", http.MethodGet, "/api/v1/mail/domains?org_id=3&limit=101", "", http.StatusBadRequest},
		{"adm_test-token", http.MethodGet, "/api/v1/mail/domains/1?org_id=3", "", http.StatusOK},
		{"adm_test-token", http.MethodPost, "/api/v1/mail/domains", `{"org_id":3,"domain":"new.example.test","description":"mail domain"}`, http.StatusCreated},
		{"adm_test-token", http.MethodPut, "/api/v1/mail/domains/1", `{"org_id":3,"domain":"new.example.test","description":"updated"}`, http.StatusOK},
		{"adm_test-token", http.MethodDelete, "/api/v1/mail/domains/1?org_id=3", "", http.StatusNoContent},
		{"usr_rw-token", http.MethodGet, "/api/v1/mail/domains", "", http.StatusBadRequest},
		{"org_rw-token", http.MethodGet, "/api/v1/mail/domains?org_id=4", "", http.StatusForbidden},
		{"org_rw-token", http.MethodPost, "/api/v1/mail/domains", `{"org_id":4,"domain":"new.example.test"}`, http.StatusForbidden},
		{"usr_read-token", http.MethodPost, "/api/v1/mail/domains", `{"org_id":3,"domain":"new.example.test"}`, http.StatusForbidden},
		{"adm_test-token", http.MethodGet, "/api/v1/mail/domains/not-an-id?org_id=3", "", http.StatusBadRequest},
		{"adm_test-token", http.MethodPost, "/api/v1/mail/domains", `{"org_id":3,"unknown":"field"}`, http.StatusBadRequest},
		{"adm_test-token", http.MethodPost, "/api/v1/mail/domains", `{"org_id":3,"domain":"invalid domain"}`, http.StatusBadRequest},
	} {
		response := do(test.token, test.method, test.path, test.body)
		if response.Code != test.want {
			t.Errorf("%s %s with %s = %d %s, want %d", test.method, test.path, test.token, response.Code, compactJSONBody(response.Body.Bytes()), test.want)
		}
	}
	paginated := do("adm_test-token", http.MethodGet, "/api/v1/mail/domains?org_id=3&limit=1", "")
	var page struct {
		Pagination struct {
			Page  int `json:"page"`
			Limit int `json:"limit"`
			Total int `json:"total"`
			Pages int `json:"pages"`
		} `json:"pagination"`
		Data []DomainView `json:"data"`
	}
	if err := json.Unmarshal(paginated.Body.Bytes(), &page); err != nil || paginated.Code != http.StatusOK || page.Pagination.Page != 1 || page.Pagination.Limit != 1 || page.Pagination.Total != 1 || page.Pagination.Pages != 1 || len(page.Data) != 1 {
		t.Fatalf("paginated domains response = %d %s (decode error: %v)", paginated.Code, compactJSONBody(paginated.Body.Bytes()), err)
	}
	legacyOffset := do("adm_test-token", http.MethodGet, "/api/v1/mail/domains?org_id=3&offset=0", "")
	if legacyOffset.Code != http.StatusBadRequest {
		t.Fatalf("domain offset pagination = %d %s", legacyOffset.Code, compactJSONBody(legacyOffset.Body.Bytes()))
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/mail/domains", nil)
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("unauthenticated mail domain API = %d", response.Code)
	}
}

func TestOrganizationScopedMailAPIRoutesUsePathOwnership(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithDependencies(cfg, nil, panelTestAuth{}, panelTestStore{})
	do := func(token, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	for _, test := range []struct {
		token, method, path, body string
		want                      int
	}{
		{"usr_rw-token", http.MethodGet, "/api/v1/orgs/acme/mail/domains", "", http.StatusForbidden},
		{"usr_rw-token", http.MethodPost, "/api/v1/orgs/acme/mail/domains", `{"domain":"mail.example.test"}`, http.StatusForbidden},
		{"usr_rw-token", http.MethodGet, "/api/v1/orgs/acme/mail/domains/1", "", http.StatusForbidden},
		{"usr_rw-token", http.MethodPut, "/api/v1/orgs/acme/mail/domains/1", `{"domain":"mail.example.test"}`, http.StatusForbidden},
		{"usr_rw-token", http.MethodDelete, "/api/v1/orgs/acme/mail/domains/1", "", http.StatusForbidden},
		{"org_rw-token", http.MethodGet, "/api/v1/orgs/acme/aliases", "", http.StatusOK},
		{"org_rw-token", http.MethodGet, "/api/v1/orgs/acme/aliases/1", "", http.StatusOK},
		{"org_rw-token", http.MethodPost, "/api/v1/orgs/acme/aliases", `{"domain_id":1,"source":"alias@mail.example.test","destination":"member@example.test"}`, http.StatusCreated},
		{"org_rw-token", http.MethodPut, "/api/v1/orgs/acme/aliases/1", `{"domain_id":1,"source":"alias@mail.example.test","destination":"member@example.test"}`, http.StatusOK},
		{"usr_global-token", http.MethodGet, "/api/v1/orgs/acme/aliases", "", http.StatusForbidden},
		{"usr_global-token", http.MethodDelete, "/api/v1/orgs/acme/aliases/1", "", http.StatusForbidden},
		{"org_rw-token", http.MethodGet, "/api/v1/orgs/acme/mailboxes", "", http.StatusOK},
		{"org_rw-token", http.MethodGet, "/api/v1/orgs/acme/mailboxes/1", "", http.StatusOK},
		{"org_rw-token", http.MethodPost, "/api/v1/orgs/acme/mailboxes", `{"domain_id":1,"email":"new@mail.example.test","password":"mail-password-123"}`, http.StatusCreated},
		{"org_rw-token", http.MethodPut, "/api/v1/orgs/acme/mailboxes/1", `{"domain_id":1,"email":"member@mail.example.test"}`, http.StatusOK},
		{"usr_global-token", http.MethodGet, "/api/v1/orgs/acme/mailboxes", "", http.StatusForbidden},
		{"usr_global-token", http.MethodDelete, "/api/v1/orgs/acme/mailboxes/1", "", http.StatusForbidden},
		{"usr_read-token", http.MethodPost, "/api/v1/orgs/acme/mailboxes", `{"domain_id":1,"email":"new@mail.example.test","password":"mail-password-123"}`, http.StatusForbidden},
		{"org_rw-token", http.MethodPost, "/api/v1/orgs/acme/mail/domains", `{"org_id":4,"domain":"other.example.test"}`, http.StatusForbidden},
	} {
		response := do(test.token, test.method, test.path, test.body)
		if response.Code != test.want {
			t.Errorf("%s %s with %s = %d %s, want %d", test.method, test.path, test.token, response.Code, compactJSONBody(response.Body.Bytes()), test.want)
		}
	}
}

func TestSQLPanelStoreAliasesStayWithinOrganization(t *testing.T) {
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
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO orgs (id,slug,name,owner_id) VALUES (3,'acme','Acme',7)`, nil},
		{`INSERT INTO orgs (id,slug,name,owner_id) VALUES (4,'other','Other',8)`, nil},
		{`INSERT INTO org_members (org_id,user_id,role) VALUES (3,7,'member')`, nil},
		{`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id) VALUES (1,3,'mail.example.test','org',3)`, nil},
		{`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id) VALUES (2,4,'other.example.test','org',4)`, nil},
	} {
		if _, err := testUsersStore(t, db).Exec(statement.query, statement.args...); err != nil {
			t.Fatalf("seed alias store: %v", err)
		}
	}
	store := NewSQLPanelStore(db)
	member := Principal{ID: 7, Kind: "user"}
	if err := store.CreateAlias(context.Background(), member, 3, 1, "forward@mail.example.test", "target@example.net"); err != nil {
		t.Fatalf("create own organization alias: %v", err)
	}
	if err := store.CreateAlias(context.Background(), member, 4, 2, "forward@other.example.test", "target@example.net"); err != ErrAccessDenied {
		t.Fatalf("create cross-organization alias = %v, want access denied", err)
	}
	aliases, err := store.ListAliases(context.Background(), member, 3, 0)
	if err != nil || len(aliases) != 1 || aliases[0].OrgID != 3 || aliases[0].DomainID != 1 {
		t.Fatalf("member aliases = %#v, err=%v", aliases, err)
	}
	if err := store.DeleteAlias(context.Background(), member, 4, aliases[0].ID); err != ErrAccessDenied {
		t.Fatalf("cross-organization alias deletion = %v, want access denied", err)
	}
	orgToken := Principal{ID: 3, OrgID: 3, Kind: "org"}
	if aliases, err := store.ListAliases(context.Background(), orgToken, 0, 0); err != nil || len(aliases) != 1 {
		t.Fatalf("organization token aliases = %#v, err=%v", aliases, err)
	}
	if _, err := store.ListAliases(context.Background(), orgToken, 4, 0); err != ErrAccessDenied {
		t.Fatalf("cross-organization token list = %v, want access denied", err)
	}
}

func TestSQLManagedMailboxesEnforceOrganizationAndHashPasswords(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "mailboxes.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{`INSERT INTO orgs (id,slug,name,owner_id) VALUES (3,'acme','Acme',7)`, `INSERT INTO orgs (id,slug,name,owner_id) VALUES (4,'other','Other',8)`, `INSERT INTO org_members (org_id,user_id,role) VALUES (3,7,'member')`, `INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id) VALUES (1,3,'mail.example.test','org',3)`, `INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id) VALUES (2,4,'other.example.test','org',4)`} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	store := NewSQLPanelStore(db)
	member := Principal{ID: 7, Kind: "user"}
	if err := store.CreateManagedMailbox(context.Background(), member, 3, 1, "member@mail.example.test", "mail-password-123", "Member", 256, true); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateManagedMailbox(context.Background(), member, 4, 2, "other@other.example.test", "mail-password-123", "Other", 256, true); err != ErrAccessDenied {
		t.Fatalf("cross-organization create = %v", err)
	}
	items, err := store.ListManagedMailboxes(context.Background(), member, 3)
	if err != nil || len(items) != 1 || items[0].Email != "member@mail.example.test" {
		t.Fatalf("own mailboxes = %#v, err=%v", items, err)
	}
	if _, err := store.ListManagedMailboxes(context.Background(), member, 4); err != ErrAccessDenied {
		t.Fatalf("cross-organization list = %v", err)
	}
	var encoded string
	if err := testUsersStore(t, db).QueryRow(`SELECT password FROM mail_mailboxes WHERE org_id=3`).Scan(&encoded); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$") || strings.Contains(encoded, "mail-password-123") {
		t.Fatalf("stored password is not an Argon2id hash: %q", encoded)
	}
	if err := store.UpdateManagedMailbox(context.Background(), member, 3, 1, items[0].ID, "renamed@mail.example.test", "", "Renamed", 512, false); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteManagedMailbox(context.Background(), member, 4, items[0].ID); err != ErrAccessDenied {
		t.Fatalf("cross-organization delete = %v", err)
	}
}

func TestSQLStoreUpdatesAliasesAndListsMailboxDetailsByTenant(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "mail-store-listing.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`INSERT INTO orgs (id,slug,name,owner_id) VALUES (3,'acme','Acme',7)`,
		`INSERT INTO orgs (id,slug,name,owner_id) VALUES (4,'other','Other',8)`,
		`INSERT INTO org_members (org_id,user_id,role) VALUES (3,7,'member')`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id) VALUES (1,3,'mail.example.test','org',3)`,
		`INSERT INTO mail_domains (id,org_id,domain,owner_type,owner_id) VALUES (2,4,'other.example.test','org',4)`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,name,quota_mb,enabled) VALUES (10,3,1,'alice','hash','Alice',128,1)`,
		`INSERT INTO mail_mailboxes (id,org_id,domain_id,local_part,password,name,quota_mb,enabled) VALUES (11,4,2,'bob','hash','Bob',64,0)`,
	} {
		if _, err := testUsersStore(t, db).Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	store := NewSQLPanelStore(db)
	ctx := context.Background()
	member := Principal{ID: 7, Kind: "user"}
	orgToken := Principal{ID: 3, OrgID: 3, Kind: "org"}
	admin := Principal{ID: 1, Kind: "admin"}
	for _, principal := range []Principal{member, orgToken} {
		items, err := store.ListMailboxes(ctx, principal, 0)
		if err != nil || len(items) != 1 || items[0].Email != "alice@mail.example.test" || items[0].Quota != 128*1024*1024 || !items[0].Enabled {
			t.Fatalf("ListMailboxes(%s) = %#v, %v", principal.Kind, items, err)
		}
	}
	all, err := store.ListMailboxes(ctx, admin, 0)
	if err != nil || len(all) != 2 {
		t.Fatalf("admin ListMailboxes = %#v, %v", all, err)
	}
	if _, err := store.ListMailboxes(ctx, Principal{ID: 99, Kind: "other"}, 0); err != ErrAccessDenied {
		t.Fatalf("unauthorized ListMailboxes = %v", err)
	}
	managed, err := store.GetManagedMailbox(ctx, member, 3, 10)
	if err != nil || managed.Email != "alice@mail.example.test" {
		t.Fatalf("GetManagedMailbox = %#v, %v", managed, err)
	}
	if _, err := store.GetManagedMailbox(ctx, member, 4, 10); err != ErrAccessDenied {
		t.Fatalf("cross-tenant GetManagedMailbox = %v", err)
	}
	if _, err := store.GetManagedMailbox(ctx, admin, 0, 99); err != ErrResourceNotFound {
		t.Fatalf("missing GetManagedMailbox = %v", err)
	}
	if err := store.CreateAlias(ctx, member, 3, 1, "forward@mail.example.test", "target@example.net"); err != nil {
		t.Fatal(err)
	}
	aliases, err := store.ListAliases(ctx, member, 3, 1)
	if err != nil || len(aliases) != 1 {
		t.Fatalf("ListAliases before update = %#v, %v", aliases, err)
	}
	if err := store.UpdateAlias(ctx, member, 3, 1, aliases[0].ID, "updated@mail.example.test", "new@example.net"); err != nil {
		t.Fatalf("UpdateAlias: %v", err)
	}
	updated, err := store.ListAliases(ctx, member, 3, 1)
	if err != nil || len(updated) != 1 || updated[0].Source != "updated@mail.example.test" || updated[0].Destination != "new@example.net" {
		t.Fatalf("updated alias = %#v, %v", updated, err)
	}
	if err := store.UpdateAlias(ctx, member, 3, 1, 999, "missing@mail.example.test", "new@example.net"); err != ErrResourceNotFound {
		t.Fatalf("UpdateAlias missing row = %v", err)
	}
	if err := store.DeleteManagedMailbox(ctx, member, 3, 10); err != nil {
		t.Fatalf("DeleteManagedMailbox: %v", err)
	}
}

func TestSQLPanelStoreOrganizationsDomainsMembersAndSelfService(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "panel-store.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users (id,username,email,password) VALUES (7,'alice','alice@mail.example.test','hash')`,
		`INSERT INTO users (id,username,email,password) VALUES (8,'bob','bob@example.test','hash')`,
	} {
		if _, err := testUsersStore(t, db).Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	store := NewSQLPanelStore(db)
	ctx := context.Background()
	alice := Principal{ID: 7, Kind: "user"}
	if err := store.CreateOrganization(ctx, alice, "Example Org", "example-org"); err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	if err := store.CreateOrganization(ctx, alice, "Example Org", "example-org"); err != ErrResourceConflict {
		t.Fatalf("duplicate CreateOrganization = %v, want conflict", err)
	}
	organizations, err := store.ListOrganizations(ctx, alice)
	if err != nil || len(organizations) != 1 || organizations[0].Role != "owner" || organizations[0].MemberCount != 1 {
		t.Fatalf("ListOrganizations = %#v, %v", organizations, err)
	}
	org, err := store.GetOrganization(ctx, alice, "example-org")
	if err != nil || org.ID < 1 || org.Slug != "example-org" || org.Role != "owner" {
		t.Fatalf("GetOrganization = %#v, %v", org, err)
	}
	orgPrincipal := Principal{ID: org.ID, OrgID: org.ID, Kind: "org"}
	if orgView, err := store.GetOrganization(ctx, orgPrincipal, "example-org"); err != nil || orgView.ID != org.ID || orgView.Role != "org" {
		t.Fatalf("GetOrganization for organization token = %#v, %v", orgView, err)
	}
	if _, err := store.GetOrganization(ctx, Principal{ID: 8, Kind: "user"}, "example-org"); err != ErrResourceNotFound {
		t.Fatalf("non-member GetOrganization = %v, want not found", err)
	}
	if err := store.CreateDomain(ctx, alice, org.ID, "mail.example.test", "primary domain"); err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	if err := store.CreateDomain(ctx, alice, org.ID, "mail.example.test", "duplicate"); err != ErrResourceConflict {
		t.Fatalf("duplicate CreateDomain = %v, want conflict", err)
	}
	domains, err := store.ListDomains(ctx, alice, org.ID)
	if err != nil || len(domains) != 1 || !domains[0].Active || domains[0].OrgID != org.ID {
		t.Fatalf("ListDomains = %#v, %v", domains, err)
	}
	domain, err := store.GetDomain(ctx, alice, org.ID, domains[0].ID)
	if err != nil || domain.Domain != "mail.example.test" {
		t.Fatalf("GetDomain = %#v, %v", domain, err)
	}
	if _, err := store.GetDomain(ctx, Principal{ID: 8, Kind: "user"}, org.ID, domain.ID); err != ErrAccessDenied {
		t.Fatalf("cross-organization GetDomain = %v, want access denied", err)
	}
	verifiedAt := time.Now().UTC().Unix()
	expiresAt := verifiedAt + 86400
	if _, err := testUsersStore(t, db).Exec(`UPDATE mail_domains SET verification_status='verified',verification_token_hash='sha256-hash',verification_expires_at=?,verified_at=? WHERE id=?`, expiresAt, verifiedAt, domain.ID); err != nil {
		t.Fatalf("seed verified mail domain: %v", err)
	}
	if err := store.UpdateDomain(ctx, alice, org.ID, domain.ID, "mail.example.test", "description only"); err != nil {
		t.Fatalf("description-only UpdateDomain: %v", err)
	}
	var verificationStatus, verificationTokenHash string
	var verificationExpiresAt, verifiedAtAfterUpdate sql.NullInt64
	if err := testUsersStore(t, db).QueryRow(`SELECT verification_status,verification_token_hash,verification_expires_at,verified_at FROM mail_domains WHERE id=?`, domain.ID).Scan(&verificationStatus, &verificationTokenHash, &verificationExpiresAt, &verifiedAtAfterUpdate); err != nil {
		t.Fatalf("read verification after description-only update: %v", err)
	}
	if verificationStatus != "verified" || verificationTokenHash != "sha256-hash" || !verificationExpiresAt.Valid || verificationExpiresAt.Int64 != expiresAt || !verifiedAtAfterUpdate.Valid || verifiedAtAfterUpdate.Int64 != verifiedAt {
		t.Fatalf("description-only update changed verification: status=%q token=%q expires=%#v verified_at=%#v", verificationStatus, verificationTokenHash, verificationExpiresAt, verifiedAtAfterUpdate)
	}
	if err := store.UpdateDomain(ctx, alice, org.ID, domain.ID, "mx.example.test", "updated description"); err != nil {
		t.Fatalf("UpdateDomain: %v", err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT verification_status,verification_token_hash,verification_expires_at,verified_at FROM mail_domains WHERE id=?`, domain.ID).Scan(&verificationStatus, &verificationTokenHash, &verificationExpiresAt, &verifiedAtAfterUpdate); err != nil {
		t.Fatalf("read verification after domain rename: %v", err)
	}
	if verificationStatus != "pending" || verificationTokenHash != "" || verificationExpiresAt.Valid || verifiedAtAfterUpdate.Valid {
		t.Fatalf("domain rename retained verification: status=%q token=%q expires=%#v verified_at=%#v", verificationStatus, verificationTokenHash, verificationExpiresAt, verifiedAtAfterUpdate)
	}
	domain, err = store.GetDomain(ctx, orgPrincipal, org.ID, domain.ID)
	if err != nil || domain.Domain != "mx.example.test" || domain.Description != "updated description" {
		t.Fatalf("GetDomain after update = %#v, %v", domain, err)
	}
	if err := store.UpdateDomain(ctx, alice, org.ID+1, domain.ID, "other.example.test", ""); err != ErrAccessDenied {
		t.Fatalf("cross-organization UpdateDomain = %v, want access denied", err)
	}
	if err := store.UpdateDomain(ctx, alice, org.ID, domain.ID, "mail.example.test", "primary domain"); err != nil {
		t.Fatalf("restore domain name: %v", err)
	}
	if orgDomains, err := store.ListDomains(ctx, orgPrincipal, org.ID); err != nil || len(orgDomains) != 1 {
		t.Fatalf("ListDomains for organization token = %#v, %v", orgDomains, err)
	}
	bob := Principal{ID: 8, Kind: "user"}
	if err := store.CreateOrganization(ctx, bob, "Other Org", "other-org"); err != nil {
		t.Fatalf("CreateOrganization for second tenant: %v", err)
	}
	otherOrg, err := store.GetOrganization(ctx, bob, "other-org")
	if err != nil {
		t.Fatalf("GetOrganization for second tenant: %v", err)
	}
	if err := store.CreateDomain(ctx, bob, otherOrg.ID, "other.example.test", "other domain"); err != nil {
		t.Fatalf("CreateDomain for second tenant: %v", err)
	}
	if err := store.UpdateDomain(ctx, alice, org.ID, domain.ID, "other.example.test", "duplicate"); err != ErrResourceConflict {
		t.Fatalf("UpdateDomain duplicate = %v, want conflict", err)
	}
	if err := store.CreateManagedMailbox(ctx, alice, org.ID, domains[0].ID, "alice@mail.example.test", "original-pass-123", "Alice", 128, true); err != nil {
		t.Fatalf("CreateManagedMailbox: %v", err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO org_members(org_id,user_id,role) VALUES(?,?,'member')`, org.ID, 8); err != nil {
		t.Fatalf("insert existing member for list test: %v", err)
	}
	members, err := store.ListOrganizationMembers(ctx, alice, org.ID)
	if err != nil || len(members) != 2 || members[0].Username != "alice" || members[1].Username != "bob" {
		t.Fatalf("ListOrganizationMembers = %#v, %v", members, err)
	}
	mailUser, err := store.GetOwnMailUser(ctx, alice)
	if err != nil || mailUser.Email != "alice@mail.example.test" || mailUser.Quota != 128*1024*1024 {
		t.Fatalf("GetOwnMailUser = %#v, %v", mailUser, err)
	}
	if err := store.UpdateOwnVacation(ctx, alice, "Out of office"); err != nil {
		t.Fatalf("UpdateOwnVacation: %v", err)
	}
	if err := store.UpdateOwnMailPassword(ctx, alice, "wrong-password", "replacement-pass-123"); err != ErrAccessDenied {
		t.Fatalf("UpdateOwnMailPassword wrong current password = %v, want access denied", err)
	}
	if err := store.UpdateOwnMailPassword(ctx, alice, "original-pass-123", "replacement-pass-123"); err != nil {
		t.Fatalf("UpdateOwnMailPassword: %v", err)
	}
	var vacation string
	if err := testUsersStore(t, db).QueryRow(`SELECT vacation_message FROM mail_mailboxes WHERE local_part='alice'`).Scan(&vacation); err != nil || vacation != "Out of office" {
		t.Fatalf("stored vacation = %q, %v", vacation, err)
	}
	if err := store.DeleteDomain(ctx, alice, org.ID, domain.ID); err != ErrResourceConflict {
		t.Fatalf("DeleteDomain with mailbox = %v, want conflict", err)
	}
	managedMailboxes, err := store.ListManagedMailboxes(ctx, alice, org.ID)
	if err != nil || len(managedMailboxes) != 1 {
		t.Fatalf("ListManagedMailboxes before domain deletion = %#v, %v", managedMailboxes, err)
	}
	if err := store.DeleteManagedMailbox(ctx, alice, org.ID, managedMailboxes[0].ID); err != nil {
		t.Fatalf("DeleteManagedMailbox before domain deletion: %v", err)
	}
	if err := store.DeleteDomain(ctx, alice, org.ID, domain.ID); err != nil {
		t.Fatalf("DeleteDomain: %v", err)
	}
	if _, err := store.GetDomain(ctx, alice, org.ID, domain.ID); err != ErrResourceNotFound {
		t.Fatalf("GetDomain after delete = %v, want not found", err)
	}
	if err := store.DeleteDomain(ctx, alice, org.ID, domain.ID); err != ErrResourceNotFound {
		t.Fatalf("DeleteDomain missing row = %v, want not found", err)
	}
	if _, err := store.GetDomain(ctx, alice, org.ID, 0); err != ErrResourceNotFound {
		t.Fatalf("GetDomain invalid ID = %v, want not found", err)
	}
	if err := store.UpdateDomain(ctx, alice, org.ID, domain.ID, "bad domain", ""); err != ErrResourceNotFound {
		t.Fatalf("UpdateDomain invalid input = %v, want not found", err)
	}
}

type panelTestAuth struct{}

func (panelTestAuth) UserHasPermission(context.Context, int64, string) (bool, error) {
	return true, nil
}

func (panelTestAuth) TOTPStatus(context.Context, int64) (bool, int, error) { return false, 0, nil }
func (panelTestAuth) VerifyTOTP(string, int64, string) error               { return nil }

func (panelTestAuth) Authenticate(r *http.Request) (Principal, bool) {
	kind := r.Header.Get("X-Test-Identity")
	return Principal{ID: 7, Username: "panel-user", Kind: kind, Role: "admin", OrgID: 3}, kind == "admin" || kind == "user"
}
func (panelTestAuth) AuthenticateAPI(r *http.Request) (Principal, bool) {
	switch r.Header.Get("Authorization") {
	case "Bearer adm_test-token":
		return Principal{ID: 7, Username: "panel-user", Kind: "admin", Role: "admin", Scope: "global"}, true
	case "Bearer usr_rw-token":
		return Principal{ID: 7, Username: "panel-user", Kind: "user", OrgID: 3, Scope: "read-write"}, true
	case "Bearer usr_read-token":
		return Principal{ID: 7, Username: "panel-user", Kind: "user", OrgID: 3, Scope: "read"}, true
	case "Bearer usr_global-token":
		return Principal{ID: 7, Username: "panel-user", Kind: "user", OrgID: 3, Scope: "global"}, true
	case "Bearer org_rw-token":
		return Principal{ID: 3, Username: "acme", Kind: "org", OrgID: 3, Scope: "read-write"}, true
	}
	return Principal{}, false
}
func (panelTestAuth) Login(http.ResponseWriter, *http.Request) error  { return nil }
func (panelTestAuth) Logout(http.ResponseWriter, *http.Request) error { return nil }
func (panelTestAuth) SetupRequired() (bool, error)                    { return false, nil }
func (panelTestAuth) VerifySetupToken(string) error                   { return nil }
func (panelTestAuth) CompleteSetup(http.ResponseWriter, *http.Request, SetupInput) (SetupResult, error) {
	return SetupResult{}, nil
}
func (panelTestAuth) CSRFToken(*http.Request) string                  { return "csrf" }
func (panelTestAuth) ValidateCSRF(_ *http.Request, token string) bool { return token == "csrf" }

type panelTestStore struct{}

func (panelTestStore) ListOrganizations(context.Context, Principal) ([]OrganizationView, error) {
	return []OrganizationView{{ID: 3, Name: "Acme", Slug: "acme", Role: "owner", MemberCount: 2}}, nil
}
func (panelTestStore) CreateOrganization(context.Context, Principal, string, string) error {
	return nil
}
func (panelTestStore) GetOrganization(context.Context, Principal, string) (OrganizationView, error) {
	return OrganizationView{ID: 3, Name: "Acme", Slug: "acme", Role: "owner", MemberCount: 2}, nil
}
func (panelTestStore) ListDomains(context.Context, Principal, int64) ([]DomainView, error) {
	return []DomainView{{ID: 1, Domain: "mail.example.test", Description: "Primary", Active: true, OrgID: 3}}, nil
}
func (panelTestStore) CreateDomain(context.Context, Principal, int64, string, string) error {
	return nil
}
func (panelTestStore) GetDomain(context.Context, Principal, int64, int64) (DomainView, error) {
	return DomainView{ID: 1, Domain: "mail.example.test", Active: true, OrgID: 3}, nil
}
func (panelTestStore) UpdateDomain(context.Context, Principal, int64, int64, string, string) error {
	return nil
}
func (panelTestStore) DeleteDomain(context.Context, Principal, int64, int64) error {
	return nil
}
func (panelTestStore) CreateDKIMKey(context.Context, int64, string, string, string) error {
	return nil
}
func (panelTestStore) GetDKIMRecord(context.Context, int64) (DKIMRecord, error) {
	return DKIMRecord{Selector: "mail", PublicKey: "dGVzdC1wdWJsaWMta2V5"}, nil
}
func (panelTestStore) ListMailDNSRecords(_ context.Context, _ int64, mxHost string) ([]MailDNSRecord, error) {
	return []MailDNSRecord{{Name: "mail.example.test", Type: "MX", Value: mxHost, Priority: 10}, {Name: "mail.example.test", Type: "TXT", Value: "v=spf1 mx -all"}, {Name: "_dmarc.mail.example.test", Type: "TXT", Value: "v=DMARC1; p=none"}, {Name: "mail._domainkey.mail.example.test", Type: "TXT", Value: "v=DKIM1; k=rsa; p=dGVzdC1wdWJsaWMta2V5"}}, nil
}
func (panelTestStore) GetMailDNSPolicy(context.Context, int64) (MailDNSPolicy, error) {
	return MailDNSPolicy{SPF: "v=spf1 mx -all", DMARCPolicy: "none", Percentage: 100}, nil
}
func (panelTestStore) SaveMailDNSPolicy(context.Context, int64, string, string, string, int, string) error {
	return nil
}
func (panelTestStore) ListAliases(_ context.Context, principal Principal, orgID, domainID int64) ([]AliasView, error) {
	if (principal.Kind == "user" || principal.Kind == "org") && orgID != 3 {
		return nil, ErrAccessDenied
	}
	if domainID != 0 && domainID != 1 {
		return nil, ErrResourceNotFound
	}
	return []AliasView{{ID: 1, OrgID: 3, DomainID: 1, Domain: "mail.example.test", Source: "alias@mail.example.test", Destination: "member@example.test", Enabled: true}}, nil
}
func (panelTestStore) CreateAlias(_ context.Context, principal Principal, orgID, _ int64, _, _ string) error {
	if principal.Kind == "user" && orgID != 3 || principal.Kind == "org" && orgID != principal.OrgID {
		return ErrAccessDenied
	}
	return nil
}
func (panelTestStore) UpdateAlias(_ context.Context, principal Principal, orgID, _, _ int64, _, _ string) error {
	if principal.Kind == "user" && orgID != 3 || principal.Kind == "org" && orgID != principal.OrgID {
		return ErrAccessDenied
	}
	return nil
}
func (panelTestStore) DeleteAlias(_ context.Context, principal Principal, orgID, _ int64) error {
	if principal.Kind == "user" && orgID != 3 || principal.Kind == "org" && orgID != principal.OrgID {
		return ErrAccessDenied
	}
	return nil
}
func (panelTestStore) ListForwards(_ context.Context, principal Principal, orgID int64) ([]ForwardView, error) {
	if principal.Kind == "user" && orgID != 3 || principal.Kind == "org" && orgID != 0 && orgID != principal.OrgID {
		return nil, ErrAccessDenied
	}
	return []ForwardView{{ID: 5, OrgID: 3, MailboxID: 1, Source: "member@example.test", Destinations: []string{"outside@example.net"}, KeepLocal: true, Enabled: true}}, nil
}
func (panelTestStore) CreateForward(context.Context, Principal, int64, int64, []string, bool, bool) error {
	return nil
}
func (panelTestStore) UpdateForward(context.Context, Principal, int64, int64, int64, []string, bool, bool) error {
	return nil
}
func (panelTestStore) DeleteForward(context.Context, Principal, int64, int64) error {
	return nil
}
func (panelTestStore) ListMailboxes(context.Context, Principal, int64) ([]MailboxView, error) {
	return []MailboxView{{ID: 1, Email: "member@example.test", QuotaUsed: 10, Quota: 100, Enabled: true}}, nil
}
func (panelTestStore) ListManagedMailboxes(_ context.Context, _ Principal, orgID int64) ([]ManagedMailboxView, error) {
	if orgID != 0 && orgID != 3 {
		return nil, ErrAccessDenied
	}
	return []ManagedMailboxView{{ID: 1, OrgID: 3, DomainID: 1, Email: "member@example.test", Name: "Member", QuotaMB: 100, Enabled: true}}, nil
}
func (panelTestStore) GetManagedMailbox(_ context.Context, _ Principal, orgID, mailboxID int64) (ManagedMailboxView, error) {
	if mailboxID != 1 || orgID != 0 && orgID != 3 {
		return ManagedMailboxView{}, ErrResourceNotFound
	}
	return ManagedMailboxView{ID: 1, OrgID: 3, DomainID: 1, Email: "member@example.test", Name: "Member", QuotaMB: 100, Enabled: true}, nil
}
func (panelTestStore) CreateManagedMailbox(_ context.Context, principal Principal, orgID, _ int64, _, password, _ string, _ int64, _ bool) error {
	if orgID != 3 || principal.Kind == "org" && principal.OrgID != orgID {
		return ErrAccessDenied
	}
	if password == "" {
		return ErrResourceNotFound
	}
	return nil
}
func (panelTestStore) UpdateManagedMailbox(_ context.Context, principal Principal, orgID, _, mailboxID int64, _, _, _ string, _ int64, _ bool) error {
	if orgID != 3 || mailboxID != 1 || principal.Kind == "org" && principal.OrgID != orgID {
		return ErrAccessDenied
	}
	return nil
}
func (panelTestStore) DeleteManagedMailbox(_ context.Context, principal Principal, orgID, mailboxID int64) error {
	if orgID != 3 || mailboxID != 1 || principal.Kind == "org" && principal.OrgID != orgID {
		return ErrAccessDenied
	}
	return nil
}
func (panelTestStore) ListOrganizationMembers(context.Context, Principal, int64) ([]OrganizationMemberView, error) {
	return []OrganizationMemberView{{Username: "member", Role: "member", JoinedAt: "today"}}, nil
}
func (panelTestStore) GetOwnMailUser(context.Context, Principal) (MailUserView, error) {
	return MailUserView{Email: "member@example.test", QuotaUsed: 10, Quota: 100, Vacation: "Away"}, nil
}
func (panelTestStore) UpdateOwnMailPassword(context.Context, Principal, string, string) error {
	return nil
}
func (panelTestStore) UpdateOwnVacation(context.Context, Principal, string) error { return nil }

var _ Authenticator = panelTestAuth{}
var _ MailPanelStore = panelTestStore{}

func TestLoginMFAChallengeUsesSeparateFactorForms(t *testing.T) {
	s := testServer()
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/auth/login", nil)
	request.Header.Set("Accept", "text/html")
	s.renderLoginChallenge(recorder, request, "Second factor required", "")
	body := compactJSONBody(recorder.Body.Bytes())
	for _, want := range []string{`action="/server/auth/2fa"`, `name="totp_code"`, `action="/server/auth/recovery/use"`, `name="recovery_code"`, "Second factor required"} {
		if !strings.Contains(body, want) {
			t.Errorf("MFA login page missing %q", want)
		}
	}
	if strings.Contains(body, `name="password" value=`) {
		t.Fatal("login page must not echo a password value")
	}
}

func TestWaitForShutdownRespondsToRuntimeContextCancellation(t *testing.T) {
	server := &Server{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		server.WaitForShutdown(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("WaitForShutdown ignored runtime context cancellation")
	}
}
