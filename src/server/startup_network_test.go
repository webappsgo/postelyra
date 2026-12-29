package server

import (
	"bytes"
	"context"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/paths"
)

func TestBuildStartupURLsUsesConfiguredDomainAndBasePath(t *testing.T) {
	t.Setenv("DOMAIN", "mail.example.test,second.example.test")
	cfg := &config.Config{}
	cfg.Server.Port = 80
	cfg.Server.HTTPSPort = 443
	cfg.Server.BaseURL = "/postelyra"
	got := BuildStartupURLs(cfg)
	if len(got) != 2 || got[0] != "http://mail.example.test/postelyra" || got[1] != "https://mail.example.test/postelyra" {
		t.Fatalf("BuildStartupURLs() = %#v", got)
	}
}

func TestBuildStartupURLUsesOnlyStartupResolvedOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "mail.example.test")
	cfg := &config.Config{}
	cfg.Server.Port = 80
	cfg.Server.BaseURL = "/postelyra"
	cfg.Server.FQDN = "reference-only.example.test"
	server := &Server{cfg: cfg}
	got, ok := server.BuildStartupURL("/server/health")
	if !ok || got != "http://mail.example.test/postelyra/server/health" {
		t.Fatalf("BuildStartupURL() = (%q, %v)", got, ok)
	}
	if got, ok := server.BuildStartupURL(""); !ok || got != "http://mail.example.test/postelyra" {
		t.Fatalf("BuildStartupURL(root) = (%q, %v)", got, ok)
	}
}

func TestBuildStartupURLFailsWithoutResolvedOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "localhost")
	cfg := &config.Config{}
	cfg.Server.Port = 8080
	server := &Server{cfg: cfg}
	if got, ok := server.BuildStartupURL("/server/health"); ok || got != "" {
		t.Fatalf("BuildStartupURL() = (%q, %v), want unresolved", got, ok)
	}
}

func TestStartupOverlayAddressLogsAreDeduplicated(t *testing.T) {
	previous := log.Writer()
	var output bytes.Buffer
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })
	server := &Server{}
	server.logTorAddressOnce("hiddenexample.onion")
	server.logTorAddressOnce("hiddenexample.onion")
	server.logI2PAddressOnce("destination.b32.i2p")
	server.logI2PAddressOnce("destination.b32.i2p")
	if strings.Count(output.String(), "hiddenexample.onion") != 1 || strings.Count(output.String(), "destination.b32.i2p") != 1 {
		t.Fatalf("overlay addresses were logged more than once: %q", output.String())
	}
}

func TestBuildStartupURLsOmitsDefaultPortAndDoesNotUseConfiguredFQDN(t *testing.T) {
	t.Setenv("DOMAIN", "secure.example.test")
	cfg := &config.Config{}
	cfg.Server.Port = 443
	cfg.Server.FQDN = "configured-only.example.test"
	got := BuildStartupURLs(cfg)
	if len(got) != 1 || got[0] != "https://secure.example.test" {
		t.Fatalf("BuildStartupURLs() = %#v", got)
	}
	parsed, err := url.Parse(got[0])
	if err != nil || parsed.Port() != "" {
		t.Fatalf("default HTTPS port was not omitted: url=%q err=%v", got[0], err)
	}
}

func TestResolvedPublicHostDoesNotUseReferenceFQDN(t *testing.T) {
	t.Setenv("MODE", "development")
	t.Setenv("DOMAIN", "public.example.com,alias.example.com")
	cfg := &config.Config{}
	cfg.Server.FQDN = "reference-only.example.test"
	server := &Server{cfg: cfg}
	if got := server.resolvedPublicHost(); got != "public.example.com" {
		t.Fatalf("resolvedPublicHost() = %q", got)
	}
}

func TestServerBuildStartupURLsUsesPublicOriginSchemeAndPort(t *testing.T) {
	t.Setenv("DOMAIN", "mail.example.com")
	cfg := &config.Config{}
	cfg.Server.Port = 8080
	cfg.Server.PublicOrigin = "https://links.example.com:8443"
	s := &Server{cfg: cfg}
	got := s.BuildStartupURLs(cfg)
	if len(got) != 1 || got[0] != "https://mail.example.com:8443" {
		t.Fatalf("BuildStartupURLs() = %#v", got)
	}
}

func TestBuildStartupURLsRejectsIPLiteralInDOMAIN(t *testing.T) {
	t.Setenv("DOMAIN", "[2001:db8::1]")
	cfg := &config.Config{}
	cfg.Server.Port = 8080
	urls := BuildStartupURLs(cfg)
	for _, value := range urls {
		if strings.Contains(value, "2001:db8::1") {
			t.Fatalf("BuildStartupURLs used an IP literal from DOMAIN: %#v", urls)
		}
	}
}

func TestBuildStartupURLsNeverUsesLocalhostAsOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "localhost")
	cfg := &config.Config{}
	cfg.Server.Port = 8080
	for _, candidate := range BuildStartupURLs(cfg) {
		parsed, err := url.Parse(candidate)
		if err != nil {
			t.Fatalf("invalid startup URL %q: %v", candidate, err)
		}
		if strings.EqualFold(parsed.Hostname(), "localhost") || strings.HasSuffix(strings.ToLower(parsed.Hostname()), ".localhost") {
			t.Errorf("localhost used as public startup origin: %q", candidate)
		}
	}
}

func TestPublicStartupIPRejectsReservedRanges(t *testing.T) {
	for _, value := range []string{"127.0.0.1", "10.1.2.3", "100.64.0.1", "192.0.2.10", "2001:db8::1"} {
		if isPublicStartupIP(net.ParseIP(value)) {
			t.Errorf("isPublicStartupIP(%q) = true", value)
		}
	}
	if !isPublicStartupIP(net.ParseIP("8.8.8.8")) {
		t.Error("isPublicStartupIP rejected a public IPv4 address")
	}
}

func TestStartupNetworkAddressSnapshotReadsHostnamesBeforeManagersAreReady(t *testing.T) {
	dataDir := t.TempDir()
	for _, file := range []struct{ path, address string }{
		{filepath.Join(dataDir, "tor", "site", "hostname"), strings.Repeat("a", 56) + ".onion"},
		{filepath.Join(dataDir, "i2p", "site", "hostname"), strings.Repeat("b", 52) + ".b32.i2p"},
	} {
		if err := os.MkdirAll(filepath.Dir(file.path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file.path, []byte(file.address+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	server := &Server{cfg: &config.Config{}, applicationPaths: &paths.Paths{Data: dataDir}}
	server.cfg.Server.I2P.Enabled = new(config.Boolean)
	*server.cfg.Server.I2P.Enabled = config.Boolean(true)
	onion, i2p := server.startupNetworkAddressSnapshot()
	if onion != strings.Repeat("a", 56)+".onion" || i2p != strings.Repeat("b", 52)+".b32.i2p" {
		t.Fatalf("startupNetworkAddressSnapshot() = (%q, %q)", onion, i2p)
	}
}

func TestWatchOverlayHostnameReportsAddressAfterItAppears(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	path := filepath.Join(t.TempDir(), "hostname")
	reported := make(chan string, 1)
	go (&Server{}).watchOverlayHostname(ctx, path, ".onion", 56, func(address string) { reported <- address })
	if err := os.WriteFile(path, []byte(strings.Repeat("c", 56)+".onion\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case address := <-reported:
		if address != strings.Repeat("c", 56)+".onion" {
			t.Fatalf("watcher reported %q", address)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not report the hostname")
	}
}

func TestReadOverlayHostnameRejectsMalformedValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hostname")
	for _, test := range []struct {
		content string
		suffix  string
		length  int
	}{
		{strings.Repeat("A", 56) + ".onion", ".onion", 56},
		{strings.Repeat("a", 55) + ".onion", ".onion", 56},
		{strings.Repeat("b", 52) + ".onion", ".onion", 56},
		{strings.Repeat("b", 51) + "0.b32.i2p", ".b32.i2p", 52},
	} {
		if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := readOverlayHostname(path, test.suffix, test.length); got != "" {
			t.Errorf("readOverlayHostname(%q) = %q, want empty", test.content, got)
		}
	}
}
