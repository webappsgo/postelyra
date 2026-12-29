package blocklist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestDeletedSourceRulesRemainActiveAcrossRestartUntilExpiry(t *testing.T) {
	directory := t.TempDir()
	settings := config.DefaultBlocklistConfig()
	settings.ExtraSources = []config.BlocklistSourceConfig{{ID: "test-list", Type: "ip", URL: "https://example.org/list.txt", Format: "plain", Enabled: true}}
	manager, err := NewManager(directory, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	state := manager.sources["test-list"]
	parsed, _, err := parse([]byte("1.2.3.4\n"), state.config, nil)
	if err != nil {
		t.Fatal(err)
	}
	state.rules = parsed
	state.info.RuleCount = parsed.count
	state.info.LastUpdated = time.Now().UTC()
	if err := manager.replaceFiles("test-list", []byte("1.2.3.4\n"), state.info.LastUpdated); err != nil {
		t.Fatal(err)
	}
	if err := manager.UpdateConfig(config.DefaultBlocklistConfig(), nil); err != nil {
		t.Fatal(err)
	}
	check, err := manager.CheckIP("1.2.3.4")
	if err != nil || !check.Blocked {
		t.Fatalf("deleted source rules were not retained: result=%+v err=%v", check, err)
	}

	restarted, err := NewManager(directory, config.DefaultBlocklistConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	check, err = restarted.CheckIP("1.2.3.4")
	if err != nil || !check.Blocked {
		t.Fatalf("retained source rules did not survive restart: result=%+v err=%v", check, err)
	}

	if restarted.sources["test-list"] != nil {
		t.Fatal("deleted source remained configured for scheduled updates")
	}
}

func TestRestoreBlocklistFileRestoresPriorDataOrRemovesNewFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "source.txt")
	if err := os.WriteFile(path, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := restoreBlocklistFile(path, []byte("previous"), nil); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "previous" {
		t.Fatalf("restored blocklist data = %q, %v", data, err)
	}
	if err := restoreBlocklistFile(path, nil, os.ErrNotExist); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("new blocklist file still exists: %v", err)
	}
	permissionErr := os.ErrPermission
	if err := restoreBlocklistFile(path, nil, permissionErr); err != permissionErr {
		t.Fatalf("restore error = %v, want original error %v", err, permissionErr)
	}
}

func TestManagerQueriesAndConfigurationLifecycle(t *testing.T) {
	directory := t.TempDir()
	settings := config.DefaultBlocklistConfig()
	settings.ExtraSources = []config.BlocklistSourceConfig{
		{ID: "ips", Type: "ip", URL: "https://lists.example.test/ips.txt", Format: "plain", Enabled: true},
		{ID: "domains", Type: "domain", URL: "https://lists.example.test/domains.txt", Format: "plain", Enabled: true},
	}
	manager, err := NewManager(directory, settings, []string{"198.51.100.4"})
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"ips":     "8.8.8.0/24\n8.8.8.8\n192.168.1.1\n",
		"domains": "example.net\n*.bad.example\n",
	} {
		state := manager.sources[name]
		parsed, _, err := parse([]byte(content), state.config, manager.trusted)
		if err != nil {
			t.Fatal(err)
		}
		state.rules = parsed
		state.info.RuleCount = parsed.count
		state.info.LastUpdated = time.Now().UTC()
		state.info.Status = "ok"
		if err := os.WriteFile(filepath.Join(manager.dir, name+".txt"), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	manager.rebuildLocked()
	if !manager.Enabled() || len(manager.Sources()) != 3 || len(manager.HealthChecks()) != 3 {
		t.Fatalf("manager state: enabled=%v sources=%d health=%v", manager.Enabled(), len(manager.Sources()), manager.HealthChecks())
	}
	if got := manager.Config().ExtraSources; len(got) != 2 {
		t.Fatalf("manager config sources=%d", len(got))
	}
	result, err := manager.CheckIP(" 8.8.8.9 ")
	if err != nil || !result.Blocked || result.MatchedRange != "8.8.8.0/24" {
		t.Fatalf("CheckIP result=%+v err=%v", result, err)
	}
	if _, err := manager.CheckIP("not-an-ip"); err == nil {
		t.Fatal("invalid IP address was accepted")
	}
	if got := manager.CheckDomains([]string{"https://shop.bad.example/path", "person@example.net", "127.0.0.1", "bad host"}); len(got) != 1 || got[0] != "domains" {
		t.Fatalf("CheckDomains matches=%v", got)
	}
	manager.RecordBlocked()
	if stats := manager.Stats(); stats.TotalRules != 4 || stats.BlockedToday != 1 {
		t.Fatalf("manager stats=%+v", stats)
	}
	manager.SetEnabled(false)
	if manager.Enabled() || len(manager.CheckDomains([]string{"example.net"})) != 0 || manager.HealthChecks() != nil {
		t.Fatal("disabled manager continued returning blocklist state")
	}
	if got := manager.Sources(); len(got) != 0 {
		t.Fatalf("disabled manager reported sources: %+v", got)
	}
	if got := manager.UpdateAll(context.Background(), true); len(got) != 0 {
		t.Fatalf("disabled manager ran source updates: %+v", got)
	}
	if got := manager.Update(context.Background(), BuiltinID, true); got.Status != "skipped" {
		t.Fatalf("disabled manager updated built-in source: %+v", got)
	}
	manager.SetEnabled(true)
	if err := manager.ValidateConfig(settings); err != nil {
		t.Fatalf("validate cached config: %v", err)
	}
	changed := settings
	changed.ExtraSources = []config.BlocklistSourceConfig{{ID: "ips", Type: "domain", URL: "https://lists.example.test/ips.txt", Format: "plain", Enabled: true}}
	if err := manager.ValidateConfig(changed); err == nil {
		t.Fatal("configuration accepted a cached source incompatible with its new type")
	}
	if got := manager.Update(context.Background(), "missing", true); got.ErrorCode != "not_found" {
		t.Fatalf("missing source update=%+v", got)
	}
	manager.sources["domains"].config.Enabled = false
	if got := manager.Update(context.Background(), "domains", true); got.Status != "skipped" {
		t.Fatalf("disabled source update=%+v", got)
	}
	manager.sources["domains"].config.Enabled = true
	manager.sources["domains"].config.URL = "http://invalid.example.test/list.txt"
	if got := manager.Update(context.Background(), "domains", true); got.ErrorCode != "fetch_failed" {
		t.Fatalf("invalid source URL update=%+v", got)
	}
	if got := manager.Update(context.Background(), "domains", false); got.ErrorCode != "throttled" {
		t.Fatalf("recent source update=%+v", got)
	}
	if err := manager.UpdateConfig(settings, []string{"203.0.113.1"}); err != nil {
		t.Fatalf("update config: %v", err)
	}
	if result, err := manager.CheckIP("8.8.8.9"); err != nil || !result.Blocked {
		t.Fatalf("rules disappeared after config update: %+v %v", result, err)
	}
}

func TestBlocklistParsingAndTargetExtraction(t *testing.T) {
	ipSource := config.BlocklistSourceConfig{ID: "ip-test", Type: "ip", Format: "plain", Enabled: true}
	parsed, skipped, err := parse([]byte("# comment\n8.8.8.8\n10.0.0.1\ninvalid\n8.8.8.8\n"), ipSource, []netip.Prefix{netip.MustParsePrefix("9.9.9.9/32")})
	if err != nil || parsed.count != 1 || skipped != 2 {
		t.Fatalf("parse IP rules count=%v skipped=%d err=%v", parsed, skipped, err)
	}
	if _, _, err := parse([]byte("10.1.1.1\ninvalid"), ipSource, nil); err == nil {
		t.Fatal("empty usable IP source was accepted")
	}
	domainSource := config.BlocklistSourceConfig{ID: "domain-test", Type: "domain", Format: "plain", Enabled: true}
	domains, _, err := parse([]byte("Example.org\n*.example.net\n*.com\nnot a domain\n"), domainSource, nil)
	if err != nil || domains.count != 2 {
		t.Fatalf("parse domain rules=%v err=%v", domains, err)
	}
	form := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("email=person%40example.net&website=https%3A%2F%2Fshop.example.org%2F"))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	targets, err := RequestDomainTargets(form)
	if err != nil || len(targets) != 2 || form.Body == nil {
		t.Fatalf("form targets=%v err=%v", targets, err)
	}
	jsonRequest := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"nested":{"email":"person@example.net"},"links":["https://shop.example.org"]}`))
	jsonRequest.Header.Set("Content-Type", "application/json")
	targets, err = RequestDomainTargets(jsonRequest)
	if err != nil || len(targets) != 2 {
		t.Fatalf("JSON targets=%v err=%v", targets, err)
	}
}

func TestBlocklistURLAndDomainSafetyHelpers(t *testing.T) {
	for _, test := range []struct {
		address string
		public  bool
	}{
		{address: "8.8.8.8", public: true},
		{address: "192.168.1.1"},
		{address: "127.0.0.1"},
		{address: "169.254.1.1"},
		{address: "203.0.113.1"},
		{address: "2001:4860:4860::8888", public: true},
		{address: "2001:db8::1"},
		{address: "not-an-address"},
	} {
		address, err := netip.ParseAddr(test.address)
		if test.public && err != nil {
			t.Fatal(err)
		}
		if got := isPublicAddress(address); got != test.public {
			t.Errorf("isPublicAddress(%q)=%v want %v", test.address, got, test.public)
		}
	}
	if !addressOverlapsTrusted(netip.MustParseAddr("8.8.8.8"), []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}) {
		t.Fatal("trusted network overlap was not detected")
	}
	manager, err := NewManager(t.TempDir(), config.DefaultBlocklistConfig(), []string{"8.8.8.8/32"})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.ValidateSourceURL(context.Background(), "https://8.8.8.8/lists.txt"); err == nil {
		t.Fatal("trusted destination was accepted")
	}
	manager, err = NewManager(t.TempDir(), config.DefaultBlocklistConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.ValidateSourceURL(context.Background(), "https://8.8.8.8/lists.txt"); err != nil {
		t.Fatalf("public IP source URL was rejected: %v", err)
	}
	for _, rawURL := range []string{"http://8.8.8.8/list", "https://user:pass@8.8.8.8/list", "https://8.8.8.8/list#fragment", "https://127.0.0.1/list"} {
		if err := manager.ValidateSourceURL(context.Background(), rawURL); err == nil {
			t.Errorf("unsafe source URL %q was accepted", rawURL)
		}
	}
	for _, raw := range []string{"example.org", "*.example.org", "münich.example", "bad host", "*.com", "127.0.0.1", "https://example.org/path"} {
		_, _, ok := normalizeBlockDomain(raw)
		if (raw == "example.org" || raw == "*.example.org" || raw == "münich.example") != ok {
			t.Errorf("normalizeBlockDomain(%q) accepted=%v", raw, ok)
		}
	}
	if !isPublicSuffix("com") || isPublicSuffix("example.com") {
		t.Fatal("public suffix classification is incorrect")
	}
	for _, raw := range []string{"https://example.org/path", "person@example.org", "example.org:443", "[2001:4860:4860::8888]", "bad host"} {
		_, ok := normalizeTargetHost(raw)
		if (raw == "https://example.org/path" || raw == "person@example.org" || raw == "example.org:443") != ok {
			t.Errorf("normalizeTargetHost(%q) accepted=%v", raw, ok)
		}
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := download(canceled, "https://8.8.8.8/list", nil); err == nil {
		t.Fatal("download ignored a canceled context")
	}
	if _, err := download(context.Background(), "http://8.8.8.8/list", nil); err == nil {
		t.Fatal("download accepted a non-HTTPS URL")
	}
	if _, _, _, err := downloadOnce(context.Background(), &url.URL{Scheme: "https", Host: "127.0.0.1"}, nil); err == nil {
		t.Fatal("downloadOnce accepted a private address")
	}
}
