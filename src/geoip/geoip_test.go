package geoip

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestShouldBlockFailsOpenForInternalAndUnloadedAddresses(t *testing.T) {
	manager, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		ip          net.IP
		allowlisted bool
	}{
		{name: "loopback", ip: net.ParseIP("127.0.0.1")},
		{name: "private", ip: net.ParseIP("192.168.1.2")},
		{name: "allowlisted", ip: net.ParseIP("8.8.8.8"), allowlisted: true},
		{name: "missing database", ip: net.ParseIP("8.8.8.8")},
	} {
		t.Run(test.name, func(t *testing.T) {
			blocked, country := manager.ShouldBlock(test.ip, test.allowlisted, []string{"CN"}, nil)
			if blocked || country != "" {
				t.Fatalf("ShouldBlock = (%v, %q)", blocked, country)
			}
		})
	}
}

func TestShouldBlockWithPolicyAppliesUnknownAndTorOverrides(t *testing.T) {
	manager, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if blocked, code, available := manager.CountryPolicy(nil, false, nil, nil, "block", false, "allow"); blocked || code != "" || available {
		t.Fatalf("missing client IP policy = (%v, %q, %v), want fail-open unavailable", blocked, code, available)
	}
	if blocked, code, available := manager.CountryPolicy(net.ParseIP("8.8.8.8"), false, []string{"CN"}, nil, "block", false, "allow"); blocked || code != "" || available {
		t.Fatalf("missing database policy = (%v, %q, %v), want fail-open unavailable", blocked, code, available)
	}
	if blocked, code := manager.ShouldBlockWithPolicy(net.ParseIP("8.8.8.8"), false, nil, nil, "allow", true, "block"); !blocked || code != "TOR" {
		t.Fatalf("Tor policy = (%v, %q)", blocked, code)
	}
	if blocked, code := manager.ShouldBlockWithPolicy(net.ParseIP("192.168.1.2"), false, nil, nil, "block", false, "block"); blocked || code != "" {
		t.Fatalf("internal address policy = (%v, %q), want allow", blocked, code)
	}
}

func TestStatusReportsMissingAndStaleDatasets(t *testing.T) {
	manager, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	status := manager.Status(time.Now().UTC())
	if status.Status != "degraded" || !status.Stale || len(status.Missing) != len(databaseNames) {
		t.Fatalf("missing dataset status = %#v", status)
	}
	manager.health = Health{Status: "ok", LastUpdated: time.Now().Add(-StaleAfter - time.Hour).UTC()}
	status = manager.Status(time.Now().UTC())
	if len(status.Missing) != 0 || status.Status != "degraded" || !status.Stale {
		t.Fatalf("stale dataset status = %#v", status)
	}
}

func TestDatabaseTypeValidation(t *testing.T) {
	for _, test := range []struct {
		name, kind string
		valid      bool
	}{
		{ASNDatabase, "ASN (compat=GeoLite2-ASN)", true},
		{ASNDatabase, "asn ipvAll", false},
		{ASNDatabase, "city ipv4", false},
		{CountryDatabase, "Country (compat=GeoLite2-Country)", true},
		{CountryDatabase, "country ipvAll", false},
		{CityIPv4Database, "city ipv6", false},
	} {
		err := validateMetadata(test.name, test.kind)
		if (err == nil) != test.valid {
			t.Errorf("validateMetadata(%q, %q) err=%v, valid=%v", test.name, test.kind, err, test.valid)
		}
	}
}

func TestCountryRecordUsesCanonicalISOCode(t *testing.T) {
	if got := (CountryRecord{Country: struct {
		ISOCode string `maxminddb:"iso_code"`
	}{ISOCode: "US"}}).Code(); got != "US" {
		t.Fatalf("country code = %q, want nested ISO code US", got)
	}
	if got := (CountryRecord{}).Code(); got != "" {
		t.Fatalf("empty canonical country code = %q, want empty", got)
	}
}

func TestHTTPDownloadFailures(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			if r.Header.Get("User-Agent") != "postelyra-geoip-updater" {
				t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
			}
			_, _ = w.Write([]byte("dataset"))
		case "/large":
			_, _ = w.Write([]byte("too large"))
		case "/missing":
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := newHTTPClient()
	body, err := client.download(context.Background(), server.URL+"/ok", 16)
	if err != nil || string(body) != "dataset" {
		t.Fatalf("download success = %q, %v", body, err)
	}
	if _, err := client.download(context.Background(), server.URL+"/large", 3); err == nil {
		t.Fatal("download accepted content over its size limit")
	}
	if _, err := client.download(context.Background(), server.URL+"/missing", 16); err == nil {
		t.Fatal("download accepted a non-success response")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.download(ctx, server.URL+"/ok", 16); err == nil {
		t.Fatal("download ignored context cancellation")
	}
}

func TestAtomicReplaceUpdateMarkerAndDirectorySafety(t *testing.T) {
	directory := t.TempDir()
	if err := atomicReplace(directory, CountryDatabase, []byte("new data")); err != nil {
		t.Fatalf("atomicReplace: %v", err)
	}
	contents, err := os.ReadFile(filepath.Join(directory, CountryDatabase))
	if err != nil || string(contents) != "new data" {
		t.Fatalf("replaced GeoIP file = %q, %v", contents, err)
	}
	info, err := os.Stat(filepath.Join(directory, CountryDatabase))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("GeoIP file mode = %v, %v", info, err)
	}
	for _, filename := range []string{"../escape.mmdb", ".", ".."} {
		if err := atomicReplace(directory, filename, []byte("bad")); err == nil {
			t.Errorf("atomicReplace accepted invalid name %q", filename)
		}
	}
	marker := filepath.Join(directory, markerName(CountryDatabase))
	want := time.Date(2026, time.November, 24, 12, 30, 0, 0, time.FixedZone("offset", -5*60*60))
	if err := os.WriteFile(marker, []byte(want.Format(time.RFC3339Nano)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readUpdateTime(marker)
	if err != nil || !got.Equal(want.UTC()) {
		t.Fatalf("readUpdateTime = %v, %v", got, err)
	}
	if err := os.WriteFile(marker, []byte("not a time"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readUpdateTime(marker); err == nil {
		t.Fatal("readUpdateTime accepted malformed content")
	}
	link := filepath.Join(directory, "marker-link")
	if err := os.Symlink(marker, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := readUpdateTime(link); err == nil {
		t.Fatal("readUpdateTime followed a symlink")
	}
	linkedDir := filepath.Join(directory, "linked")
	if err := os.Symlink(t.TempDir(), linkedDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	manager, err := New(linkedDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.ensureDirectory(); err == nil {
		t.Fatal("ensureDirectory accepted a symlink")
	}
}

func TestOpenTracksFreshnessMarkersPerDatabase(t *testing.T) {
	directory := t.TempDir()
	manager, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, name := range databaseNames {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("invalid MMDB"), 0600); err != nil {
			t.Fatal(err)
		}
		updated := now.Add(-time.Hour)
		if name == ASNDatabase {
			updated = now.Add(-StaleAfter - time.Hour)
		}
		if err := os.WriteFile(filepath.Join(directory, markerName(name)), []byte(updated.Format(time.RFC3339Nano)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := manager.Open(); err == nil {
		t.Fatal("Open accepted invalid databases")
	}
	status := manager.Status(now)
	if !status.Databases["asn"].Stale || status.Databases["country"].Stale {
		t.Fatalf("per-database freshness = %#v", status.Databases)
	}
	if status.Databases["country"].LastUpdated.IsZero() {
		t.Fatalf("country freshness marker was not loaded: %#v", status.Databases["country"])
	}
}

func TestOpenKeepsInvalidDatasetFailOpenAndCloseIsSafe(t *testing.T) {
	directory := t.TempDir()
	manager, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, CountryDatabase), []byte("not an MMDB"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Open(); err == nil {
		t.Fatal("Open accepted an invalid database")
	}
	if status := manager.Status(time.Now()); status.Status != "degraded" {
		t.Fatalf("invalid database status = %#v", status)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("Close after invalid open: %v", err)
	}
}

func TestManagerInitializationAndClientConfiguration(t *testing.T) {
	if _, err := New(""); err == nil {
		t.Fatal("New accepted an empty GeoIP directory")
	}
	directory := t.TempDir()
	manager, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	if manager.Directory() != directory {
		t.Fatalf("Directory() = %q, want %q", manager.Directory(), directory)
	}
	defaultClient := manager.httpClientSnapshot()
	manager.SetHTTPClient(nil)
	if manager.httpClientSnapshot() != defaultClient {
		t.Fatal("SetHTTPClient(nil) replaced the configured client")
	}
	client := &http.Client{Transport: geoIPRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Scheme != "https" || request.URL.Host == "" {
			t.Errorf("GeoIP request URL = %q, want an HTTPS release URL", request.URL)
		}
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Status:     "503 Service Unavailable",
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("unavailable")),
			Request:    request,
		}, nil
	})}
	manager.SetHTTPClient(client)
	if manager.httpClientSnapshot().client != client {
		t.Fatal("SetHTTPClient did not install the app-owned client")
	}
	if err := manager.Initialize(context.Background()); err == nil {
		t.Fatal("Initialize succeeded while all required datasets were unavailable")
	}
	if status := manager.Status(time.Now()); status.Status != "degraded" || len(status.Missing) != len(databaseNames) {
		t.Fatalf("failed initialization status = %#v", status)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("Close after failed initialization: %v", err)
	}
}

func TestLookupAndCountryPolicyValidation(t *testing.T) {
	manager, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []net.IP{nil, net.ParseIP("127.0.0.1"), net.ParseIP("10.0.0.1")} {
		if _, err := manager.Lookup(ip); err == nil {
			t.Errorf("Lookup accepted non-public IP %v", ip)
		}
	}
	if result, err := manager.Lookup(net.ParseIP("8.8.8.8")); err != nil || result.Country.Code() != "" {
		t.Fatalf("lookup without datasets = %#v, %v", result, err)
	}
	for _, test := range []struct {
		value string
		valid bool
	}{
		{value: "US", valid: true},
		{value: "gb", valid: true},
		{value: "U1"},
		{value: "USA"},
		{value: ""},
	} {
		if got := validCountryCode(test.value); got != test.valid {
			t.Errorf("validCountryCode(%q) = %v, want %v", test.value, got, test.valid)
		}
	}
	if !containsCountry([]string{" ca ", "GB"}, "CA") || containsCountry([]string{"US"}, "CA") {
		t.Fatal("containsCountry did not trim and compare case-insensitively")
	}
	if !isInternalIP(nil) || !isInternalIP(net.ParseIP("224.0.0.1")) || isInternalIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("isInternalIP misclassified invalid, multicast, or public addresses")
	}
}

func TestInitializeRejectsNonDirectoryAndUnavailableClient(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "geoip")
	if err := os.WriteFile(file, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := New(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Initialize(context.Background()); err == nil {
		t.Fatal("Initialize accepted a regular file as its storage directory")
	}
	manager, err = New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	manager.client = nil
	if err := manager.Update(context.Background()); err == nil {
		t.Fatal("Update succeeded without an HTTP client")
	}
}

type geoIPRoundTripFunc func(*http.Request) (*http.Response, error)

func (f geoIPRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}
