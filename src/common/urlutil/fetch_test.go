package urlutil

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type resolverStub map[string][]net.IP

func (r resolverStub) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	addresses := r[host]
	result := make([]net.IPAddr, 0, len(addresses))
	for _, address := range addresses {
		result = append(result, net.IPAddr{IP: address})
	}
	return result, nil
}

type failingResolver struct{}

func (failingResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return nil, io.ErrUnexpectedEOF
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestDefaultFetchRemoteImageConfig(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	if cfg.MaxSize != 10*1024*1024 || cfg.Timeout.Seconds() != 30 {
		t.Fatalf("defaults have size %d and timeout %s", cfg.MaxSize, cfg.Timeout)
	}
	if len(cfg.AllowedSchemes) != 1 || cfg.AllowedSchemes[0] != "https" {
		t.Fatalf("allowed schemes = %v, want https only", cfg.AllowedSchemes)
	}
	for _, contentType := range []string{"image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon"} {
		if !contentTypeAllowed(contentType, cfg.AllowedTypes) {
			t.Errorf("default allowed types do not contain %s", contentType)
		}
	}
}

func TestValidateRemoteURLRejectsUnsafeURLs(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	resolver := resolverStub{
		"public.example.net": {net.ParseIP("93.184.216.34")},
		"mixed.example.net":  {net.ParseIP("93.184.216.34"), net.ParseIP("10.0.0.4")},
	}
	for _, rawURL := range []string{
		"http://public.example.net/logo.png",
		"https://user:password@public.example.net/logo.png",
		"https://localhost/logo.png",
		"https://service.local/logo.png",
		"https://printer.internal/logo.png",
		"https://single-label/logo.png",
		"https://127.0.0.1/logo.png",
		"https://[::1]/logo.png",
		"https://192.0.2.4/logo.png",
		"https://mixed.example.net/logo.png",
	} {
		if _, err := validateRemoteURL(context.Background(), rawURL, cfg, resolver); err == nil {
			t.Errorf("validateRemoteURL(%q) succeeded; want rejection", rawURL)
		}
	}
}

func TestValidateRemoteURLAllowsPublicHTTPSHost(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	resolver := resolverStub{"public.example.net": {net.ParseIP("93.184.216.34")}}
	parsed, err := validateRemoteURL(context.Background(), "https://public.example.net/logo.png", cfg, resolver)
	if err != nil {
		t.Fatalf("validateRemoteURL: %v", err)
	}
	if parsed.Hostname() != "public.example.net" {
		t.Fatalf("host = %q", parsed.Hostname())
	}
}

func TestValidateRemoteURLRejectsMalformedAuthoritiesAndDNSFailures(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	resolver := resolverStub{
		"empty.example.net": {nil},
	}
	for _, rawURL := range []string{
		"://bad", "https:opaque", "https:///missing-host", "https://example.com/path#fragment",
		"https://example.com:0/image.png", "https://example.com:65536/image.png",
	} {
		t.Run(rawURL, func(t *testing.T) {
			if _, err := validateRemoteURL(context.Background(), rawURL, cfg, resolver); err == nil {
				t.Fatalf("validateRemoteURL(%q) succeeded; want rejection", rawURL)
			}
		})
	}
	if _, err := validateRemoteURL(context.Background(), "https://example.net/image.png", cfg, failingResolver{}); err == nil || !strings.Contains(err.Error(), "DNS lookup failed") {
		t.Fatalf("DNS lookup error = %v, want safe lookup failure", err)
	}
	if _, err := validateRemoteURL(context.Background(), "https://empty.example.net/image.png", cfg, resolver); err == nil || !strings.Contains(err.Error(), "no addresses") {
		t.Fatalf("empty DNS result error = %v, want no-address error", err)
	}
}

func TestHostnameAndAddressValidationBoundaries(t *testing.T) {
	for host, want := range map[string]bool{
		"example.net": true, "EXAMPLE.NET": false, "a-b.example.net": true,
		"-bad.example.net": false, "bad-.example.net": false, "two..labels.net": false,
		"localhost": false, "host.localhost": false, "host.test": false,
		"host.invalid": false, "host.example": false,
		strings.Repeat("a", 64) + ".net": false,
	} {
		if got := validPublicHostname(host); got != want {
			t.Errorf("validPublicHostname(%q) = %v, want %v", host, got, want)
		}
	}
	for address, want := range map[string]bool{
		"93.184.216.34": true, "8.8.8.8": true, "10.0.0.1": false,
		"127.0.0.1": false, "169.254.1.1": false, "192.0.2.1": false,
		"198.18.0.1": false, "224.0.0.1": false, "::": false,
		"::1": false, "2001:db8::1": false, "2606:4700:4700::1111": true,
	} {
		if got := publicUnicastIP(net.ParseIP(address)); got != want {
			t.Errorf("publicUnicastIP(%q) = %v, want %v", address, got, want)
		}
	}
	if publicUnicastIP([]byte("not an IP")) {
		t.Fatal("publicUnicastIP accepted an invalid address")
	}
}

func TestFetchRemoteImageRequiresContextAndDefaultsUnsetConfig(t *testing.T) {
	var requestContext context.Context
	if _, _, err := fetchRemoteImage(requestContext, "https://example.net/image.png", FetchRemoteImageConfig{}, nil, nil); err == nil || !strings.Contains(err.Error(), "context is required") {
		t.Fatalf("nil-context error = %v, want required-context error", err)
	}
	cfg := withDefaults(FetchRemoteImageConfig{AllowedTypes: []string{"image/svg+xml"}, MaxSize: 20})
	if cfg.MaxSize != 20 || cfg.Timeout != defaultImageTimeout || len(cfg.AllowedTypes) != 1 || cfg.AllowedTypes[0] != "image/svg+xml" || len(cfg.AllowedSchemes) != 1 || cfg.AllowedSchemes[0] != "https" {
		t.Fatalf("withDefaults returned unexpected configuration: %+v", cfg)
	}
}

func TestSafeTransportRejectsUnresolvableAndPrivateTargets(t *testing.T) {
	for _, test := range []struct {
		name     string
		address  string
		resolver ipResolver
		want     string
	}{
		{name: "malformed address", address: "missing-port", resolver: resolverStub{}, want: "invalid remote address"},
		{name: "DNS error", address: "example.net:443", resolver: failingResolver{}, want: "DNS lookup failed"},
		{name: "private address", address: "private.example.net:443", resolver: resolverStub{"private.example.net": {net.ParseIP("10.0.0.2")}}, want: "non-public"},
		{name: "empty result", address: "empty.example.net:443", resolver: resolverStub{"empty.example.net": {}}, want: "no addresses"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := newSafeTransport(test.resolver).DialContext(context.Background(), "tcp", test.address)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("DialContext error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestFetchRemoteImageValidatesHeadersTypeAndBody(t *testing.T) {
	resolver := resolverStub{"public.example.net": {net.ParseIP("93.184.216.34")}}
	cfg := DefaultFetchRemoteImageConfig()
	var gotURL *url.URL
	transport := roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		gotURL = request.URL
		if got := request.Header.Get("User-Agent"); got != "postelyra/1.0" {
			t.Errorf("User-Agent = %q", got)
		}
		if got := request.Header.Get("Accept"); !strings.Contains(got, "image/png") || !strings.Contains(got, "image/jpeg") {
			t.Errorf("Accept = %q", got)
		}
		return imageResponse(http.StatusOK, "image/png; charset=binary", "image bytes"), nil
	})
	data, contentType, err := fetchRemoteImage(context.Background(), "https://public.example.net/logo.png", cfg, resolver, transport)
	if err != nil {
		t.Fatalf("fetchRemoteImage: %v", err)
	}
	if string(data) != "image bytes" || contentType != "image/png" || gotURL == nil || gotURL.Host != "public.example.net" {
		t.Fatalf("result data=%q type=%q url=%v", data, contentType, gotURL)
	}
}

func TestFetchRemoteImageRejectsStatusTypeAndOversize(t *testing.T) {
	resolver := resolverStub{"public.example.net": {net.ParseIP("93.184.216.34")}}
	cfg := DefaultFetchRemoteImageConfig()
	cfg.MaxSize = 4
	for _, test := range []struct {
		name        string
		status      int
		contentType string
		body        string
	}{
		{name: "status", status: http.StatusNotFound, contentType: "image/png", body: "x"},
		{name: "mime", status: http.StatusOK, contentType: "text/html", body: "x"},
		{name: "size", status: http.StatusOK, contentType: "image/png", body: "12345"},
	} {
		t.Run(test.name, func(t *testing.T) {
			transport := roundTripperFunc(func(*http.Request) (*http.Response, error) {
				return imageResponse(test.status, test.contentType, test.body), nil
			})
			if _, _, err := fetchRemoteImage(context.Background(), "https://public.example.net/logo.png", cfg, resolver, transport); err == nil {
				t.Fatal("fetchRemoteImage succeeded; want rejection")
			}
		})
	}
}

func TestFetchRemoteImageRevalidatesRedirectTarget(t *testing.T) {
	resolver := resolverStub{"public.example.net": {net.ParseIP("93.184.216.34")}}
	transport := roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		response := imageResponse(http.StatusFound, "", "")
		response.Header.Set("Location", "https://127.0.0.1/private.png")
		response.Request = request
		return response, nil
	})
	if _, _, err := fetchRemoteImage(context.Background(), "https://public.example.net/logo.png", DefaultFetchRemoteImageConfig(), resolver, transport); err == nil || !strings.Contains(err.Error(), "redirect blocked") {
		t.Fatalf("fetchRemoteImage error = %v, want blocked redirect", err)
	}
}

func TestFetchRemoteImageLimitsRedirects(t *testing.T) {
	resolver := resolverStub{"public.example.net": {net.ParseIP("93.184.216.34")}}
	transport := roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		response := imageResponse(http.StatusFound, "", "")
		response.Header.Set("Location", "/next")
		response.Request = request
		return response, nil
	})
	if _, _, err := fetchRemoteImage(context.Background(), "https://public.example.net/logo.png", DefaultFetchRemoteImageConfig(), resolver, transport); err == nil || !strings.Contains(err.Error(), "too many redirects") {
		t.Fatalf("fetchRemoteImage error = %v, want redirect limit", err)
	}
}

func imageResponse(status int, contentType, body string) *http.Response {
	response := &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
	if contentType != "" {
		response.Header.Set("Content-Type", contentType)
	}
	return response
}
