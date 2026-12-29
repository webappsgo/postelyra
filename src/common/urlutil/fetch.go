package urlutil

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultMaxImageSize = int64(10 * 1024 * 1024)
	defaultImageTimeout = 30 * time.Second
	maxImageRedirects   = 5
)

// FetchRemoteImageConfig configures remote image fetching.
type FetchRemoteImageConfig struct {
	MaxSize        int64
	Timeout        time.Duration
	AllowedTypes   []string
	AllowedSchemes []string
}

// DefaultFetchRemoteImageConfig returns bounded production defaults.
func DefaultFetchRemoteImageConfig() FetchRemoteImageConfig {
	return FetchRemoteImageConfig{
		MaxSize: defaultMaxImageSize,
		Timeout: defaultImageTimeout,
		AllowedTypes: []string{
			"image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon",
		},
		AllowedSchemes: []string{"https"},
	}
}

// ipResolver resolves a host using the context of the request. The package
// keeps this dependency internal so callers cannot accidentally weaken URL
// validation; tests inject it through fetchRemoteImage.
type ipResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

type defaultIPResolver struct{}

func (defaultIPResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// ValidateRemoteURL checks the URL scheme, authority, host name and every
// resolved address before a remote image request is made.
func ValidateRemoteURL(rawURL string, cfg FetchRemoteImageConfig) error {
	cfg = withDefaults(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()
	_, err := validateRemoteURL(ctx, rawURL, cfg, defaultIPResolver{})
	return err
}

// NewSafeHTTPSClient returns a bounded client that connects only to public
// addresses and never follows redirects to an unvalidated destination.
func NewSafeHTTPSClient(timeout time.Duration) *http.Client {
	if timeout <= 0 || timeout > 2*time.Minute {
		timeout = 15 * time.Second
	}
	return &http.Client{
		Transport: newSafeTransport(defaultIPResolver{}),
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func validateRemoteURL(ctx context.Context, rawURL string, cfg FetchRemoteImageConfig, resolver ipResolver) (*url.URL, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("URL must have a host and cannot include credentials or a fragment")
	}
	if !schemeAllowed(parsed.Scheme, cfg.AllowedSchemes) {
		return nil, fmt.Errorf("URL scheme %q is not allowed", parsed.Scheme)
	}
	if parsed.Port() != "" {
		port, err := strconv.Atoi(parsed.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("URL port is invalid")
		}
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if ip := net.ParseIP(host); ip != nil {
		if !publicUnicastIP(ip) {
			return nil, fmt.Errorf("URL host resolves to a non-public address")
		}
	} else if !validPublicHostname(host) {
		return nil, fmt.Errorf("URL host is invalid or internal")
	}
	ips, err := resolvePublicIPs(ctx, host, resolver)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("DNS lookup returned no addresses for %s", host)
	}
	for _, ip := range ips {
		if !publicUnicastIP(ip) {
			return nil, fmt.Errorf("URL host resolves to a non-public address")
		}
	}
	return parsed, nil
}

func schemeAllowed(scheme string, allowed []string) bool {
	for _, candidate := range allowed {
		if strings.EqualFold(scheme, candidate) {
			return true
		}
	}
	return false
}

func validPublicHostname(host string) bool {
	if host == "" || host == "localhost" || !strings.Contains(host, ".") {
		return false
	}
	if strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".test") ||
		strings.HasSuffix(host, ".invalid") || strings.HasSuffix(host, ".example") {
		return false
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if character != '-' && (character < 'a' || character > 'z') && (character < '0' || character > '9') {
				return false
			}
		}
	}
	return true
}

func resolvePublicIPs(ctx context.Context, host string, resolver ipResolver) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addresses, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("DNS lookup failed for %s", host)
	}
	ips := make([]net.IP, 0, len(addresses))
	for _, address := range addresses {
		if address.IP != nil {
			ips = append(ips, address.IP)
		}
	}
	return ips, nil
}

func publicUnicastIP(ip net.IP) bool {
	parsed, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	parsed = parsed.Unmap()
	if !parsed.IsValid() || !parsed.IsGlobalUnicast() || parsed.IsPrivate() || parsed.IsLoopback() ||
		parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() || parsed.IsMulticast() || parsed.IsUnspecified() {
		return false
	}
	for _, prefix := range nonPublicAddressPrefixes {
		if prefix.Contains(parsed) {
			return false
		}
	}
	return true
}

var nonPublicAddressPrefixes = func() []netip.Prefix {
	values := []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16",
	}
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefixes = append(prefixes, netip.MustParsePrefix(value))
	}
	return prefixes
}()

// FetchRemoteImage validates, downloads, and bounds a remote image response.
func FetchRemoteImage(ctx context.Context, rawURL string, cfg FetchRemoteImageConfig) ([]byte, string, error) {
	return fetchRemoteImage(ctx, rawURL, cfg, defaultIPResolver{}, nil)
}

func fetchRemoteImage(ctx context.Context, rawURL string, cfg FetchRemoteImageConfig, resolver ipResolver, roundTripper http.RoundTripper) ([]byte, string, error) {
	if ctx == nil {
		return nil, "", fmt.Errorf("request context is required")
	}
	cfg = withDefaults(cfg)
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	parsed, err := validateRemoteURL(ctx, rawURL, cfg, resolver)
	if err != nil {
		return nil, "", fmt.Errorf("URL validation failed: %w", err)
	}
	transport := roundTripper
	if transport == nil {
		transport = newSafeTransport(resolver)
	}
	client := &http.Client{
		Timeout:   cfg.Timeout,
		Transport: transport,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) > maxImageRedirects {
				return fmt.Errorf("too many redirects")
			}
			_, err := validateRemoteURL(request.Context(), request.URL.String(), cfg, resolver)
			if err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			return nil
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, "", fmt.Errorf("creating request: %w", err)
	}
	request.Header.Set("User-Agent", "postelyra/1.0")
	request.Header.Set("Accept", strings.Join(cfg.AllowedTypes, ", "))
	response, err := client.Do(request)
	if err != nil {
		return nil, "", fmt.Errorf("fetching URL: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("unexpected status: %d", response.StatusCode)
	}
	contentType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || !contentTypeAllowed(contentType, cfg.AllowedTypes) {
		return nil, "", fmt.Errorf("content type is not allowed")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, cfg.MaxSize+1))
	if err != nil {
		return nil, "", fmt.Errorf("reading response: %w", err)
	}
	if int64(len(data)) > cfg.MaxSize {
		return nil, "", fmt.Errorf("file exceeds the maximum size of %d bytes", cfg.MaxSize)
	}
	return data, contentType, nil
}

func withDefaults(cfg FetchRemoteImageConfig) FetchRemoteImageConfig {
	defaults := DefaultFetchRemoteImageConfig()
	if cfg.MaxSize <= 0 {
		cfg.MaxSize = defaults.MaxSize
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaults.Timeout
	}
	if cfg.AllowedTypes == nil {
		cfg.AllowedTypes = defaults.AllowedTypes
	}
	if cfg.AllowedSchemes == nil {
		cfg.AllowedSchemes = defaults.AllowedSchemes
	}
	return cfg
}

func contentTypeAllowed(contentType string, allowed []string) bool {
	for _, candidate := range allowed {
		if strings.EqualFold(contentType, strings.TrimSpace(candidate)) {
			return true
		}
	}
	return false
}

func newSafeTransport(resolver ipResolver) *http.Transport {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("invalid remote address")
			}
			ips, err := resolvePublicIPs(ctx, strings.ToLower(host), resolver)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("DNS lookup returned no addresses")
			}
			var dialErr error
			for _, ip := range ips {
				if !publicUnicastIP(ip) {
					return nil, fmt.Errorf("remote host resolved to a non-public address")
				}
				connection, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return connection, nil
				}
				dialErr = err
			}
			return nil, fmt.Errorf("connect to remote image host: %w", dialErr)
		},
	}
}
