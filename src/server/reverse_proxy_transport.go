package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type proxyIPResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

type proxyContextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type systemProxyResolver struct{}

func (systemProxyResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

type systemProxyDialer struct {
	dialer net.Dialer
}

func (d systemProxyDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dialer.DialContext(ctx, network, address)
}

func parseReverseProxyUpstream(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("upstream URL must use HTTP or HTTPS")
	}
	if u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("upstream URL must not contain user information, query parameters, or a fragment")
	}
	if u.Path != "" && u.Path != "/" || u.RawPath != "" {
		return nil, fmt.Errorf("upstream URL must not contain a base path")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !validProxyHost(host) {
		return nil, fmt.Errorf("upstream URL must contain a valid hostname")
	}
	port := u.Port()
	if port != "" {
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return nil, fmt.Errorf("upstream URL contains an invalid port")
		}
	}
	if strings.Contains(host, ":") {
		if port == "" {
			u.Host = "[" + host + "]"
		} else {
			u.Host = net.JoinHostPort(host, port)
		}
	} else if port == "" {
		u.Host = host
	} else {
		u.Host = net.JoinHostPort(host, port)
	}
	u.Path = ""
	u.RawPath = ""
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u, nil
}

func validProxyHost(host string) bool {
	if host == "" || strings.ContainsAny(host, "%\\/@?#\t\r\n ") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			switch {
			case character >= 'a' && character <= 'z':
			case character >= '0' && character <= '9':
			case character == '-':
			default:
				return false
			}
		}
	}
	return true
}

func newReverseProxyTransport() *http.Transport {
	return newReverseProxyTransportWith(systemProxyResolver{}, systemProxyDialer{dialer: net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}})
}

func newReverseProxyTransportWith(resolver proxyIPResolver, dialer proxyContextDialer) *http.Transport {
	if resolver == nil {
		resolver = systemProxyResolver{}
	}
	if dialer == nil {
		dialer = systemProxyDialer{dialer: net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}}
	}
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            privateUpstreamDialContext(resolver, dialer),
		ForceAttemptHTTP2:      true,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  30 * time.Second,
		ExpectContinueTimeout:  1 * time.Second,
		IdleConnTimeout:        90 * time.Second,
		MaxIdleConns:           100,
		MaxIdleConnsPerHost:    10,
		MaxConnsPerHost:        100,
		DisableCompression:     true,
		DisableKeepAlives:      false,
		MaxResponseHeaderBytes: 1 << 20,
	}
}

func privateUpstreamDialContext(resolver proxyIPResolver, dialer proxyContextDialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid upstream address")
		}
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return nil, fmt.Errorf("invalid upstream port")
		}
		dialContext, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		ips, err := resolvePrivateProxyIPs(dialContext, resolver, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			if network == "tcp4" && ip.To4() == nil || network == "tcp6" && ip.To4() != nil {
				continue
			}
			conn, dialErr := dialer.DialContext(dialContext, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr != nil {
			return nil, fmt.Errorf("could not connect to validated private upstream")
		}
		return nil, fmt.Errorf("no address matched the upstream network")
	}
}

func resolvePrivateProxyIPs(ctx context.Context, resolver proxyIPResolver, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if !isAllowedPrivateProxyIP(ip) {
			return nil, fmt.Errorf("upstream address is outside permitted private networks")
		}
		return []net.IP{append(net.IP(nil), proxyIPBytes(ip)...)}, nil
	}
	addresses, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("could not resolve upstream hostname")
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("upstream hostname returned no addresses")
	}
	ips := make([]net.IP, 0, len(addresses))
	for _, address := range addresses {
		ip := proxyIPBytes(address.IP)
		if address.Zone != "" || !isAllowedPrivateProxyIP(ip) {
			return nil, fmt.Errorf("upstream hostname resolves outside permitted private networks")
		}
		ips = append(ips, append(net.IP(nil), ip...))
	}
	return ips, nil
}

func isAllowedPrivateProxyIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	ip = proxyIPBytes(ip)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if ip.To4() != nil {
		return ip.IsLoopback() || ip.IsPrivate()
	}
	if ip.IsLoopback() {
		return true
	}
	return ip[0]&0xfe == 0xfc
}

func proxyIPBytes(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip.To16()
}
