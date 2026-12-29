package server

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func httpRedirectHandler(next http.Handler, fqdn string, httpsPort int, bypass ...func(*http.Request) bool) http.Handler {
	allowed := map[string]struct{}{normalizeRequestHost(fqdn): {}}
	for _, domain := range configuredDomains() {
		host := normalizeRequestHost(domain)
		if host != "" {
			allowed[host] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		overlayRequest := len(bypass) > 0 && bypass[0](r)
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") || requestPeerIsLoopback(r.RemoteAddr) || overlayRequest {
			next.ServeHTTP(w, r)
			return
		}
		host := normalizeRequestHost(r.Host)
		if _, ok := allowed[host]; !ok || host == "" {
			host = normalizeRequestHost(fqdn)
		}
		if host == "" {
			http.Error(w, "HTTPS host is unavailable", http.StatusServiceUnavailable)
			return
		}
		if httpsPort != 443 {
			host = net.JoinHostPort(host, strconv.Itoa(httpsPort))
		}
		target := (&url.URL{Scheme: "https", Host: host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}).String()
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})
}

func requestPeerIsLoopback(remoteAddress string) bool {
	host, _, err := net.SplitHostPort(remoteAddress)
	if err != nil {
		host = remoteAddress
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
