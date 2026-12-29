package server

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/webappsgo/postelyra/src/config"
)

var loggedDomainEntries sync.Map
var unresolvedURLHostWarning sync.Once

// BuildURL constructs an absolute URL from the active configuration and request.
// It returns the root-relative path when no safe origin resolves.
func BuildURL(r *http.Request, path string) string {
	cfg := config.Get()
	if cfg == nil || r == nil {
		return normalizeURLPath(path)
	}
	return (&Server{cfg: cfg}).BuildURL(r, path)
}

// BuildAbsoluteURL constructs a request-aware absolute URL when an origin resolves.
func BuildAbsoluteURL(r *http.Request, path string) (string, bool) {
	if r == nil {
		return "", false
	}
	cfg := config.Get()
	if cfg == nil {
		return "", false
	}
	return (&Server{cfg: cfg}).BuildAbsoluteURL(r, path)
}

// BuildAbsoluteURL constructs an absolute URL from this server's request resolver.
func (s *Server) BuildAbsoluteURL(r *http.Request, path string) (string, bool) {
	if r == nil || s == nil || s.cfg == nil {
		return "", false
	}
	value := s.BuildURL(r, path)
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return "", false
	}
	return value, true
}

// BuildStartupURL constructs an absolute URL from startup-available settings only.
func BuildStartupURL(path string) (string, bool) {
	cfg := config.Get()
	if cfg == nil {
		return "", false
	}
	return (&Server{cfg: cfg}).BuildStartupURL(path)
}

// BuildStartupURL constructs an absolute URL from this server's startup resolver.
func (s *Server) BuildStartupURL(path string) (string, bool) {
	if s == nil || s.cfg == nil {
		return "", false
	}
	return buildStartupURLFromCandidates(s.BuildStartupURLs(s.cfg), path)
}

func buildStartupURLFromCandidates(candidates []string, path string) (string, bool) {
	if len(candidates) == 0 {
		return "", false
	}
	base := strings.TrimRight(candidates[0], "/")
	path = normalizeURLPath(path)
	if path == "/" {
		path = ""
	}
	return base + path, true
}

func normalizeURLPath(path string) string {
	if path == "" {
		return "/"
	}
	if !strings.HasPrefix(path, "/") {
		return "/" + path
	}
	return path
}

type originalPeerContextKey struct{}

func requestPeer(r *http.Request) net.IP {
	if peer, ok := r.Context().Value(originalPeerContextKey{}).(net.IP); ok {
		return peer
	}
	return parseRemoteIP(r.RemoteAddr)
}

func (s *Server) BuildURL(r *http.Request, path string) string {
	if r == nil || s == nil || s.cfg == nil {
		return normalizeURLPath(path)
	}
	torHost := s.torRequestHost(r)
	if torHost != "" {
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		return "http://" + torHost + path
	}
	i2pHost := s.i2pRequestHost(r)
	if i2pHost != "" {
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		return "http://" + i2pHost + path
	}
	prefix := s.requestPathPrefix(r)
	peer := requestPeer(r)
	trusted := peer != nil && addressTrusted(peer, s.cfg.Server.TrustedProxies)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	path = prefix + path
	if origin, ok := normalizedOrigin(s.cfg.Server.PublicOrigin); ok {
		return origin + path
	}
	domains := configuredDomains()
	learned := s.learnedURLDomains()
	for _, learnedHost := range learned {
		if host, _, ok := validURLHost(learnedHost); ok {
			domains = append(domains, host)
		}
	}
	if wildcard := inferURLWildcard(domains, learned); wildcard != "" {
		domains = append(domains, wildcard)
	}
	host := ""
	port := ""
	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	if trusted {
		for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			if candidate, candidatePort, ok := validURLHost(r.Header.Get(header)); ok && (publicURLHost(candidate) || localDevelopmentURLHost(candidate, s.cfg.Server.Mode)) {
				host, port = candidate, candidatePort
				break
			}
		}
		if value := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])); value == "http" || value == "https" {
			proto = value
		} else if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl")), "on") {
			proto = "https"
		} else if value := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Url-Scheme"))); value == "http" || value == "https" {
			proto = value
		}
		if candidate := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Port"), ",")[0]); validPort(candidate) {
			port = candidate
		}
	}
	if host == "" {
		if candidate, candidatePort, ok := validURLHost(r.Host); ok && (publicURLHost(candidate) || localDevelopmentURLHost(candidate, s.cfg.Server.Mode)) && (len(domains) == 0 || domainAllowed(candidate, domains)) {
			host, port = candidate, candidatePort
		}
	}
	if host == "" && len(domains) > 0 {
		host = domains[0]
	}
	if host == "" {
		for _, candidate := range []string{hostname(), os.Getenv("HOSTNAME")} {
			if parsed, _, ok := validURLHost(candidate); ok && publicURLHost(parsed) {
				host = parsed
				break
			}
		}
	}
	if host == "" && s.scheduler != nil {
		publicIPs := s.scheduler.PublicIPSnapshot()
		for _, candidate := range []string{publicIPs.IPv6, publicIPs.IPv4} {
			if parsed, _, ok := validURLHost(candidate); ok && publicURLHost(parsed) {
				host = parsed
				break
			}
		}
	}
	if host == "" {
		unresolvedURLHostWarning.Do(func() {
			slog.Warn("unable to resolve a public URL origin; absolute URL generation is disabled until server.public_origin, DOMAIN, or a trusted proxy host is available")
		})
		return path
	}
	if port == "" && trusted {
		port = strings.TrimSpace(r.Header.Get("X-Forwarded-Port"))
	}
	if port == "" {
		_, port, _ = validURLHost(r.Host)
	}
	if port == "" && s.cfg.Server.Port > 0 {
		port = strconv.Itoa(s.cfg.Server.Port)
	}
	if port == "80" && proto == "http" || port == "443" && proto == "https" {
		port = ""
	}
	if port != "" && validPort(port) {
		return fmt.Sprintf("%s://%s:%s%s", proto, host, port, path)
	}
	return fmt.Sprintf("%s://%s%s", proto, host, path)
}

func (s *Server) i2pRequestHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	service, _ := s.i2pServiceSnapshot()
	if service == nil {
		return ""
	}
	address := service.Status().EepsiteAddress
	if r.Context().Value(i2pRequestContextKey{}) == true {
		return address
	}
	host, _, valid := validURLHost(r.Host)
	if valid && strings.EqualFold(host, address) {
		return address
	}
	return ""
}

func (s *Server) torRequestHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	service, _ := s.torServiceSnapshot()
	if service == nil {
		return ""
	}
	address := service.OnionAddress()
	host, _, valid := validURLHost(r.Host)
	peer := requestPeer(r)
	if peer != nil && addressTrusted(peer, s.cfg.Server.TrustedProxies) {
		for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			if candidate, _, ok := validURLHost(r.Header.Get(header)); ok {
				host, valid = candidate, true
				break
			}
		}
	}
	if valid && strings.EqualFold(host, address) {
		return address
	}
	return ""
}

func (s *Server) contactEmailForRequest(r *http.Request) string {
	if s.torRequestHost(r) != "" {
		return strings.TrimSpace(s.torConfigSnapshot().ContactEmail)
	}
	return strings.TrimSpace(s.cfg.Server.Contact.Security.Email)
}

func (s *Server) BuildPath(r *http.Request, path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return s.requestPathPrefix(r) + path
}

func (s *Server) requestPathPrefix(r *http.Request) string {
	if requestPeer(r) == nil || !addressTrusted(requestPeer(r), s.cfg.Server.TrustedProxies) {
		return ""
	}
	for _, header := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
		candidate := strings.Trim(strings.TrimSpace(r.Header.Get(header)), "/")
		if candidate != "" && !strings.Contains(candidate, "..") && !strings.ContainsAny(candidate, "?#\\") {
			return "/" + candidate
		}
	}
	return ""
}

func hostname() string {
	value, _ := os.Hostname()
	return value
}

func (s *Server) learnedURLDomains() []string {
	if s == nil {
		return []string{}
	}
	s.urlResolverMu.RLock()
	if s.urlResolverLoaded {
		domains := append([]string(nil), s.urlResolverDomains...)
		s.urlResolverMu.RUnlock()
		return domains
	}
	s.urlResolverMu.RUnlock()
	s.refreshURLResolver()
	s.urlResolverMu.RLock()
	domains := append([]string(nil), s.urlResolverDomains...)
	s.urlResolverMu.RUnlock()
	return domains
}

func (s *Server) refreshURLResolver() {
	if s == nil {
		return
	}
	domains := s.detectedURLDomains()
	s.urlResolverMu.Lock()
	s.urlResolverDomains = append([]string(nil), domains...)
	s.urlResolverLoaded = true
	s.urlResolverMu.Unlock()
}

func (s *Server) generatedLinkBaseURL() string {
	if s == nil || s.cfg == nil {
		return ""
	}
	basePath := strings.TrimRight(s.cfg.Server.BaseURL, "/")
	if basePath == "/" {
		basePath = ""
	}
	if origin := strings.TrimSpace(s.cfg.Server.PublicOrigin); origin != "" {
		return strings.TrimRight(origin, "/") + basePath
	}
	domains := configuredDomains()
	if len(domains) == 0 {
		unresolvedURLHostWarning.Do(func() {
			slog.Warn("unable to resolve a public URL origin; absolute URL generation is disabled until server.public_origin, DOMAIN, or a trusted proxy host is available")
		})
		return ""
	}
	scheme := s.generatedLinkScheme()
	port := s.cfg.Server.Port
	if scheme == "https" && s.cfg.Server.HTTPSPort > 0 {
		port = s.cfg.Server.HTTPSPort
	}
	if scheme == "https" && port == 80 && s.cfg.Server.HTTPSPort == 0 {
		port = 443
	}
	if scheme == "http" && port == 443 {
		port = 80
	}
	base := scheme + "://" + domains[0]
	if port > 0 && (scheme != "http" || port != 80) && (scheme != "https" || port != 443) {
		base += ":" + strconv.Itoa(port)
	}
	return base + basePath
}

func (s *Server) generatedLinkScheme() string {
	if s == nil || s.cfg == nil {
		return "http"
	}
	if origin := strings.TrimSpace(s.cfg.Server.PublicOrigin); origin != "" {
		if parsed, err := url.Parse(origin); err == nil && parsed.Scheme == "https" {
			return "https"
		}
	}
	port := s.cfg.Server.Port
	if s.cfg.Server.HTTPSPort > 0 || bool(s.cfg.Server.SSL.Enabled) || port == 443 {
		return "https"
	}
	if s.db != nil && s.db.HasServerStore() {
		var learned string
		if err := serverRow(context.Background(), s.db, s.profileQuery(`SELECT scheme FROM learned_origins WHERE source='trusted_proxy' AND scheme IS NOT NULL ORDER BY observed_at DESC LIMIT 1`)).Scan(&learned); err == nil && (learned == "http" || learned == "https") {
			return learned
		}
	}
	return "http"
}

func configuredDomains() []string {
	var domains []string
	seen := map[string]struct{}{}
	for _, value := range strings.Split(os.Getenv("DOMAIN"), ",") {
		raw := strings.TrimSpace(value)
		if host, ok := normalizeDomainEntry(raw); ok {
			if raw != host {
				if _, loaded := loggedDomainEntries.LoadOrStore(raw, struct{}{}); !loaded {
					slog.Info("normalized DOMAIN entry", "entry", raw, "host", host)
				}
			}
			if _, exists := seen[host]; !exists {
				domains = append(domains, host)
				seen[host] = struct{}{}
			}
		} else if raw != "" {
			if _, loaded := loggedDomainEntries.LoadOrStore(raw, struct{}{}); !loaded {
				slog.Warn("invalid DOMAIN entry ignored", "entry", raw)
			}
		}
	}
	return domains
}

func (s *Server) isConfiguredURLHost(value string) bool {
	host, _, ok := validURLHost(value)
	if !ok {
		return false
	}
	domains := configuredDomains()
	learned := s.learnedURLDomains()
	if wildcard := inferURLWildcard(domains, learned); wildcard != "" {
		domains = append(domains, wildcard)
	}
	for _, learnedHost := range learned {
		if normalized, _, valid := validURLHost(learnedHost); valid {
			domains = append(domains, normalized)
		}
	}
	return domainAllowed(host, domains)
}

func normalizeDomainEntry(value string) (string, bool) {
	mode := ""
	if current := config.Get(); current != nil {
		mode = current.Server.Mode
	}
	host, ok := config.NormalizeDomainEntryForMode(value, mode)
	return host, ok && publicURLHost(host)
}

func publicURLHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return false
	}
	return true
}

func validURLHost(value string) (string, string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, " /\\?#@\r\n\t") {
		return "", "", false
	}
	parsed, err := url.Parse("//" + value)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil {
		return "", "", false
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if ip := net.ParseIP(host); ip == nil && host != "localhost" && !strings.HasSuffix(host, ".localhost") && !validDomain(host) && !strings.HasSuffix(host, ".onion") && !strings.HasSuffix(host, ".i2p") {
		return "", "", false
	}
	port := parsed.Port()
	if port != "" && !validPort(port) {
		return "", "", false
	}
	return host, port, true
}

func localDevelopmentURLHost(host, mode string) bool {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "" && mode != "development" && mode != "debug" {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validPort(value string) bool {
	port, err := strconv.Atoi(value)
	return err == nil && port > 0 && port <= 65535
}

func domainAllowed(host string, domains []string) bool {
	for _, domain := range domains {
		if strings.EqualFold(host, domain) || strings.HasPrefix(domain, "*.") && strings.HasSuffix(strings.ToLower(host), strings.TrimPrefix(domain, "*")) {
			return true
		}
	}
	return false
}
