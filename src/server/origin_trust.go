package server

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

func (s *Server) isOwnOrigin(value string) bool {
	origin, ok := normalizedOrigin(value)
	if !ok || s == nil || s.cfg == nil {
		return false
	}
	if configured := strings.TrimSpace(s.cfg.Server.PublicOrigin); configured != "" {
		if candidate, valid := normalizedOrigin(configured); valid && candidate == origin {
			return true
		}
	}
	if service, _ := s.torServiceSnapshot(); service != nil && origin == "http://"+strings.ToLower(service.OnionAddress()) {
		return true
	}
	if service, _ := s.i2pServiceSnapshot(); service != nil && origin == "http://"+strings.ToLower(service.Status().EepsiteAddress) {
		return true
	}
	domains := configuredDomains()
	domains = append(domains, s.learnedURLDomains()...)
	if len(domains) != 0 || strings.TrimSpace(s.cfg.Server.PublicOrigin) != "" {
		return s.originMatchesHosts(origin, domains)
	}
	identity := []string{"localhost", "127.0.0.1", "::1", hostname()}
	if interfaces, err := net.Interfaces(); err == nil {
		for _, iface := range interfaces {
			addresses, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, address := range addresses {
				if ip, _, err := net.ParseCIDR(address.String()); err == nil {
					identity = append(identity, ip.String())
				}
			}
		}
	}
	return s.originMatchesHosts(origin, identity)
}

func (s *Server) originMatchesHosts(origin string, hosts []string) bool {
	for _, value := range hosts {
		host, port, ok := validURLHost(value)
		if !ok {
			continue
		}
		for _, listener := range s.ownOriginListeners() {
			if port != "" {
				listener.port = atoiPort(port)
			}
			candidate := makeOrigin(listener.scheme, host, listener.port)
			if candidate == origin {
				return true
			}
		}
	}
	return false
}

type originListener struct {
	scheme string
	port   int
}

func (s *Server) ownOriginListeners() []originListener {
	if s == nil || s.cfg == nil {
		return nil
	}
	settings := s.cfg.Server
	listeners := make([]originListener, 0, 2)
	if settings.HTTPSPort > 0 {
		listeners = append(listeners, originListener{scheme: "https", port: settings.HTTPSPort})
	}
	if settings.Port > 0 {
		scheme := "http"
		if bool(settings.SSL.Enabled) || settings.Port == 443 {
			scheme = "https"
		}
		listeners = append(listeners, originListener{scheme: scheme, port: settings.Port})
	}
	return listeners
}

func normalizedOrigin(value string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || !parsed.IsAbs() || parsed.Opaque != "" || parsed.User != nil || parsed.Hostname() == "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" && parsed.Path != "/" {
		return "", false
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	port := parsed.Port()
	if port != "" && !validPort(port) {
		return "", false
	}
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return makeOrigin(parsed.Scheme, host, atoiPort(port)), true
}

func makeOrigin(scheme, host string, port int) string {
	if net.ParseIP(host) != nil {
		host = "[" + host + "]"
	}
	if scheme == "https" && port == 443 || scheme == "http" && port == 80 {
		return scheme + "://" + strings.ToLower(host)
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port))
}

func atoiPort(value string) int {
	port, _ := strconv.Atoi(value)
	return port
}
