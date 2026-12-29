package server

import (
	"context"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

// BuildStartupURLs resolves the origin using only startup-available values.
func BuildStartupURLs(cfg *config.Config) []string {
	return buildStartupURLs(cfg, "", 0)
}

// BuildStartupURLs resolves the startup host and any persisted proxy scheme.
func (s *Server) BuildStartupURLs(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	scheme, port := "", 0
	if origin, err := url.Parse(strings.TrimSpace(cfg.Server.PublicOrigin)); err == nil && (origin.Scheme == "http" || origin.Scheme == "https") {
		scheme = origin.Scheme
		if origin.Port() != "" {
			port, _ = strconv.Atoi(origin.Port())
		}
	} else if cfg.Server.HTTPSPort == 0 && !bool(cfg.Server.SSL.Enabled) && cfg.Server.Port != 443 && s != nil && s.db != nil && s.db.HasServerStore() {
		var learned string
		if err := serverRow(context.Background(), s.db, s.profileQuery(`SELECT scheme FROM learned_origins WHERE source='trusted_proxy' AND scheme IS NOT NULL ORDER BY observed_at DESC LIMIT 1`)).Scan(&learned); err == nil && (learned == "http" || learned == "https") {
			scheme = learned
		}
	}
	return buildStartupURLs(cfg, scheme, port)
}

func (s *Server) resolvedPublicHost() string {
	if domains := configuredDomains(); len(domains) > 0 {
		return domains[0]
	}
	for _, candidate := range []string{hostname(), osHostnameEnv()} {
		if host, _, ok := validURLHost(candidate); ok && publicURLHost(host) {
			return host
		}
	}
	if s != nil && s.scheduler != nil {
		publicIPs := s.scheduler.PublicIPSnapshot()
		for _, candidate := range []string{publicIPs.IPv6, publicIPs.IPv4} {
			if host, _, ok := validURLHost(candidate); ok && publicURLHost(host) {
				return host
			}
		}
	}
	return ""
}

func buildStartupURLs(cfg *config.Config, preferredScheme string, preferredPort int) []string {
	if cfg == nil {
		return nil
	}
	host := ""
	for _, candidate := range strings.Split(os.Getenv("DOMAIN"), ",") {
		candidate = strings.TrimSpace(candidate)
		if parsed, ok := startupHost(candidate, cfg.Server.Mode); ok && !strings.HasPrefix(candidate, "*.") {
			host = parsed
			break
		}
	}
	if host == "" {
		for _, candidate := range []string{hostname(), osHostnameEnv()} {
			if parsed, ok := startupHost(candidate, cfg.Server.Mode); ok {
				host = parsed
				break
			}
		}
	}
	addresses := publicStartupIPs()
	if host == "" {
		for _, candidate := range addresses {
			if candidate.To4() == nil {
				host = candidate.String()
				break
			}
		}
	}
	if host == "" {
		for _, candidate := range addresses {
			if candidate.To4() != nil {
				host = candidate.String()
				break
			}
		}
	}
	if host == "" {
		return nil
	}
	prefix := cfg.Server.BaseURL
	if prefix != "" && prefix != "/" {
		prefix = "/" + strings.Trim(prefix, "/")
	} else {
		prefix = ""
	}
	type listener struct {
		port  int
		proto string
	}
	ports := make([]listener, 0, 2)
	if cfg.Server.HTTPSPort > 0 {
		ports = append(ports, listener{cfg.Server.Port, "http"}, listener{cfg.Server.HTTPSPort, "https"})
	} else if preferredScheme != "" {
		port := cfg.Server.Port
		if preferredPort > 0 {
			port = preferredPort
		} else if preferredScheme == "https" && port == 80 {
			port = 443
		} else if preferredScheme == "http" && port == 443 {
			port = 80
		}
		ports = append(ports, listener{port, preferredScheme})
	} else if bool(cfg.Server.SSL.Enabled) || cfg.Server.Port == 443 {
		ports = append(ports, listener{cfg.Server.Port, "https"})
	} else {
		ports = append(ports, listener{cfg.Server.Port, "http"})
	}
	urls := make([]string, 0, len(ports))
	for _, listener := range ports {
		port := listener.port
		if port < 1 {
			if listener.proto == "https" {
				port = 443
			} else {
				port = 80
			}
		}
		address := net.JoinHostPort(host, strconv.Itoa(port))
		if port == 80 && listener.proto == "http" || port == 443 && listener.proto == "https" {
			address = host
			if strings.Contains(host, ":") {
				address = "[" + host + "]"
			}
		}
		urls = append(urls, listener.proto+"://"+address+prefix)
	}
	return urls
}

func publicStartupIPs() []net.IP {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var addresses []net.IP
	for _, address := range interfaces {
		var ip net.IP
		switch value := address.(type) {
		case *net.IPNet:
			ip = value.IP
		case *net.IPAddr:
			ip = value.IP
		}
		if ip == nil || !isPublicStartupIP(ip) {
			continue
		}
		addresses = append(addresses, ip)
	}
	return addresses
}

func isPublicStartupIP(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return false
	}
	blocked := []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"}
	for _, value := range blocked {
		_, network, err := net.ParseCIDR(value)
		if err == nil && network.Contains(ip) {
			return false
		}
	}
	return true
}

func osHostnameEnv() string {
	return strings.TrimSpace(os.Getenv("HOSTNAME"))
}

func startupHost(value, mode string) (string, bool) {
	host, ok := config.NormalizeDomainEntryForMode(value, mode)
	if !ok || strings.EqualFold(host, "localhost") || strings.HasSuffix(host, ".localhost") {
		return "", false
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return "", false
	}
	return host, true
}

// StartupNetworkAddresses waits briefly for already-started managers to publish
// their public address files, without waiting for overlay bootstrap.
func (s *Server) StartupNetworkAddresses() (string, string) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		onion, i2p := s.startupNetworkAddressSnapshot()
		torService, torState := s.torServiceSnapshot()
		_, i2pState := s.i2pServiceSnapshot()
		i2pEnabled := s.cfg.Server.I2P.Enabled != nil && bool(*s.cfg.Server.I2P.Enabled)
		torFinished := onion != "" || torService == nil && (torState == "no_provider" || torState == "error" || s.applicationPaths == nil)
		i2pFinished := i2p != "" || !i2pEnabled || i2pState == "no_provider" || i2pState == "error" || s.applicationPaths == nil
		if torFinished && i2pFinished {
			return onion, i2p
		}
		if time.Now().After(deadline) {
			return onion, i2p
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (s *Server) startupNetworkAddressSnapshot() (string, string) {
	onion, eepsite := "", ""
	torService, torState := s.torServiceSnapshot()
	if torService != nil {
		onion = strings.TrimSpace(torService.OnionAddress())
	}
	if onion == "" && s.applicationPaths != nil && torState != "no_provider" && torState != "error" {
		onion = readOverlayHostname(filepath.Join(s.applicationPaths.Data, "tor", "site", "hostname"), ".onion", 56)
	}
	if s.cfg.Server.I2P.Enabled != nil && bool(*s.cfg.Server.I2P.Enabled) {
		i2pService, i2pState := s.i2pServiceSnapshot()
		if i2pService != nil {
			eepsite = strings.TrimSpace(i2pService.Status().EepsiteAddress)
		}
		if eepsite == "" && s.applicationPaths != nil && i2pState != "no_provider" && i2pState != "error" {
			eepsite = readOverlayHostname(filepath.Join(s.applicationPaths.Data, "i2p", "site", "hostname"), ".b32.i2p", 52)
		}
	}
	return onion, eepsite
}

func (s *Server) watchOverlayHostname(ctx context.Context, path, suffix string, labelLength int, logAddress func(string)) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if suffix == ".onion" {
			_, state := s.torServiceSnapshot()
			if state == "no_provider" || state == "error" {
				return
			}
		} else {
			_, state := s.i2pServiceSnapshot()
			if state == "no_provider" || state == "error" || state == "disabled" {
				return
			}
		}
		if address := readOverlayHostname(path, suffix, labelLength); address != "" {
			logAddress(address)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func readOverlayHostname(path, suffix string, labelLength int) string {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 100 {
		return ""
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	address := strings.TrimSpace(string(content))
	label := strings.TrimSuffix(address, suffix)
	if label == address || len(label) != labelLength {
		return ""
	}
	for _, character := range label {
		if character < 'a' || character > 'z' {
			if character < '2' || character > '7' {
				return ""
			}
		}
	}
	return address
}

func (s *Server) logTorAddressOnce(address string) {
	address = strings.TrimSpace(address)
	if address == "" {
		return
	}
	s.torMu.Lock()
	if s.torAddressLogged == address {
		s.torMu.Unlock()
		return
	}
	s.torAddressLogged = address
	s.torMu.Unlock()
	if !strings.Contains(address, "://") {
		address = "http://" + address
	}
	log.Printf("[INFO] Tor: %s", address)
}

func (s *Server) logI2PAddressOnce(address string) {
	address = strings.TrimSpace(address)
	if address == "" {
		return
	}
	s.i2pMu.Lock()
	if s.i2pAddressLogged == address {
		s.i2pMu.Unlock()
		return
	}
	s.i2pAddressLogged = address
	s.i2pMu.Unlock()
	if !strings.Contains(address, "://") {
		address = "http://" + address
	}
	log.Printf("[INFO] I2P: %s", address)
}
