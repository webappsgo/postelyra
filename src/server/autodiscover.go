package server

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/postelyra/src/logger"
	"github.com/webappsgo/postelyra/src/paths"
)

type autodiscoverAPIInfo struct {
	CurrentVersion string `json:"current_version"`
}

type autodiscoverResponse struct {
	API           autodiscoverAPIInfo          `json:"api"`
	Name          string                       `json:"name"`
	Version       string                       `json:"version"`
	URLs          []string                     `json:"urls"`
	Onion         string                       `json:"onion,omitempty"`
	I2P           string                       `json:"i2p,omitempty"`
	CLIVersions   map[string]map[string]string `json:"cli_versions"`
	CLIMinVersion string                       `json:"cli_min_version"`
	AgentVersions map[string]map[string]string `json:"agent_versions"`
	AgentMinVersion string                     `json:"agent_min_version"`
}

func (s *Server) handleAutodiscover(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": s.autodiscoverData(r)})
}

func (s *Server) autodiscoverData(r *http.Request) autodiscoverResponse {
	version := strings.TrimPrefix(s.apiBasePath(), "/api/")
	if version == "" {
		version = "v1"
	}
	data := autodiscoverResponse{
		API:           autodiscoverAPIInfo{CurrentVersion: version},
		Name:          "postelyra",
		Version:       currentBuild.Version,
		URLs:          publicOrigins(s, r),
		CLIVersions:   map[string]map[string]string{},
		CLIMinVersion: s.cfg.Server.Update.CLIMinVersion,
		AgentVersions: map[string]map[string]string{},
		AgentMinVersion: s.cfg.Server.Update.AgentMinVersion,
	}
	dataDir := paths.GetDefaultPaths().Data
	if s.applicationPaths != nil && s.applicationPaths.Data != "" {
		dataDir = s.applicationPaths.Data
	}
	data.CLIVersions = readClientReleaseVersions(filepath.Join(dataDir, "cli"), "postelyra-cli-")
	data.AgentVersions = s.verifiedAgentVersions()
	if s.torRequestHost(r) != "" || s.i2pRequestHost(r) != "" {
		data.URLs = []string{}
	}
	onion, i2p := s.startupNetworkAddressSnapshot()
	if s.torConfigSnapshot().Expose {
		data.Onion = onion
	}
	if s.cfg.Server.I2P.Enabled != nil && bool(*s.cfg.Server.I2P.Enabled) && s.cfg.Server.I2P.Expose {
		data.I2P = i2p
	}
	return data
}

func publicOrigins(s *Server, r *http.Request) []string {
	seen := make(map[string]struct{})
	origins := make([]string, 0, 1+len(configuredDomains()))
	add := func(origin string) {
		parsed, err := url.Parse(origin)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return
		}
		host, _, ok := validURLHost(parsed.Host)
		if !ok || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") {
			return
		}
		origin = parsed.Scheme + "://" + parsed.Host
		if _, ok := seen[origin]; ok {
			return
		}
		seen[origin] = struct{}{}
		origins = append(origins, origin)
	}
	requestScheme, requestHost := requestOrigin(s, r)
	if requestHost != "" {
		add(requestScheme + "://" + requestHost)
	}
	for _, value := range strings.Split(os.Getenv("DOMAIN"), ",") {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		candidate := value
		if !strings.Contains(candidate, "://") {
			candidate = requestScheme + "://" + candidate
		}
		parsed, err := url.Parse(candidate)
		if err != nil || parsed.User != nil {
			continue
		}
		host, port, ok := validURLHost(parsed.Host)
		if !ok || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") {
			continue
		}
		if port != "" {
			host = net.JoinHostPort(host, port)
		}
		add(parsed.Scheme + "://" + host)
	}
	return origins
}

func requestOrigin(s *Server, r *http.Request) (string, string) {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.URL.Scheme, "https") {
		scheme = "https"
	} else if strings.EqualFold(r.URL.Scheme, "http") {
		scheme = "http"
	}
	hostValue := r.Host
	peer := requestPeer(r)
	if peer != nil && addressTrusted(peer, s.cfg.Server.TrustedProxies) {
		if forwardedHost := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); forwardedHost != "" {
			hostValue = forwardedHost
		}
		forwardedProto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
		if forwardedProto == "http" || forwardedProto == "https" {
			scheme = forwardedProto
		}
	}
	host, port, ok := validURLHost(hostValue)
	if !ok || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") {
		return scheme, ""
	}
	if port == "80" && scheme == "http" || port == "443" && scheme == "https" {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	}
	return scheme, host
}

func readClientReleaseVersions(directory, prefix string) map[string]map[string]string {
	versions := make(map[string]map[string]string)
	versionBytes, err := os.ReadFile(filepath.Join(directory, "version.txt"))
	if err != nil {
		return versions
	}
	version := strings.TrimSpace(string(versionBytes))
	if version == "" || strings.ContainsAny(version, "\r\n") {
		return versions
	}
	checksums := make(map[string]string)
	manifest, err := os.Open(filepath.Join(directory, "sha256.txt"))
	if err != nil {
		return versions
	}
	scanner := bufio.NewScanner(manifest)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 || len(fields[0]) != sha256.Size*2 {
			continue
		}
		filename := strings.TrimLeft(fields[1], "*")
		if filepath.Base(filename) == filename {
			checksums[filename] = strings.ToLower(fields[0])
		}
	}
	if err := manifest.Close(); err != nil {
		logger.Warn("could not close client release checksum manifest")
	}
	if scanner.Err() != nil {
		return versions
	}
	files, err := filepath.Glob(filepath.Join(directory, prefix+"*"))
	if err != nil {
		return versions
	}
	for _, filename := range files {
		base := filepath.Base(filename)
		platform := strings.TrimPrefix(base, prefix)
		platform = strings.TrimSuffix(platform, ".exe")
		if !validClientPlatform(platform) {
			continue
		}
		info, err := os.Lstat(filename)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		expected, ok := checksums[base]
		if !ok {
			continue
		}
		file, err := os.Open(filename)
		if err != nil {
			continue
		}
		hash := sha256.New()
		_, copyErr := io.Copy(hash, file)
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil {
			continue
		}
		actual := hex.EncodeToString(hash.Sum(nil))
		if actual != expected {
			logger.Warn("client release checksum mismatch; binary omitted: " + base)
			continue
		}
		versions[platform] = map[string]string{"version": version, "sha256": actual}
	}
	return versions
}

func validClientPlatform(platform string) bool {
	parts := strings.Split(platform, "-")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return false
	}
	for _, part := range parts {
		for _, r := range part {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
			default:
				return false
			}
		}
	}
	return strings.Join(parts, "-") == platform
}
