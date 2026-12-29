package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type Discovery struct {
	Success bool `json:"success"`
	Data    struct {
		AgentVersions   map[string]map[string]string `json:"agent_versions"`
		AgentMinVersion string                       `json:"agent_min_version"`
	} `json:"data"`
}

func (c *Client) Discover(ctx context.Context) (Discovery, error) {
	var discovery Discovery
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.Config.Server.Primary, "/")+"/api/autodiscover", nil)
	if err != nil {
		return discovery, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", c.Config.Lang)
	response, err := c.HTTP.Do(request)
	if err != nil {
		return discovery, err
	}
	if response.StatusCode != http.StatusOK {
		statusErr := agentErrorf("agent.cli.error.server_discovery_failed", "server discovery failed with HTTP {status}", map[string]string{"status": fmt.Sprint(response.StatusCode)}, nil)
		return discovery, errors.Join(statusErr, response.Body.Close())
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	closeErr := response.Body.Close()
	if err != nil || len(body) > 1<<20 {
		return discovery, errors.Join(errors.New("server discovery response is invalid"), err, closeErr)
	}
	if closeErr != nil {
		return discovery, agentErrorf("agent.cli.error.close_server_discovery_response", "close server discovery response", nil, closeErr)
	}
	if err := json.Unmarshal(body, &discovery); err != nil || !discovery.Success {
		return discovery, errors.New("server discovery response has an invalid schema")
	}
	return discovery, nil
}

func (c *Client) DownloadAgent(ctx context.Context, platform string) ([]byte, error) {
	base, err := c.scopeBase()
	if err != nil {
		return nil, err
	}
	target := base + "/agent/binaries/postelyra-agent-" + platform
	if !strings.HasPrefix(target, "https://") {
		return nil, errors.New("agent binary downloads require HTTPS")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+c.Token)
	request.Header.Set("Accept", "application/octet-stream")
	response, err := c.HTTP.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		statusErr := agentErrorf("agent.cli.error.agent_binary_download_failed", "agent binary download failed with HTTP {status}", map[string]string{"status": fmt.Sprint(response.StatusCode)}, nil)
		return nil, errors.Join(statusErr, response.Body.Close())
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (256<<20)+1))
	closeErr := response.Body.Close()
	if err != nil || len(body) == 0 || len(body) > 256<<20 {
		return nil, errors.Join(errors.New("downloaded agent binary is invalid"), err, closeErr)
	}
	if closeErr != nil {
		return nil, agentErrorf("agent.cli.error.close_agent_binary_response", "close Agent binary response", nil, closeErr)
	}
	return body, nil
}

func runUpdate(cfg Config, configDir, dataDir, logDir, version, action string, stdout, stderr io.Writer) (exitCode int) {
	if action == "" {
		action = "check"
	}
	if action != "check" && action != "yes" {
		return fail(stderr, errors.New("update action must be check or yes"))
	}
	if cfg.Auth.Token == "" {
		return fail(stderr, errors.New("agent update requires an enrolled token"))
	}
	logger, err := OpenAgentLogger(cfg.Log, logDir)
	if err != nil {
		return fail(stderr, err)
	}
	defer func() {
		if err := logger.Close(); err != nil {
			exitCode = fail(stderr, fmt.Errorf("close agent logger: %w", err))
		}
	}()
	client, err := NewClient(cfg, cfg.Auth.Token)
	if err != nil {
		return fail(stderr, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	discovery, err := client.Discover(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	platform := runtime.GOOS + "-" + runtime.GOARCH
	release, ok := discovery.Data.AgentVersions[platform]
	if !ok {
		return fail(stderr, errors.New("no agent release is published for this platform"))
	}
	targetVersion, checksum := release["version"], strings.ToLower(release["sha256"])
	if targetVersion == "" || len(checksum) != sha256.Size*2 {
		return fail(stderr, errors.New("published agent release metadata is invalid"))
	}
	if discovery.Data.AgentMinVersion != "" && newerVersion(targetVersion, discovery.Data.AgentMinVersion) {
		return fail(stderr, errors.New("published agent release is below the required minimum"))
	}
	if !newerVersion(version, targetVersion) && (discovery.Data.AgentMinVersion == "" || !newerVersion(version, discovery.Data.AgentMinVersion)) {
		_, _ = fmt.Fprintln(stdout, agentString(cfg.Lang, "agent.cli.update_current", "Agent is up to date."))
		return 0
	}
	if action == "check" {
		_, _ = fmt.Fprintln(stdout, agentFormat(cfg.Lang, "agent.cli.update_available", "Agent update available: {version}", map[string]string{"version": targetVersion}))
		return 0
	}
	if !strings.HasPrefix(cfg.Server.Primary, "https://") {
		return fail(stderr, errors.New("agent updates require an HTTPS server connection"))
	}
	logger.Info("agent update started", "event", "agent.update_started", "version", targetVersion)
	binary, err := client.DownloadAgent(ctx, platform)
	if err != nil {
		logger.Error("agent update failed", "event", "agent.update_failed", "reason", "download")
		return fail(stderr, err)
	}
	if !validAgentChecksum(binary, checksum) {
		logger.Warn("agent checksum invalid", "event", "agent.update_checksum_invalid")
		return fail(stderr, errors.New("downloaded agent checksum does not match server manifest"))
	}
	state, err := OpenState(dataDir)
	if err == nil {
		runtimeAgent := Runtime{Config: cfg, ConfigDir: configDir, State: state, Client: client, Version: version}
		flushErr := runtimeAgent.flushSamples(ctx)
		_ = state.Close()
		if flushErr != nil {
			logger.Error("agent update failed", "event", "agent.update_failed", "reason", "buffer_flush")
			return fail(stderr, errors.New("offline report buffer could not be flushed before update"))
		}
	} else if !os.IsNotExist(err) {
		logger.Error("agent update failed", "event", "agent.update_failed", "reason", "state_open")
		return fail(stderr, err)
	}
	if err := replaceAgentBinary(binary); err != nil {
		logger.Error("agent update failed", "event", "agent.update_failed", "reason", "replace")
		return fail(stderr, err)
	}
	logger.Info("agent update completed", "event", "agent.update_completed", "version", targetVersion)
	_, _ = fmt.Fprintln(stdout, agentString(cfg.Lang, "agent.cli.update_installed", "Agent update installed; service restart requested."))
	return 75
}

func replaceAgentBinary(contents []byte) (resultErr error) {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	info, err := os.Lstat(executable)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("agent executable path is a symlink")
	}
	if !info.Mode().IsRegular() {
		return errors.New("agent executable is not a regular file")
	}
	if err := rejectSymlinkPath(filepath.Dir(executable)); err != nil {
		return err
	}
	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	root := filepath.Join(os.TempDir(), "webappsgo", "postelyra", "runs", hex.EncodeToString(id[:]))
	if err := ensurePrivateDirectory(root); err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, os.RemoveAll(root)) }()
	staged := filepath.Join(root, "agent.update.tmp")
	if err := atomicPrivateWrite(staged, contents); err != nil {
		return err
	}
	return atomicReplaceAgentFile(staged, executable, info.Mode().Perm())
}

func atomicReplaceAgentFile(source, destination string, mode os.FileMode) (resultErr error) {
	info, err := os.Lstat(destination)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("agent replacement target must be a regular file")
	}
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, input.Close()) }()
	output, err := os.CreateTemp(filepath.Dir(destination), ".postelyra-agent-update-*")
	if err != nil {
		return err
	}
	temporary := output.Name()
	defer func() {
		if err := os.Remove(temporary); !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	if err := output.Chmod(mode); err != nil {
		return errors.Join(err, output.Close())
	}
	if _, err := io.Copy(output, input); err != nil {
		return errors.Join(err, output.Close())
	}
	if err := output.Sync(); err != nil {
		return errors.Join(err, output.Close())
	}
	if err := output.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, destination); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(destination))
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	return errors.Join(syncErr, closeErr)
}

func validAgentChecksum(contents []byte, expected string) bool {
	if len(expected) != sha256.Size*2 {
		return false
	}
	digest := sha256.Sum256(contents)
	return hex.EncodeToString(digest[:]) == strings.ToLower(expected)
}

func newerVersion(current, candidate string) bool {
	if current == candidate || candidate == "" {
		return false
	}
	if current == "devel" {
		return candidate != "devel"
	}
	if candidate == "devel" {
		return false
	}
	parse := func(value string) ([]int, bool) {
		value = strings.TrimPrefix(value, "v")
		parts := strings.Split(value, ".")
		if len(parts) != 3 {
			return nil, false
		}
		result := make([]int, 3)
		for i, part := range parts {
			n, err := strconv.Atoi(strings.SplitN(part, "-", 2)[0])
			if err != nil {
				return nil, false
			}
			result[i] = n
		}
		return result, true
	}
	a, okA := parse(current)
	b, okB := parse(candidate)
	if !okA || !okB {
		return false
	}
	for i := range a {
		if b[i] != a[i] {
			return b[i] > a[i]
		}
	}
	return strings.Contains(current, "-") && !strings.Contains(candidate, "-")
}
