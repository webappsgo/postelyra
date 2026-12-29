package tor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"filippo.io/edwards25519"
	"github.com/cretz/bine/control"
	"github.com/pires/go-proxyproto"
	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/paths"
	"golang.org/x/net/proxy"
)

var controlPortPattern = regexp.MustCompile(`^PORT=(127\.0\.0\.1:[1-9][0-9]{0,4})\n$`)
var onionPattern = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)

var ErrBinaryNotFound = errors.New("tor binary not found")

// Service owns the Tor child process and its app-specific hidden service.
type Service struct {
	mu                sync.RWMutex
	lifecycleMu       sync.Mutex
	controlMu         sync.Mutex
	cmd               *exec.Cmd
	control           *control.Conn
	controlNetConn    net.Conn
	processDone       chan struct{}
	stderr            *tailBuffer
	backend           net.Listener
	backendPort       int
	binary            string
	onionAddress      string
	startedAt         time.Time
	config            config.TorConfig
	configDirectory   string
	dataDirectory     string
	logDirectory      string
	dialer            proxy.ContextDialer
	outboundTransport *http.Transport
	binaryVersion     string
	vanityJob         *vanityJob
	vanityFound       func(string)
}

type vanityJob struct {
	prefix      string
	workers     int
	cancel      context.CancelFunc
	done        chan struct{}
	started     time.Time
	finished    time.Time
	result      string
	state       string
	attempts    atomic.Uint64
	lastAttempt uint64
	lastSample  time.Time
	rate        uint64
}

// VanityStatus is safe progress data for authenticated operators.
type VanityStatus struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Attempts       uint64   `json:"attempts,omitempty"`
	Rate           uint64   `json:"rate,omitempty"`
	ElapsedSeconds int64    `json:"elapsed_seconds"`
	Candidates     []string `json:"candidates"`
}

// Status is the safe operator-facing Tor lifecycle snapshot.
type Status struct {
	State          string `json:"state"`
	BinaryPath     string `json:"binary_path"`
	BinaryVersion  string `json:"binary_version"`
	OnionAddress   string `json:"onion_address"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
	CircuitsActive int    `json:"circuits_active"`
}

type tailBuffer struct {
	mu    sync.Mutex
	value []byte
}

func (b *tailBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.value = append(b.value, data...)
	if len(b.value) > 16*1024 {
		b.value = append([]byte(nil), b.value[len(b.value)-16*1024:]...)
	}
	return len(data), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.value))
}

// Start starts an app-owned Tor process and returns its dedicated PROXY backend listener.
func Start(ctx context.Context, settings config.TorConfig, appPaths *paths.Paths) (*Service, net.Listener, error) {
	if appPaths == nil {
		return nil, nil, errors.New("application paths are unavailable")
	}
	binary, err := resolveBinary(settings.Binary)
	if err != nil {
		return nil, nil, err
	}
	configDir := filepath.Join(appPaths.Config, "tor")
	dataDir := filepath.Join(appPaths.Data, "tor")
	logDir := appPaths.Log
	for _, directory := range []string{configDir, dataDir, filepath.Join(dataDir, "site")} {
		if err := ensurePrivateDirectory(directory); err != nil {
			return nil, nil, fmt.Errorf("prepare Tor directory: %w", err)
		}
	}
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, fmt.Errorf("allocate Tor backend listener: %w", err)
	}
	backendPort := backend.Addr().(*net.TCPAddr).Port
	proxyBackend := &proxyproto.Listener{Listener: backend}
	service := &Service{
		backend: proxyBackend, backendPort: backendPort, binary: binary,
		startedAt: time.Now().UTC(), config: settings, configDirectory: configDir,
		dataDirectory: dataDir, logDirectory: logDir,
	}
	if err := service.startChild(ctx); err != nil {
		_ = proxyBackend.Close()
		return nil, nil, err
	}
	return service, proxyBackend, nil
}

func resolveBinary(configured string) (string, error) {
	if configured != "" {
		info, err := os.Stat(configured)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
			return "", errors.New("configured tor binary is unavailable")
		}
		return configured, nil
	}
	for _, candidate := range []string{"/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor", "/opt/homebrew/bin/tor"} {
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	if binary, err := exec.LookPath("tor"); err == nil {
		return binary, nil
	}
	return "", ErrBinaryNotFound
}

func (s *Service) startChild(ctx context.Context) error {
	controlFile := filepath.Join(s.dataDirectory, "control_port")
	if err := os.Remove(controlFile); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale Tor control port file: %w", err)
	}
	hiddenServiceDir := filepath.Join(s.dataDirectory, "site")
	torrc := generateTorrc(s.config, hiddenServiceDir, s.dataDirectory, s.logDirectory, s.backendPort, os.Getpid())
	torrcPath := filepath.Join(s.configDirectory, "torrc")
	if err := writePrivateFile(torrcPath, []byte(torrc)); err != nil {
		return fmt.Errorf("write Tor configuration: %w", err)
	}
	if err := ensurePrivateDirectory(hiddenServiceDir); err != nil {
		return fmt.Errorf("prepare Tor hidden service directory: %w", err)
	}
	s.stderr = &tailBuffer{}
	s.cmd = exec.Command(s.binary, "-f", torrcPath)
	setParentDeathSignal(s.cmd)
	s.cmd.Stdout = io.Discard
	s.cmd.Stderr = s.stderr
	if err := s.cmd.Start(); err != nil {
		return fmt.Errorf("start Tor process: %w", err)
	}
	s.processDone = make(chan struct{})
	go func() {
		_ = s.cmd.Wait()
		close(s.processDone)
	}()
	startupCtx, cancel := context.WithTimeout(ctx, time.Duration(s.config.StartupTimeout)*time.Second)
	controlAddress, err := waitControlPort(startupCtx, controlFile, s.processDone, s.stderr)
	if err != nil {
		cancel()
		_ = s.closeProcessContext(ctx)
		return fmt.Errorf("tor control listener did not start: %w", err)
	}
	connection, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(startupCtx, "tcp", controlAddress)
	cancel()
	if err != nil {
		_ = s.closeProcessContext(ctx)
		return fmt.Errorf("connect to Tor control listener: %w", err)
	}
	controlConnection := control.NewConn(textproto.NewConn(connection))
	s.mu.Lock()
	s.control = controlConnection
	s.controlNetConn = connection
	s.mu.Unlock()
	if err := controlConnection.Authenticate(""); err != nil {
		_ = s.closeProcessContext(ctx)
		return fmt.Errorf("authenticate to Tor control listener: %w", err)
	}
	bootstrapCtx, cancelBootstrap := context.WithTimeout(ctx, time.Duration(s.config.BootstrapTimeout)*time.Second)
	defer cancelBootstrap()
	if err := s.bootstrap(bootstrapCtx); err != nil {
		_ = s.closeProcessContext(ctx)
		return err
	}
	hostnamePath := filepath.Join(hiddenServiceDir, "hostname")
	address, err := waitHostname(bootstrapCtx, hostnamePath)
	if err != nil {
		_ = s.closeProcessContext(ctx)
		return err
	}
	for _, path := range []string{
		hostnamePath,
		filepath.Join(hiddenServiceDir, "hs_ed25519_secret_key"),
		filepath.Join(hiddenServiceDir, "hs_ed25519_public_key"),
		filepath.Join(s.dataDirectory, "tor.pid"),
		filepath.Join(s.logDirectory, "tor.log"),
	} {
		if _, statErr := os.Lstat(path); statErr == nil {
			if err := enforcePrivateFile(path); err != nil {
				_ = s.closeProcessContext(ctx)
				return fmt.Errorf("secure Tor file %s: %w", filepath.Base(path), err)
			}
		} else if !os.IsNotExist(statErr) {
			_ = s.closeProcessContext(ctx)
			return fmt.Errorf("inspect Tor file %s: %w", filepath.Base(path), statErr)
		}
	}
	s.mu.Lock()
	s.onionAddress = address
	s.mu.Unlock()
	if s.config.UseNetwork || s.config.AllowUserPreference != nil && bool(*s.config.AllowUserPreference) {
		if info, err := s.control.GetInfo("net/listeners/socks"); err == nil {
			for _, item := range info {
				if item.Key != "net/listeners/socks" {
					continue
				}
				for _, listener := range strings.Fields(strings.Trim(item.Val, "\"")) {
					candidate := strings.Trim(listener, "\"[]")
					if !strings.HasPrefix(candidate, "127.0.0.1:") {
						continue
					}
					dialer, dialerErr := proxy.SOCKS5("tcp", candidate, nil, proxy.Direct)
					if dialerErr == nil {
						if contextDialer, ok := dialer.(proxy.ContextDialer); ok {
							s.mu.Lock()
							s.dialer = contextDialer
							s.outboundTransport = &http.Transport{DialContext: contextDialer.DialContext}
							s.mu.Unlock()
							break
						}
					}
				}
			}
		}
	}
	if output, err := exec.CommandContext(ctx, s.binary, "--version").Output(); err == nil {
		s.mu.Lock()
		s.binaryVersion = strings.TrimSpace(string(output))
		s.mu.Unlock()
	}
	return nil
}

func generateTorrc(settings config.TorConfig, hiddenServiceDir, dataDir, logDir string, backendPort, ownerPID int) string {
	socksPort := "0"
	if settings.UseNetwork || settings.AllowUserPreference != nil && bool(*settings.AllowUserPreference) {
		socksPort = "127.0.0.1:auto"
	}
	safeLogging := "0"
	if settings.SafeLogging != nil && bool(*settings.SafeLogging) {
		safeLogging = "1"
	}
	closeStreams := "0"
	if settings.CloseCircuitOnStreamLimit != nil && bool(*settings.CloseCircuitOnStreamLimit) {
		closeStreams = "1"
	}
	return strings.Join([]string{
		"DataDirectory " + dataDir,
		"ControlPort 127.0.0.1:auto",
		"ControlPortWriteToFile " + filepath.Join(dataDir, "control_port"),
		"CookieAuthentication 1",
		"DisableNetwork 1",
		fmt.Sprintf("__OwningControllerProcess %d", ownerPID),
		"SafeLogging " + safeLogging,
		"Log notice file " + filepath.Join(logDir, "tor.log"),
		"SocksPort " + socksPort,
		"SocksPolicy accept 127.0.0.1",
		"ExitRelay 0",
		"ExitPolicy reject *:*",
		"ORPort 0",
		"PublishServerDescriptor 0",
		"DirPort 0",
		fmt.Sprintf("MaxClientCircuitsPending %d", settings.MaxCircuits),
		fmt.Sprintf("CircuitBuildTimeout %d", settings.CircuitTimeout),
		"BandwidthRate " + strings.TrimSpace(settings.BandwidthRate),
		"BandwidthBurst " + strings.TrimSpace(settings.BandwidthBurst),
		"HiddenServiceDir " + hiddenServiceDir,
		"HiddenServiceExportCircuitID haproxy",
		"HiddenServiceVersion 3",
		fmt.Sprintf("HiddenServicePort %d 127.0.0.1:%d", settings.VirtualPort, backendPort),
		fmt.Sprintf("HiddenServiceNumIntroductionPoints %d", settings.NumIntroPoints),
		fmt.Sprintf("HiddenServiceMaxStreams %d", settings.MaxStreamsPerCircuit),
		"HiddenServiceMaxStreamsCloseCircuit " + closeStreams,
		"",
	}, "\n")
}

func (s *Service) bootstrap(ctx context.Context) error {
	events := make(chan control.Event, 32)
	if err := s.control.AddEventListener(events, control.EventCode("STATUS_CLIENT"), control.EventCode("HS_DESC")); err != nil {
		return fmt.Errorf("subscribe to Tor status events: %w", err)
	}
	eventContext, cancelEvents := context.WithCancel(ctx)
	defer cancelEvents()
	go func() {
		for {
			select {
			case <-eventContext.Done():
				return
			case <-events:
			}
		}
	}()
	go func() { _ = s.control.HandleEvents(eventContext) }()
	if err := s.control.SetConf(&control.KeyVal{Key: "DisableNetwork", Val: "0"}); err != nil {
		return fmt.Errorf("enable Tor network: %w", err)
	}
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		info, err := s.control.GetInfo("status/bootstrap-phase")
		if err == nil {
			for _, item := range info {
				if item.Key == "status/bootstrap-phase" && strings.Contains(item.Val, "PROGRESS=100") {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("tor bootstrap timed out")
		case <-ticker.C:
		}
	}
}

func waitControlPort(ctx context.Context, path string, processDone <-chan struct{}, stderr *tailBuffer) (string, error) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-processDone:
			return "", fmt.Errorf("tor process exited before control startup: %s", stderr.String())
		default:
		}
		if content, err := os.ReadFile(path); err == nil {
			if match := controlPortPattern.FindSubmatch(content); match != nil {
				return string(match[1]), nil
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-processDone:
			return "", fmt.Errorf("tor process exited before control startup: %s", stderr.String())
		case <-ticker.C:
		}
	}
}

func waitHostname(ctx context.Context, path string) (string, error) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if content, err := os.ReadFile(path); err == nil {
			address := strings.TrimSpace(string(content))
			if onionPattern.MatchString(address) {
				return address, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", errors.New("tor hostname was not ready before bootstrap timeout")
		case <-ticker.C:
		}
	}
}

// Status returns a public-safe, live operator status summary.
func (s *Service) Status() Status {
	result := s.StatusSnapshot()
	s.mu.RLock()
	ctrl := s.control
	controlConnection := s.controlNetConn
	s.mu.RUnlock()
	if ctrl == nil || result.State == "error" {
		result.State = "error"
		return result
	}
	s.controlMu.Lock()
	if controlConnection != nil {
		_ = controlConnection.SetDeadline(time.Now().Add(5 * time.Second))
		defer func() {
			common.ReportCleanupError("reset Tor control deadline", controlConnection.SetDeadline(time.Time{}))
		}()
	}
	info, err := ctrl.GetInfo("circuit-status")
	s.controlMu.Unlock()
	if err == nil {
		for _, item := range info {
			if item.Key == "circuit-status" {
				for _, line := range strings.Split(item.Val, "\n") {
					if strings.Contains(line, " BUILT ") {
						result.CircuitsActive++
					}
				}
			}
		}
	}
	return result
}

// StatusSnapshot returns the last known process identity without querying Tor.
func (s *Service) StatusSnapshot() Status {
	if s == nil {
		return Status{State: "error"}
	}
	s.mu.RLock()
	address := s.onionAddress
	startedAt := s.startedAt
	ctrl := s.control
	processDone := s.processDone
	name := s.binary
	version := s.binaryVersion
	s.mu.RUnlock()
	result := Status{State: "connected", BinaryPath: name, BinaryVersion: version, OnionAddress: address}
	if !startedAt.IsZero() {
		result.UptimeSeconds = int64(time.Since(startedAt).Seconds())
	}
	if ctrl == nil || processDone == nil {
		result.State = "error"
	}
	select {
	case <-processDone:
		result.State = "error"
	default:
	}
	return result
}

// Check verifies that the owned Tor process and its control connection respond.
func (s *Service) Check() error {
	s.mu.RLock()
	controlConnection, networkConnection, processDone := s.control, s.controlNetConn, s.processDone
	s.mu.RUnlock()
	if processDone == nil {
		return errors.New("tor process is not running")
	}
	select {
	case <-processDone:
		return errors.New("tor process exited")
	default:
	}
	if controlConnection == nil {
		return errors.New("tor control connection is unavailable")
	}
	s.controlMu.Lock()
	if networkConnection != nil {
		_ = networkConnection.SetDeadline(time.Now().Add(5 * time.Second))
		defer func() {
			common.ReportCleanupError("reset Tor network deadline", networkConnection.SetDeadline(time.Time{}))
		}()
	}
	_, err := controlConnection.GetInfo("version")
	s.controlMu.Unlock()
	if err != nil {
		return fmt.Errorf("tor control health probe failed: %w", err)
	}
	return nil
}

// OutboundEnabled reports whether Tor SOCKS routing is ready.
func (s *Service) OutboundEnabled() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dialer != nil
}

// SetVanityFoundHandler registers the notification callback for persisted candidates.
func (s *Service) SetVanityFoundHandler(handler func(string)) {
	s.mu.Lock()
	s.vanityFound = handler
	s.mu.Unlock()
}

// ShouldUseTor applies the server default and an optional user preference.
func ShouldUseTor(settings config.TorConfig, userPreference *bool) bool {
	allowPreference := settings.AllowUserPreference != nil && bool(*settings.AllowUserPreference)
	if !allowPreference || userPreference == nil {
		return settings.UseNetwork
	}
	return *userPreference
}

// GetHTTPClient routes app-determined outbound destinations through Tor on request.
func (s *Service) GetHTTPClient(useTor bool) *http.Client {
	if !useTor {
		return &http.Client{Timeout: 30 * time.Second}
	}
	if s == nil {
		return unavailableTorHTTPClient()
	}
	s.mu.RLock()
	transport := s.outboundTransport
	s.mu.RUnlock()
	if transport == nil {
		return unavailableTorHTTPClient()
	}
	return &http.Client{Timeout: 60 * time.Second, Transport: transport}
}

func unavailableTorHTTPClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("tor outbound routing is unavailable")
	}}}
}

// OnionAddress returns the v3 onion hostname.
func (s *Service) OnionAddress() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.onionAddress
}

// BackendPort returns the dedicated loopback backend port.
func (s *Service) BackendPort() int { return s.backendPort }

// Close serializes shutdown with restarts and identity changes.
func (s *Service) Close() error {
	return s.CloseContext(context.Background())
}

// CloseContext bounds lifecycle-lock waits and process shutdown by the caller's deadline.
func (s *Service) CloseContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("tor shutdown context is required")
	}
	lockWaitTicker := time.NewTicker(10 * time.Millisecond)
	defer lockWaitTicker.Stop()
	for !s.lifecycleMu.TryLock() {
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for Tor lifecycle operation before shutdown: %w", ctx.Err())
		case <-lockWaitTicker.C:
		}
	}
	defer s.lifecycleMu.Unlock()
	return s.closeProcessContext(ctx)
}

func (s *Service) closeProcessContext(ctx context.Context) error {
	s.mu.Lock()
	ctrl, networkConnection, cmd, done := s.control, s.controlNetConn, s.cmd, s.processDone
	job := s.vanityJob
	s.control = nil
	s.controlNetConn = nil
	transport := s.outboundTransport
	s.outboundTransport = nil
	s.dialer = nil
	s.mu.Unlock()
	var failures []error
	if transport != nil {
		transport.CloseIdleConnections()
	}
	if job != nil && job.state == "running" {
		job.cancel()
		select {
		case <-job.done:
		case <-ctx.Done():
			failures = append(failures, fmt.Errorf("wait for Tor vanity job shutdown: %w", ctx.Err()))
		}
	}
	if ctrl != nil {
		s.controlMu.Lock()
		if networkConnection != nil {
			controlDeadline := time.Now().Add(3 * time.Second)
			if contextDeadline, hasDeadline := ctx.Deadline(); hasDeadline && contextDeadline.Before(controlDeadline) {
				controlDeadline = contextDeadline
			}
			if err := networkConnection.SetDeadline(controlDeadline); err != nil {
				failures = append(failures, fmt.Errorf("set Tor control shutdown deadline: %w", err))
			}
		}
		if err := ctrl.Signal("SHUTDOWN"); err != nil {
			failures = append(failures, fmt.Errorf("signal Tor control shutdown: %w", err))
		}
		if err := ctrl.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			failures = append(failures, fmt.Errorf("close Tor control connection: %w", err))
		}
		s.controlMu.Unlock()
	}
	if cmd == nil || cmd.Process == nil || done == nil {
		return errors.Join(failures...)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		select {
		case <-done:
			return errors.Join(failures...)
		default:
			failures = append(failures, fmt.Errorf("send SIGTERM to Tor: %w", err))
		}
	}
	select {
	case <-done:
		return errors.Join(failures...)
	case <-time.After(10 * time.Second):
	case <-ctx.Done():
		failures = append(failures, fmt.Errorf("wait for Tor process shutdown: %w", ctx.Err()))
	}
	if err := cmd.Process.Kill(); err != nil {
		select {
		case <-done:
			return errors.Join(failures...)
		default:
			failures = append(failures, fmt.Errorf("kill Tor process after shutdown timeout: %w", err))
			return errors.Join(failures...)
		}
	}
	<-done
	return errors.Join(failures...)
}

// Restart regenerates the torrc and restarts the owned Tor child process.
func (s *Service) Restart(ctx context.Context, settings config.TorConfig) error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if err := s.closeProcessContext(ctx); err != nil {
		return err
	}
	s.config = settings
	s.mu.Lock()
	s.startedAt = time.Now().UTC()
	s.mu.Unlock()
	return s.startChild(ctx)
}

// RegenerateAddress replaces only Tor's hidden-service identity files and restarts Tor.
func (s *Service) RegenerateAddress(ctx context.Context) error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if err := s.closeProcessContext(ctx); err != nil {
		return err
	}
	siteDirectory := filepath.Join(s.dataDirectory, "site")
	for _, filename := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		if err := os.Remove(filepath.Join(siteDirectory, filename)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove tor identity file: %w", err)
		}
	}
	s.mu.Lock()
	s.startedAt = time.Now().UTC()
	s.mu.Unlock()
	return s.startChild(ctx)
}

// StartVanity runs an in-process v3 onion key search using bounded workers.
func (s *Service) StartVanity(prefix string, workers int) error {
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	if len(prefix) < 1 || len(prefix) > 6 || !regexp.MustCompile(`^[a-z2-7]+$`).MatchString(prefix) {
		return errors.New("vanity prefix must contain 1-6 base32 characters")
	}
	maximumWorkers := runtime.NumCPU()
	if maximumWorkers < 1 {
		maximumWorkers = 1
	}
	if workers == 0 {
		workers = maximumWorkers - 1
		if workers < 1 {
			workers = 1
		}
	}
	if workers < 1 || workers > maximumWorkers {
		return fmt.Errorf("vanity workers must be between 1 and %d", maximumWorkers)
	}
	if err := ensurePrivateDirectory(filepath.Join(s.dataDirectory, "vanity")); err != nil {
		return err
	}
	s.mu.Lock()
	if s.vanityJob != nil && s.vanityJob.state == "running" {
		activePrefix := s.vanityJob.prefix
		s.mu.Unlock()
		return fmt.Errorf("vanity generation for prefix %q is already running", activePrefix)
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &vanityJob{prefix: prefix, workers: workers, cancel: cancel, done: make(chan struct{}), started: time.Now().UTC(), lastSample: time.Now().UTC(), state: "running"}
	s.vanityJob = job
	s.mu.Unlock()
	go s.runVanitySearch(ctx, job)
	return nil
}

func (s *Service) runVanitySearch(ctx context.Context, job *vanityJob) {
	var workers sync.WaitGroup
	found := make(chan struct {
		address string
		files   map[string][]byte
	}, 1)
	for i := 0; i < job.workers; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				select {
				case <-ctx.Done():
					return
				default:
				}
				publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					continue
				}
				job.attempts.Add(1)
				address := onionAddress(publicKey)
				if !strings.HasPrefix(address, job.prefix) {
					continue
				}
				files := torIdentityFiles(privateKey[:ed25519.SeedSize])
				select {
				case found <- struct {
					address string
					files   map[string][]byte
				}{address, files}:
					return
				default:
					return
				}
			}
		}()
	}
	select {
	case candidate := <-found:
		cancelSearch := job.cancel
		cancelSearch()
		if err := s.writeVanityCandidate(candidate.address, candidate.files); err == nil {
			s.mu.Lock()
			job.result = candidate.address
			job.state = "found"
			handler := s.vanityFound
			s.mu.Unlock()
			if handler != nil {
				handler(candidate.address)
			}
		} else {
			s.mu.Lock()
			job.state = "idle"
			s.mu.Unlock()
		}
	case <-ctx.Done():
	}
	workers.Wait()
	s.mu.Lock()
	if job.state == "running" {
		job.state = "idle"
	}
	job.finished = time.Now().UTC()
	s.mu.Unlock()
	close(job.done)
}

func onionAddress(publicKey []byte) string {
	checksumInput := append([]byte(".onion checksum"), publicKey...)
	checksumInput = append(checksumInput, 3)
	checksum := sha3.Sum256(checksumInput)
	addressBytes := make([]byte, 0, len(publicKey)+3)
	addressBytes = append(addressBytes, publicKey...)
	addressBytes = append(addressBytes, checksum[:2]...)
	addressBytes = append(addressBytes, 3)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(addressBytes)) + ".onion"
}

func torIdentityFiles(seed []byte) map[string][]byte {
	hash := sha512.Sum512(seed)
	secret := append([]byte(nil), hash[:]...)
	secret[0] &= 248
	secret[31] &= 63
	secret[31] |= 64
	scalar, _ := new(edwards25519.Scalar).SetBytesWithClamping(hash[:32])
	public := new(edwards25519.Point).ScalarBaseMult(scalar).Bytes()
	secretFile := append([]byte("== ed25519v1-secret: type0 ==\x00\x00\x00"), secret...)
	publicFile := append([]byte("== ed25519v1-public: type0 ==\x00\x00\x00"), public...)
	return map[string][]byte{"hs_ed25519_secret_key": secretFile, "hs_ed25519_public_key": publicFile, "hostname": []byte(onionAddress(public))}
}

// VanityStatus returns bounded progress and persisted candidate addresses.
func (s *Service) VanityStatus() VanityStatus {
	s.mu.Lock()
	job := s.vanityJob
	status := VanityStatus{State: "idle"}
	if job == nil {
		s.mu.Unlock()
		status.Candidates = s.vanityCandidates()
		return status
	}
	status.State, status.Prefix, status.Workers = job.state, job.prefix, job.workers
	status.Attempts = job.attempts.Load()
	status.ElapsedSeconds = int64(time.Since(job.started).Seconds())
	jobSample := time.Now().UTC()
	if jobSample.Sub(job.lastSample) >= time.Second {
		job.rate = uint64(float64(status.Attempts-job.lastAttempt) / jobSample.Sub(job.lastSample).Seconds())
		job.lastAttempt, job.lastSample = status.Attempts, jobSample
	}
	status.Rate = job.rate
	s.mu.Unlock()
	status.Candidates = s.vanityCandidates()
	return status
}

func (s *Service) vanityCandidates() []string {
	root := filepath.Join(s.dataDirectory, "vanity")
	entries, err := os.ReadDir(root)
	if err != nil {
		return []string{}
	}
	addresses := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() && onionPattern.MatchString(entry.Name()) {
			addresses = append(addresses, entry.Name())
		}
	}
	sort.Strings(addresses)
	return addresses
}

func (s *Service) writeVanityCandidate(address string, files map[string][]byte) error {
	root := filepath.Join(s.dataDirectory, "vanity")
	temporary, err := os.MkdirTemp(root, ".candidate-*")
	if err != nil {
		return err
	}
	defer common.RemoveAllOnReturn(temporary, "remove Tor vanity candidate staging directory")
	for name, data := range files {
		if err := writePrivateFile(filepath.Join(temporary, name), data); err != nil {
			return err
		}
	}
	if err := os.Chmod(temporary, 0700); err != nil {
		return err
	}
	destination := filepath.Join(root, address)
	if err := os.Rename(temporary, destination); err != nil {
		return err
	}
	return nil
}

// CancelVanity stops the active in-process key search without removing candidates.
func (s *Service) CancelVanity() error {
	s.mu.Lock()
	job := s.vanityJob
	if job == nil || job.state != "running" {
		s.mu.Unlock()
		return errors.New("vanity generation is not running")
	}
	job.cancel()
	s.mu.Unlock()
	return nil
}

// ApplyVanity atomically promotes the selected persisted candidate.
func (s *Service) ApplyVanity(ctx context.Context, address string) error {
	if !onionPattern.MatchString(address) {
		return errors.New("a valid candidate address is required")
	}
	directory := filepath.Join(s.dataDirectory, "vanity", address)
	files := make(map[string][]byte, 3)
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		data, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil {
			return fmt.Errorf("candidate identity is incomplete: %w", err)
		}
		files[name] = data
	}
	if err := validateIdentityFiles(files, address); err != nil {
		return err
	}
	if err := s.replaceIdentity(ctx, address, files); err != nil {
		return err
	}
	return os.RemoveAll(directory)
}

// ImportIdentity derives and verifies the public identity from the private key.
func (s *Service) ImportIdentity(ctx context.Context, files map[string][]byte) error {
	address, derived, err := deriveTorIdentity(files)
	if err != nil {
		return err
	}
	return s.replaceIdentity(ctx, address, derived)
}

func deriveTorIdentity(files map[string][]byte) (string, map[string][]byte, error) {
	allowed := map[string]bool{"hs_ed25519_secret_key": true, "hs_ed25519_public_key": true, "hostname": true}
	for name, value := range files {
		if !allowed[name] || len(value) > 64*1024 {
			return "", nil, errors.New("tor identity contains an unsupported file")
		}
	}
	secretFile, exists := files["hs_ed25519_secret_key"]
	if !exists || len(secretFile) != len("== ed25519v1-secret: type0 ==\x00\x00\x00")+64 || !bytes.HasPrefix(secretFile, []byte("== ed25519v1-secret: type0 ==\x00\x00\x00")) {
		return "", nil, errors.New("tor secret key format is invalid")
	}
	expanded := secretFile[len("== ed25519v1-secret: type0 ==\x00\x00\x00"):]
	scalar, err := new(edwards25519.Scalar).SetBytesWithClamping(expanded[:32])
	if err != nil {
		return "", nil, errors.New("tor secret key scalar is invalid")
	}
	public := new(edwards25519.Point).ScalarBaseMult(scalar).Bytes()
	derivedPublic := append([]byte("== ed25519v1-public: type0 ==\x00\x00\x00"), public...)
	address := onionAddress(public)
	derived := map[string][]byte{"hs_ed25519_secret_key": append([]byte(nil), secretFile...), "hs_ed25519_public_key": derivedPublic, "hostname": []byte(address)}
	for name, actual := range map[string][]byte{"hs_ed25519_public_key": derivedPublic, "hostname": []byte(address)} {
		if supplied := files[name]; len(supplied) != 0 && !bytes.Equal(bytes.TrimSpace(supplied), bytes.TrimSpace(actual)) {
			return "", nil, fmt.Errorf("supplied Tor %s does not match the private key", name)
		}
	}
	if err := validateIdentityFiles(derived, address); err != nil {
		return "", nil, err
	}
	return address, derived, nil
}

func validateIdentityFiles(files map[string][]byte, address string) error {
	secret := files["hs_ed25519_secret_key"]
	secretHeader := []byte("== ed25519v1-secret: type0 ==\x00\x00\x00")
	if len(secret) != len(secretHeader)+64 || !bytes.HasPrefix(secret, secretHeader) {
		return errors.New("tor private key format is invalid")
	}
	publicHeader := []byte("== ed25519v1-public: type0 ==\x00\x00\x00")
	public := files["hs_ed25519_public_key"]
	if len(public) != len(publicHeader)+ed25519.PublicKeySize || !bytes.HasPrefix(public, publicHeader) {
		return errors.New("tor public key format is invalid")
	}
	expanded := secret[len(secretHeader):]
	scalar, err := new(edwards25519.Scalar).SetBytesWithClamping(expanded[:32])
	if err != nil || !bytes.Equal(new(edwards25519.Point).ScalarBaseMult(scalar).Bytes(), public[len(publicHeader):]) {
		return errors.New("tor public key does not match the private key")
	}
	if onionAddress(public[len(publicHeader):]) != address {
		return errors.New("tor address does not match the identity")
	}
	if strings.TrimSpace(string(files["hostname"])) != address {
		return errors.New("tor hostname does not match the identity")
	}
	return nil
}

func (s *Service) replaceIdentity(ctx context.Context, expectedAddress string, files map[string][]byte) (retErr error) {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	allowed := map[string]bool{"hs_ed25519_secret_key": true, "hs_ed25519_public_key": true, "hostname": true}
	for name, value := range files {
		if !allowed[name] || len(value) > 64*1024 {
			return errors.New("tor identity archive contains an unsupported file")
		}
	}
	secretKey := files["hs_ed25519_secret_key"]
	if !bytes.HasPrefix(secretKey, []byte("== ed25519v1-secret: type0 ==")) {
		return errors.New("tor private key format is invalid")
	}
	siteDirectory := filepath.Join(s.dataDirectory, "site")
	backupDirectory, err := os.MkdirTemp(s.dataDirectory, ".tor-identity-backup-*")
	if err != nil {
		return err
	}
	defer func() {
		if cleanupErr := os.RemoveAll(backupDirectory); cleanupErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("remove tor identity backup: %w", cleanupErr))
		}
	}()
	identityFiles := []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"}
	for _, name := range identityFiles {
		path := filepath.Join(siteDirectory, name)
		if data, readErr := os.ReadFile(path); readErr == nil {
			if writeErr := writePrivateFile(filepath.Join(backupDirectory, name), data); writeErr != nil {
				return writeErr
			} else if chownErr := os.Chmod(filepath.Join(backupDirectory, name), 0600); chownErr != nil && runtime.GOOS != "windows" {
				return chownErr
			}
		} else if !errors.Is(readErr, fs.ErrNotExist) {
			return readErr
		}
	}
	if err := s.closeProcessContext(ctx); err != nil {
		return err
	}
	for _, name := range identityFiles {
		path := filepath.Join(siteDirectory, name)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	for name, data := range files {
		if err := writePrivateFile(filepath.Join(siteDirectory, name), data); err != nil {
			return errors.Join(err, s.restoreIdentity(ctx, siteDirectory, backupDirectory, identityFiles))
		}
	}
	startErr := s.startChild(ctx)
	if startErr == nil {
		if expectedAddress != "" && s.OnionAddress() != expectedAddress {
			startErr = errors.New("tor identity address does not match the supplied address")
		} else if suppliedPublic := files["hs_ed25519_public_key"]; len(suppliedPublic) > 0 {
			actual, readErr := os.ReadFile(filepath.Join(siteDirectory, "hs_ed25519_public_key"))
			if readErr != nil || !bytes.Equal(actual, suppliedPublic) {
				startErr = errors.New("tor public key does not match the supplied private key")
			}
		}
	}
	if startErr == nil {
		return nil
	}
	return errors.Join(startErr, s.restoreIdentity(ctx, siteDirectory, backupDirectory, identityFiles))
}

func (s *Service) restoreIdentity(ctx context.Context, siteDirectory, backupDirectory string, identityFiles []string) error {
	var restoreErrors []error
	if err := s.closeProcessContext(ctx); err != nil {
		restoreErrors = append(restoreErrors, fmt.Errorf("stop Tor before restoring identity: %w", err))
	}
	for _, name := range identityFiles {
		path := filepath.Join(siteDirectory, name)
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			restoreErrors = append(restoreErrors, fmt.Errorf("remove failed tor identity %s: %w", name, err))
			continue
		}
		data, err := os.ReadFile(filepath.Join(backupDirectory, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("read backed-up tor identity %s: %w", name, err))
			continue
		}
		if err := writePrivateFile(path, data); err != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("restore tor identity %s: %w", name, err))
		}
	}
	if len(restoreErrors) > 0 {
		return errors.Join(restoreErrors...)
	}
	if err := s.startChild(ctx); err != nil {
		restoreErrors = append(restoreErrors, fmt.Errorf("restart Tor with restored identity: %w", err))
	}
	return errors.Join(restoreErrors...)
}

func ensurePrivateDirectory(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("tor directory must be a real directory")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0700); err != nil && info.Mode().Perm()&0o077 != 0 {
			return err
		}
	}
	return nil
}

func enforcePrivateFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("tor private file must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil && info.Mode().Perm()&0o077 != 0 {
			return err
		}
	}
	return nil
}

func writePrivateFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".torrc-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer common.RemoveOnReturn(temporaryPath, "remove temporary Tor file")
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := io.Copy(temporary, bytes.NewReader(data)); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return os.Rename(temporaryPath, path)
}

// CopyLastStderr returns only a bounded diagnostic for authenticated admins.
func (s *Service) CopyLastStderr() string {
	if s.stderr == nil {
		return ""
	}
	return s.stderr.String()
}
