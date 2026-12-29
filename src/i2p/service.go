package i2p

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/paths"
)

var ErrDisabled = errors.New("I2P is disabled")
var ErrNoProvider = errors.New("no I2P provider is available")
var ErrStartupTimeout = errors.New("i2pd SAM startup timed out")
var ErrDuplicatedDestination = errors.New("I2P destination already has an active session")
var ErrIncompatibleSAM = errors.New("I2P SAM bridge is older than version 3.1")
var ErrSessionLost = errors.New("I2P SAM session was lost")
var ErrProviderExited = errors.New("managed i2pd process exited")
var ErrProviderProbe = errors.New("I2P provider health probe failed")

type Status struct {
	State          string `json:"state"`
	Provider       string `json:"provider"`
	BinaryPath     string `json:"binary_path"`
	SAMAddress     string `json:"sam_address"`
	EepsiteAddress string `json:"eepsite_address"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
}

type Service struct {
	mu          sync.Mutex
	lifecycleMu sync.Mutex
	settings    config.I2PConfig
	paths       paths.Paths
	provider    string
	binary      string
	samAddress  string
	address     string
	started     time.Time
	backend     net.Listener
	controlConn net.Conn
	forwardConn net.Conn
	command     *exec.Cmd
	processDone chan struct{}
	processErr  error
	controlLost chan struct{}
	forwardLost chan struct{}
}

func Start(ctx context.Context, settings config.I2PConfig, appPaths *paths.Paths) (*Service, net.Listener, error) {
	return StartWithStatus(ctx, settings, appPaths, nil)
}

func StartWithStatus(ctx context.Context, settings config.I2PConfig, appPaths *paths.Paths, report func(string)) (*Service, net.Listener, error) {
	var detailedReport func(string, string)
	if report != nil {
		detailedReport = func(state, _ string) { report(state) }
	}
	return StartWithProviderStatus(ctx, settings, appPaths, detailedReport)
}

// StartWithProviderStatus reports lifecycle and selected provider changes during startup.
func StartWithProviderStatus(ctx context.Context, settings config.I2PConfig, appPaths *paths.Paths, report func(string, string)) (*Service, net.Listener, error) {
	if settings.Enabled == nil || !bool(*settings.Enabled) {
		return nil, nil, ErrDisabled
	}
	if report != nil {
		report("starting", "none")
	}
	if appPaths == nil {
		return nil, nil, errors.New("application paths are unavailable")
	}
	if failures := config.ValidateI2PConfig(settings); len(failures) != 0 {
		return nil, nil, fmt.Errorf("invalid I2P setting %s: %s", failures[0].Field, failures[0].Message)
	}
	service := &Service{settings: settings, paths: *appPaths, provider: "none", started: time.Now().UTC()}
	binary, binaryErr := resolveBinary(settings.Binary)
	if binaryErr == nil {
		service.provider, service.binary = "i2pd", binary
		if report != nil {
			report("starting", service.provider)
		}
	} else {
		probeContext, cancel := context.WithTimeout(ctx, 5*time.Second)
		probe, _, probeErr := samDial(probeContext, settings.SAMAddress)
		cancel()
		if probeErr != nil {
			if strings.Contains(probeErr.Error(), "SAM HELLO rejected") {
				return nil, nil, fmt.Errorf("%w: %v", ErrIncompatibleSAM, probeErr)
			}
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			if report != nil {
				report("no_provider", "none")
			}
			return nil, nil, fmt.Errorf("%w: %v", ErrNoProvider, binaryErr)
		}
		common.CloseOnReturn(probe, "close I2P provider probe")
		service.provider = "sam"
		if report != nil {
			report("starting", service.provider)
		}
	}
	if err := ensurePrivateDirectory(filepath.Join(appPaths.Config, "i2p")); err != nil {
		return nil, nil, err
	}
	if err := ensurePrivateDirectory(filepath.Join(appPaths.Data, "i2p")); err != nil {
		return nil, nil, err
	}
	if err := ensurePrivateDirectory(filepath.Join(appPaths.Data, "i2p", "site")); err != nil {
		return nil, nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, fmt.Errorf("allocate I2P backend listener: %w", err)
	}
	backend := primeI2PListener(listener)
	service.backend = backend
	samAddress := settings.SAMAddress
	if service.provider == "i2pd" {
		samAddress, err = service.startDedicatedRouter(ctx)
		if err != nil {
			common.CloseOnReturn(backend, "close I2P backend after provider startup failure")
			return nil, nil, err
		}
	}
	service.samAddress = samAddress
	if report != nil {
		report("building", service.provider)
	}
	address, err := service.createSessionAndForward(ctx)
	if err != nil {
		common.ReportCleanupError("close I2P service after startup failure", service.Close())
		common.CloseOnReturn(backend, "close I2P backend after startup failure")
		return nil, nil, err
	}
	service.address = address
	if err := writePublicHostname(filepath.Join(appPaths.Data, "i2p", "site", "hostname"), address); err != nil {
		common.ReportCleanupError("close I2P service after hostname failure", service.Close())
		common.CloseOnReturn(backend, "close I2P backend after hostname failure")
		return nil, nil, err
	}
	if report != nil {
		report("running", service.provider)
	}
	return service, backend, nil
}

type primedListener struct {
	net.Listener
	connections chan net.Conn
	done        chan struct{}
	once        sync.Once
	mu          sync.Mutex
}

func primeI2PListener(listener net.Listener) net.Listener {
	primed := &primedListener{Listener: listener, connections: make(chan net.Conn, 128), done: make(chan struct{})}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			primed.mu.Lock()
			select {
			case primed.connections <- conn:
				primed.mu.Unlock()
			case <-primed.done:
				primed.mu.Unlock()
				common.CloseOnReturn(conn, "close queued I2P backend connection")
				return
			}
		}
	}()
	return primed
}

func (l *primedListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.connections:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *primedListener) Close() error {
	var closeErr error
	l.once.Do(func() {
		close(l.done)
		closeErr = l.Listener.Close()
		l.mu.Lock()
		defer l.mu.Unlock()
		for {
			select {
			case conn := <-l.connections:
				common.CloseOnReturn(conn, "close queued I2P backend connection")
			default:
				return
			}
		}
	})
	return closeErr
}

func resolveBinary(configured string) (string, error) {
	if configured != "" {
		info, err := os.Stat(configured)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			return "", errors.New("configured i2pd binary is unavailable")
		}
		return configured, nil
	}
	for _, candidate := range []string{"/usr/bin/i2pd", "/usr/sbin/i2pd", "/usr/local/bin/i2pd", "/opt/homebrew/bin/i2pd"} {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return candidate, nil
		}
	}
	return exec.LookPath("i2pd")
}

func (s *Service) startDedicatedRouter(ctx context.Context) (string, error) {
	configDir, dataDir := filepath.Join(s.paths.Config, "i2p"), filepath.Join(s.paths.Data, "i2p")
	certsDir, err := resolveCertificates()
	if err != nil {
		return "", err
	}
	samPort, err := unusedLoopbackPort()
	if err != nil {
		return "", err
	}
	confPath := filepath.Join(configDir, "i2pd.conf")
	conf := i2pdConfig(samPort, filepath.Join(s.paths.Log, "i2pd.log"), certsDir)
	if err := writePrivateFile(confPath, []byte(conf)); err != nil {
		return "", err
	}
	tunnelFile := filepath.Join(configDir, "tunnels.conf")
	if err := writePrivateFile(tunnelFile, nil); err != nil {
		return "", err
	}
	tunnelDir := filepath.Join(configDir, "tunnels.d")
	if err := ensureEmptyPrivateDirectory(tunnelDir); err != nil {
		return "", err
	}
	pidPath := filepath.Join(dataDir, "i2pd.pid")
	if err := reapStaleI2PD(pidPath, s.binary); err != nil {
		return "", err
	}
	command := exec.Command(s.binary, "--conf", confPath, "--tunconf", tunnelFile, "--tunnelsdir", tunnelDir, "--datadir", dataDir, "--pidfile", pidPath)
	setParentDeathSignal(command)
	if err := command.Start(); err != nil {
		return "", fmt.Errorf("start i2pd: %w", err)
	}
	s.command = command
	s.processDone = make(chan struct{})
	go func() {
		s.processErr = command.Wait()
		close(s.processDone)
	}()
	if err := writePrivateFile(pidPath, []byte(strconv.Itoa(command.Process.Pid))); err != nil {
		common.ReportCleanupError("stop i2pd after startup failure", stopCommand(command, s.processDone))
		return "", err
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(samPort))
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		conn, _, probeErr := samDial(probeCtx, address)
		cancel()
		if probeErr == nil {
			common.CloseOnReturn(conn, "close queued I2P backend connection")
			return address, nil
		}
		select {
		case <-s.processDone:
			return "", fmt.Errorf("i2pd exited before its SAM port opened: %v", s.processErr)
		case <-ctx.Done():
			common.ReportCleanupError("stop i2pd after startup cancellation", stopCommand(command, s.processDone))
			return "", ctx.Err()
		case <-deadline.C:
			common.ReportCleanupError("stop i2pd after startup timeout", stopCommand(command, s.processDone))
			return "", ErrStartupTimeout
		case <-ticker.C:
		}
	}
}

func i2pdConfig(samPort int, logPath, certsPath string) string {
	return fmt.Sprintf("daemon = false\nipv4 = true\nipv6 = false\nnotransit = true\nfloodfill = false\nlog = file\nlogfile = %s\nloglevel = warn\ncertsdir = %s\n\n[http]\nenabled = false\n[httpproxy]\nenabled = false\n[socksproxy]\nenabled = false\n[sam]\nenabled = true\naddress = 127.0.0.1\nport = %d\n[bob]\nenabled = false\n[i2cp]\nenabled = false\n[i2pcontrol]\nenabled = false\n[upnp]\nenabled = false\n", logPath, certsPath, samPort)
}

func resolveCertificates() (string, error) {
	for _, candidate := range []string{"/usr/share/i2pd/certificates", "/var/lib/i2pd/certificates", "/usr/local/share/i2pd/certificates"} {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate, nil
		}
	}
	return "", errors.New("packaged I2P reseed trust certificates are unavailable")
}

func unusedLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

func samDial(ctx context.Context, address string) (net.Conn, *bufio.Reader, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, err
	}
	reader := bufio.NewReader(conn)
	reply, err := samCommandForContext(ctx, conn, reader, 10*time.Second, "HELLO VERSION MIN=3.1 MAX=3.3")
	if err != nil || reply["RESULT"] != "OK" {
		common.CloseOnReturn(conn, "close rejected SAM connection")
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("SAM HELLO rejected: %s", reply["RESULT"])
	}
	return conn, reader, nil
}

func samCommandForContext(ctx context.Context, conn net.Conn, reader *bufio.Reader, timeout time.Duration, command string, args ...any) (map[string]string, error) {
	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			if err := conn.SetDeadline(time.Now()); err != nil {
				common.ReportCleanupError("interrupt cancelled SAM command", err)
			}
		case <-stop:
		}
	}()
	defer close(stop)
	return samCommand(conn, reader, timeout, command, args...)
}

func samCommand(conn net.Conn, reader *bufio.Reader, timeout time.Duration, command string, args ...any) (map[string]string, error) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("set SAM command deadline: %w", err)
	}
	defer func() { common.ReportCleanupError("clear SAM command deadline", conn.SetDeadline(time.Time{})) }()
	if _, err := fmt.Fprintf(conn, command+"\n", args...); err != nil {
		return nil, fmt.Errorf("SAM command write: %w", err)
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("SAM command read: %w", err)
	}
	fields := strings.Fields(strings.TrimSpace(line))
	values := make(map[string]string)
	if len(fields) < 2 {
		return values, errors.New("invalid SAM reply")
	}
	for _, field := range fields[2:] {
		key, value, ok := strings.Cut(field, "=")
		if ok {
			values[key] = value
		}
	}
	return values, nil
}

func (s *Service) createSessionAndForward(ctx context.Context) (string, error) {
	keysPath := filepath.Join(s.paths.Data, "i2p", "site", "site-keys.dat")
	controlConn, controlReader, err := samDial(ctx, s.samAddress)
	if err != nil {
		return "", fmt.Errorf("connect to SAM bridge: %w", err)
	}
	priv, err := s.loadOrCreateDestination(ctx, controlConn, controlReader, keysPath)
	if err != nil {
		common.CloseOnReturn(controlConn, "close failed SAM control connection")
		return "", err
	}
	destination, err := destinationBytes(priv)
	if err != nil {
		common.CloseOnReturn(controlConn, "close failed SAM control connection")
		return "", err
	}
	address := b32Address(destination)
	identity := fmt.Sprintf("site-%d", os.Getpid())
	command := "SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s i2cp.leaseSetEncType=4 inbound.length=%d outbound.length=%d inbound.quantity=%d outbound.quantity=%d"
	timeout := time.Duration(s.settings.BootstrapTimeout) * time.Second
	var reply map[string]string
	duplicateRetried, timeoutRetried := false, false
	for {
		args := []any{identity, priv, s.settings.InboundLength, s.settings.OutboundLength, s.settings.InboundQuantity, s.settings.OutboundQuantity}
		reply, err = samCommandForContext(ctx, controlConn, controlReader, timeout, command, args...)
		if err == nil && reply["RESULT"] == "DUPLICATED_ID" && !duplicateRetried {
			duplicateRetried = true
			identity += "-retry"
			continue
		}
		if isSAMTimeout(err) && !timeoutRetried && ctx.Err() == nil {
			common.CloseOnReturn(controlConn, "close SAM control connection before retry")
			controlConn, controlReader, err = samDial(ctx, s.samAddress)
			if err != nil {
				return "", fmt.Errorf("SESSION CREATE reconnect: %w", err)
			}
			timeoutRetried = true
			continue
		}
		break
	}
	if err != nil || reply["RESULT"] != "OK" {
		common.CloseOnReturn(controlConn, "close failed SAM control connection")
		if err != nil {
			return "", fmt.Errorf("SESSION CREATE: %w", err)
		}
		if reply["RESULT"] == "DUPLICATED_DEST" {
			return "", fmt.Errorf("SESSION CREATE: %w", ErrDuplicatedDestination)
		}
		return "", fmt.Errorf("SESSION CREATE failed: %s", reply["RESULT"])
	}
	forwardConn, forwardReader, err := samDial(ctx, s.samAddress)
	if err != nil {
		common.CloseOnReturn(controlConn, "close failed SAM control connection")
		return "", err
	}
	backendPort := s.backend.Addr().(*net.TCPAddr).Port
	reply, err = samCommandForContext(ctx, forwardConn, forwardReader, 10*time.Second, "STREAM FORWARD ID=%s PORT=%d HOST=127.0.0.1 SILENT=true", identity, backendPort)
	if err != nil || reply["RESULT"] != "OK" {
		common.CloseOnReturn(forwardConn, "close failed SAM forwarding connection")
		common.CloseOnReturn(controlConn, "close failed SAM control connection")
		return "", errors.New("STREAM FORWARD failed")
	}
	s.controlConn, s.forwardConn = controlConn, forwardConn
	s.controlLost, s.forwardLost = make(chan struct{}), make(chan struct{})
	go monitorSAMSocket(controlConn, controlReader, s.controlLost)
	go monitorSAMSocket(forwardConn, forwardReader, s.forwardLost)
	return address, nil
}

func isSAMTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func monitorSAMSocket(conn net.Conn, reader *bufio.Reader, done chan<- struct{}) {
	if _, err := io.Copy(io.Discard, reader); err != nil && !errors.Is(err, net.ErrClosed) {
		common.ReportCleanupError("monitor I2P SAM socket", err)
	}
	close(done)
	common.CloseOnReturn(conn, "close disconnected I2P SAM socket")
}

func (s *Service) loadOrCreateDestination(ctx context.Context, conn net.Conn, reader *bufio.Reader, path string) (string, error) {
	info, statErr := os.Lstat(path)
	if statErr == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return "", fmt.Errorf("destination key path %s is not a regular file", path)
	}
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return "", statErr
	}
	if statErr == nil && runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return "", fmt.Errorf("protect destination key file %s: %w", path, err)
		}
	}
	data, err := os.ReadFile(path)
	if err == nil {
		priv := string(data)
		if _, err := destinationBytes(priv); err != nil {
			return "", fmt.Errorf("corrupt destination key file %s: %w", path, err)
		}
		return priv, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	reply, err := samCommandForContext(ctx, conn, reader, 10*time.Second, "DEST GENERATE SIGNATURE_TYPE=%d", s.settings.SignatureType)
	if err != nil {
		return "", fmt.Errorf("DEST GENERATE: %w", err)
	}
	priv := reply["PRIV"]
	if _, err := destinationBytes(priv); err != nil {
		return "", errors.New("DEST GENERATE returned an invalid destination")
	}
	if err := writeAtomicPrivateFile(path, []byte(priv)); err != nil {
		return "", fmt.Errorf("persist I2P destination: %w", err)
	}
	return priv, nil
}

func destinationBytes(priv string) ([]byte, error) {
	decoder := base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")
	raw, err := decoder.DecodeString(priv)
	if err != nil || len(raw) < 387 {
		return nil, errors.New("invalid destination key")
	}
	length := 387 + int(binary.BigEndian.Uint16(raw[385:387]))
	if len(raw) < length {
		return nil, errors.New("truncated destination key")
	}
	return raw[:length], nil
}

func b32Address(destination []byte) string {
	digest := sha256.Sum256(destination)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:])) + ".b32.i2p"
}

func writeAtomicPrivateFile(path string, value []byte) (retErr error) {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".i2p-key-*.tmp")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer func() {
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			retErr = errors.Join(retErr, err)
		}
	}()
	if err := temporary.Chmod(0600); err != nil {
		common.CloseOnReturn(temporary, "close temporary I2P key file")
		return err
	}
	if _, err := temporary.Write(value); err != nil {
		common.CloseOnReturn(temporary, "close temporary I2P key file")
		return err
	}
	if err := temporary.Sync(); err != nil {
		common.CloseOnReturn(temporary, "close temporary I2P key file")
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func writePublicHostname(path, address string) error {
	if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return errors.New("I2P hostname path must be a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	if err := file.Chmod(0644); err != nil {
		common.CloseOnReturn(file, "close I2P hostname file")
		return err
	}
	if _, err := io.WriteString(file, address); err != nil {
		common.CloseOnReturn(file, "close I2P hostname file")
		return err
	}
	return file.Close()
}

func ensurePrivateDirectory(path string) error {
	target, err := paths.ResolveManagedPath(path)
	if err != nil {
		return fmt.Errorf("resolve I2P directory %s: %w", path, err)
	}
	if err := os.MkdirAll(target, 0700); err != nil {
		return err
	}
	info, err := os.Stat(target)
	if err != nil || !info.IsDir() {
		return errors.New("I2P path must be a real directory")
	}
	if runtime.GOOS != "windows" {
		return os.Chmod(target, 0700)
	}
	return nil
}

func ensureEmptyPrivateDirectory(path string) error {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("I2P tunnel directory cannot be a nested symlink")
	}
	if err := ensurePrivateDirectory(path); err != nil {
		return err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(path, entry.Name())); err != nil {
			return fmt.Errorf("empty I2P tunnel directory: %w", err)
		}
	}
	return nil
}

func writePrivateFile(path string, content []byte) error {
	directory, err := paths.ResolveManagedPath(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("resolve I2P private directory %s: %w", filepath.Dir(path), err)
	}
	target := filepath.Join(directory, filepath.Base(path))
	if info, err := os.Lstat(target); err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return errors.New("I2P private file path must be a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	file, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		common.CloseOnReturn(file, "close I2P private file")
		return err
	}
	if _, err := file.Write(content); err != nil {
		common.CloseOnReturn(file, "close I2P private file")
		return err
	}
	return file.Close()
}

func reapStaleI2PD(pidPath, binary string) error {
	data, err := os.ReadFile(pidPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 || pid == os.Getpid() {
		return fmt.Errorf("invalid stale i2pd pid file %s", pidPath)
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := process.Signal(syscall.Signal(0)); err != nil {
		if errors.Is(err, os.ErrProcessDone) {
			return os.Remove(pidPath)
		}
		return err
	}
	processPath, err := processExecutablePath(pid)
	if err != nil {
		return fmt.Errorf("cannot verify stale i2pd process: %w", err)
	}
	configuredPath, err := filepath.EvalSymlinks(binary)
	if err != nil {
		return err
	}
	processPath, err = filepath.EvalSymlinks(processPath)
	if err != nil || filepath.Clean(processPath) != filepath.Clean(configuredPath) {
		return errors.New("stale I2P pid file does not identify the configured i2pd binary")
	}
	if err := process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := process.Signal(syscall.Signal(0)); err != nil {
			return os.Remove(pidPath)
		}
		select {
		case <-deadline.C:
			if err := process.Signal(syscall.SIGKILL); err != nil {
				return err
			}
			return os.Remove(pidPath)
		case <-ticker.C:
		}
	}
}

func stopCommand(command *exec.Cmd, done <-chan struct{}) error {
	if command == nil || command.Process == nil {
		return nil
	}
	if err := command.Process.Signal(syscall.SIGTERM); err != nil && runtime.GOOS == "windows" {
		if killErr := command.Process.Kill(); killErr != nil {
			return errors.Join(err, killErr)
		}
	}
	select {
	case <-done:
		return nil
	case <-time.After(10 * time.Second):
	}
	if err := command.Process.Kill(); err != nil {
		return err
	}
	<-done
	return nil
}

func (s *Service) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Status{State: "running", Provider: s.provider, BinaryPath: s.binary, SAMAddress: s.samAddress, EepsiteAddress: s.address, UptimeSeconds: int64(time.Since(s.started).Seconds())}
}

func (s *Service) Check() error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.command != nil {
		select {
		case <-s.processDone:
			return ErrProviderExited
		default:
		}
	}
	if s.controlConn == nil || s.forwardConn == nil || s.controlLost == nil || s.forwardLost == nil {
		return ErrSessionLost
	}
	select {
	case <-s.controlLost:
		return fmt.Errorf("%w: control connection closed", ErrSessionLost)
	default:
	}
	select {
	case <-s.forwardLost:
		return fmt.Errorf("%w: forward connection closed", ErrSessionLost)
	default:
	}
	if s.provider == "sam" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		probe, _, err := samDial(ctx, s.samAddress)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrProviderProbe, err)
		}
		_, writeErr := io.WriteString(probe, "QUIT\n")
		closeErr := probe.Close()
		if err := errors.Join(writeErr, closeErr); err != nil {
			return fmt.Errorf("%w: %v", ErrProviderProbe, err)
		}
		return nil
	}
	return nil
}

func (s *Service) Close() error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.mu.Lock()
	forwardConn, controlConn, command, processDone := s.forwardConn, s.controlConn, s.command, s.processDone
	s.forwardConn, s.controlConn = nil, nil
	s.mu.Unlock()
	var errs []error
	if forwardConn != nil {
		if err := forwardConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if controlConn != nil {
		if err := controlConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if command != nil {
		if err := stopCommand(command, processDone); err != nil {
			errs = append(errs, err)
		} else {
			s.mu.Lock()
			if s.command == command {
				s.command = nil
			}
			s.mu.Unlock()
		}
		pidPath := filepath.Join(s.paths.Data, "i2p", "i2pd.pid")
		if data, err := os.ReadFile(pidPath); err == nil && strings.TrimSpace(string(data)) == strconv.Itoa(command.Process.Pid) {
			if err := os.Remove(pidPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
