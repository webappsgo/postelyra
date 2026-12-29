package i2p

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/paths"
	"golang.org/x/sys/unix"
)

func checkI2PTestClose(t *testing.T, resource io.Closer) {
	t.Helper()
	if err := resource.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("close test resource: %v", err)
	}
}

func checkI2PTestWrite(t *testing.T, writer io.Writer, format string, args ...any) {
	t.Helper()
	if !strings.HasSuffix(format, "\n") {
		format += "\n"
	}
	if _, err := fmt.Fprintf(writer, format, args...); err != nil {
		t.Errorf("write test protocol response: %v", err)
	}
}

func TestStartWithStatusReportsDisabledAndInvalidStartupStates(t *testing.T) {
	var reports []string
	report := func(state string) { reports = append(reports, state) }
	if _, _, err := StartWithStatus(t.Context(), config.I2PConfig{}, nil, report); !errors.Is(err, ErrDisabled) {
		t.Fatalf("StartWithStatus with unset enable flag returned %v", err)
	}
	if len(reports) != 0 {
		t.Fatalf("disabled startup emitted progress states %v", reports)
	}

	enabled := config.Boolean(true)
	settings := config.DefaultI2PConfig()
	settings.Enabled = &enabled
	if _, _, err := StartWithStatus(t.Context(), settings, nil, report); err == nil || !strings.Contains(err.Error(), "application paths are unavailable") {
		t.Fatalf("StartWithStatus without application paths returned %v", err)
	}
	if !reflect.DeepEqual(reports, []string{"starting"}) {
		t.Fatalf("startup progress states = %v", reports)
	}

	reports = nil
	settings.Binary = "i2pd"
	if _, _, err := StartWithStatus(t.Context(), settings, &paths.Paths{}, report); err == nil || !strings.Contains(err.Error(), "invalid I2P setting binary") {
		t.Fatalf("StartWithStatus with a relative provider binary returned %v", err)
	}
	if !reflect.DeepEqual(reports, []string{"starting"}) {
		t.Fatalf("invalid startup progress states = %v", reports)
	}
}

func TestI2PPrivateFilesystemHelpersAndStaleProcessValidation(t *testing.T) {
	root := t.TempDir()
	privateDir := filepath.Join(root, "tunnels.d")
	if err := os.MkdirAll(privateDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(privateDir, "stale.conf"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ensureEmptyPrivateDirectory(privateDir); err != nil {
		t.Fatalf("ensureEmptyPrivateDirectory: %v", err)
	}
	entries, err := os.ReadDir(privateDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("tunnel directory entries = %#v, err=%v", entries, err)
	}
	info, err := os.Stat(privateDir)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("tunnel directory permissions = %v, err=%v", info, err)
	}

	privateFile := filepath.Join(root, "i2pd.conf")
	if err := writePrivateFile(privateFile, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFile(privateFile, []byte("second")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(privateFile); err != nil || string(data) != "second" {
		t.Fatalf("private config = %q, err=%v", data, err)
	}
	info, err = os.Stat(privateFile)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private config permissions = %v, err=%v", info, err)
	}
	link := filepath.Join(root, "linked.conf")
	if err := os.Symlink(privateFile, link); err == nil {
		if err := writePrivateFile(link, []byte("unsafe")); err == nil {
			t.Fatal("writePrivateFile followed a symlink")
		}
	}
	if err := writePublicHostname(filepath.Join(root, "hostname"), "example.b32.i2p\n"); err != nil {
		t.Fatalf("writePublicHostname: %v", err)
	}
	if err := os.Symlink(privateFile, filepath.Join(root, "linked-hostname")); err == nil {
		if err := writePublicHostname(filepath.Join(root, "linked-hostname"), "example.b32.i2p\n"); err == nil {
			t.Fatal("writePublicHostname followed a symlink")
		}
	}
	if err := ensurePrivateDirectory(privateFile); err == nil {
		t.Fatal("ensurePrivateDirectory accepted a regular file")
	}

	pidPath := filepath.Join(root, "i2pd.pid")
	if err := reapStaleI2PD(pidPath, privateFile); err != nil {
		t.Fatalf("missing stale pid file: %v", err)
	}
	if err := os.WriteFile(pidPath, []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := reapStaleI2PD(pidPath, privateFile); err == nil {
		t.Fatal("reapStaleI2PD accepted a malformed pid file")
	}
	if err := os.WriteFile(pidPath, []byte("2147483647\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := reapStaleI2PD(pidPath, privateFile); err != nil {
		t.Fatalf("remove stale pid for an exited process: %v", err)
	}
	if _, err := os.Lstat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("stale pid file remains: %v", err)
	}

	command := exec.Command("true")
	setParentDeathSignal(command)
	if runtime.GOOS == "linux" && (command.SysProcAttr == nil || command.SysProcAttr.Pdeathsig != unix.SIGKILL) {
		t.Fatal("setParentDeathSignal did not configure SIGKILL")
	}
	if executable, err := processExecutablePath(os.Getpid()); err != nil || executable == "" {
		t.Fatalf("processExecutablePath(current process) = %q, %v", executable, err)
	}
}

func TestStartPersistsDestinationBeforeSessionAndReusesIt(t *testing.T) {
	temporary := t.TempDir()
	appPaths := &paths.Paths{Config: filepath.Join(temporary, "config"), Data: filepath.Join(temporary, "data"), Log: filepath.Join(temporary, "log")}
	for _, directory := range []string{appPaths.Config, appPaths.Data, appPaths.Log} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer checkI2PTestClose(t, server)
	priv := base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~").EncodeToString(make([]byte, 387))
	var mu sync.Mutex
	generated, sessions, persistedBeforeSession := 0, 0, true
	var sessionSockets, forwardSockets []string
	var probeSockets []string
	probeSeen := make(chan struct{}, 1)
	forwardWasSilent := true
	go func() {
		for {
			conn, acceptErr := server.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer checkI2PTestClose(t, conn)
				reader := bufio.NewReader(conn)
				for {
					line, readErr := reader.ReadString('\n')
					if readErr != nil {
						return
					}
					switch {
					case strings.HasPrefix(line, "HELLO "):
						checkI2PTestWrite(t, conn, "HELLO REPLY RESULT=OK VERSION=3.3")
					case strings.HasPrefix(line, "DEST GENERATE "):
						mu.Lock()
						generated++
						mu.Unlock()
						checkI2PTestWrite(t, conn, "DEST REPLY PUB=unused PRIV=%s\n", priv)
					case strings.HasPrefix(line, "SESSION CREATE "):
						keyPath := filepath.Join(appPaths.Data, "i2p", "site", "site-keys.dat")
						_, statErr := os.Stat(keyPath)
						mu.Lock()
						persistedBeforeSession = persistedBeforeSession && statErr == nil
						sessions++
						sessionSockets = append(sessionSockets, conn.RemoteAddr().String())
						mu.Unlock()
						checkI2PTestWrite(t, conn, "SESSION STATUS RESULT=OK")
					case strings.HasPrefix(line, "STREAM FORWARD "):
						mu.Lock()
						forwardSockets = append(forwardSockets, conn.RemoteAddr().String())
						forwardWasSilent = forwardWasSilent && strings.Contains(line, "SILENT=true")
						mu.Unlock()
						for _, field := range strings.Fields(line) {
							if strings.HasPrefix(field, "PORT=") {
								forwarded, dialErr := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strings.TrimPrefix(field, "PORT=")))
								if dialErr == nil {
									checkI2PTestWrite(t, forwarded, "GET / HTTP/1.0\r\n")
									checkI2PTestClose(t, forwarded)
								}
								break
							}
						}
						checkI2PTestWrite(t, conn, "STREAM STATUS RESULT=OK")
					case strings.HasPrefix(line, "QUIT"):
						mu.Lock()
						probeSockets = append(probeSockets, conn.RemoteAddr().String())
						mu.Unlock()
						probeSeen <- struct{}{}
						return
					}
				}
			}(conn)
		}
	}()

	enabled := config.Boolean(true)
	settings := config.DefaultI2PConfig()
	settings.Enabled = &enabled
	settings.Binary = filepath.Join(temporary, "missing-i2pd")
	settings.SAMAddress = server.Addr().String()
	settings.BootstrapTimeout = 30
	var reports []string
	first, backend, err := StartWithProviderStatus(t.Context(), settings, appPaths, func(state, provider string) {
		reports = append(reports, state+":"+provider)
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(reports, ","), "building:sam") || reports[len(reports)-1] != "running:sam" {
		t.Fatalf("provider lifecycle reports = %v, want building:sam and running:sam", reports)
	}
	firstAddress := first.Status().EepsiteAddress
	if err := first.Check(); err != nil {
		t.Fatalf("Model B health probe failed: %v", err)
	}
	select {
	case <-probeSeen:
	case <-time.After(time.Second):
		t.Fatal("SAM health probe did not reach the fake provider")
	}
	forwarded, err := backend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	firstLine, err := bufio.NewReader(forwarded).ReadString('\n')
	checkI2PTestClose(t, forwarded)
	if err != nil || firstLine != "GET / HTTP/1.0\r\n" {
		t.Fatalf("forwarded backend stream had an unexpected preamble: %q, %v", firstLine, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(appPaths.Data, "i2p", "site", "site-keys.dat")
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 || string(keyBytes) != priv {
		t.Fatalf("destination key permissions or contents are invalid: mode=%#o", info.Mode().Perm())
	}
	second, secondBackend, err := StartWithStatus(t.Context(), settings, appPaths, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer checkI2PTestClose(t, second)
	defer checkI2PTestClose(t, secondBackend)
	if second.Status().EepsiteAddress != firstAddress {
		t.Fatalf("destination address changed across starts: %q != %q", second.Status().EepsiteAddress, firstAddress)
	}
	forwarded, err = secondBackend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := forwarded.Read(make([]byte, 1)); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("read forwarded connection: %v", err)
	}
	checkI2PTestClose(t, forwarded)
	mu.Lock()
	defer mu.Unlock()
	if generated != 1 || sessions != 2 || !persistedBeforeSession || len(sessionSockets) != 2 || len(forwardSockets) != 2 || len(probeSockets) != 1 || sessionSockets[0] == forwardSockets[0] || sessionSockets[1] == forwardSockets[1] || sessionSockets[0] == probeSockets[0] || !forwardWasSilent {
		t.Fatalf("unexpected SAM flow: generated=%d sessions=%d persisted_before_session=%t session_sockets=%v forward_sockets=%v probe_sockets=%v silent=%t", generated, sessions, persistedBeforeSession, sessionSockets, forwardSockets, probeSockets, forwardWasSilent)
	}
}

func TestSessionRetriesDuplicateIDOnceWithNewSuffix(t *testing.T) {
	var mu sync.Mutex
	var ids []string
	listener, closeServer := startTestSAM(t, func(conn net.Conn, line string) bool {
		if !strings.HasPrefix(line, "SESSION CREATE ") {
			return false
		}
		match := regexp.MustCompile(`\bID=([^ ]+)`).FindStringSubmatch(line)
		mu.Lock()
		ids = append(ids, match[1])
		count := len(ids)
		mu.Unlock()
		if count == 1 {
			checkI2PTestWrite(t, conn, "SESSION STATUS RESULT=DUPLICATED_ID")
		} else {
			checkI2PTestWrite(t, conn, "SESSION STATUS RESULT=OK")
		}
		return true
	})
	defer closeServer()
	service, backend, _ := newTestI2PService(t, listener.Addr().String(), true)
	defer checkI2PTestClose(t, service)
	defer checkI2PTestClose(t, backend)
	if _, err := service.createSessionAndForward(t.Context()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ids) != 2 || ids[0] == ids[1] || !strings.HasSuffix(ids[1], "-retry") {
		t.Fatalf("duplicate session IDs were not retried once with a suffix: %v", ids)
	}
}

func TestInvalidDestinationIsNotRegenerated(t *testing.T) {
	generated := 0
	listener, closeServer := startTestSAM(t, func(conn net.Conn, line string) bool {
		if strings.HasPrefix(line, "DEST GENERATE ") {
			generated++
			checkI2PTestWrite(t, conn, "DEST REPLY RESULT=OK")
			return true
		}
		return false
	})
	defer closeServer()
	service, backend, _ := newTestI2PService(t, listener.Addr().String(), false)
	defer checkI2PTestClose(t, service)
	defer checkI2PTestClose(t, backend)
	keyPath := filepath.Join(service.paths.Data, "i2p", "site", "site-keys.dat")
	if err := os.WriteFile(keyPath, []byte("not-a-destination"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := service.createSessionAndForward(t.Context()); err == nil || !strings.Contains(err.Error(), "corrupt destination key") {
		t.Fatalf("corrupt I2P key result = %v", err)
	}
	if generated != 0 {
		t.Fatalf("corrupt destination triggered %d silent regenerations", generated)
	}
}

func TestSAMInvalidKeyResponseDoesNotRegenerateDestination(t *testing.T) {
	generated := 0
	listener, closeServer := startTestSAM(t, func(conn net.Conn, line string) bool {
		if strings.HasPrefix(line, "DEST GENERATE ") {
			generated++
			checkI2PTestWrite(t, conn, "DEST REPLY PUB=unused PRIV=%s\n", testDestinationKey())
			return true
		}
		if strings.HasPrefix(line, "SESSION CREATE ") {
			checkI2PTestWrite(t, conn, "SESSION STATUS RESULT=INVALID_KEY")
			return true
		}
		return false
	})
	defer closeServer()
	service, backend, _ := newTestI2PService(t, listener.Addr().String(), true)
	defer checkI2PTestClose(t, service)
	defer checkI2PTestClose(t, backend)
	if _, err := service.createSessionAndForward(t.Context()); err == nil || !strings.Contains(err.Error(), "INVALID_KEY") {
		t.Fatalf("SAM INVALID_KEY result = %v", err)
	}
	if generated != 0 {
		t.Fatalf("SAM INVALID_KEY triggered %d destination regenerations", generated)
	}
}

func TestSAMVersionBelow31IsRejected(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer checkI2PTestClose(t, listener)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer checkI2PTestClose(t, conn)
		if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
			t.Errorf("read SAM greeting: %v", err)
		}
		checkI2PTestWrite(t, conn, "HELLO REPLY RESULT=NOVERSION")
	}()
	temporary := t.TempDir()
	appPaths := &paths.Paths{Config: filepath.Join(temporary, "config"), Data: filepath.Join(temporary, "data"), Log: filepath.Join(temporary, "log")}
	enabled := config.Boolean(true)
	settings := config.DefaultI2PConfig()
	settings.Enabled = &enabled
	settings.Binary = filepath.Join(temporary, "missing-i2pd")
	settings.SAMAddress = listener.Addr().String()
	_, _, err = StartWithStatus(t.Context(), settings, appPaths, nil)
	if !errors.Is(err, ErrIncompatibleSAM) {
		t.Fatalf("old SAM bridge error = %v", err)
	}
}

func TestSessionTimeoutRetriesUsingPersistedDestination(t *testing.T) {
	var mu sync.Mutex
	sessions, generated := 0, 0
	listener, closeServer := startTestSAM(t, func(conn net.Conn, line string) bool {
		if strings.HasPrefix(line, "DEST GENERATE ") {
			mu.Lock()
			generated++
			mu.Unlock()
			checkI2PTestWrite(t, conn, "DEST REPLY PUB=unused PRIV=%s\n", testDestinationKey())
			return true
		}
		if strings.HasPrefix(line, "SESSION CREATE ") {
			mu.Lock()
			sessions++
			count := sessions
			mu.Unlock()
			if count == 1 {
				time.Sleep(1500 * time.Millisecond)
			}
			checkI2PTestWrite(t, conn, "SESSION STATUS RESULT=OK")
			return true
		}
		return false
	})
	defer closeServer()
	service, backend, _ := newTestI2PService(t, listener.Addr().String(), false)
	service.settings.BootstrapTimeout = 1
	defer checkI2PTestClose(t, service)
	defer checkI2PTestClose(t, backend)
	if _, err := service.createSessionAndForward(t.Context()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if sessions != 2 || generated != 1 {
		t.Fatalf("timeout retry regenerated the key or failed to retry once: sessions=%d generated=%d", sessions, generated)
	}
}

func TestSlowSessionBuildCompletesWithinSixtySecondWindow(t *testing.T) {
	listener, closeServer := startTestSAM(t, func(conn net.Conn, line string) bool {
		if strings.HasPrefix(line, "SESSION CREATE ") {
			time.Sleep(60 * time.Second)
			checkI2PTestWrite(t, conn, "SESSION STATUS RESULT=OK")
			return true
		}
		return false
	})
	defer closeServer()
	service, backend, _ := newTestI2PService(t, listener.Addr().String(), true)
	service.settings.BootstrapTimeout = 65
	defer checkI2PTestClose(t, service)
	defer checkI2PTestClose(t, backend)
	if _, err := service.createSessionAndForward(t.Context()); err != nil {
		t.Fatalf("60-second SESSION CREATE failed inside its configured window: %v", err)
	}
}

func TestDestinationBytesUsesI2PBase64Alphabet(t *testing.T) {
	bytes := make([]byte, 387)
	bytes[0], bytes[1] = 0xfb, 0xff
	priv := base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~").EncodeToString(bytes)
	if !strings.ContainsAny(priv, "-~") {
		t.Skip("fixture does not contain the I2P-specific base64 characters")
	}
	decoded, err := destinationBytes(priv)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != len(bytes) || decoded[0] != bytes[0] || decoded[1] != bytes[1] {
		t.Fatalf("I2P base64 destination did not round-trip")
	}
}

func TestAddressMatchesKnownDestinationVector(t *testing.T) {
	destination := make([]byte, 387)
	for index := 0; index < 256; index++ {
		destination[index] = byte(index)
	}
	if got := b32Address(destination); got != "nwwuss54yoxk7xmpliue4wu2owoykujy4t4oic6sk4lgy6hra6nq.b32.i2p" {
		t.Fatalf("known destination address = %q", got)
	}
}

func TestDedicatedRouterConfigDisablesUnusedServicesAndPorts(t *testing.T) {
	contents := i2pdConfig(43210, "/var/log/postelyra/i2pd.log", "/usr/share/i2pd/certificates")
	for _, required := range []string{"notransit = true", "floodfill = false", "[http]\nenabled = false", "[httpproxy]\nenabled = false", "[socksproxy]\nenabled = false", "[sam]\nenabled = true", "port = 43210", "[bob]\nenabled = false", "[i2cp]\nenabled = false", "[i2pcontrol]\nenabled = false", "[upnp]\nenabled = false"} {
		if !strings.Contains(contents, required) {
			t.Errorf("i2pd configuration is missing %q", required)
		}
	}
	for _, forbidden := range []string{"port = 7070", "port = 4444", "port = 4447", "port = 7654", "address = 0.0.0.0"} {
		if strings.Contains(contents, forbidden) {
			t.Errorf("i2pd configuration contains forbidden setting %q", forbidden)
		}
	}
}

func startTestSAM(t *testing.T, handle func(net.Conn, string) bool) (net.Listener, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer checkI2PTestClose(t, conn)
				reader := bufio.NewReader(conn)
				for {
					line, readErr := reader.ReadString('\n')
					if readErr != nil {
						return
					}
					if strings.HasPrefix(line, "HELLO ") {
						checkI2PTestWrite(t, conn, "HELLO REPLY RESULT=OK VERSION=3.3")
						continue
					}
					if handle != nil && handle(conn, line) {
						continue
					}
					switch {
					case strings.HasPrefix(line, "SESSION CREATE "):
						checkI2PTestWrite(t, conn, "SESSION STATUS RESULT=OK")
					case strings.HasPrefix(line, "STREAM FORWARD "):
						checkI2PTestWrite(t, conn, "STREAM STATUS RESULT=OK")
						return
					case strings.HasPrefix(line, "QUIT"):
						return
					}
				}
			}(conn)
		}
	}()
	return listener, func() {
		select {
		case <-stop:
			return
		default:
			close(stop)
			checkI2PTestClose(t, listener)
		}
	}
}

func newTestI2PService(t *testing.T, samAddress string, withKey bool) (*Service, net.Listener, string) {
	t.Helper()
	temporary := t.TempDir()
	appPaths := paths.Paths{Config: filepath.Join(temporary, "config"), Data: filepath.Join(temporary, "data"), Log: filepath.Join(temporary, "log")}
	for _, directory := range []string{appPaths.Config, appPaths.Data, appPaths.Log} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	keyPath := filepath.Join(appPaths.Data, "i2p", "site", "site-keys.dat")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		t.Fatal(err)
	}
	if withKey {
		if err := os.WriteFile(keyPath, []byte(testDestinationKey()), 0600); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	backend := primeI2PListener(listener)
	settings := config.DefaultI2PConfig()
	settings.SAMAddress = samAddress
	settings.BootstrapTimeout = 30
	return &Service{settings: settings, paths: appPaths, provider: "sam", samAddress: samAddress, backend: backend, started: time.Now()}, backend, keyPath
}

func testDestinationKey() string {
	return base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~").EncodeToString(make([]byte, 387))
}
