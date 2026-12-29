package tor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestTorConfigurationHelpersAndPrivateFiles(t *testing.T) {
	var tail tailBuffer
	if _, err := tail.Write([]byte("  first\n")); err != nil || tail.String() != "first" {
		t.Fatalf("tail buffer = %q, %v", tail.String(), err)
	}
	if _, err := tail.Write([]byte(strings.Repeat("x", 20*1024))); err != nil || len(tail.String()) != 16*1024 {
		t.Fatalf("tail buffer length=%d err=%v", len(tail.String()), err)
	}
	settings := config.DefaultTorConfig()
	if ShouldUseTor(settings, nil) {
		t.Fatal("Tor was used without the configured network default")
	}
	settings.UseNetwork = true
	if !ShouldUseTor(settings, nil) || !ShouldUseTor(settings, ptrBoolean(true)) || ShouldUseTor(settings, ptrBoolean(false)) {
		t.Fatal("enabled user preference was not applied")
	}
	settings.AllowUserPreference = nil
	if !ShouldUseTor(settings, ptrBoolean(false)) {
		t.Fatal("disabled preference control changed the network default")
	}
	settings.UseNetwork = false
	torrc := generateTorrc(settings, "/var/lib/webappsgo/postelyra/tor/site", "/var/lib/webappsgo/postelyra/tor", "/var/log/webappsgo/postelyra", 12345, 777)
	if strings.Index(torrc, "HiddenServiceDir ") > strings.Index(torrc, "HiddenServiceExportCircuitID ") {
		t.Fatal("HiddenServiceExportCircuitID must follow HiddenServiceDir")
	}
	for _, expected := range []string{"SocksPort 0", "__OwningControllerProcess 777", "ExitPolicy reject *:*", "HiddenServicePort 80 127.0.0.1:12345"} {
		if !strings.Contains(torrc, expected) {
			t.Errorf("generated torrc missing %q", expected)
		}
	}
	directory := filepath.Join(t.TempDir(), "private")
	if err := ensurePrivateDirectory(directory); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(directory, "secret")
	if err := writePrivateFile(file, []byte("private")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if err := enforcePrivateFile(file); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("enforced private file mode=%v err=%v", info.Mode(), err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(file, link); err == nil {
		if err := enforcePrivateFile(link); err == nil {
			t.Fatal("private-file checker accepted a symlink")
		}
	}
	service := &Service{}
	if service.OutboundEnabled() || service.CopyLastStderr() != "" || service.OnionAddress() != "" || service.BackendPort() != 0 {
		t.Fatal("empty Tor service reported active state")
	}
	if service.GetHTTPClient(false).Timeout == 0 {
		t.Fatal("direct HTTP client has no timeout")
	}
	if _, err := unavailableTorHTTPClient().Transport.(*http.Transport).DialContext(context.Background(), "tcp", "example.org:443"); err == nil {
		t.Fatal("unavailable Tor client allowed a direct dial")
	}
}

func ptrBoolean(value bool) *bool {
	return &value
}

func TestTorIdentityDerivationMatchesOnionAddress(t *testing.T) {
	seed := sha256.Sum256([]byte("deterministic Tor identity test seed"))
	files := torIdentityFiles(seed[:])
	address := string(files["hostname"])
	if !onionPattern.MatchString(address) {
		t.Fatalf("derived hostname is invalid: %q", address)
	}
	derivedAddress, derived, err := deriveTorIdentity(map[string][]byte{"hs_ed25519_secret_key": files["hs_ed25519_secret_key"]})
	if err != nil {
		t.Fatalf("derive secret-only identity: %v", err)
	}
	if derivedAddress != address {
		t.Fatalf("derived address %q does not match generated address %q", derivedAddress, address)
	}
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		if string(derived[name]) != string(files[name]) {
			t.Errorf("derived %s differs from generated identity", name)
		}
	}
	if len(files["hs_ed25519_public_key"]) != len("== ed25519v1-public: type0 ==\x00\x00\x00")+ed25519.PublicKeySize {
		t.Fatalf("unexpected Tor public-key file size: %d", len(files["hs_ed25519_public_key"]))
	}
}

func TestTorIdentityDerivationRejectsInconsistentFiles(t *testing.T) {
	seed := sha256.Sum256([]byte("Tor identity mismatch test seed"))
	files := torIdentityFiles(seed[:])
	files["hostname"] = []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion")
	if _, _, err := deriveTorIdentity(files); err == nil {
		t.Fatal("mismatched supplied hostname was accepted")
	}
	files = torIdentityFiles(seed[:])
	files["hs_ed25519_public_key"] = append([]byte(nil), files["hs_ed25519_public_key"]...)
	files["hs_ed25519_public_key"][len(files["hs_ed25519_public_key"])-1] ^= 1
	if _, _, err := deriveTorIdentity(files); err == nil {
		t.Fatal("mismatched supplied public key was accepted")
	}
}

func TestImportIdentityRestoresPreviousFilesWhenTorRestartFails(t *testing.T) {
	root := t.TempDir()
	dataDirectory := filepath.Join(root, "data")
	configDirectory := filepath.Join(root, "config")
	logDirectory := filepath.Join(root, "log")
	for _, directory := range []string{dataDirectory, configDirectory, logDirectory} {
		if err := ensurePrivateDirectory(directory); err != nil {
			t.Fatalf("create %s: %v", directory, err)
		}
	}
	siteDirectory := filepath.Join(dataDirectory, "site")
	if err := ensurePrivateDirectory(siteDirectory); err != nil {
		t.Fatalf("create Tor identity directory: %v", err)
	}
	previous := sha256.Sum256([]byte("previous Tor identity"))
	previousFiles := torIdentityFiles(previous[:])
	for name, contents := range previousFiles {
		if err := writePrivateFile(filepath.Join(siteDirectory, name), contents); err != nil {
			t.Fatalf("write existing %s: %v", name, err)
		}
	}
	next := sha256.Sum256([]byte("replacement Tor identity"))
	service := &Service{
		dataDirectory:   dataDirectory,
		configDirectory: configDirectory,
		logDirectory:    logDirectory,
		binary:          filepath.Join(root, "missing-tor"),
		config:          config.DefaultTorConfig(),
	}
	if err := service.ImportIdentity(context.Background(), torIdentityFiles(next[:])); err == nil {
		t.Fatal("identity import succeeded without a Tor binary")
	}
	for name, want := range previousFiles {
		got, err := os.ReadFile(filepath.Join(siteDirectory, name))
		if err != nil {
			t.Fatalf("read restored %s: %v", name, err)
		}
		if string(got) != string(want) {
			t.Errorf("previous %s was not restored", name)
		}
	}
}

func TestVanityCandidateIsPersistedWithPrivatePermissions(t *testing.T) {
	service := &Service{dataDirectory: t.TempDir()}
	if err := ensurePrivateDirectory(filepath.Join(service.dataDirectory, "vanity")); err != nil {
		t.Fatalf("create vanity directory: %v", err)
	}
	seed := sha256.Sum256([]byte("Tor candidate permission test seed"))
	files := torIdentityFiles(seed[:])
	address := string(files["hostname"])
	if err := service.writeVanityCandidate(address, files); err != nil {
		t.Fatalf("persist candidate: %v", err)
	}
	if got := service.VanityStatus().Candidates; len(got) != 1 || got[0] != address {
		t.Fatalf("candidate status = %v, want [%s]", got, address)
	}
	if runtime.GOOS == "windows" {
		return
	}
	for path, want := range map[string]os.FileMode{
		filepath.Join(service.dataDirectory, "vanity", address):                          0700,
		filepath.Join(service.dataDirectory, "vanity", address, "hs_ed25519_secret_key"): 0600,
		filepath.Join(service.dataDirectory, "vanity", address, "hs_ed25519_public_key"): 0600,
		filepath.Join(service.dataDirectory, "vanity", address, "hostname"):              0600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", filepath.Base(path), err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s permissions = %04o, want %04o", filepath.Base(path), got, want)
		}
	}
}

func TestVanitySearchRejectsInvalidBoundsAndCanCancel(t *testing.T) {
	service := &Service{dataDirectory: t.TempDir()}
	if err := service.StartVanity("bad!", 1); err == nil {
		t.Fatal("invalid vanity prefix was accepted")
	}
	if err := service.StartVanity("valid", runtime.NumCPU()+1); err == nil {
		t.Fatal("worker count above logical CPU count was accepted")
	}
	seed := sha256.Sum256([]byte("preserved Tor candidate"))
	files := torIdentityFiles(seed[:])
	address := string(files["hostname"])
	if err := ensurePrivateDirectory(filepath.Join(service.dataDirectory, "vanity")); err != nil {
		t.Fatal(err)
	}
	if err := service.writeVanityCandidate(address, files); err != nil {
		t.Fatal(err)
	}
	if err := service.StartVanity("zzzzzz", 1); err != nil {
		t.Fatalf("start bounded search: %v", err)
	}
	if err := service.CancelVanity(); err != nil {
		t.Fatalf("cancel search: %v", err)
	}
	service.mu.RLock()
	job := service.vanityJob
	service.mu.RUnlock()
	select {
	case <-job.done:
	case <-time.After(2 * time.Second):
		t.Fatal("vanity workers did not stop after cancellation")
	}
	if status := service.VanityStatus(); status.State != "idle" {
		t.Fatalf("cancelled search state = %q, want idle", status.State)
	}
	if status := service.VanityStatus(); len(status.Candidates) != 1 || status.Candidates[0] != address {
		t.Fatalf("cancellation removed a persisted candidate: %v", status.Candidates)
	}
	if err := service.CancelVanity(); err == nil {
		t.Fatal("cancelling an idle search unexpectedly succeeded")
	}
}

func TestTorStartupAndBinaryFailureContracts(t *testing.T) {
	if _, _, err := Start(context.Background(), config.DefaultTorConfig(), nil); err == nil {
		t.Fatal("Start accepted missing application paths")
	}
	directory := t.TempDir()
	if _, err := resolveBinary(filepath.Join(directory, "missing-tor")); err == nil {
		t.Fatal("resolveBinary accepted a missing configured binary")
	}
	binary := filepath.Join(directory, "tor")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nexit 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveBinary(binary); err == nil {
		t.Fatal("resolveBinary accepted a non-executable configured binary")
	}
	if err := os.Chmod(binary, 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveBinary(binary); err != nil || got != binary {
		t.Fatalf("resolveBinary executable = %q, %v", got, err)
	}
	emptyPath := filepath.Join(directory, "empty")
	if err := os.Mkdir(emptyPath, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", emptyPath)
	if _, err := resolveBinary(""); err == nil {
		t.Fatal("resolveBinary found Tor outside the configured PATH")
	}
}

func TestTorControlFilesStatusAndHealthFailurePaths(t *testing.T) {
	directory := t.TempDir()
	controlFile := filepath.Join(directory, "control_port")
	if err := os.WriteFile(controlFile, []byte("PORT=127.0.0.1:9051\n"), 0600); err != nil {
		t.Fatal(err)
	}
	address, err := waitControlPort(context.Background(), controlFile, make(chan struct{}), &tailBuffer{})
	if err != nil || address != "127.0.0.1:9051" {
		t.Fatalf("waitControlPort() = %q, %v", address, err)
	}
	if err := os.WriteFile(controlFile, []byte("PORT=0.0.0.0:9051\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := waitControlPort(ctx, controlFile, make(chan struct{}), &tailBuffer{}); err == nil {
		t.Fatal("waitControlPort accepted a non-loopback address after cancellation")
	}
	processDone := make(chan struct{})
	close(processDone)
	if _, err := waitControlPort(context.Background(), controlFile, processDone, &tailBuffer{}); err == nil {
		t.Fatal("waitControlPort ignored an exited Tor process")
	}
	if err := os.WriteFile(filepath.Join(directory, "hostname"), []byte(strings.Repeat("a", 56)+".onion\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if hostname, err := waitHostname(context.Background(), filepath.Join(directory, "hostname")); err != nil || !onionPattern.MatchString(hostname) {
		t.Fatalf("waitHostname() = %q, %v", hostname, err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, err := waitHostname(ctx, filepath.Join(directory, "missing-hostname")); err == nil {
		t.Fatal("waitHostname ignored cancellation")
	}
	service := &Service{processDone: processDone, stderr: &tailBuffer{}}
	if status := service.Status(); status.State != "error" {
		t.Fatalf("Status without control connection = %#v", status)
	}
	if err := service.Check(); err == nil {
		t.Fatal("Check accepted an exited Tor process")
	}
	if err := service.Close(); err != nil {
		t.Fatalf("Close without process = %v", err)
	}
}

func TestTorHTTPClientAndVanityStatusSnapshots(t *testing.T) {
	service := &Service{outboundTransport: &http.Transport{}, dialer: &net.Dialer{}, startedAt: time.Now().Add(-time.Second), binary: "/usr/bin/tor", onionAddress: strings.Repeat("a", 56) + ".onion"}
	service.SetVanityFoundHandler(func(string) {})
	if !service.OutboundEnabled() {
		t.Fatal("configured Tor transport is not reported as enabled")
	}
	client := service.GetHTTPClient(true)
	if client.Timeout != 60*time.Second || client.Transport != service.outboundTransport {
		t.Fatalf("Tor-routed HTTP client = %#v", client)
	}
	status := service.Status()
	if status.State != "error" || status.BinaryPath != "/usr/bin/tor" || status.OnionAddress != service.onionAddress || status.UptimeSeconds < 1 {
		t.Fatalf("disconnected Tor status = %#v", status)
	}
	var empty *Service
	if empty.OutboundEnabled() || empty.GetHTTPClient(true).Timeout != 30*time.Second {
		t.Fatal("nil service did not fail Tor routing closed")
	}
	if status := service.VanityStatus(); status.State != "idle" {
		t.Fatalf("empty vanity status = %#v", status)
	}
}

func TestStatusSnapshotReturnsWithoutTorControlRoundTrip(t *testing.T) {
	service := &Service{
		processDone:    make(chan struct{}),
		startedAt:      time.Now().Add(-time.Second),
		binary:         "/usr/bin/tor",
		binaryVersion:  "0.4.8.12",
		onionAddress:   strings.Repeat("a", 56) + ".onion",
		controlNetConn: nil,
	}
	status := service.StatusSnapshot()
	if status.State != "error" || status.BinaryPath != service.binary || status.BinaryVersion != service.binaryVersion || status.OnionAddress != service.onionAddress || status.UptimeSeconds < 1 {
		t.Fatalf("status snapshot = %#v", status)
	}
}

func TestCloseContextHonorsLifecycleLockDeadline(t *testing.T) {
	service := &Service{}
	service.lifecycleMu.Lock()
	defer service.lifecycleMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	startedAt := time.Now()
	err := service.CloseContext(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CloseContext error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(startedAt); elapsed > time.Second {
		t.Fatalf("CloseContext waited %s after its deadline", elapsed)
	}
}
