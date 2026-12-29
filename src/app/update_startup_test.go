package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/paths"
)

func TestLoadUpdateRecoveryNoticeValidatesAndConsumesEnvironment(t *testing.T) {
	previousNotice := startupUpdateNotice
	t.Cleanup(func() { startupUpdateNotice = previousNotice })
	startupUpdateNotice = nil
	t.Setenv(updateRecoveryNoticeEnv, `{"event":"update_failed","previous_version":"v1.0.0","attempted_version":"v1.1.0","failure_stage":"readiness"}`)
	if err := loadUpdateRecoveryNotice(); err != nil {
		t.Fatalf("loadUpdateRecoveryNotice: %v", err)
	}
	if startupUpdateNotice == nil || startupUpdateNotice.AttemptedVersion != "v1.1.0" {
		t.Fatalf("recovery notice = %#v", startupUpdateNotice)
	}
	if os.Getenv(updateRecoveryNoticeEnv) != "" {
		t.Fatal("recovery notice environment value was not consumed")
	}
	for _, value := range []string{"{", `{"event":"update_installed","attempted_version":"v1.1.0"}`, `{"event":"update_failed","attempted_version":"latest"}`} {
		t.Setenv(updateRecoveryNoticeEnv, value)
		if err := loadUpdateRecoveryNotice(); err == nil {
			t.Errorf("loadUpdateRecoveryNotice accepted %q", value)
		}
	}
}

func TestPrepareStartupUpdateWithoutPendingOrStagedArtifacts(t *testing.T) {
	appPaths := &paths.Paths{Data: t.TempDir()}
	previousNotice := startupUpdateNotice
	previousAttempt := activeUpdateAttempt
	startupUpdateNotice = nil
	activeUpdateAttempt = ""
	t.Cleanup(func() {
		startupUpdateNotice = previousNotice
		activeUpdateAttempt = previousAttempt
	})
	t.Setenv(updateAttemptEnv, "")
	t.Setenv(updateRecoveryNoticeEnv, "")
	if err := prepareStartupUpdate(appPaths); err != nil {
		t.Fatalf("prepareStartupUpdate without update artifacts: %v", err)
	}
	if startupUpdateNotice != nil || activeUpdateAttempt != "" {
		t.Fatalf("empty update state created a notice or attempt: notice=%#v attempt=%q", startupUpdateNotice, activeUpdateAttempt)
	}
}

func TestRemoveStagedUpdateAndMarkReadyHealthContract(t *testing.T) {
	directory := t.TempDir()
	for _, name := range []string{"postelyra.new", "postelyra.new.sha256", "postelyra.new.version", "unrelated"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeStagedUpdate(directory); err != nil {
		t.Fatalf("removeStagedUpdate: %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "unrelated")); err != nil {
		t.Fatalf("unrelated update file was removed: %v", err)
	}
	for _, name := range []string{"postelyra.new", "postelyra.new.sha256", "postelyra.new.version"} {
		if _, err := os.Stat(filepath.Join(directory, name)); !os.IsNotExist(err) {
			t.Errorf("staged update file %s remains: %v", name, err)
		}
	}

	if err := markUpdateReady(&config.Config{}, &paths.Paths{Data: directory}); err != nil {
		t.Fatalf("markUpdateReady without active update: %v", err)
	}
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprintln(w, "healthy") }))
	defer healthy.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(healthy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	activeUpdateAttempt = "v1.2.0"
	updateAttemptWatchdog = nil
	cfg := &config.Config{}
	cfg.Server.Address = "127.0.0.1"
	cfg.Server.Port, err = strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	dataDirectory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dataDirectory, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := markUpdateReady(cfg, &paths.Paths{Data: dataDirectory}); err != nil {
		t.Fatalf("markUpdateReady healthy endpoint: %v", err)
	}
	if activeUpdateAttempt != "" || !readyMarkerMatches(filepath.Join(dataDirectory, "update", "v1.2.0.ready"), "v1.2.0") {
		t.Fatal("healthy update readiness was not persisted and cleared")
	}
	activeUpdateAttempt = "v1.3.0"
	cfg.Server.Port = 1
	if err := markUpdateReady(cfg, &paths.Paths{Data: dataDirectory}); err == nil {
		t.Fatal("markUpdateReady accepted an unavailable health endpoint")
	}
	if activeUpdateAttempt != "v1.3.0" {
		t.Fatal("failed health check cleared the active update attempt")
	}
	activeUpdateAttempt = ""
}

func TestFindReleaseByTagAndStartupRedirectPolicy(t *testing.T) {
	withUpdateReleaseServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `[{"tag_name":"v1.2.0"},{"tag_name":"20261201120000-beta","prerelease":true}]`)
	})
	release, err := findReleaseByTag(context.Background(), "1.2.0")
	if err != nil || release == nil || release.TagName != "v1.2.0" {
		t.Fatalf("findReleaseByTag = %#v, %v", release, err)
	}
	if _, err := findReleaseByTag(context.Background(), "v9.9.9"); !errors.Is(err, errUpdateReleaseNotFound) {
		t.Fatalf("missing release error = %v", err)
	}
	for _, address := range []string{"https://github.com/releases", "https://api.github.com/releases", "https://objects.githubusercontent.com/file"} {
		if err := updateStartupRedirect(httptest.NewRequest(http.MethodGet, address, nil), nil); err != nil {
			t.Errorf("trusted startup redirect %q rejected: %v", address, err)
		}
	}
	for _, address := range []string{"http://github.com/releases", "https://example.test/file", "https://github.com:444/file", "https://user@github.com/file"} {
		if err := updateStartupRedirect(httptest.NewRequest(http.MethodGet, address, nil), nil); err == nil {
			t.Errorf("untrusted startup redirect %q accepted", address)
		}
	}
	if err := updateStartupRedirect(httptest.NewRequest(http.MethodGet, "https://github.com/file", nil), make([]*http.Request, 5)); err == nil {
		t.Fatal("startup redirect limit was not enforced")
	}
}

func TestUpdateRecoveryMarkersRejectSymlinksAndMatchVersion(t *testing.T) {
	directory := t.TempDir()
	marker := filepath.Join(directory, "1.2.3.ready")
	if err := writePrivateUpdateMarker(marker, []byte("1.2.3\n")); err != nil {
		t.Fatalf("write ready marker: %v", err)
	}
	if !readyMarkerMatches(marker, "1.2.3") || readyMarkerMatches(marker, "1.2.4") {
		t.Fatal("ready marker did not enforce its candidate version")
	}
	link := filepath.Join(directory, "1.2.4.ready")
	if err := os.Symlink(marker, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if readyMarkerMatches(link, "1.2.3") {
		t.Fatal("symlink was accepted as an update readiness marker")
	}
}

func TestPendingUpdateRecordIsPrivateAndBoundToExecutable(t *testing.T) {
	directory := t.TempDir()
	executable := filepath.Join(directory, "postelyra")
	path := executable + ".update-pending.json"
	if err := writePendingUpdate(path, pendingUpdate{PreviousVersion: "v1.0.0", AttemptedVersion: "v1.1.0", InstallPath: executable}); err != nil {
		t.Fatalf("write pending record: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat pending record: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("pending record permissions = %04o, want 0600", info.Mode().Perm())
	}
	if os.Geteuid() == 0 {
		if _, err := readPendingUpdate(path, executable); err != nil {
			t.Fatalf("read matching pending record: %v", err)
		}
		if _, err := readPendingUpdate(path, executable+".other"); err == nil {
			t.Fatal("pending record accepted a different install path")
		}
	}
}

func TestFinalizePendingUpdateKeepsRollbackBinaryUntilRecordIsRemoved(t *testing.T) {
	directory := t.TempDir()
	current := filepath.Join(directory, "postelyra")
	previous := current + ".previous"
	ready := filepath.Join(directory, "1.2.3.ready")
	if err := os.WriteFile(previous, []byte("previous"), 0600); err != nil {
		t.Fatalf("write previous executable: %v", err)
	}
	if err := os.WriteFile(ready, []byte("1.2.3\n"), 0600); err != nil {
		t.Fatalf("write ready marker: %v", err)
	}
	pendingPath := current + ".update-pending.json"
	if err := os.Mkdir(pendingPath, 0700); err != nil {
		t.Fatalf("create unremovable pending path: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pendingPath, "keep"), []byte("pending"), 0600); err != nil {
		t.Fatalf("write pending child: %v", err)
	}
	pending := &pendingUpdate{PreviousVersion: "v1.0.0", AttemptedVersion: "v1.2.3", InstallPath: current}
	if err := finalizePendingUpdate(current, pending, ready); err == nil {
		t.Fatal("finalize accepted an unremovable pending record")
	}
	if _, err := os.Stat(previous); err != nil {
		t.Fatalf("rollback executable was removed before pending record: %v", err)
	}
	if _, err := os.Stat(ready); err != nil {
		t.Fatalf("readiness marker was removed before pending record: %v", err)
	}
}

func TestReadPendingUpdateRejectsInvalidRecords(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("pending update records must be root-owned")
	}
	directory := t.TempDir()
	current := filepath.Join(directory, "postelyra")
	valid := pendingUpdate{PreviousVersion: "v1.0.0", AttemptedVersion: "v1.1.0", InstallPath: current}
	validData, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	invalidVersion, err := json.Marshal(pendingUpdate{PreviousVersion: "v1.0.0", AttemptedVersion: "latest", InstallPath: current})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		data []byte
	}{
		{name: "malformed JSON", data: []byte("{")},
		{name: "invalid attempted version", data: invalidVersion},
		{name: "oversized record", data: bytes.Repeat([]byte("x"), 4097)},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pending.json")
			if err := os.WriteFile(path, test.data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := readPendingUpdate(path, current); err == nil {
				t.Fatal("readPendingUpdate accepted an invalid record")
			}
		})
	}
	path := filepath.Join(directory, "valid.json")
	if err := os.WriteFile(path, validData, 0600); err != nil {
		t.Fatal(err)
	}
	if pending, err := readPendingUpdate(path, current); err != nil || pending.AttemptedVersion != valid.AttemptedVersion {
		t.Fatalf("valid pending record = %#v, %v", pending, err)
	}
	if _, err := readPendingUpdate(path, current+"-other"); err == nil {
		t.Fatal("pending record accepted a different install path")
	}
	link := filepath.Join(directory, "linked.json")
	if err := os.Symlink(path, link); err == nil {
		if _, err := readPendingUpdate(link, current); err == nil {
			t.Fatal("pending update reader accepted a symlink")
		}
	}
	if _, err := readPendingUpdate(filepath.Join(directory, "missing.json"), current); err == nil {
		t.Fatal("pending update reader accepted a missing record")
	}
}

func TestRollbackPendingUpdateRestoresPreviousBinaryAndCleansMarkers(t *testing.T) {
	directory := t.TempDir()
	current := filepath.Join(directory, "postelyra")
	previous := current + ".previous"
	ready := filepath.Join(directory, "v1.2.0.ready")
	pendingPath := current + ".update-pending.json"
	for path, content := range map[string]string{current: "candidate", previous: "previous", ready: "v1.2.0\n"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	pending := pendingUpdate{PreviousVersion: "v1.1.0", AttemptedVersion: "v1.2.0", InstallPath: current}
	if err := writePendingUpdate(pendingPath, pending); err != nil {
		t.Fatal(err)
	}
	if err := rollbackPendingUpdate(current, &pending, ready); err != nil {
		t.Fatalf("rollbackPendingUpdate: %v", err)
	}
	if data, err := os.ReadFile(current); err != nil || string(data) != "previous" {
		t.Fatalf("restored executable = %q, %v", data, err)
	}
	for _, path := range []string{previous, ready, pendingPath} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("rollback artifact %q remains: %v", path, err)
		}
	}
}

func TestRollbackPendingUpdateRequiresPreviousExecutable(t *testing.T) {
	directory := t.TempDir()
	current := filepath.Join(directory, "postelyra")
	pending := pendingUpdate{PreviousVersion: "v1.1.0", AttemptedVersion: "v1.2.0", InstallPath: current}
	if err := rollbackPendingUpdate(current, &pending, filepath.Join(directory, "v1.2.0.ready")); err == nil || !strings.Contains(err.Error(), "previous executable") {
		t.Fatalf("rollback without previous executable = %v", err)
	}
}

func TestFilteredUpdateEnvironmentRemovesAttemptAndRecoveryMarkers(t *testing.T) {
	got := filteredUpdateEnvironment([]string{
		"PATH=/usr/bin", updateAttemptEnv + "=1", updateRecoveryNoticeEnv + "={}", "HOME=/root",
	})
	if len(got) != 2 || got[0] != "PATH=/usr/bin" || got[1] != "HOME=/root" {
		t.Fatalf("filtered update environment = %#v", got)
	}
}
