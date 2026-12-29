package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func withUpdateReleaseServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	previousURL, previousClient := updateReleaseAPIURL, updateReleaseClient
	server := httptest.NewServer(handler)
	updateReleaseAPIURL = server.URL
	updateReleaseClient = server.Client()
	t.Cleanup(func() {
		updateReleaseAPIURL = previousURL
		updateReleaseClient = previousClient
		server.Close()
	})
	return server
}

func TestFindUpdateSelectsByCumulativeChannelAndBuildEpoch(t *testing.T) {
	previousEpoch := BuildEpoch
	t.Cleanup(func() { BuildEpoch = previousEpoch })
	BuildEpoch = "1730000000"
	withUpdateReleaseServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Accept") != "application/vnd.github+json" || r.Header.Get("User-Agent") != "postelyra-updater" {
			t.Errorf("update request = %s %s headers=%v", r.Method, r.URL.Path, r.Header)
		}
		_, _ = fmt.Fprint(w, `[
{"tag_name":"v1.2.0","published_at":"2025-01-01T00:00:00Z"},
{"tag_name":"v1.3.0","published_at":"2025-02-01T00:00:00Z"},
{"tag_name":"20250301000000-beta","prerelease":true,"published_at":"2025-03-01T00:00:00Z"},
{"tag_name":"devel","published_at":"2025-04-01T00:00:00Z"},
{"tag_name":"nightly","published_at":"2025-05-01T00:00:00Z"}]`)
	})

	stable, err := findUpdate(context.Background(), "stable", "1.2.0")
	if err != nil || stable == nil || stable.TagName != "v1.3.0" {
		t.Fatalf("stable update = %#v, %v", stable, err)
	}
	beta, err := findUpdate(context.Background(), "beta", "v1.2.0")
	if err != nil || beta == nil || beta.TagName != "20250301000000-beta" {
		t.Fatalf("beta update = %#v, %v", beta, err)
	}
	devel, err := findUpdate(context.Background(), "devel", "v1.3.0")
	if err != nil || devel == nil || devel.TagName != "devel" {
		t.Fatalf("devel update = %#v, %v", devel, err)
	}
	current, err := findUpdate(context.Background(), "stable", "v1.3.0")
	if err != nil || current != nil {
		t.Fatalf("current stable release update = %#v, %v", current, err)
	}
}

func TestRunUpdatePersistsAvailableAndCurrentReleaseChecks(t *testing.T) {
	directory := t.TempDir()
	previousOptions := serverOptions
	previousVersion := Version
	serverOptions = serverCLIOptions{configDir: directory}
	Version = "v1.0.0"
	t.Cleanup(func() {
		serverOptions = previousOptions
		Version = previousVersion
	})
	configPath := filepath.Join(directory, "server.yml")
	configData := fmt.Sprintf("db:\n  driver: sqlite\n  name: %q\n", filepath.Join(directory, "server.db"))
	if err := os.WriteFile(configPath, []byte(configData), 0600); err != nil {
		t.Fatal(err)
	}
	current := false
	withUpdateReleaseServer(t, func(w http.ResponseWriter, _ *http.Request) {
		if current {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = fmt.Fprint(w, `[{"tag_name":"v1.1.0","published_at":"2026-01-01T00:00:00Z"}]`)
	})
	if err := runUpdate(context.Background(), false); err != nil {
		t.Fatalf("check available update: %v", err)
	}
	cfg, err := config.LoadFiles(configPath)
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	var available int
	var latest string
	if err := db.ReadServerRow(context.Background(), `SELECT available,latest_version FROM update_check_state WHERE id='server'`, nil, &available, &latest); err != nil || available != 1 || latest != "v1.1.0" {
		t.Fatalf("persisted available update = %d %q, err=%v", available, latest, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	current = true
	if err := runUpdate(context.Background(), false); err != nil {
		t.Fatalf("check current release: %v", err)
	}
	db, err = database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer common.CloseOnReturn(db, "close update test database")
	var checkedAt int64
	if err := db.ReadServerRow(context.Background(), `SELECT available,latest_version,checked_at FROM update_check_state WHERE id='server'`, nil, &available, &latest, &checkedAt); err != nil || available != 0 || latest != Version || checkedAt == 0 {
		t.Fatalf("persisted current update = %d %q %d, err=%v", available, latest, checkedAt, err)
	}
	if err := validateManualUpdateInstallPath(); err != nil {
		t.Fatalf("current executable is not an eligible update target: %v", err)
	}
	if _, err := db.WriteServerExec(context.Background(), `UPDATE update_check_state SET checked_at=1 WHERE id='server'`); err != nil {
		t.Fatal(err)
	}
	if err := runUpdate(context.Background(), true); err != nil {
		t.Fatalf("install when no release is available: %v", err)
	}
	if err := db.ReadServerRow(context.Background(), `SELECT checked_at FROM update_check_state WHERE id='server'`, nil, &checkedAt); err != nil || checkedAt != 1 {
		t.Fatalf("root install check changed update state: checked_at=%d err=%v", checkedAt, err)
	}
}

func TestFindUpdateHandlesAPIResponsesAndInvalidChannels(t *testing.T) {
	withUpdateReleaseServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	if release, err := findUpdate(context.Background(), "stable", "v1.0.0"); err != nil || release != nil {
		t.Fatalf("missing releases = %#v, %v", release, err)
	}

	withUpdateReleaseServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	if _, err := findUpdate(context.Background(), "stable", "v1.0.0"); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("failed releases API error = %v", err)
	}

	withUpdateReleaseServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{")) })
	if _, err := findUpdate(context.Background(), "stable", "v1.0.0"); err == nil || !strings.Contains(err.Error(), "decode GitHub releases") {
		t.Fatalf("malformed releases API error = %v", err)
	}

	withUpdateReleaseServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `[{"tag_name":"v2.0.0","published_at":"2025-01-01T00:00:00Z"}]`)
	})
	if release, err := findUpdate(context.Background(), "unknown", "v1.0.0"); err != nil || release != nil {
		t.Fatalf("unknown update channel = %#v, %v", release, err)
	}
	previousEpoch := BuildEpoch
	t.Cleanup(func() { BuildEpoch = previousEpoch })
	BuildEpoch = "not-an-epoch"
	if epoch := updateBuildEpoch(); epoch != 0 {
		t.Fatalf("invalid build epoch = %d", epoch)
	}
	BuildEpoch = "2000000000"
	withUpdateReleaseServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `[{"tag_name":"devel","published_at":"2025-01-01T00:00:00Z"}]`)
	})
	if release, err := findUpdate(context.Background(), "devel", "v1.0.0"); err != nil || release != nil {
		t.Fatalf("devel release older than the running build = %#v, %v", release, err)
	}
}

func TestDownloadUpdateAssetAndCopyFileForUpdate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/binary":
			_, _ = w.Write([]byte("new binary bytes"))
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/empty":
		}
	}))
	defer server.Close()
	directory := t.TempDir()
	download := filepath.Join(directory, "download")
	if err := downloadUpdateAsset(context.Background(), server.URL+"/binary", download); err != nil {
		t.Fatalf("downloadUpdateAsset: %v", err)
	}
	data, err := os.ReadFile(download)
	if err != nil || string(data) != "new binary bytes" {
		t.Fatalf("downloaded bytes = %q, %v", data, err)
	}
	if info, err := os.Stat(download); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("download permissions = %v, %v", info, err)
	}
	if err := downloadUpdateAsset(context.Background(), server.URL+"/missing", filepath.Join(directory, "missing")); err == nil {
		t.Fatal("downloadUpdateAsset accepted a 404 response")
	}
	if err := downloadUpdateAsset(context.Background(), server.URL+"/binary", download); err == nil {
		t.Fatal("downloadUpdateAsset replaced an existing destination")
	}
	if err := downloadUpdateAsset(context.Background(), "://invalid", filepath.Join(directory, "invalid")); err == nil {
		t.Fatal("downloadUpdateAsset accepted an invalid URL")
	}

	copyPath := filepath.Join(directory, "copy")
	if err := copyFileForUpdate(download, copyPath, 0640); err != nil {
		t.Fatalf("copyFileForUpdate: %v", err)
	}
	copyData, err := os.ReadFile(copyPath)
	if err != nil || string(copyData) != string(data) {
		t.Fatalf("copied bytes = %q, %v", copyData, err)
	}
	if info, err := os.Stat(copyPath); err != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("copied file permissions = %v, %v", info, err)
	}
	if err := copyFileForUpdate(download, copyPath, 0600); err == nil {
		t.Fatal("copyFileForUpdate replaced an existing destination")
	}
	if err := copyFileForUpdate(filepath.Join(directory, "missing-source"), filepath.Join(directory, "missing-copy"), 0600); err == nil {
		t.Fatal("copyFileForUpdate accepted a missing source")
	}
}
