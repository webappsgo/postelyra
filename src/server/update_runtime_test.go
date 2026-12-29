package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

type updateResponseTransport struct {
	status int
	body   string
	err    error
}

func (t updateResponseTransport) RoundTrip(*http.Request) (*http.Response, error) {
	if t.err != nil {
		return nil, t.err
	}
	return &http.Response{StatusCode: t.status, Body: io.NopCloser(bytes.NewBufferString(t.body)), Header: make(http.Header)}, nil
}

func TestUpdateReleasePublicContractsAndResponseValidation(t *testing.T) {
	ctx := context.Background()
	client := &http.Client{Transport: updateResponseTransport{status: http.StatusOK, body: `[{"tag_name":"v2.0.0","published_at":"2026-11-30T00:00:00Z"}]`}}
	releases, err := fetchUpdateReleases(ctx, client)
	if err != nil || len(releases) != 1 || releases[0].TagName != "v2.0.0" {
		t.Fatalf("fetchUpdateReleases = %#v, %v", releases, err)
	}
	notFoundClient := &http.Client{Transport: updateResponseTransport{status: http.StatusNotFound, body: "not found"}}
	if releases, err := fetchUpdateReleases(ctx, notFoundClient); err != nil || len(releases) != 0 {
		t.Fatalf("404 update channel response = %#v, %v; want no available releases", releases, err)
	}
	if got := SelectUpdateTag([]UpdateReleaseCandidate{{TagName: "v2.0.0", Published: time.Now()}}, "stable", "v1.0.0", 0, time.Now(), 0); got != "v2.0.0" {
		t.Fatalf("SelectUpdateTag = %q", got)
	}
	if !IsUpdateReleaseNewer(UpdateReleaseCandidate{TagName: "v2.0.0"}, "v1.0.0", nil, 0) {
		t.Fatal("IsUpdateReleaseNewer rejected a newer stable release")
	}
	for _, test := range []struct {
		name   string
		status int
		body   string
		err    error
	}{
		{name: "http error", status: http.StatusBadGateway, body: "unavailable"},
		{name: "invalid JSON", status: http.StatusOK, body: "{"},
		{name: "transport error", err: errors.New("offline")},
	} {
		t.Run(test.name, func(t *testing.T) {
			responseClient := &http.Client{Transport: updateResponseTransport{status: test.status, body: test.body, err: test.err}}
			_, err := fetchUpdateReleases(ctx, responseClient)
			if err == nil {
				t.Fatal("fetchUpdateReleases accepted an invalid response")
			}
			if test.err != nil && !strings.Contains(err.Error(), test.err.Error()) {
				t.Fatalf("fetchUpdateReleases error = %v, want %q", err, test.err)
			}
		})
	}
}

func TestUpdateChecksumRedirectAndMetadataFileContracts(t *testing.T) {
	asset := "postelyra-linux-amd64"
	digest := sha256.Sum256([]byte("verified binary"))
	checksum := hex.EncodeToString(digest[:])
	client := &http.Client{Transport: updateResponseTransport{status: http.StatusOK, body: checksum + " *" + asset + "\n"}}
	got, err := fetchUpdateChecksumData(context.Background(), client, "https://api.github.com/releases/checksums", asset)
	if err != nil || got != checksum {
		t.Fatalf("fetchUpdateChecksumData = %q, %v", got, err)
	}
	if _, err := fetchUpdateChecksumData(context.Background(), client, "http://api.github.com/checksums", asset); err == nil {
		t.Fatal("checksum fetch accepted HTTP")
	}
	for _, address := range []string{
		"https://github.com/releases", "https://api.github.com/releases", "https://release-assets.githubusercontent.com/file",
	} {
		request := httptest.NewRequest(http.MethodGet, address, nil)
		if err := updateRedirectPolicy(request, nil); err != nil {
			t.Errorf("trusted update host %q rejected: %v", address, err)
		}
	}
	for _, address := range []string{"http://github.com/releases", "https://example.test/file", "https://user@github.com/file", "https://github.com:444/file"} {
		if err := updateRedirectPolicy(httptest.NewRequest(http.MethodGet, address, nil), nil); err == nil {
			t.Errorf("untrusted update URL %q accepted", address)
		}
	}
	via := make([]*http.Request, 5)
	if err := updateRedirectPolicy(httptest.NewRequest(http.MethodGet, "https://github.com/file", nil), via); err == nil {
		t.Fatal("redirect limit was not enforced")
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "postelyra.new.version")
	if err := writeUpdateStageFile(path, []byte("v2.0.0\n"), 0600); err != nil {
		t.Fatalf("writeUpdateStageFile: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "v2.0.0\n" {
		t.Fatalf("staged metadata = %q, %v", data, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("staged metadata permissions = %v, %v", info, err)
	}
	if err := writeUpdateStageFile(filepath.Join(directory, "missing", "metadata"), []byte("x"), 0600); err == nil {
		t.Fatal("writeUpdateStageFile accepted a missing parent directory")
	}
}

func TestUpdateCheckPersistenceAndAdminRecoveryEventValidation(t *testing.T) {
	directory := t.TempDir()
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(directory, "server.db")
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: cfg, db: db}
	ctx := context.Background()
	if _, err := s.readPersistedUpdateCheckContext(ctx); err != nil {
		t.Fatalf("read empty update check: %v", err)
	}
	checked := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if err := s.saveUpdateCheck(ctx, "stable", "v1.0.0", "v1.1.0", true, checked); err != nil {
		t.Fatalf("saveUpdateCheck: %v", err)
	}
	result, err := s.readPersistedUpdateCheckContext(ctx)
	if err != nil || result == nil || !result.available || result.latest != "v1.1.0" || !result.checkedAt.Equal(checked) {
		t.Fatalf("persisted update check = %#v, %v", result, err)
	}
	if err := s.NotifyUpdateRecovery(ctx, "unknown", nil); err == nil {
		t.Fatal("NotifyUpdateRecovery accepted an unsupported event")
	}
	if err := (&Server{}).saveUpdateCheck(ctx, "stable", "v1.0.0", "v1.0.0", false, checked); err == nil {
		t.Fatal("saveUpdateCheck accepted missing persistence")
	}
	if _, err := (&Server{}).readPersistedUpdateCheckContext(ctx); err == nil {
		t.Fatal("readPersistedUpdateCheckContext accepted missing persistence")
	}
}

func TestSelectUpdateReleaseUsesSemVerAndPerReleaseDefer(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	releases := []updateRelease{
		{TagName: "v1.2.9", Published: now.Add(-40 * 24 * time.Hour)},
		{TagName: "v1.2.10", Published: now.Add(-5 * 24 * time.Hour)},
		{TagName: "v1.2.8", Published: now.Add(-60 * 24 * time.Hour)},
	}
	got := selectUpdateRelease(releases, "stable", "1.2.8", 0, now, 30)
	if got == nil || got.TagName != "v1.2.9" {
		t.Fatalf("deferred stable selection = %#v, want v1.2.9", got)
	}
	got = selectUpdateRelease(releases, "stable", "1.2.8", 0, now, 0)
	if got == nil || got.TagName != "v1.2.10" {
		t.Fatalf("manual stable selection = %#v, want v1.2.10", got)
	}
}

func TestSelectUpdateReleaseBetaUsesPublicationTimeAndStableTieBreak(t *testing.T) {
	now := time.Now().UTC()
	tie := now.Add(-48 * time.Hour)
	releases := []updateRelease{
		{TagName: "v1.9.0", Published: tie.Add(-24 * time.Hour)},
		{TagName: "v2.0.0", Published: tie},
		{TagName: "20261129120000-beta", Prerelease: true, Published: tie},
		{TagName: "20261130120000-beta", Prerelease: true, Published: tie.Add(time.Hour)},
	}
	got := selectUpdateRelease(releases, "beta", "v1.9.0", 0, now, 0)
	if got == nil || got.TagName != "20261130120000-beta" {
		t.Fatalf("beta selection = %#v, want newest beta publication", got)
	}
	got = selectUpdateRelease(releases[:3], "beta", "v1.9.0", 0, now, 0)
	if got == nil || got.TagName != "v2.0.0" {
		t.Fatalf("stable tie selection = %#v, want stable", got)
	}
}

func TestSelectDevelIgnoresDeferAndUsesBuildEpoch(t *testing.T) {
	now := time.Now().UTC()
	release := updateRelease{TagName: "devel", Published: now.Add(-time.Hour)}
	if got := selectUpdateRelease([]updateRelease{release}, "devel", "old-build", now.Add(-2*time.Hour).Unix(), now, 365); got == nil {
		t.Fatal("fresh rolling release was incorrectly deferred or treated as current")
	}
	if got := selectUpdateRelease([]updateRelease{release}, "devel", "old-build", now.Unix(), now, 0); got != nil {
		t.Fatalf("rolling release newer than build epoch was offered: %#v", got)
	}
}
