package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/logger"
	service "github.com/webappsgo/postelyra/src/svcmgr"
)

type updateRelease struct {
	TagName    string               `json:"tag_name"`
	Prerelease bool                 `json:"prerelease"`
	Published  time.Time            `json:"published_at"`
	Assets     []updateReleaseAsset `json:"assets"`
}

type updateReleaseAsset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
}

// UpdateReleaseCandidate is the release metadata needed to select an update channel candidate.
type UpdateReleaseCandidate struct {
	TagName    string
	Prerelease bool
	Published  time.Time
	Assets     []UpdateReleaseAsset
}

// UpdateReleaseAsset is an official release download reference.
type UpdateReleaseAsset struct {
	Name string
	URL  string
}

// SelectUpdateTag applies the server's release ordering and optional scheduled defer policy.
func SelectUpdateTag(releases []UpdateReleaseCandidate, branch, current string, buildEpoch int64, now time.Time, deferDays int) string {
	converted := make([]updateRelease, 0, len(releases))
	for _, release := range releases {
		assets := make([]updateReleaseAsset, 0, len(release.Assets))
		for _, asset := range release.Assets {
			assets = append(assets, updateReleaseAsset(asset))
		}
		converted = append(converted, updateRelease{TagName: release.TagName, Prerelease: release.Prerelease, Published: release.Published, Assets: assets})
	}
	if release := selectUpdateRelease(converted, branch, current, buildEpoch, now, deferDays); release != nil {
		return release.TagName
	}
	return ""
}

// IsUpdateReleaseNewer compares a staged release with the running build under update ordering rules.
func IsUpdateReleaseNewer(candidate UpdateReleaseCandidate, current string, running *UpdateReleaseCandidate, buildEpoch int64) bool {
	converted := updateRelease{TagName: candidate.TagName, Prerelease: candidate.Prerelease, Published: candidate.Published}
	var runningRelease *updateRelease
	if running != nil {
		runningRelease = &updateRelease{TagName: running.TagName, Prerelease: running.Prerelease, Published: running.Published}
	}
	return releaseIsNewer(converted, current, runningRelease, buildEpoch)
}

const updateReleaseURL = "https://api.github.com/repos/webappsgo/postelyra/releases"

func (s *Server) syncUpdateTask() {
	if s.scheduler != nil {
		s.scheduler.RegisterTask("update_check", "Update Check", "0 6 * * *", s.runScheduledUpdateCheck, true)
	}
}

// NotifyUpdateRecovery delivers a startup update result to the Server Admins only.
func (s *Server) NotifyUpdateRecovery(ctx context.Context, event string, values map[string]string) error {
	if event != "update_installed" && event != "update_failed" {
		return errors.New("unsupported update recovery event")
	}
	if values == nil {
		values = map[string]string{}
	}
	kind, title, message := "success", "Update installed", "The server update passed its readiness check."
	if event == "update_failed" {
		kind, title = "error", "Update failed"
		message = fmt.Sprintf("The update from %s to %s did not pass startup recovery (%s).", values["previous_version"], values["new_version"], values["failure_stage"])
	}
	link := "/server/" + s.cfg.Server.AdminPath + "/updates"
	if err := s.notifyAdminsWebUI(ctx, event, kind, title, message, link); err != nil {
		return err
	}
	return s.notifyAdminEmail(ctx, event, values)
}

func (s *Server) runScheduledUpdateCheck(ctx context.Context) error {
	branch := strings.ToLower(strings.TrimSpace(s.cfg.Server.Update.Branch))
	if branch == "" {
		branch = "stable"
	}
	if branch != "stable" && branch != "beta" && branch != "devel" {
		return errors.New("configured update channel is invalid")
	}
	client, err := s.outboundHTTPClient(nil)
	if err != nil {
		return fmt.Errorf("configure update release client: %w", err)
	}
	client.Timeout = 20 * time.Second
	releases, err := fetchUpdateReleases(ctx, client)
	if err != nil {
		return err
	}
	current := strings.TrimPrefix(currentBuild.Version, "v")
	deferDays := s.cfg.Server.Update.DeferDays
	if branch == "devel" {
		deferDays = 0
	}
	candidate := selectUpdateRelease(releases, branch, current, currentBuildEpoch, time.Now().UTC(), deferDays)
	latest := currentBuild.Version
	available := candidate != nil
	if available {
		latest = candidate.TagName
	}
	previous, err := s.readPersistedUpdateCheckContext(ctx)
	if err != nil {
		return fmt.Errorf("read previous successful update check: %w", err)
	}
	if err := s.saveUpdateCheck(ctx, branch, currentBuild.Version, latest, available, time.Now().UTC()); err != nil {
		return err
	}
	if available && (previous == nil || previous.latest != latest) {
		link := "/server/" + s.cfg.Server.AdminPath + "/updates"
		manualCommand := "postelyra --update yes"
		if s.startedElevated && runtime.GOOS != "windows" {
			manualCommand = "sudo postelyra --update yes"
		}
		if runtime.GOOS == "windows" {
			manualCommand = "postelyra --update yes (run from an elevated prompt)"
		}
		message := fmt.Sprintf("Release %s is available on the %s channel. Manual command: %s", latest, branch, manualCommand)
		if err := s.notifyAdminsWebUI(ctx, "update_available", "info", "Update available", message, link); err != nil {
			return fmt.Errorf("notify Server Admins about update: %w", err)
		}
		if err := s.notifyAdminEmail(ctx, "update_available", map[string]string{"current_version": currentBuild.Version, "new_version": latest, "channel": branch, "manual_command": manualCommand}); err != nil {
			return fmt.Errorf("email Server Admins about update: %w", err)
		}
	}
	if available && bool(s.cfg.Server.Update.AutoInstall) {
		if !s.startedElevated || runtime.GOOS == "windows" {
			logger.Audit("update.install_skipped", "system", map[string]any{"reason": "not_elevated", "version": latest})
		} else {
			if err := s.stageScheduledUpdate(ctx, candidate); err != nil {
				logger.Audit("update.failed", "system", map[string]any{"version": latest, "failure_stage": "staging", "reason": "verified update could not be staged"})
				link := "/server/" + s.cfg.Server.AdminPath + "/updates"
				values := map[string]string{"previous_version": currentBuild.Version, "new_version": latest, "failure_stage": "staging", "error": "verified update could not be staged"}
				webErr := s.notifyAdminsWebUI(ctx, "update_failed", "error", "Update failed", "The release could not be staged after checksum verification.", link)
				emailErr := s.notifyAdminEmail(ctx, "update_failed", values)
				return errors.Join(err, webErr, emailErr)
			}
			manager, managerErr := service.Detect()
			link := "/server/" + s.cfg.Server.AdminPath + "/updates"
			if managerErr == nil && updateManagerRestarts(manager.Kind) {
				if err := s.notifyAdminsWebUI(ctx, "update_staged", "info", "Update staged", "The verified update is staged and will apply after the supervised restart.", link); err != nil {
					return err
				}
				if err := s.notifyAdminEmail(ctx, "update_staged", map[string]string{"new_version": latest}); err != nil {
					return err
				}
				s.RequestUpdateRestart()
			} else {
				if err := s.notifyAdminsWebUI(ctx, "update_staged", "info", "Update staged", "The verified update is staged. Restart the service to apply it.", link); err != nil {
					return err
				}
				if err := s.notifyAdminEmail(ctx, "update_staged", map[string]string{"new_version": latest}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func fetchUpdateReleases(ctx context.Context, client *http.Client) ([]updateRelease, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, updateReleaseURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("User-Agent", "postelyra-updater")
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("query release channel: %w", err)
	}
	defer common.CloseOnReturn(response.Body, "close update release metadata response")
	if response.StatusCode == http.StatusNotFound {
		return []updateRelease{}, nil
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release channel returned HTTP %d", response.StatusCode)
	}
	var releases []updateRelease
	if err := json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&releases); err != nil {
		return nil, fmt.Errorf("decode release channel: %w", err)
	}
	return releases, nil
}

func (s *Server) stageScheduledUpdate(ctx context.Context, release *updateRelease) error {
	if release == nil || s.applicationPaths == nil {
		return errors.New("update staging paths are unavailable")
	}
	currentPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve installed executable: %w", err)
	}
	currentPath, err = filepath.EvalSymlinks(currentPath)
	if err != nil {
		return fmt.Errorf("resolve installed executable path: %w", err)
	}
	if _, err := os.Lstat(currentPath + ".update-pending.json"); err == nil {
		return errors.New("an earlier update is still pending readiness finalization")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	assetName := "postelyra-" + runtime.GOOS + "-" + runtime.GOARCH
	var binaryURL, checksumURL string
	for _, asset := range release.Assets {
		if asset.Name == assetName {
			binaryURL = asset.URL
		}
		if asset.Name == "sha256.txt" {
			checksumURL = asset.URL
		}
	}
	if binaryURL == "" || checksumURL == "" {
		return fmt.Errorf("release %s is missing its platform binary or checksum", release.TagName)
	}
	client, err := s.outboundHTTPClient(nil)
	if err != nil {
		return err
	}
	client.Timeout = 2 * time.Minute
	client.CheckRedirect = updateRedirectPolicy
	checksumData, err := fetchUpdateChecksumData(ctx, client, checksumURL, assetName)
	if err != nil {
		return err
	}
	stageDir := filepath.Join(s.applicationPaths.Data, "update")
	if err := os.MkdirAll(stageDir, 0700); err != nil {
		return fmt.Errorf("create update staging directory: %w", err)
	}
	if err := os.Chmod(stageDir, 0700); err != nil {
		return fmt.Errorf("protect update staging directory: %w", err)
	}
	tmp, err := os.CreateTemp(stageDir, ".postelyra-update-*.tmp")
	if err != nil {
		return fmt.Errorf("create staged update temporary file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		common.CloseOnReturn(tmp, "close staged update temporary file")
		common.RemoveOnReturn(tmpName, "remove staged update temporary file")
	}
	if err := tmp.Chmod(0700); err != nil {
		cleanup()
		return err
	}
	hasher := sha256.New()
	response, err := updateGET(ctx, client, binaryURL)
	if err != nil {
		cleanup()
		return err
	}
	if response.StatusCode != http.StatusOK {
		common.CloseOnReturn(response.Body, "close rejected update response")
		cleanup()
		return fmt.Errorf("update binary returned HTTP %d", response.StatusCode)
	}
	_, copyErr := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(response.Body, 512<<20))
	closeBodyErr := response.Body.Close()
	if err := errors.Join(copyErr, closeBodyErr); err != nil {
		cleanup()
		return fmt.Errorf("download staged update: %w", err)
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if actual != checksumData {
		cleanup()
		return errors.New("staged update checksum did not match the published digest")
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	staged := filepath.Join(stageDir, "postelyra.new")
	if err := os.Rename(tmpName, staged); err != nil {
		cleanup()
		return fmt.Errorf("publish staged update: %w", err)
	}
	digest := filepath.Join(stageDir, "postelyra.new.sha256")
	if err := writeUpdateStageFile(digest, []byte(checksumData+"\n"), 0600); err != nil {
		return err
	}
	if err := writeUpdateStageFile(filepath.Join(stageDir, "postelyra.new.version"), []byte(release.TagName+"\n"), 0600); err != nil {
		return err
	}
	logger.Audit("update.staged", "system", map[string]any{"version": release.TagName})
	return nil
}

func updateManagerRestarts(kind string) bool {
	switch kind {
	case "systemd", "launchd", "runit", "s6", "rc.d":
		return true
	default:
		return false
	}
}

func updateRedirectPolicy(request *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("update download exceeded redirect limit")
	}
	if request.URL.Scheme != "https" || request.URL.User != nil || (request.URL.Port() != "" && request.URL.Port() != "443") {
		return errors.New("update download redirect must use verified HTTPS")
	}
	switch strings.ToLower(request.URL.Hostname()) {
	case "github.com", "api.github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return nil
	default:
		return errors.New("update download redirected to an untrusted host")
	}
}

func updateGET(ctx context.Context, client *http.Client, address string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	parsed := request.URL
	if parsed.Scheme != "https" {
		return nil, errors.New("update asset URL must use HTTPS")
	}
	if err := updateRedirectPolicy(request, nil); err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("download update asset: %w", err)
	}
	return response, nil
}

func fetchUpdateChecksumData(ctx context.Context, client *http.Client, address, assetName string) (string, error) {
	response, err := updateGET(ctx, client, address)
	if err != nil {
		return "", err
	}
	defer common.CloseOnReturn(response.Body, "close update checksum response")
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("update checksum returned HTTP %d", response.StatusCode)
	}
	scanner := bufio.NewScanner(io.LimitReader(response.Body, 1<<20))
	for scanner.Scan() {
		parts := strings.Fields(scanner.Text())
		if len(parts) >= 2 && strings.TrimLeft(parts[len(parts)-1], "*") == assetName && len(parts[0]) == 64 {
			if _, err := hex.DecodeString(parts[0]); err != nil {
				return "", errors.New("published update checksum is invalid")
			}
			return strings.ToLower(parts[0]), nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", errors.New("published checksum does not contain the platform binary")
}

func writeUpdateStageFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".update-metadata-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(mode); err != nil {
		common.CloseOnReturn(tmp, "close update metadata temporary file")
		common.RemoveOnReturn(tmpPath, "remove update metadata temporary file")
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		common.CloseOnReturn(tmp, "close update metadata temporary file")
		common.RemoveOnReturn(tmpPath, "remove update metadata temporary file")
		return err
	}
	if err := tmp.Sync(); err != nil {
		common.CloseOnReturn(tmp, "close update metadata temporary file")
		common.RemoveOnReturn(tmpPath, "remove update metadata temporary file")
		return err
	}
	if err := tmp.Close(); err != nil {
		common.RemoveOnReturn(tmpPath, "remove update metadata temporary file")
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		common.RemoveOnReturn(tmpPath, "remove update metadata temporary file")
		return err
	}
	return nil
}

func selectUpdateRelease(releases []updateRelease, branch, current string, buildEpoch int64, now time.Time, deferDays int) *updateRelease {
	var running *updateRelease
	stable, beta, devel := make([]updateRelease, 0), make([]updateRelease, 0), make([]updateRelease, 0)
	for index := range releases {
		release := releases[index]
		if strings.TrimPrefix(release.TagName, "v") == strings.TrimPrefix(current, "v") {
			running = &release
		}
		if release.Published.IsZero() {
			continue
		}
		switch {
		case release.TagName == "devel":
			devel = append(devel, release)
		case validStableReleaseTag(release.TagName) && !release.Prerelease:
			stable = append(stable, release)
		case validBetaReleaseTag(release.TagName) && release.Prerelease:
			beta = append(beta, release)
		}
	}
	stable = filterDeferred(stable, now, deferDays)
	beta = filterDeferred(beta, now, deferDays)
	var candidates []updateRelease
	switch branch {
	case "stable":
		candidates = stable
	case "beta":
		if len(stable) > 0 {
			candidates = append(candidates, newestStable(stable))
		}
		if len(beta) > 0 {
			candidates = append(candidates, newestBeta(beta))
		}
	default:
		candidates = append(candidates, stable...)
		candidates = append(candidates, beta...)
		candidates = append(candidates, devel...)
	}
	newer := candidates[:0]
	for _, candidate := range candidates {
		if releaseIsNewer(candidate, current, running, buildEpoch) {
			newer = append(newer, candidate)
		}
	}
	if len(newer) == 0 {
		return nil
	}
	if branch == "devel" {
		sort.Slice(newer, func(i, j int) bool { return newer[i].Published.After(newer[j].Published) })
		return &newer[0]
	}
	if branch == "stable" {
		sort.Slice(newer, func(i, j int) bool { return compareStableTags(newer[i].TagName, newer[j].TagName) > 0 })
		return &newer[0]
	}
	sort.Slice(newer, func(i, j int) bool {
		if newer[i].Published.Equal(newer[j].Published) {
			return validStableReleaseTag(newer[i].TagName)
		}
		return newer[i].Published.After(newer[j].Published)
	})
	return &newer[0]
}

func filterDeferred(releases []updateRelease, now time.Time, days int) []updateRelease {
	filtered := releases[:0]
	for _, release := range releases {
		if now.Sub(release.Published) >= time.Duration(days)*24*time.Hour {
			filtered = append(filtered, release)
		}
	}
	return filtered
}

func validStableReleaseTag(tag string) bool {
	if !strings.HasPrefix(tag, "v") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(tag, "v"), ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return false
		}
		for _, char := range part {
			if char < '0' || char > '9' {
				return false
			}
		}
	}
	return true
}

func validBetaReleaseTag(tag string) bool {
	if !strings.HasSuffix(tag, "-beta") {
		return false
	}
	_, err := time.Parse("20060102150405-beta", tag)
	return err == nil
}

func compareStableTags(left, right string) int {
	leftParts := strings.Split(strings.TrimPrefix(left, "v"), ".")
	rightParts := strings.Split(strings.TrimPrefix(right, "v"), ".")
	for i := range leftParts {
		a, b := strings.TrimLeft(leftParts[i], "0"), strings.TrimLeft(rightParts[i], "0")
		if a == "" {
			a = "0"
		}
		if b == "" {
			b = "0"
		}
		if len(a) > len(b) {
			return 1
		}
		if len(a) < len(b) {
			return -1
		}
		if a > b {
			return 1
		}
		if a < b {
			return -1
		}
	}
	return 0
}

func newestStable(releases []updateRelease) updateRelease {
	best := releases[0]
	for _, release := range releases[1:] {
		if compareStableTags(release.TagName, best.TagName) > 0 {
			best = release
		}
	}
	return best
}

func newestBeta(releases []updateRelease) updateRelease {
	best := releases[0]
	for _, release := range releases[1:] {
		if release.TagName > best.TagName {
			best = release
		}
	}
	return best
}

func releaseIsNewer(candidate updateRelease, current string, running *updateRelease, buildEpoch int64) bool {
	if strings.TrimPrefix(candidate.TagName, "v") == strings.TrimPrefix(current, "v") {
		return false
	}
	currentTag := "v" + strings.TrimPrefix(current, "v")
	if validStableReleaseTag(candidate.TagName) && validStableReleaseTag(currentTag) {
		return compareStableTags(candidate.TagName, currentTag) > 0
	}
	if validBetaReleaseTag(candidate.TagName) && validBetaReleaseTag(current) {
		return candidate.TagName > current
	}
	if running != nil && current != "devel" {
		return candidate.Published.After(running.Published)
	}
	if buildEpoch > 0 {
		return candidate.Published.Unix() > buildEpoch
	}
	return false
}

func (s *Server) saveUpdateCheck(ctx context.Context, channel, current, latest string, available bool, checked time.Time) error {
	if s.db == nil || !s.db.HasServerStore() {
		return errors.New("update check persistence is unavailable")
	}
	queryContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var flag int
	if available {
		flag = 1
	}
	query := `INSERT INTO update_check_state(id,channel,current_version,latest_version,available,checked_at) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET channel=excluded.channel,current_version=excluded.current_version,latest_version=excluded.latest_version,available=excluded.available,checked_at=excluded.checked_at`
	if s.db.Driver() == "mysql" {
		query = `INSERT INTO update_check_state(id,channel,current_version,latest_version,available,checked_at) VALUES(?,?,?,?,?,?) ON DUPLICATE KEY UPDATE channel=VALUES(channel),current_version=VALUES(current_version),latest_version=VALUES(latest_version),available=VALUES(available),checked_at=VALUES(checked_at)`
	}
	_, err := serverExec(queryContext, s.db, s.profileQuery(query), "server", channel, current, latest, flag, checked.Unix())
	if err != nil {
		return fmt.Errorf("persist update check result: %w", err)
	}
	return nil
}

func (s *Server) readPersistedUpdateCheckContext(ctx context.Context) (*persistedUpdateCheck, error) {
	if s.db == nil || !s.db.HasServerStore() {
		return nil, errors.New("update check persistence is unavailable")
	}
	queryContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var result persistedUpdateCheck
	var available int
	var checkedAt int64
	err := serverRow(queryContext, s.db, s.profileQuery(`SELECT channel,current_version,latest_version,available,checked_at FROM update_check_state WHERE id=?`), "server").Scan(&result.channel, &result.current, &result.latest, &available, &checkedAt)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	if err != nil {
		return nil, nil
	}
	result.available = available != 0
	result.checkedAt = time.Unix(checkedAt, 0).UTC()
	return &result, nil
}
