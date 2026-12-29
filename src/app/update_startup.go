package app

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
	"github.com/webappsgo/postelyra/src/paths"
	appserver "github.com/webappsgo/postelyra/src/server"
	service "github.com/webappsgo/postelyra/src/svcmgr"
)

const updateAttemptEnv = "POSTELYRA_UPDATE_ATTEMPT"
const updateRecoveryNoticeEnv = "POSTELYRA_UPDATE_RECOVERY_NOTICE"

var errUpdateReleaseNotFound = errors.New("release tag not found")

type pendingUpdate struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	InstallPath      string `json:"install_path"`
}

type updateNotice struct {
	Event            string `json:"event"`
	PreviousVersion  string `json:"previous_version,omitempty"`
	AttemptedVersion string `json:"attempted_version,omitempty"`
	FailureStage     string `json:"failure_stage,omitempty"`
	Reason           string `json:"reason,omitempty"`
}

func prepareStartupUpdate(appPaths *paths.Paths) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve current executable: %w", err)
	}
	current, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return fmt.Errorf("resolve executable symlinks: %w", err)
	}
	pendingPath := current + ".update-pending.json"
	if _, err := os.Lstat(pendingPath); err == nil {
		pending, readErr := readPendingUpdate(pendingPath, current)
		if readErr != nil {
			return readErr
		}
		attempt := os.Getenv(updateAttemptEnv)
		if attempt != "" && attempt == pending.AttemptedVersion && Version == attempt {
			activeUpdateAttempt = attempt
			updateAttemptWatchdog = time.AfterFunc(60*time.Second, func() {
				fmt.Fprintln(os.Stderr, "[ERROR] Updated server did not become ready within 60 seconds")
				os.Exit(1)
			})
			return nil
		}
		ready := filepath.Join(appPaths.Data, "update", pending.AttemptedVersion+".ready")
		if readyMarkerMatches(ready, pending.AttemptedVersion) {
			if err := finalizePendingUpdate(current, pending, ready); err != nil {
				return err
			}
			startupUpdateNotice = &updateNotice{Event: "update_installed", PreviousVersion: pending.PreviousVersion, AttemptedVersion: pending.AttemptedVersion}
			return loadUpdateRecoveryNotice()
		}
		if err := rollbackPendingUpdate(current, pending, ready); err != nil {
			return err
		}
		notice := updateNotice{Event: "update_failed", PreviousVersion: pending.PreviousVersion, AttemptedVersion: pending.AttemptedVersion, FailureStage: "readiness", Reason: "candidate exited before readiness"}
		noticeData, _ := json.Marshal(notice)
		env := filteredUpdateEnvironment(os.Environ())
		env = append(env, updateRecoveryNoticeEnv+"="+string(noticeData))
		if err := replaceProcess(current, os.Args, env); err != nil {
			return fmt.Errorf("restart previous version after rollback: %w", err)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect pending update record: %w", err)
	}
	if err := loadUpdateRecoveryNotice(); err != nil {
		return err
	}
	stageDir := filepath.Join(appPaths.Data, "update")
	staged := filepath.Join(stageDir, "postelyra.new")
	if _, err := os.Lstat(staged); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect staged update: %w", err)
	}
	if err := applyStagedUpdate(appPaths, current); err != nil {
		if cleanupErr := removeStagedUpdate(stageDir); cleanupErr != nil {
			return errors.Join(fmt.Errorf("apply staged update: %w", err), fmt.Errorf("remove failed staged update: %w", cleanupErr))
		}
		logger.Audit("update.failed", "system", map[string]any{"failure_stage": "startup_validation", "reason": "staged update could not be verified"})
		startupUpdateNotice = &updateNotice{Event: "update_failed", FailureStage: "startup_validation", Reason: "staged update could not be verified"}
		return nil
	}
	return errors.New("staged updater returned without replacing the current process")
}

func applyStagedUpdate(appPaths *paths.Paths, current string) error {
	stageDir := filepath.Join(appPaths.Data, "update")
	serviceOwner, err := expectedServiceOwner(appPaths.Config)
	if err != nil {
		return err
	}
	versionData, err := readOwnerFile(filepath.Join(stageDir, "postelyra.new.version"), serviceOwner, 128)
	if err != nil {
		return fmt.Errorf("read staged version metadata: %w", err)
	}
	version := strings.TrimSpace(versionData)
	if !validUpdateTag(version) {
		return errors.New("staged version tag is invalid")
	}
	stagePath := filepath.Join(stageDir, "postelyra.new")
	stagedFile, err := openPathNoFollow(stagePath)
	if err != nil {
		return fmt.Errorf("open staged binary without following symlinks: %w", err)
	}
	defer common.CloseOnReturn(stagedFile, "close staged update binary")
	stageInfo, err := stagedFile.Stat()
	if err != nil {
		return err
	}
	stageOwner, ownerErr := fileOwnerIdentity(stagedFile)
	if ownerErr != nil || !stageInfo.Mode().IsRegular() || !ownerMatches(stageOwner, serviceOwner) {
		return errors.New("staged binary is not a regular file owned by the service account")
	}
	release, err := findReleaseByTag(context.Background(), version)
	if err != nil {
		return err
	}
	var runningCandidate *appserver.UpdateReleaseCandidate
	runningRelease, runningErr := findReleaseByTag(context.Background(), Version)
	if runningErr == nil {
		runningCandidate = &appserver.UpdateReleaseCandidate{TagName: runningRelease.TagName, Prerelease: runningRelease.Prerelease, Published: runningRelease.PublishedAt}
	} else if !errors.Is(runningErr, errUpdateReleaseNotFound) {
		return runningErr
	}
	candidate := appserver.UpdateReleaseCandidate{TagName: release.TagName, Prerelease: release.Prerelease, Published: release.PublishedAt}
	if !appserver.IsUpdateReleaseNewer(candidate, Version, runningCandidate, updateBuildEpoch()) {
		return errors.New("staged update is not newer than the running version")
	}
	assetName := "postelyra-" + runtime.GOOS + "-" + runtime.GOARCH
	var checksumURL string
	for _, asset := range release.Assets {
		if asset.Name == "sha256.txt" {
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if checksumURL == "" {
		return errors.New("official release does not contain a checksum file")
	}
	checksum, err := fetchOfficialChecksum(context.Background(), checksumURL, assetName)
	if err != nil {
		return fmt.Errorf("fetch official update digest: %w", err)
	}
	currentInfo, err := os.Stat(current)
	if err != nil {
		return err
	}
	protected, err := os.CreateTemp(filepath.Dir(current), ".postelyra-update-verified-*.tmp")
	if err != nil {
		return fmt.Errorf("create protected update copy: %w", err)
	}
	protectedPath := protected.Name()
	cleanupProtected := func() {
		common.CloseOnReturn(protected, "close protected update copy")
		common.RemoveOnReturn(protectedPath, "remove failed protected update copy")
	}
	if err := protected.Chmod(0600); err != nil {
		cleanupProtected()
		return err
	}
	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(protected, hasher), stagedFile); err != nil {
		cleanupProtected()
		return err
	}
	if hex.EncodeToString(hasher.Sum(nil)) != strings.ToLower(checksum) {
		cleanupProtected()
		return errors.New("protected update copy failed official checksum verification")
	}
	if err := protected.Sync(); err != nil {
		cleanupProtected()
		return err
	}
	if err := protected.Chmod(currentInfo.Mode().Perm()); err != nil {
		cleanupProtected()
		return err
	}
	if err := protected.Close(); err != nil {
		cleanupProtected()
		return err
	}
	previousPath := current + ".previous"
	if err := os.Remove(previousPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		common.RemoveOnReturn(protectedPath, "remove failed protected update copy")
		return err
	}
	if err := renamePath(current, previousPath); err != nil {
		common.RemoveOnReturn(protectedPath, "remove failed protected update copy")
		return fmt.Errorf("preserve previous executable: %w", err)
	}
	pending := pendingUpdate{PreviousVersion: Version, AttemptedVersion: version, InstallPath: current}
	pendingPath := current + ".update-pending.json"
	if err := writePendingUpdate(pendingPath, pending); err != nil {
		restoreErr := renamePath(previousPath, current)
		common.RemoveOnReturn(protectedPath, "remove failed protected update copy")
		return errors.Join(err, restoreErr)
	}
	if err := renamePath(protectedPath, current); err != nil {
		pendingErr := os.Remove(pendingPath)
		restoreErr := renamePath(previousPath, current)
		if restoreErr != nil {
			return errors.Join(err, pendingErr, restoreErr)
		}
		if pendingErr != nil {
			return errors.Join(err, pendingErr)
		}
		return fmt.Errorf("install protected update copy: %w", err)
	}
	if err := syncDirectory(filepath.Dir(current)); err != nil {
		return err
	}
	for _, name := range []string{"postelyra.new", "postelyra.new.sha256", "postelyra.new.version"} {
		if err := os.Remove(filepath.Join(stageDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove staged update file: %w", err)
		}
	}
	env := filteredUpdateEnvironment(os.Environ())
	env = append(env, updateAttemptEnv+"="+version)
	if err := replaceProcess(current, os.Args, env); err != nil {
		if removeErr := os.Remove(current); removeErr != nil {
			return errors.Join(fmt.Errorf("re-execute verified update: %w", err), removeErr)
		}
		if restoreErr := renamePath(previousPath, current); restoreErr != nil {
			return errors.Join(fmt.Errorf("re-execute verified update: %w", err), restoreErr)
		}
		if removeErr := os.Remove(pendingPath); removeErr != nil {
			return errors.Join(fmt.Errorf("re-execute verified update: %w", err), removeErr)
		}
		return fmt.Errorf("re-execute verified update: %w", err)
	}
	return nil
}

func findReleaseByTag(ctx context.Context, tag string) (*githubRelease, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, updateReleaseAPIURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("User-Agent", "postelyra-updater")
	client := *updateReleaseClient
	client.CheckRedirect = updateStartupRedirect
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("query official release metadata: %w", err)
	}
	defer common.CloseOnReturn(response.Body, "close update metadata response")
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("official release metadata returned HTTP %d", response.StatusCode)
	}
	var releases []githubRelease
	if err := json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&releases); err != nil {
		return nil, err
	}
	for index := range releases {
		if sameUpdateVersion(releases[index].TagName, tag) {
			return &releases[index], nil
		}
	}
	return nil, errUpdateReleaseNotFound
}

func updateStartupRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= 5 || request.URL.Scheme != "https" || request.URL.User != nil || (request.URL.Port() != "" && request.URL.Port() != "443") {
		return errors.New("untrusted update redirect")
	}
	switch strings.ToLower(request.URL.Hostname()) {
	case "github.com", "api.github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return nil
	default:
		return errors.New("update redirect host is not trusted")
	}
}

func fetchOfficialChecksum(ctx context.Context, address, assetName string) (string, error) {
	client := *updateReleaseClient
	client.CheckRedirect = updateStartupRedirect
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return "", err
	}
	if err := updateStartupRedirect(request, nil); err != nil {
		return "", err
	}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer common.CloseOnReturn(response.Body, "close official update checksum response")
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("official checksum returned HTTP %d", response.StatusCode)
	}
	scanner := bufio.NewScanner(io.LimitReader(response.Body, 1<<20))
	for scanner.Scan() {
		parts := strings.Fields(scanner.Text())
		if len(parts) >= 2 && strings.TrimLeft(parts[len(parts)-1], "*") == assetName && len(parts[0]) == 64 {
			if _, err := hex.DecodeString(parts[0]); err != nil {
				return "", err
			}
			return strings.ToLower(parts[0]), nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", errors.New("official checksum file does not contain the platform binary")
}

func expectedServiceOwner(configDir string) (string, error) {
	nameData, err := readOwnerFile(filepath.Join(configDir, ".service-account"), systemOwnerIdentity(), 128)
	if err != nil {
		return "", fmt.Errorf("read service account ownership marker: %w", err)
	}
	owner, err := expectedOwnerForAccount(strings.TrimSpace(nameData))
	if err != nil {
		return "", fmt.Errorf("lookup service account: %w", err)
	}
	return owner, nil
}

func readOwnerFile(path, expectedOwner string, maxBytes int) (string, error) {
	file, err := openPathNoFollow(path)
	if err != nil {
		return "", err
	}
	defer common.CloseOnReturn(file, "close update metadata file")
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	owner, ownerErr := fileOwnerIdentity(file)
	if ownerErr != nil || !info.Mode().IsRegular() || (expectedOwner != "" && !ownerMatches(owner, expectedOwner)) {
		return "", errors.New("update metadata is not a regular file with the expected owner")
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maxBytes+1)))
	if err != nil {
		return "", err
	}
	if len(data) > maxBytes {
		return "", errors.New("update metadata exceeds its size limit")
	}
	return string(data), nil
}

func validUpdateTag(tag string) bool {
	return tag == "devel" || stableUpdateTag(tag) || validBetaUpdateTag(tag)
}

func validBetaUpdateTag(tag string) bool {
	_, err := time.Parse("20060102150405-beta", tag)
	return err == nil
}

func writePendingUpdate(path string, pending pendingUpdate) error {
	data, err := json.Marshal(pending)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".postelyra-update-pending-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0600); err != nil {
		common.CloseOnReturn(tmp, "close update pending temporary file")
		common.RemoveOnReturn(tmpPath, "remove update pending temporary file")
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		common.CloseOnReturn(tmp, "close update pending temporary file")
		common.RemoveOnReturn(tmpPath, "remove update pending temporary file")
		return err
	}
	if err := tmp.Sync(); err != nil {
		common.CloseOnReturn(tmp, "close update pending temporary file")
		common.RemoveOnReturn(tmpPath, "remove update pending temporary file")
		return err
	}
	if err := tmp.Close(); err != nil {
		common.RemoveOnReturn(tmpPath, "remove update pending temporary file")
		return err
	}
	if err := renamePath(tmpPath, path); err != nil {
		common.RemoveOnReturn(tmpPath, "remove update pending temporary file")
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func readPendingUpdate(path, current string) (*pendingUpdate, error) {
	file, err := openPathNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer common.CloseOnReturn(file, "close pending update record")
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	owner, ownerErr := fileOwnerIdentity(file)
	currentOwner, currentErr := currentOwnerIdentity()
	if ownerErr != nil || currentErr != nil || !info.Mode().IsRegular() || !ownerMatches(owner, currentOwner) || !protectedUpdateMode(info.Mode()) {
		return nil, errors.New("pending update record is not a protected service-owned file")
	}
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil {
		return nil, err
	}
	if len(data) > 4096 {
		return nil, errors.New("pending update record exceeds its size limit")
	}
	var pending pendingUpdate
	if err := json.Unmarshal(data, &pending); err != nil {
		return nil, errors.New("pending update record is invalid")
	}
	if pending.InstallPath != current || !validUpdateTag(pending.AttemptedVersion) {
		return nil, errors.New("pending update record does not match the installed binary")
	}
	return &pending, nil
}

func readyMarkerMatches(path, version string) bool {
	data, err := readOwnerFile(path, "", 128)
	return err == nil && strings.TrimSpace(data) == version
}

func finalizePendingUpdate(current string, pending *pendingUpdate, ready string) error {
	pendingPath := current + ".update-pending.json"
	if err := os.Remove(pendingPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove completed update record: %w", err)
	}
	if err := syncDirectory(filepath.Dir(current)); err != nil {
		return fmt.Errorf("persist completed update record removal: %w", err)
	}
	for _, path := range []string{current + ".previous", ready} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	logger.Audit("update.installed", "system", map[string]any{"previous_version": pending.PreviousVersion, "new_version": pending.AttemptedVersion})
	return syncDirectory(filepath.Dir(current))
}

func rollbackPendingUpdate(current string, pending *pendingUpdate, ready string) error {
	previous := current + ".previous"
	info, err := os.Lstat(previous)
	if err != nil {
		return fmt.Errorf("previous executable is unavailable for rollback: %w", err)
	}
	owner, ownerErr := pathOwnerIdentity(previous)
	currentOwner, currentErr := currentOwnerIdentity()
	if ownerErr != nil || currentErr != nil || !info.Mode().IsRegular() || !ownerMatches(owner, currentOwner) {
		return errors.New("previous executable is not a regular service-owned file")
	}
	if err := renamePath(previous, current); err != nil {
		return fmt.Errorf("restore previous executable: %w", err)
	}
	if err := os.Remove(current + ".update-pending.json"); err != nil {
		if restoreErr := renamePath(current, previous); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		return fmt.Errorf("remove pending update record after restore: %w", err)
	}
	if err := os.Remove(ready); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	logger.Audit("update.rollback_started", "system", map[string]any{"previous_version": pending.PreviousVersion, "attempted_version": pending.AttemptedVersion, "failure_stage": "readiness"})
	logger.Audit("update.rolled_back", "system", map[string]any{"previous_version": pending.PreviousVersion, "attempted_version": pending.AttemptedVersion, "failure_stage": "readiness", "reason": "candidate exited before readiness"})
	return syncDirectory(filepath.Dir(current))
}

func filteredUpdateEnvironment(env []string) []string {
	filtered := make([]string, 0, len(env)+1)
	for _, value := range env {
		if !strings.HasPrefix(value, updateAttemptEnv+"=") && !strings.HasPrefix(value, updateRecoveryNoticeEnv+"=") {
			filtered = append(filtered, value)
		}
	}
	return filtered
}

func loadUpdateRecoveryNotice() error {
	value := os.Getenv(updateRecoveryNoticeEnv)
	if value == "" {
		return nil
	}
	var notice updateNotice
	if err := json.Unmarshal([]byte(value), &notice); err != nil {
		return errors.New("update recovery notice is invalid")
	}
	if notice.Event != "update_failed" || !validUpdateTag(notice.AttemptedVersion) {
		return errors.New("update recovery notice fields are invalid")
	}
	startupUpdateNotice = &notice
	if err := os.Unsetenv(updateRecoveryNoticeEnv); err != nil {
		return fmt.Errorf("clear update recovery notice environment: %w", err)
	}
	return nil
}

func removeStagedUpdate(directory string) error {
	var removeErr error
	for _, name := range []string{"postelyra.new", "postelyra.new.sha256", "postelyra.new.version"} {
		if err := os.Remove(filepath.Join(directory, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			removeErr = errors.Join(removeErr, err)
		}
	}
	return removeErr
}

func markUpdateReady(cfg *config.Config, appPaths *paths.Paths) error {
	if activeUpdateAttempt == "" {
		return nil
	}
	host := strings.Trim(cfg.Server.Address, "[]")
	if host == "" || host == "::" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	port, scheme := cfg.Server.Port, "http"
	if cfg.Server.HTTPSPort > 0 {
		port, scheme = cfg.Server.HTTPSPort, "https"
	} else if bool(cfg.Server.SSL.Enabled) || cfg.Server.Port == 443 {
		scheme = "https"
	}
	endpoint := scheme + "://" + net.JoinHostPort(host, fmt.Sprint(port)) + "/server/healthz"
	if _, err := service.CheckHealth(context.Background(), endpoint, 10*time.Second); err != nil {
		return fmt.Errorf("local readiness check failed: %w", err)
	}
	path := filepath.Join(appPaths.Data, "update", activeUpdateAttempt+".ready")
	if err := writePrivateUpdateMarker(path, []byte(activeUpdateAttempt+"\n")); err != nil {
		return err
	}
	if updateAttemptWatchdog != nil {
		updateAttemptWatchdog.Stop()
	}
	activeUpdateAttempt = ""
	return nil
}

func writePrivateUpdateMarker(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".update-ready-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0600); err != nil {
		common.CloseOnReturn(tmp, "close update ready marker temporary file")
		common.RemoveOnReturn(tmpPath, "remove update ready marker temporary file")
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		common.CloseOnReturn(tmp, "close update ready marker temporary file")
		common.RemoveOnReturn(tmpPath, "remove update ready marker temporary file")
		return err
	}
	if err := tmp.Sync(); err != nil {
		common.CloseOnReturn(tmp, "close update ready marker temporary file")
		common.RemoveOnReturn(tmpPath, "remove update ready marker temporary file")
		return err
	}
	if err := tmp.Close(); err != nil {
		common.RemoveOnReturn(tmpPath, "remove update ready marker temporary file")
		return err
	}
	if err := renamePath(tmpPath, path); err != nil {
		common.RemoveOnReturn(tmpPath, "remove update ready marker temporary file")
		return err
	}
	return syncDirectory(filepath.Dir(path))
}
