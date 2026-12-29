package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"golang.org/x/term"
)

type cliRelease struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type cliDiscovery struct {
	OK      bool `json:"ok"`
	Success bool `json:"success"`
	Data    struct {
		Name          string                `json:"name"`
		CLIVersions   map[string]cliRelease `json:"cli_versions"`
		CLIMinVersion string                `json:"cli_min_version"`
	} `json:"data"`
}

func normalizeUpdateArgs(args []string) []string {
	result := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg != "--update" {
			result = append(result, arg)
			continue
		}
		command := "yes"
		if index+1 < len(args) && (args[index+1] == "check" || args[index+1] == "yes") {
			command = args[index+1]
			index++
		}
		result = append(result, "--update="+command)
	}
	return result
}

func runClientUpdate(command string, cfg *cliConfig, cfgPath string, f flags, input io.Reader, output io.Writer, explicit bool) error {
	base := clientPrimary(cfg)
	if base == "" {
		if explicit {
			return errors.New(cliTranslate(f.language, "error_no_server"))
		}
		return nil
	}
	token, err := resolveToken(f, cfg, cfgPath)
	if err != nil {
		return err
	}
	discovery, err := fetchCLIDiscovery(base, token, f.language, configuredTimeout(cfg))
	if err != nil {
		if explicit {
			return err
		}
		slogDebugUpdate(err)
		return nil
	}
	platform := runtime.GOOS + "-" + runtime.GOARCH
	release, found := discovery.Data.CLIVersions[platform]
	if !found || strings.TrimSpace(release.Version) == "" || strings.TrimSpace(release.SHA256) == "" {
		if minimum := strings.TrimSpace(discovery.Data.CLIMinVersion); minimum != "" && minimumSatisfied(Version, minimum, minimum) {
			return errors.New(cliTranslate(f.language, "error_update_required_unavailable"))
		}
		if explicit {
			_, err := fmt.Fprintln(output, cliTranslate(f.language, "update_none_available"))
			return err
		}
		return nil
	}
	minimum := strings.TrimSpace(discovery.Data.CLIMinVersion)
	if versionChannel(release.Version) == "invalid" || minimum != "" && versionChannel(minimum) == "invalid" {
		return errors.New(cliTranslate(f.language, "error_update_minimum_format"))
	}
	if minimum != "" && versionChannel(minimum) != versionChannel(release.Version) {
		return errors.New(cliTranslate(f.language, "error_update_minimum_format"))
	}
	if versionChannel(release.Version) == "stable" {
		candidate, _ := parseStableVersion(strings.TrimPrefix(release.Version, "v"))
		minimumVersion, ok := parseStableVersion(strings.TrimPrefix(minimum, "v"))
		if minimum != "" && ok && lessVersion(candidate, minimumVersion) {
			return errors.New(cliTranslate(f.language, "error_update_minimum_format"))
		}
	}
	if versionChannel(release.Version) == "devel" && minimum != "" && minimum != release.Version {
		return errors.New(cliTranslate(f.language, "error_update_minimum_format"))
	}
	minimumRequired := minimum != "" && minimumSatisfied(Version, minimum, release.Version)
	available := versionDifferentOrNewer(Version, release.Version)
	if !available && !minimumRequired {
		if explicit {
			_, err := fmt.Fprintln(output, cliTranslate(f.language, "update_none_available"))
			return err
		}
		return nil
	}
	if explicit && command == "check" {
		_, err := fmt.Fprintln(output, cliTranslateFormat(f.language, "update_available", map[string]string{"version": release.Version}))
		return err
	}
	install := command == "yes" && explicit || minimumRequired || cfg.Update.Auto && !termIsInteractive()
	if !install && termIsInteractive() {
		install, err = confirmClientUpdate(input, output, f.language, release.Version)
		if err != nil || !install {
			return err
		}
	}
	if !install {
		return nil
	}
	return downloadAndReplaceCLI(base, release, platform, token, cfg, f.language, os.Args[1:])
}

func fetchCLIDiscovery(base, token, language string, timeout time.Duration) (cliDiscovery, error) {
	var discovery cliDiscovery
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, autodiscoverURL(base), nil)
	if err != nil {
		return discovery, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", fmt.Sprintf("%s-cli/%s", projectName, Version))
	if language != "" {
		request.Header.Set("Accept-Language", language)
	}
	if token != "" && strings.HasPrefix(base, "https://") {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := (&http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(request)
	if err != nil {
		return discovery, fmt.Errorf("discover CLI update: %w", err)
	}
	defer common.CloseOnReturn(response.Body, "close CLI update discovery response")
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return discovery, fmt.Errorf("CLI update discovery returned HTTP %d", response.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&discovery); err != nil {
		return discovery, fmt.Errorf("decode CLI update discovery: %w", err)
	}
	if (!discovery.OK && !discovery.Success) || discovery.Data.Name != projectName {
		return discovery, errors.New("CLI update discovery returned a different project")
	}
	return discovery, nil
}

func versionChannel(value string) string {
	value = strings.TrimPrefix(strings.TrimSpace(value), "v")
	if len(value) == 19 && strings.HasSuffix(value, "-beta") {
		for _, digit := range strings.TrimSuffix(value, "-beta") {
			if digit < '0' || digit > '9' {
				return "invalid"
			}
		}
		return "beta"
	}
	if _, ok := parseStableVersion(value); ok {
		return "stable"
	}
	if value == "" {
		return "invalid"
	}
	if value == "dev" {
		return "devel"
	}
	if len(value) < 7 || len(value) > 40 {
		return "invalid"
	}
	for _, digit := range value {
		if digit < '0' || digit > '9' && (digit < 'a' || digit > 'f') {
			return "invalid"
		}
	}
	return "devel"
}

func parseStableVersion(value string) ([3]int, bool) {
	var parsed [3]int
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return parsed, false
	}
	for index, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil || number < 0 || strconv.Itoa(number) != part {
			return parsed, false
		}
		parsed[index] = number
	}
	return parsed, true
}

func versionDifferentOrNewer(current, candidate string) bool {
	channel := versionChannel(candidate)
	switch channel {
	case "stable":
		wanted, ok := parseStableVersion(strings.TrimPrefix(candidate, "v"))
		if !ok {
			return false
		}
		running, ok := parseStableVersion(strings.TrimPrefix(current, "v"))
		if !ok {
			return true
		}
		for index := range wanted {
			if wanted[index] != running[index] {
				return wanted[index] > running[index]
			}
		}
		return false
	case "beta":
		wanted := strings.TrimSuffix(candidate, "-beta")
		running := strings.TrimSuffix(current, "-beta")
		if versionChannel(current) != "beta" {
			return true
		}
		return wanted > running
	case "devel":
		return current != candidate
	default:
		return false
	}
}

func minimumSatisfied(current, minimum, candidate string) bool {
	switch versionChannel(candidate) {
	case "stable":
		min, minOK := parseStableVersion(strings.TrimPrefix(minimum, "v"))
		cur, curOK := parseStableVersion(strings.TrimPrefix(current, "v"))
		return !curOK || !minOK || lessVersion(cur, min)
	case "beta":
		return versionChannel(current) != "beta" || strings.TrimSuffix(current, "-beta") < strings.TrimSuffix(minimum, "-beta")
	case "devel":
		return current != minimum
	default:
		return true
	}
}

func lessVersion(left, right [3]int) bool {
	for index := range left {
		if left[index] != right[index] {
			return left[index] < right[index]
		}
	}
	return false
}

func confirmClientUpdate(input io.Reader, output io.Writer, language, version string) (bool, error) {
	if _, err := fmt.Fprint(output, cliTranslateFormat(language, "update_prompt", map[string]string{"version": version})); err != nil {
		return false, err
	}
	line, err := bufio.NewReader(input).ReadString('\n')
	if err != nil && err != io.EOF {
		return false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}

func termIsInteractive() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

func downloadAndReplaceCLI(base string, release cliRelease, platform, token string, cfg *cliConfig, language string, args []string) error {
	if !strings.HasPrefix(base, "https://") {
		return errors.New(cliTranslate(language, "error_update_requires_https"))
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	executable, err = filepath.Abs(executable)
	if err != nil {
		return err
	}
	if resolved, resolveErr := filepath.EvalSymlinks(executable); resolveErr == nil {
		executable = resolved
	}
	root := os.Getenv("TMPDIR")
	if root == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			return homeErr
		}
		root = filepath.Join(home, ".local", "tmp")
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return err
	}
	tempRoot := filepath.Join(root, internalOrg, internalName, "runs")
	if err := os.MkdirAll(tempRoot, 0700); err != nil {
		return fmt.Errorf("create private update directory: %w", err)
	}
	if err := os.Chmod(tempRoot, 0700); err != nil {
		return fmt.Errorf("protect private update directory: %w", err)
	}
	runDir, err := os.MkdirTemp(tempRoot, "cli-update-*")
	if err != nil {
		return err
	}
	defer common.RemoveOnReturn(runDir, "remove CLI update temporary directory")
	if err := os.Chmod(runDir, 0700); err != nil {
		return err
	}
	filename := projectName + "-cli-" + platform
	if runtime.GOOS == "windows" {
		filename += ".exe"
	}
	request, err := http.NewRequest(http.MethodGet, strings.TrimRight(base, "/")+apiPath(cfg, "cli/binaries/"+filename), nil)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", fmt.Sprintf("%s-cli/%s", projectName, Version))
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := (&http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(request)
	if err != nil {
		return fmt.Errorf("download CLI update: %w", err)
	}
	defer common.CloseOnReturn(response.Body, "close CLI update download")
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("CLI update download returned HTTP %d", response.StatusCode)
	}
	downloaded := filepath.Join(runDir, "cli.update.tmp")
	file, err := os.OpenFile(downloaded, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	hasher := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(file, hasher), io.LimitReader(response.Body, 256<<20))
	syncErr := file.Sync()
	closeErr := file.Close()
	if copyErr != nil {
		return copyErr
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	want, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(release.SHA256), "sha256:"))
	if err != nil || len(want) != sha256.Size || !equalBytes(want, hasher.Sum(nil)) {
		return errors.New(cliTranslate(language, "error_update_checksum"))
	}
	info, err := os.Stat(executable)
	if err != nil {
		return err
	}
	staged := executable + ".update"
	if err := copyUpdateFile(downloaded, staged, info.Mode().Perm()); err != nil {
		return err
	}
	if err := os.Rename(staged, executable); err != nil {
		_ = os.Remove(staged)
		return errors.New(cliTranslateFormat(language, "error_update_permission", map[string]string{"path": executable}))
	}
	if err := os.Remove(downloaded); err != nil {
		slog.Debug("remove downloaded CLI update", "error", err)
	}
	if err := os.Remove(runDir); err != nil {
		slog.Debug("remove CLI update temporary directory", "error", err)
	}
	process, err := os.StartProcess(executable, append([]string{executable}, args...), &os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}, Env: os.Environ()})
	if err != nil {
		return fmt.Errorf("restart updated CLI: %w", err)
	}
	state, err := process.Wait()
	if err != nil {
		return err
	}
	if code := state.ExitCode(); code >= 0 {
		os.Exit(code)
	}
	os.Exit(1)
	return nil
}

func copyUpdateFile(source, destination string, mode os.FileMode) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(input, "close staged CLI update input")
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	syncErr := output.Sync()
	closeErr := output.Close()
	if copyErr != nil {
		_ = os.Remove(destination)
		return copyErr
	}
	if syncErr != nil {
		_ = os.Remove(destination)
		return syncErr
	}
	if closeErr != nil {
		_ = os.Remove(destination)
		return closeErr
	}
	return os.Chmod(destination, mode)
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		difference |= left[index] ^ right[index]
	}
	return difference == 0
}

var slogDebugUpdate = func(err error) { slog.Debug("check client update", "error", err) }
