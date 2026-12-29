package paths

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/webappsgo/postelyra/src/common"
)

const (
	projectName  = "postelyra"
	internalOrg  = "webappsgo"
	internalName = "postelyra"
)

var startedElevated = os.Geteuid() == 0

// Paths contains the persistent directories used by the server.
type Paths struct {
	Config   string
	Data     string
	Cache    string
	Temp     string
	Log      string
	Backup   string
	PID      string
	SSL      string
	Security string
	DBDir    string
}

// PrivatePathError reports a private application path that could not be secured.
type PrivatePathError struct {
	Path string
	Mode fs.FileMode
	Err  error
}

func (e *PrivatePathError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("private path %s with mode %04o cannot be secured", e.Path, e.Mode.Perm())
	}
	return fmt.Sprintf("private path %s with mode %04o cannot be secured: %v", e.Path, e.Mode.Perm(), e.Err)
}

func (e *PrivatePathError) Unwrap() error {
	return e.Err
}

// IsPrivatePathError reports whether err requires startup exit status 78.
func IsPrivatePathError(err error) bool {
	var privateErr *PrivatePathError
	return errors.As(err, &privateErr)
}

// EnforcePrivateFile repairs the mode of a managed private file or its top-level symlink target.
func EnforcePrivateFile(path string) error {
	return enforcePrivateFile(path)
}

// ResolveManagedPath resolves symlinked components while preserving missing target suffixes.
func ResolveManagedPath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	remaining := strings.Split(strings.TrimPrefix(filepath.Clean(absolute), string(filepath.Separator)), string(filepath.Separator))
	current := string(filepath.Separator)
	seen := make(map[string]struct{})
	for links := 0; len(remaining) > 0; {
		component := remaining[0]
		remaining = remaining[1:]
		if component == "" || component == "." {
			continue
		}
		candidate := filepath.Join(current, component)
		info, statErr := os.Lstat(candidate)
		if errors.Is(statErr, os.ErrNotExist) {
			for _, suffix := range remaining {
				candidate = filepath.Join(candidate, suffix)
			}
			return candidate, nil
		}
		if statErr != nil {
			return "", statErr
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			current = candidate
			continue
		}
		links++
		if links > 40 {
			return "", fmt.Errorf("resolve managed path %s: too many symlinks", path)
		}
		if _, exists := seen[candidate]; exists {
			return "", fmt.Errorf("resolve managed path %s: symlink loop", path)
		}
		seen[candidate] = struct{}{}
		target, readErr := os.Readlink(candidate)
		if readErr != nil {
			return "", readErr
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(candidate), target)
		}
		for _, suffix := range remaining {
			target = filepath.Join(target, suffix)
		}
		target, err = filepath.Abs(target)
		if err != nil {
			return "", err
		}
		remaining = strings.Split(strings.TrimPrefix(filepath.Clean(target), string(filepath.Separator)), string(filepath.Separator))
		current = string(filepath.Separator)
	}
	return filepath.Clean(current), nil
}

// ResolveAppPaths resolves operator-selected top-level paths before any I/O uses them.
func (p *Paths) ResolveAppPaths() error {
	if p == nil {
		return errors.New("application paths are unavailable")
	}
	for _, managed := range []struct {
		name string
		path *string
	}{
		{name: "config", path: &p.Config}, {name: "data", path: &p.Data},
		{name: "cache", path: &p.Cache}, {name: "temp", path: &p.Temp},
		{name: "log", path: &p.Log}, {name: "backup", path: &p.Backup},
		{name: "pid", path: &p.PID}, {name: "ssl", path: &p.SSL},
		{name: "security", path: &p.Security}, {name: "database", path: &p.DBDir},
	} {
		if *managed.path == "" {
			continue
		}
		original := *managed.path
		target, err := ResolveManagedPath(original)
		if err != nil {
			return fmt.Errorf("resolve %s application path %s: %w", managed.name, original, err)
		}
		if target != filepath.Clean(original) {
			slog.Info("resolved application path", "path", original, "target", target)
		}
		*managed.path = target
	}
	return nil
}

// MigrateLegacyDatabasePaths moves databases from the former mail data path
// into the canonical Postelyra database directory without replacing files.
func MigrateLegacyDatabasePaths(p *Paths, privileged bool) error {
	if p == nil || !privileged || runtime.GOOS != "linux" || isContainer() {
		return nil
	}
	defaults := defaultPaths(false, runtime.GOOS, true, "")
	if filepath.Clean(p.Data) != filepath.Clean(defaults.Data) || filepath.Clean(p.DBDir) != filepath.Clean(defaults.DBDir) {
		return nil
	}
	legacyRoot := "/var/lib/mail"
	legacyInfo, err := os.Lstat(legacyRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if legacyInfo.Mode()&os.ModeSymlink != 0 || !legacyInfo.IsDir() {
		return errors.New("legacy mail data path is not a real directory")
	}
	legacyDBDir := filepath.Join(legacyRoot, "db")
	targets := []struct {
		source string
		target string
	}{
		{source: legacyDBDir, target: p.DBDir},
		{source: filepath.Join(legacyRoot, "server.db"), target: filepath.Join(p.DBDir, "server.db")},
		{source: filepath.Join(legacyRoot, "users.db"), target: filepath.Join(p.DBDir, "users.db")},
	}
	for _, item := range targets {
		if err := migrateLegacyEntry(item.source, item.target); err != nil {
			return err
		}
	}
	return nil
}

func migrateLegacyEntry(source, target string) error {
	if err := rejectSymlinkComponents(source); err != nil {
		return err
	}
	if err := rejectSymlinkComponents(target); err != nil {
		return err
	}
	info, err := os.Lstat(source)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("legacy database path is a symlink")
	}
	if !info.IsDir() {
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		if _, err := os.Lstat(target); err == nil {
			return errors.New("legacy database conflicts with an existing canonical file")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return os.Rename(source, target)
	}
	if err := os.MkdirAll(target, 0700); err != nil {
		return err
	}
	destination, err := os.Lstat(target)
	if err != nil {
		return err
	}
	if destination.Mode()&os.ModeSymlink != 0 || !destination.IsDir() {
		return errors.New("canonical database path is not a real directory")
	}
	entries, err := os.ReadDir(source)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := migrateLegacyEntry(filepath.Join(source, entry.Name()), filepath.Join(target, entry.Name())); err != nil {
			return err
		}
	}
	return os.Remove(source)
}

func rejectSymlinkComponents(path string) error {
	current := filepath.Clean(path)
	for {
		info, err := os.Lstat(current)
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return errors.New("database migration path contains a symlink")
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		parent := filepath.Dir(current)
		if parent == current {
			return nil
		}
		current = parent
	}
}

// GetDefaultPaths resolves paths for containers and supported native systems.
func GetDefaultPaths() *Paths {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	resolved := defaultPaths(isContainer(), runtime.GOOS, startedElevated, home)
	if value := os.Getenv("CONFIG_DIR"); value != "" {
		resolved.Config = filepath.Clean(value)
	}
	resolved.SSL = filepath.Join(resolved.Config, "ssl")
	if value := os.Getenv("DATA_DIR"); value != "" {
		resolved.Data = filepath.Clean(value)
		resolved.Security = filepath.Join(resolved.Data, "security")
		resolved.DBDir = filepath.Join(resolved.Data, "db")
	}
	if value := os.Getenv("DATABASE_DIR"); value != "" {
		resolved.DBDir = filepath.Clean(value)
	}
	if value := os.Getenv("CACHE_DIR"); value != "" {
		resolved.Cache = filepath.Clean(value)
	}
	resolved.Temp = filepath.Join(resolved.Cache, "tmp")
	if value := os.Getenv("LOG_DIR"); value != "" {
		resolved.Log = filepath.Clean(value)
	}
	if value := os.Getenv("PID_FILE"); value != "" {
		resolved.PID = filepath.Clean(value)
	}
	resolved.Backup = chooseBackupDir("", resolved.Data, resolved.Backup, home)
	return resolved
}

// GetBackupDir selects an explicit, environment, system, or mode-aware fallback path.
func GetBackupDir(flagValue, dataDir string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	systemDefault := defaultPaths(isContainer(), runtime.GOOS, startedElevated, home).Backup
	return chooseBackupDir(flagValue, dataDir, systemDefault, home)
}

func chooseBackupDir(flagValue, dataDir, systemDefault, home string) string {
	if flagValue != "" {
		return filepath.Clean(flagValue)
	}
	if environment := os.Getenv("BACKUP_DIR"); environment != "" {
		return filepath.Clean(environment)
	}
	if isWritableBackupPath(systemDefault) {
		return systemDefault
	}
	if startedElevated {
		return filepath.Join(dataDir, "backup")
	}
	return filepath.Join(home, ".local", "share", "Backups", internalOrg, internalName)
}

func isWritableBackupPath(path string) bool {
	if path == "" {
		return false
	}
	root := filepath.Dir(filepath.Dir(path))
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return false
	}
	probeDir := path
	for {
		info, err := os.Stat(probeDir)
		if err == nil {
			if !info.IsDir() {
				return false
			}
			break
		}
		if !os.IsNotExist(err) || probeDir == root {
			return false
		}
		probeDir = filepath.Dir(probeDir)
	}
	probe, err := os.CreateTemp(probeDir, ".postelyra-backup-probe-*")
	if err != nil {
		return false
	}
	name := probe.Name()
	if err := probe.Chmod(0600); err != nil {
		_ = probe.Close()
		_ = os.Remove(name)
		return false
	}
	if err := probe.Close(); err != nil {
		_ = os.Remove(name)
		return false
	}
	return os.Remove(name) == nil
}

func defaultPaths(container bool, goos string, root bool, home string) *Paths {
	if container {
		return &Paths{
			Config:   filepath.Join("/config", projectName),
			Data:     filepath.Join("/data", projectName),
			Cache:    filepath.Join("/data", projectName, "cache"),
			Temp:     filepath.Join("/data", projectName, "cache", "tmp"),
			Log:      filepath.Join("/data/log", projectName),
			Backup:   filepath.Join("/data/backups", projectName),
			PID:      filepath.Join("/var/run", projectName, projectName+".pid"),
			SSL:      filepath.Join("/config", projectName, "ssl"),
			Security: filepath.Join("/data", projectName, "security"),
			DBDir:    "/data/db/sqlite",
		}
	}

	switch goos {
	case "linux":
		if root {
			return &Paths{
				Config:   filepath.Join("/etc", internalOrg, internalName),
				Data:     filepath.Join("/var/lib", internalOrg, internalName),
				Cache:    filepath.Join("/var/cache", internalOrg, internalName),
				Temp:     filepath.Join("/var/cache", internalOrg, internalName, "tmp"),
				Log:      filepath.Join("/var/log", internalOrg, internalName),
				Backup:   filepath.Join("/mnt/Backups", internalOrg, internalName),
				PID:      filepath.Join("/var/run", internalOrg, internalName, internalName+".pid"),
				SSL:      filepath.Join("/etc", internalOrg, internalName, "ssl"),
				Security: filepath.Join("/var/lib", internalOrg, internalName, "security"),
				DBDir:    filepath.Join("/var/lib", internalOrg, internalName, "db"),
			}
		}
	case "freebsd":
		if root {
			return &Paths{
				Config:   filepath.Join("/usr/local/etc", internalOrg, internalName),
				Data:     filepath.Join("/var/db", internalOrg, internalName),
				Cache:    filepath.Join("/var/cache", internalOrg, internalName),
				Temp:     filepath.Join("/var/cache", internalOrg, internalName, "tmp"),
				Log:      filepath.Join("/var/log", internalOrg, internalName),
				Backup:   filepath.Join("/var/backups", internalOrg, internalName),
				PID:      filepath.Join("/var/run", internalOrg, internalName, internalName+".pid"),
				SSL:      filepath.Join("/usr/local/etc", internalOrg, internalName, "ssl"),
				Security: filepath.Join("/var/db", internalOrg, internalName, "security"),
				DBDir:    filepath.Join("/var/db", internalOrg, internalName, "db"),
			}
		}
	}

	if home == "" {
		home = "."
	}
	configDir := filepath.Join(home, ".config", internalOrg, internalName)
	dataDir := filepath.Join(home, ".local", "share", internalOrg, internalName)
	cacheDir := filepath.Join(home, ".cache", internalOrg, internalName)
	logDir := filepath.Join(home, ".local", "log", internalOrg, internalName)
	backupDir := filepath.Join(home, ".local", "share", "Backups", internalOrg, internalName)
	return &Paths{
		Config:   configDir,
		Data:     dataDir,
		Cache:    cacheDir,
		Temp:     filepath.Join(cacheDir, "tmp"),
		Log:      logDir,
		Backup:   backupDir,
		PID:      filepath.Join(dataDir, internalName+".pid"),
		SSL:      filepath.Join(configDir, "ssl"),
		Security: filepath.Join(dataDir, "security"),
		DBDir:    filepath.Join(dataDir, "db"),
	}
}

// isContainer detects common OCI container markers.
func isContainer() bool {
	applicationContainer := fileExists("/.dockerenv") || fileExists("/run/.containerenv")
	systemServiceContainer := fileExists("/run/systemd/system") ||
		(fileExists("/sbin/openrc-run") && fileExists("/run/openrc"))
	return isContainerContext(applicationContainer, os.Getenv("container") != "", systemServiceContainer)
}

func isContainerContext(applicationMarker, containerEnvironment, systemServiceManager bool) bool {
	if systemServiceManager {
		return false
	}
	return applicationMarker || containerEnvironment
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// IsContainer reports whether the process runs in an OCI container.
func IsContainer() bool {
	return isContainer()
}

// IsApplicationContainer reports the isolated OCI runtime used for app defaults.
func IsApplicationContainer() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return true
	}
	return false
}

// EnsureDir creates a directory with permissions appropriate to its owner.
func EnsureDir(path string, privileged bool) error {
	mode := os.FileMode(0700)
	if privileged {
		mode = 0755
	}
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	return verifyWritable(path)
}

// EnsureAllDirs creates the application directories and the PID parent.
func (p *Paths) EnsureAllDirs(privileged bool) error {
	if err := p.ResolveAppPaths(); err != nil {
		return err
	}
	tempDir := p.Temp
	if tempDir == "" {
		tempDir = filepath.Join(p.Cache, "tmp")
	}
	dirs := []string{
		p.Config,
		p.Data,
		p.Cache,
		p.Log,
		filepath.Join(p.Data, "update"),
		filepath.Dir(p.PID),
	}
	for _, dir := range dirs {
		if err := EnsureDir(dir, privileged); err != nil {
			return err
		}
	}
	if err := EnsureDir(p.Backup, privileged); err != nil && !privileged {
		slog.Error("backup directory is unavailable; backup operations will fail", "path", p.Backup, "error", err)
	}
	if err := p.EnforceGeneralPaths(privileged); err != nil {
		return err
	}
	privateDirs := []string{
		tempDir,
		p.SSL,
		filepath.Join(p.SSL, "letsencrypt"),
		p.Security,
		filepath.Join(p.Security, "geoip"),
		filepath.Join(p.Security, "blocklists"),
		filepath.Join(p.Security, "cve"),
		filepath.Join(p.Security, "trivy"),
		p.DBDir,
		filepath.Join(p.Config, "server.d"),
		filepath.Join(p.Data, "assets"),
		filepath.Join(p.Config, "tor"),
		filepath.Join(p.Data, "tor"),
		filepath.Join(p.Data, "tor", "site"),
		filepath.Join(p.Config, "i2p"),
	}
	for _, dir := range privateDirs {
		if err := ensurePrivateDir(dir); err != nil {
			return err
		}
	}
	return p.EnforcePrivatePaths()
}

// EnforceGeneralPaths repairs every non-private app path without following nested links.
func (p *Paths) EnforceGeneralPaths(privileged bool) error {
	return p.enforceGeneralPaths(privileged, os.Chmod)
}

func (p *Paths) enforceGeneralPaths(privileged bool, chmod func(string, fs.FileMode) error) error {
	if p == nil {
		return errors.New("application paths are unavailable")
	}
	if chmod == nil {
		return errors.New("application path mode repair is unavailable")
	}
	directoryMode := fs.FileMode(0700)
	fileMode := fs.FileMode(0600)
	if privileged {
		directoryMode = 0755
		fileMode = 0644
	}
	privateRoots := []string{
		filepath.Join(p.Cache, "tmp"), p.Temp, p.SSL, p.Security, p.DBDir,
		filepath.Join(p.Config, "server.d"), filepath.Join(p.Data, "assets"),
		filepath.Join(p.Config, "yaml.d"),
		filepath.Join(p.Config, "tor"), filepath.Join(p.Data, "tor"),
		filepath.Join(p.Config, "i2p"),
		filepath.Join(p.Config, "server.yml"), filepath.Join(p.Config, "secrets.yml"),
		filepath.Join(p.Config, "setup_token.txt"), filepath.Join(p.Config, ".service-account"),
	}
	backupRoot := ""
	if p.Backup != "" {
		backupRoot = filepath.Clean(p.Backup)
	}
	tempRoot := p.Temp
	if tempRoot == "" {
		tempRoot = filepath.Join(p.Cache, "tmp")
	}
	roots := []string{
		p.Config, p.Data, p.Cache, p.Log,
		p.SSL, p.Security, p.DBDir, tempRoot,
	}
	if p.PID != "" {
		roots = append(roots, filepath.Dir(p.PID))
	}
	seen := make(map[string]struct{}, len(roots))
	for _, root := range roots {
		if root == "" {
			continue
		}
		root = filepath.Clean(root)
		if root == "." || !filepath.IsAbs(root) {
			return fmt.Errorf("refusing unsafe application mode path %q", root)
		}
		if _, exists := seen[root]; exists {
			continue
		}
		seen[root] = struct{}{}
		target, err := ResolveManagedPath(root)
		if err != nil {
			return fmt.Errorf("resolve application mode path %s: %w", root, err)
		}
		if _, err := os.Stat(target); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := filepath.WalkDir(target, func(current string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if current == backupRoot || isWithinAny(current, privateRoots) {
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if entry.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			want := fileMode
			if info.IsDir() {
				want = directoryMode
			} else if !info.Mode().IsRegular() {
				return nil
			}
			if info.Mode().Perm() == want {
				return nil
			}
			if err := chmod(current, want); err != nil {
				slog.Warn("could not repair application path mode", "path", current,
					"old_mode", fmt.Sprintf("%04o", info.Mode().Perm()), "new_mode", fmt.Sprintf("%04o", want), "error", err)
				return nil
			}
			slog.Info("repaired application path mode", "path", current,
				"old_mode", fmt.Sprintf("%04o", info.Mode().Perm()), "new_mode", fmt.Sprintf("%04o", want))
			return nil
		}); err != nil {
			return fmt.Errorf("repair application path modes under %s: %w", root, err)
		}
	}
	if backupRoot == "" {
		return nil
	}
	backupInfo, err := os.Stat(backupRoot)
	if err == nil {
		if backupInfo.IsDir() && backupInfo.Mode().Perm() != directoryMode {
			if chmodErr := chmod(backupRoot, directoryMode); chmodErr != nil {
				slog.Warn("could not repair backup directory mode", "path", backupRoot,
					"old_mode", fmt.Sprintf("%04o", backupInfo.Mode().Perm()),
					"new_mode", fmt.Sprintf("%04o", directoryMode), "error", chmodErr)
			} else {
				slog.Info("repaired backup directory mode", "path", backupRoot,
					"old_mode", fmt.Sprintf("%04o", backupInfo.Mode().Perm()),
					"new_mode", fmt.Sprintf("%04o", directoryMode))
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		slog.Warn("could not inspect backup directory mode", "path", backupRoot, "error", err)
	}
	return nil
}

func isWithinAny(path string, roots []string) bool {
	path = filepath.Clean(path)
	for _, root := range roots {
		root = filepath.Clean(root)
		if path == root {
			return true
		}
		relative, err := filepath.Rel(root, path)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// EnforcePrivatePaths repairs private application paths before configuration is read.
func (p *Paths) EnforcePrivatePaths() error {
	if p == nil {
		return errors.New("application paths are unavailable")
	}
	tempDir := p.Temp
	if tempDir == "" {
		tempDir = filepath.Join(p.Cache, "tmp")
	}
	directories := []string{
		filepath.Join(p.Config, "server.d"),
		filepath.Join(p.Data, "assets"),
		p.SSL,
		filepath.Join(p.Config, "tor"),
		filepath.Join(p.Config, "i2p"),
		p.Security,
		filepath.Join(p.Data, "tor"),
		filepath.Join(p.Data, "tor", "site"),
		p.DBDir,
		tempDir,
	}
	for _, directory := range directories {
		if directory == "" {
			continue
		}
		if err := enforcePrivateTree(directory); err != nil {
			return err
		}
	}
	legacyDirectory := filepath.Join(p.Config, "yaml.d")
	if info, err := os.Lstat(legacyDirectory); err == nil && info.IsDir() {
		if err := enforcePrivateTree(legacyDirectory); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, file := range []string{
		filepath.Join(p.Config, "server.yml"),
		filepath.Join(p.Config, "secrets.yml"),
		filepath.Join(p.Config, "setup_token.txt"),
		filepath.Join(p.Config, ".service-account"),
	} {
		if err := enforcePrivateFile(file); err != nil {
			return err
		}
	}
	return nil
}

func enforcePrivateTree(path string) error {
	target, err := resolvePrivateDirectory(path)
	if err != nil {
		return err
	}
	return filepath.WalkDir(target, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		mode := fs.FileMode(0600)
		if info.IsDir() {
			mode = 0700
		} else if !info.Mode().IsRegular() {
			return privatePathFailure(current, info.Mode(), errors.New("not a regular file or directory"))
		}
		return setPrivateMode(current, mode, info.Mode())
	})
}

func resolvePrivateDirectory(path string) (string, error) {
	target, err := ResolveManagedPath(path)
	if err != nil {
		return "", fmt.Errorf("resolve private path %s: %w", path, err)
	}
	info, err := os.Stat(target)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(target, 0700); err != nil {
			return "", err
		}
		info, err = os.Stat(target)
	}
	if err != nil {
		return "", err
	}
	if target != filepath.Clean(path) {
		slog.Info("resolved application path", "path", path, "target", target)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("private path %s is not a directory", path)
	}
	return target, nil
}

func enforcePrivateFile(path string) error {
	target, err := ResolveManagedPath(path)
	if err != nil {
		return fmt.Errorf("resolve private path %s: %w", path, err)
	}
	if target != filepath.Clean(path) {
		slog.Info("resolved application path", "path", path, "target", target)
	}
	info, err := os.Stat(target)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("private path %s is not a regular file", path)
	}
	return setPrivateMode(target, 0600, info.Mode())
}

func setPrivateMode(path string, want, actual fs.FileMode) error {
	return setPrivateModeWithChmod(path, want, actual, os.Chmod)
}

func setPrivateModeWithChmod(path string, want, actual fs.FileMode, chmod func(string, fs.FileMode) error) error {
	if actual.Perm() == want {
		return nil
	}
	if err := chmod(path, want); err != nil {
		if actual.Perm()&0077 != 0 {
			return privatePathFailure(path, actual, err)
		}
		slog.Warn("using already-private path because its mode could not be repaired", "path", path, "mode", fmt.Sprintf("%04o", actual.Perm()))
		return nil
	}
	slog.Info("repaired private path mode", "path", path, "old_mode", fmt.Sprintf("%04o", actual.Perm()), "new_mode", fmt.Sprintf("%04o", want))
	return nil
}

func privatePathFailure(path string, mode fs.FileMode, err error) error {
	return &PrivatePathError{Path: path, Mode: mode, Err: err}
}

// ensurePrivateDir creates or repairs a private directory before sensitive files are read.
func ensurePrivateDir(path string) error {
	target, err := resolvePrivateDirectory(path)
	if err != nil {
		return err
	}
	info, err := os.Stat(target)
	if err != nil {
		return err
	}
	if err := setPrivateMode(target, 0700, info.Mode()); err != nil {
		return err
	}
	return verifyWritable(target)
}

// verifyWritable uses an unpredictable owner-only file and removes it immediately.
func verifyWritable(path string) error {
	file, err := os.CreateTemp(path, ".write-test-*")
	if err != nil {
		return err
	}
	name := file.Name()
	if err := file.Chmod(0600); err != nil {
		common.CloseOnReturn(file, "close writable-path probe after chmod failure")
		common.RemoveOnReturn(name, "remove writable-path probe after chmod failure")
		return err
	}
	if err := file.Close(); err != nil {
		common.RemoveOnReturn(name, "remove writable-path probe after close failure")
		return err
	}
	if err := os.Remove(name); err != nil {
		return err
	}
	return nil
}
