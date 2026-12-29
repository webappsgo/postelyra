package config

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/postelyra/src/paths"
)

const configWatchInterval = 5 * time.Second

// ConfigReload describes one successfully parsed on-disk configuration change.
// Snapshot is immutable after delivery; consumers should publish it as a new
// configuration snapshot instead of mutating it in place.
type ConfigReload struct {
	Snapshot       *Config
	ChangedFiles   []string
	HotReload      []string
	GracefulReload []string
	RestartNeeded  []string
	AssetsChanged  bool
}

// ConfigWatcher polls the node-local configuration tree and delivers complete,
// merged snapshots. It does not apply snapshots to running services; the app
// owns that lifecycle and must decide how each change category is applied.
type ConfigWatcher struct {
	configPath string
	assetsPath string
	callback   func(ConfigReload)
	interval   time.Duration

	mu             sync.RWMutex
	current        *Config
	fingerprint    map[string]fileStamp
	pendingRestart map[string]struct{}
	started        bool
	done           chan struct{}
}

type fileStamp struct {
	mode    fs.FileMode
	size    int64
	modTime int64
	link    string
}

// NewConfigWatcher creates a watcher for an already-loaded configuration.
func NewConfigWatcher(configPath string, current *Config, callback func(ConfigReload), assetsDirectory ...string) (*ConfigWatcher, error) {
	if strings.TrimSpace(configPath) == "" {
		return nil, fmt.Errorf("configuration path is required")
	}
	if current == nil {
		return nil, fmt.Errorf("current configuration is required")
	}
	path, err := filepath.Abs(configPath)
	if err != nil {
		return nil, fmt.Errorf("resolve configuration path: %w", err)
	}
	assetsPath := filepath.Join(paths.GetDefaultPaths().Data, "assets")
	if len(assetsDirectory) > 0 && strings.TrimSpace(assetsDirectory[0]) != "" {
		assetsPath = assetsDirectory[0]
	}
	return &ConfigWatcher{
		configPath:     path,
		assetsPath:     assetsPath,
		callback:       callback,
		interval:       configWatchInterval,
		current:        current,
		pendingRestart: make(map[string]struct{}),
		done:           make(chan struct{}),
	}, nil
}

// Start records the initial file state and starts the five-second poll loop.
// The loop exits when ctx is canceled; Start may be called only once.
func (w *ConfigWatcher) Start(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("watcher context is required")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.started {
		return fmt.Errorf("configuration watcher already started")
	}
	fingerprint, err := configFileFingerprint(w.configPath, w.assetsPath)
	if err != nil {
		return err
	}
	w.fingerprint = fingerprint
	w.started = true
	go w.run(ctx)
	return nil
}

// Done closes after the polling loop exits.
func (w *ConfigWatcher) Done() <-chan struct{} {
	return w.done
}

// PendingRestart reports restart-required settings detected since startup.
func (w *ConfigWatcher) PendingRestart() (bool, []string) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	settings := make([]string, 0, len(w.pendingRestart))
	for setting := range w.pendingRestart {
		settings = append(settings, setting)
	}
	sort.Strings(settings)
	return len(settings) != 0, settings
}

func (w *ConfigWatcher) run(ctx context.Context) {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	defer close(w.done)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := w.pollOnce(); err != nil {
				slog.Warn("configuration reload failed; retaining last known good configuration", "file", w.configPath, "error", err)
			}
		}
	}
}

func (w *ConfigWatcher) pollOnce() error {
	nextFingerprint, err := configFileFingerprint(w.configPath, w.assetsPath)
	if err != nil {
		return err
	}
	w.mu.Lock()
	if sameFingerprint(w.fingerprint, nextFingerprint) {
		w.mu.Unlock()
		return nil
	}
	changedFiles := changedFingerprintPaths(w.fingerprint, nextFingerprint)
	w.fingerprint = nextFingerprint
	previous := w.current
	w.mu.Unlock()

	next, err := LoadFiles(w.configPath)
	if err != nil {
		return err
	}
	hot, graceful, restart := classifyConfigChanges(previous, next)
	assetsChanged := false
	for _, path := range changedFiles {
		if path == w.assetsPath || strings.HasPrefix(path, w.assetsPath+string(filepath.Separator)) {
			assetsChanged = true
			break
		}
	}
	w.mu.Lock()
	w.current = next
	for _, setting := range restart {
		w.pendingRestart[setting] = struct{}{}
	}
	w.mu.Unlock()
	if w.callback != nil {
		w.callback(ConfigReload{
			Snapshot:       next,
			ChangedFiles:   changedFiles,
			HotReload:      hot,
			GracefulReload: graceful,
			RestartNeeded:  restart,
			AssetsChanged:  assetsChanged,
		})
	}
	return nil
}

func classifyConfigChanges(previous, next *Config) (hot, graceful, restart []string) {
	before, after := flattenConfig(previous), flattenConfig(next)
	keys := make(map[string]struct{}, len(before)+len(after))
	for key := range before {
		keys[key] = struct{}{}
	}
	for key := range after {
		keys[key] = struct{}{}
	}
	ordered := make([]string, 0, len(keys))
	for key := range keys {
		if !reflect.DeepEqual(before[key], after[key]) {
			ordered = append(ordered, key)
		}
	}
	sort.Strings(ordered)
	for _, key := range ordered {
		switch {
		case requiresRestart(key):
			restart = append(restart, key)
		case requiresGracefulReload(key):
			graceful = append(graceful, key)
		default:
			hot = append(hot, key)
		}
	}
	return hot, graceful, restart
}

func requiresRestart(key string) bool {
	if key == "server.port" || key == "server.address" || key == "server.daemonize" || key == "server.pidfile" {
		return true
	}
	if strings.HasPrefix(key, "db.") {
		return true
	}
	return strings.HasPrefix(key, "server.ssl.") && !strings.HasPrefix(key, "server.ssl.letsencrypt.")
}

func requiresGracefulReload(key string) bool {
	return key == "server.admin_path" || key == "server.limits.read_timeout" ||
		key == "server.limits.write_timeout" || key == "server.limits.idle_timeout" ||
		strings.HasPrefix(key, "tor.")
}

func flattenConfig(cfg *Config) map[string]any {
	result := make(map[string]any)
	if cfg != nil {
		flattenValue(reflect.ValueOf(cfg), "", result)
	}
	return result
}

func flattenValue(value reflect.Value, path string, result map[string]any) {
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			result[path] = nil
			return
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		result[path] = nil
		return
	}
	if value.Kind() == reflect.Struct && value.Type().PkgPath() != "time" {
		typeOf := value.Type()
		for index := 0; index < value.NumField(); index++ {
			field := typeOf.Field(index)
			if field.PkgPath != "" {
				continue
			}
			name := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = lowerFirst(field.Name)
			}
			childPath := name
			if path != "" {
				childPath = path + "." + name
			}
			flattenValue(value.Field(index), childPath, result)
		}
		return
	}
	if value.CanInterface() {
		result[path] = value.Interface()
	}
}

func lowerFirst(value string) string {
	if value == "" {
		return value
	}
	return strings.ToLower(value[:1]) + value[1:]
}

func configFileFingerprint(configPath string, assetsDirectory ...string) (map[string]fileStamp, error) {
	root := filepath.Dir(configPath)
	assetsPath := filepath.Join(paths.GetDefaultPaths().Data, "assets")
	if len(assetsDirectory) > 0 && strings.TrimSpace(assetsDirectory[0]) != "" {
		assetsPath = assetsDirectory[0]
	}
	result := make(map[string]fileStamp)
	areaDirectory := configAreaDirectory(root)
	for _, path := range []string{configPath, filepath.Join(root, "secrets.yml"), areaDirectory, assetsPath} {
		if err := addFingerprintPath(result, path); err != nil {
			return nil, err
		}
	}
	for _, directory := range []string{areaDirectory, assetsPath} {
		err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, walkErr error) error {
			if os.IsNotExist(walkErr) {
				return nil
			}
			if walkErr != nil {
				return walkErr
			}
			if path == directory {
				return nil
			}
			return addFingerprintPath(result, path)
		})
		if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("scan watched directory %s: %w", directory, err)
		}
	}
	return result, nil
}

func addFingerprintPath(result map[string]fileStamp, path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	info, err := os.Lstat(absolute)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat watched path %s: %w", absolute, err)
	}
	stamp := fileStamp{mode: info.Mode(), size: info.Size(), modTime: info.ModTime().UnixNano()}
	if info.Mode()&os.ModeSymlink != 0 {
		stamp.link, err = os.Readlink(absolute)
		if err != nil {
			return fmt.Errorf("read watched symlink %s: %w", absolute, err)
		}
		if target, statErr := os.Stat(absolute); statErr == nil {
			stamp.size ^= target.Size()
			stamp.modTime ^= target.ModTime().UnixNano()
		}
	}
	result[absolute] = stamp
	return nil
}

func sameFingerprint(left, right map[string]fileStamp) bool {
	if len(left) != len(right) {
		return false
	}
	for path, stamp := range left {
		if right[path] != stamp {
			return false
		}
	}
	return true
}

func changedFingerprintPaths(left, right map[string]fileStamp) []string {
	set := make(map[string]struct{})
	for path, stamp := range left {
		if other, exists := right[path]; !exists || other != stamp {
			set[path] = struct{}{}
		}
	}
	for path, stamp := range right {
		if other, exists := left[path]; !exists || other != stamp {
			set[path] = struct{}{}
		}
	}
	paths := make([]string, 0, len(set))
	for path := range set {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}
