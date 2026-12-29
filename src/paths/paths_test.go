package paths

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureDirCreatesAndRepairsPrivateDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(dir); err != nil {
		t.Fatalf("ensurePrivateDir: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("private directory mode = %04o, want 0700", info.Mode().Perm())
	}
}

func TestPrivatePathReadOnlyRepairFailureFollowsSecurityRule(t *testing.T) {
	chmod := func(string, os.FileMode) error { return os.ErrPermission }
	if err := setPrivateModeWithChmod("/private/server.yml", 0600, 0400, chmod); err != nil {
		t.Fatalf("already-private read-only path was rejected: %v", err)
	}
	err := setPrivateModeWithChmod("/private/server.yml", 0600, 0644, chmod)
	var privateErr *PrivatePathError
	if !errors.As(err, &privateErr) || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("non-private read-only path error = %v, want PrivatePathError wrapping permission denied", err)
	}
	if privateErr.Path != "/private/server.yml" || privateErr.Mode.Perm() != 0644 {
		t.Fatalf("PrivatePathError = %#v, want path and original mode", privateErr)
	}
}

func TestEnforcePrivatePathsRepairsEveryPrivateTree(t *testing.T) {
	root := t.TempDir()
	appPaths := &Paths{
		Config:   filepath.Join(root, "config"),
		Data:     filepath.Join(root, "data"),
		Temp:     filepath.Join(root, "cache", "tmp"),
		SSL:      filepath.Join(root, "config", "ssl"),
		Security: filepath.Join(root, "data", "security"),
		DBDir:    filepath.Join(root, "data", "db"),
	}
	if err := os.MkdirAll(appPaths.Config, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(appPaths.Data, 0755); err != nil {
		t.Fatal(err)
	}
	for _, directory := range []string{
		filepath.Join(appPaths.Config, "server.d"), filepath.Join(appPaths.Config, "yaml.d"), filepath.Join(appPaths.Data, "assets"),
		appPaths.SSL, filepath.Join(appPaths.Config, "tor"), filepath.Join(appPaths.Config, "i2p"),
		appPaths.Security, filepath.Join(appPaths.Data, "tor", "site"), appPaths.DBDir, appPaths.Temp,
	} {
		if err := os.MkdirAll(directory, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, "private.yml"), []byte("value: test\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(appPaths.Config, "server.yml"), []byte("server: {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	setupTokenFile := filepath.Join(appPaths.Config, "setup_token.txt")
	if err := os.WriteFile(setupTokenFile, []byte("hash\n"), 0644); err != nil {
		t.Fatal(err)
	}
	serviceMarker := filepath.Join(appPaths.Config, ".service-account")
	if err := os.WriteFile(serviceMarker, []byte("postelyra\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := appPaths.EnforcePrivatePaths(); err != nil {
		t.Fatalf("EnforcePrivatePaths: %v", err)
	}
	for _, directory := range []string{
		filepath.Join(appPaths.Config, "server.d"), filepath.Join(appPaths.Config, "yaml.d"), filepath.Join(appPaths.Data, "assets"),
		appPaths.SSL, filepath.Join(appPaths.Config, "tor"), filepath.Join(appPaths.Config, "i2p"),
		appPaths.Security, filepath.Join(appPaths.Data, "tor"), filepath.Join(appPaths.Data, "tor", "site"), appPaths.DBDir, appPaths.Temp,
	} {
		info, err := os.Stat(directory)
		if err != nil {
			t.Errorf("stat directory %s: %v", directory, err)
		} else if info.Mode().Perm() != 0700 {
			t.Errorf("directory %s mode = %04o; want 0700", directory, info.Mode().Perm())
		}
	}
	for _, file := range []string{
		filepath.Join(appPaths.Config, "server.yml"), setupTokenFile, serviceMarker,
		filepath.Join(appPaths.Config, "server.d", "private.yml"),
		filepath.Join(appPaths.Config, "yaml.d", "private.yml"),
		filepath.Join(appPaths.Data, "tor", "site", "private.yml"),
	} {
		info, err := os.Stat(file)
		if err != nil {
			t.Errorf("stat file %s: %v", file, err)
		} else if info.Mode().Perm() != 0600 {
			t.Errorf("file %s mode = %04o; want 0600", file, info.Mode().Perm())
		}
	}
}

func TestEnsureDirRejectsNonDirectory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDir(filepath.Join(file, "child"), false); err == nil {
		t.Fatal("EnsureDir succeeded below a regular file")
	}
}

func TestResolveManagedPathResolvesSymlinksAndMissingTargets(t *testing.T) {
	root := t.TempDir()
	targetDir := filepath.Join(root, "external")
	if err := os.Mkdir(targetDir, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "server.yml")
	target := filepath.Join(targetDir, "server.yml")
	if err := os.WriteFile(target, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolveManagedPath(link)
	if err != nil || resolved != target {
		t.Fatalf("ResolveManagedPath(%q) = %q, %v; want %q", link, resolved, err, target)
	}

	dangling := filepath.Join(root, "secrets.yml")
	danglingTarget := filepath.Join(targetDir, "new", "secrets.yml")
	if err := os.Symlink(danglingTarget, dangling); err != nil {
		t.Fatal(err)
	}
	resolved, err = ResolveManagedPath(dangling)
	if err != nil || resolved != danglingTarget {
		t.Fatalf("ResolveManagedPath(%q) = %q, %v; want %q", dangling, resolved, err, danglingTarget)
	}
}

func TestEnforcePrivateFileRepairsSymlinkTargetWithoutReplacingLink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "external-server.yml")
	link := filepath.Join(root, "server.yml")
	if err := os.WriteFile(target, []byte("server: {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := enforcePrivateFile(link); err != nil {
		t.Fatalf("enforcePrivateFile: %v", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("resolved private file mode = %04o, want 0600", info.Mode().Perm())
	}
	linkInfo, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if linkInfo.Mode()&os.ModeSymlink == 0 {
		t.Fatal("enforcePrivateFile replaced the configured symlink")
	}
}

func TestResolveAppPathsCachesOperatorDirectoryTargets(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "external-config")
	if err := os.Mkdir(target, 0755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "config")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	appPaths := &Paths{
		Config: link, Data: filepath.Join(root, "data"), Cache: filepath.Join(root, "cache"),
		Temp: filepath.Join(root, "cache", "tmp"), Log: filepath.Join(root, "log"),
		Backup: filepath.Join(root, "backup"), PID: filepath.Join(root, "run", "postelyra.pid"),
		SSL: filepath.Join(link, "ssl"), Security: filepath.Join(root, "data", "security"),
		DBDir: filepath.Join(root, "data", "db"),
	}
	if err := appPaths.ResolveAppPaths(); err != nil {
		t.Fatalf("ResolveAppPaths: %v", err)
	}
	if appPaths.Config != target || appPaths.SSL != filepath.Join(target, "ssl") {
		t.Fatalf("resolved paths = config %q, ssl %q; want %q and %q", appPaths.Config, appPaths.SSL, target, filepath.Join(target, "ssl"))
	}
}

func TestDefaultPathsPopulateAllRequiredLocations(t *testing.T) {
	paths := GetDefaultPaths()
	for name, value := range map[string]string{
		"config": paths.Config, "data": paths.Data, "cache": paths.Cache,
		"temp": paths.Temp, "log": paths.Log, "backup": paths.Backup, "pid": paths.PID,
		"ssl": paths.SSL, "security": paths.Security, "database": paths.DBDir,
	} {
		if value == "" || !filepath.IsAbs(value) {
			t.Errorf("%s path = %q, want a non-empty absolute path", name, value)
		}
	}
}

func TestDefaultPathsSelectNativeAndContainerLayouts(t *testing.T) {
	tests := []struct {
		name      string
		container bool
		goos      string
		root      bool
		home      string
		want      Paths
	}{
		{
			name: "linux root", goos: "linux", root: true,
			want: Paths{
				Config: "/etc/webappsgo/postelyra", Data: "/var/lib/webappsgo/postelyra",
				Cache: "/var/cache/webappsgo/postelyra", Temp: "/var/cache/webappsgo/postelyra/tmp",
				Log: "/var/log/webappsgo/postelyra", Backup: "/mnt/Backups/webappsgo/postelyra",
				PID: "/var/run/webappsgo/postelyra/postelyra.pid", SSL: "/etc/webappsgo/postelyra/ssl",
				Security: "/var/lib/webappsgo/postelyra/security", DBDir: "/var/lib/webappsgo/postelyra/db",
			},
		},
		{
			name: "freebsd root", goos: "freebsd", root: true,
			want: Paths{
				Config: "/usr/local/etc/webappsgo/postelyra", Data: "/var/db/webappsgo/postelyra",
				Cache: "/var/cache/webappsgo/postelyra", Temp: "/var/cache/webappsgo/postelyra/tmp",
				Log: "/var/log/webappsgo/postelyra", Backup: "/var/backups/webappsgo/postelyra",
				PID: "/var/run/webappsgo/postelyra/postelyra.pid", SSL: "/usr/local/etc/webappsgo/postelyra/ssl",
				Security: "/var/db/webappsgo/postelyra/security", DBDir: "/var/db/webappsgo/postelyra/db",
			},
		},
		{
			name: "non-root home", goos: "linux", home: "/home/operator",
			want: Paths{
				Config: "/home/operator/.config/webappsgo/postelyra", Data: "/home/operator/.local/share/webappsgo/postelyra",
				Cache: "/home/operator/.cache/webappsgo/postelyra", Temp: "/home/operator/.cache/webappsgo/postelyra/tmp",
				Log:      "/home/operator/.local/log/webappsgo/postelyra",
				Backup:   "/home/operator/.local/share/Backups/webappsgo/postelyra",
				PID:      "/home/operator/.local/share/webappsgo/postelyra/postelyra.pid",
				SSL:      "/home/operator/.config/webappsgo/postelyra/ssl",
				Security: "/home/operator/.local/share/webappsgo/postelyra/security",
				DBDir:    "/home/operator/.local/share/webappsgo/postelyra/db",
			},
		},
		{
			name: "container", container: true,
			want: Paths{
				Config: "/config/postelyra", Data: "/data/postelyra",
				Cache: "/data/postelyra/cache", Temp: "/data/postelyra/cache/tmp",
				Log: "/data/log/postelyra", Backup: "/data/backups/postelyra",
				PID: "/var/run/postelyra/postelyra.pid", SSL: "/config/postelyra/ssl",
				Security: "/data/postelyra/security", DBDir: "/data/db/sqlite",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := defaultPaths(test.container, test.goos, test.root, test.home); *got != test.want {
				t.Fatalf("defaultPaths() = %#v, want %#v", *got, test.want)
			}
		})
	}
}

func TestContainerPathsUseConfiguredContainerRoots(t *testing.T) {
	t.Setenv("container", "docker")
	t.Setenv("BACKUP_DIR", "/data/backups/postelyra")
	if !IsContainer() {
		t.Fatal("IsContainer returned false for a container marker")
	}
	got := GetDefaultPaths()
	want := &Paths{
		Config:   "/config/postelyra",
		Data:     "/data/postelyra",
		Cache:    "/data/postelyra/cache",
		Temp:     "/data/postelyra/cache/tmp",
		Log:      "/data/log/postelyra",
		Backup:   "/data/backups/postelyra",
		PID:      "/var/run/postelyra/postelyra.pid",
		SSL:      "/config/postelyra/ssl",
		Security: "/data/postelyra/security",
		DBDir:    "/data/db/sqlite",
	}
	if *got != *want {
		t.Fatalf("container paths = %#v, want %#v", got, want)
	}
}

func TestBackupDirectorySelectionHonorsOverridesAndFallbacks(t *testing.T) {
	t.Setenv("BACKUP_DIR", "")
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	home := filepath.Join(root, "home")
	systemBackup := filepath.Join(root, "Backups", "webappsgo", "postelyra")
	if err := os.MkdirAll(filepath.Dir(filepath.Dir(systemBackup)), 0755); err != nil {
		t.Fatal(err)
	}
	if got := chooseBackupDir("", dataDir, systemBackup, home); got != systemBackup {
		t.Fatalf("writable system backup path = %q, want %q", got, systemBackup)
	}
	t.Setenv("BACKUP_DIR", filepath.Join(root, "environment-backups"))
	if got := chooseBackupDir("", dataDir, systemBackup, home); got != filepath.Join(root, "environment-backups") {
		t.Fatalf("environment backup path = %q", got)
	}
	flagBackup := filepath.Join(root, "flag-backups")
	if got := chooseBackupDir(flagBackup, dataDir, systemBackup, home); got != flagBackup {
		t.Fatalf("flag backup path = %q", got)
	}
	t.Setenv("BACKUP_DIR", "")
	missingSystemBackup := filepath.Join(root, "missing-root", "Backups", "webappsgo", "postelyra")
	want := filepath.Join(home, ".local", "share", "Backups", internalOrg, internalName)
	if startedElevated {
		want = filepath.Join(dataDir, "backup")
	}
	if got := chooseBackupDir("", dataDir, missingSystemBackup, home); got != want {
		t.Fatalf("fallback backup path = %q, want %q", got, want)
	}
}

func TestSystemServiceManagerTakesPrecedenceOverContainerMarkers(t *testing.T) {
	tests := []struct {
		name                 string
		applicationMarker    bool
		containerEnvironment bool
		systemServiceManager bool
		want                 bool
	}{
		{name: "application container marker", applicationMarker: true, want: true},
		{name: "container environment marker", containerEnvironment: true, want: true},
		{name: "systemd system container", containerEnvironment: true, systemServiceManager: true},
		{name: "openrc system container", applicationMarker: true, systemServiceManager: true},
		{name: "ordinary host", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isContainerContext(test.applicationMarker, test.containerEnvironment, test.systemServiceManager); got != test.want {
				t.Fatalf("isContainerContext() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestEnsureAllDirectoriesAndModes(t *testing.T) {
	t.Setenv("container", "docker")
	root := t.TempDir()
	paths := &Paths{
		Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"),
		Cache: filepath.Join(root, "cache"), Log: filepath.Join(root, "log"),
		Temp:   filepath.Join(root, "cache", "tmp"),
		Backup: filepath.Join(root, "backup"), PID: filepath.Join(root, "run", "postelyra.pid"),
		SSL: filepath.Join(root, "config", "ssl"), Security: filepath.Join(root, "data", "security"),
		DBDir: filepath.Join(root, "data", "db"),
	}
	if err := paths.EnsureAllDirs(false); err != nil {
		t.Fatalf("EnsureAllDirs: %v", err)
	}
	for _, directory := range []string{
		paths.Config, paths.Data, paths.Cache, paths.Temp, paths.Log, paths.Backup,
		paths.SSL, paths.Security, paths.DBDir,
		filepath.Join(paths.SSL, "letsencrypt"),
		filepath.Join(paths.Security, "geoip"), filepath.Join(paths.Security, "blocklists"),
		filepath.Join(paths.Security, "cve"), filepath.Join(paths.Security, "trivy"),
		filepath.Join(paths.Data, "update"),
		filepath.Join(paths.Config, "tor"), filepath.Join(paths.Data, "tor", "site"),
		filepath.Join(paths.Config, "i2p"),
	} {
		info, err := os.Stat(directory)
		if err != nil {
			t.Errorf("stat %s: %v", directory, err)
			continue
		}
		if !info.IsDir() || info.Mode().Perm() != 0700 {
			t.Errorf("directory %s mode = %04o, want 0700", directory, info.Mode().Perm())
		}
	}
}

func TestEnforceGeneralPathsRepairsModesAndLeavesBackupContentsAlone(t *testing.T) {
	root := t.TempDir()
	appPaths := &Paths{
		Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"),
		Cache: filepath.Join(root, "cache"), Log: filepath.Join(root, "log"),
		Backup: filepath.Join(root, "backup"), PID: filepath.Join(root, "run", "postelyra.pid"),
	}
	for _, dir := range []string{appPaths.Config, appPaths.Data, appPaths.Cache, appPaths.Log, appPaths.Backup, filepath.Dir(appPaths.PID)} {
		if err := os.MkdirAll(dir, 0777); err != nil {
			t.Fatal(err)
		}
	}
	generalFile := filepath.Join(appPaths.Data, "general.txt")
	if err := os.WriteFile(generalFile, []byte("data"), 0666); err != nil {
		t.Fatal(err)
	}
	setupTokenFile := filepath.Join(appPaths.Config, "setup_token.txt")
	if err := os.WriteFile(setupTokenFile, []byte("hash"), 0600); err != nil {
		t.Fatal(err)
	}
	backupFile := filepath.Join(appPaths.Backup, "archive.tar.gz")
	if err := os.WriteFile(backupFile, []byte("archive"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := appPaths.EnforceGeneralPaths(true); err != nil {
		t.Fatalf("EnforceGeneralPaths: %v", err)
	}
	for path, want := range map[string]os.FileMode{
		appPaths.Data: 0755, generalFile: 0644, appPaths.Backup: 0755, backupFile: 0644,
		setupTokenFile: 0600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode for %s = %04o, want %04o", path, got, want)
		}
	}
}

func TestEnforceGeneralPathsContinuesWhenReadOnlyModesCannotBeRepaired(t *testing.T) {
	root := t.TempDir()
	appPaths := &Paths{
		Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"),
		Cache: filepath.Join(root, "cache"), Log: filepath.Join(root, "log"),
		Backup: filepath.Join(root, "backup"),
	}
	for _, dir := range []string{appPaths.Config, appPaths.Data, appPaths.Cache, appPaths.Log, appPaths.Backup} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(appPaths.Backup, 0700); err != nil {
		t.Fatal(err)
	}
	generalFile := filepath.Join(appPaths.Data, "general.txt")
	if err := os.WriteFile(generalFile, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	backupFile := filepath.Join(appPaths.Backup, "archive.tar.gz")
	if err := os.WriteFile(backupFile, []byte("archive"), 0600); err != nil {
		t.Fatal(err)
	}
	var attempted []string
	chmod := func(path string, _ os.FileMode) error {
		attempted = append(attempted, path)
		return os.ErrPermission
	}
	if err := appPaths.enforceGeneralPaths(true, chmod); err != nil {
		t.Fatalf("read-only application paths stopped startup: %v", err)
	}
	if len(attempted) != 2 || attempted[0] != generalFile || attempted[1] != appPaths.Backup {
		t.Fatalf("chmod attempts = %q, want general file then backup directory", attempted)
	}
	for path, want := range map[string]os.FileMode{generalFile: 0600, appPaths.Backup: 0700, backupFile: 0600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode for %s = %04o, want unchanged %04o", path, got, want)
		}
	}
}

func TestEnsureDirPrivilegedModeAndWritableErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared")
	if err := EnsureDir(path, true); err != nil {
		t.Fatalf("EnsureDir: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0755 {
		t.Fatalf("privileged directory mode = %04o, want 0755", info.Mode().Perm())
	}
	if err := verifyWritable(filepath.Join(path, "missing")); err == nil {
		t.Fatal("verifyWritable succeeded for a missing directory")
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(file); err == nil {
		t.Fatal("ensurePrivateDir succeeded for a regular file")
	}
}
