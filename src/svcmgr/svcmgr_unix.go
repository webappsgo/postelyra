//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package svcmgr

import (
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/webappsgo/postelyra/src/paths"
)

// DropPrivileges changes the process to the dedicated service account after listeners are bound.
func DropPrivileges() error {
	if os.Geteuid() != 0 {
		return nil
	}
	account, err := user.Lookup(serviceAccountName)
	if err != nil {
		return fmt.Errorf("look up service account %q before privilege drop: %w", serviceAccountName, err)
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil || uid <= 0 {
		return fmt.Errorf("service account %q has an invalid UID", serviceAccountName)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil || gid <= 0 {
		return fmt.Errorf("service account %q has an invalid GID", serviceAccountName)
	}
	if err := unix.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("set service supplementary groups: %w", err)
	}
	if err := unix.Setgid(gid); err != nil {
		return fmt.Errorf("set service group: %w", err)
	}
	if err := unix.Setuid(uid); err != nil {
		return fmt.Errorf("set service user: %w", err)
	}
	if os.Geteuid() == 0 {
		return fmt.Errorf("privilege drop to %q did not take effect", serviceAccountName)
	}
	if account.HomeDir != "" {
		if err := os.Setenv("HOME", account.HomeDir); err != nil {
			return fmt.Errorf("set service home directory: %w", err)
		}
	}
	return nil
}

// ChownApplicationPaths hands the resolved application directories to the service account.
func ChownApplicationPaths(appPaths *paths.Paths) error {
	if os.Geteuid() != 0 || appPaths == nil {
		return nil
	}
	if paths.IsApplicationContainer() {
		for _, root := range containerMountRoots(appPaths) {
			if err := ensureDirectoryTraversable(root); err != nil {
				return err
			}
		}
	}
	account, err := user.Lookup(serviceAccountName)
	if err != nil {
		return fmt.Errorf("look up service account %q: %w", serviceAccountName, err)
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return fmt.Errorf("service account %q has an invalid UID", serviceAccountName)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return fmt.Errorf("service account %q has an invalid GID", serviceAccountName)
	}
	backupRoot := filepath.Clean(appPaths.Backup)
	roots := []string{
		appPaths.Config, appPaths.Data, appPaths.Cache, appPaths.Temp,
		appPaths.Log, appPaths.SSL, appPaths.Security, appPaths.DBDir,
		filepath.Dir(appPaths.PID),
	}
	seen := make(map[string]struct{}, len(roots))
	for _, root := range roots {
		root = filepath.Clean(root)
		if root == "." || root == string(filepath.Separator) || !filepath.IsAbs(root) {
			return fmt.Errorf("refusing unsafe application ownership path %q", root)
		}
		if _, exists := seen[root]; exists {
			continue
		}
		seen[root] = struct{}{}
		if _, err := os.Lstat(root); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("inspect application path %s: %w", root, err)
		}
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if path == backupRoot {
				return filepath.SkipDir
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if filepath.Base(path) == ".service-account" {
				return nil
			}
			return chownPathIfNeeded(path, uid, gid)
		})
		if err != nil {
			return fmt.Errorf("set service ownership on %s: %w", root, err)
		}
	}
	if backupRoot != "." && backupRoot != string(filepath.Separator) && filepath.IsAbs(backupRoot) {
		if _, err := os.Lstat(backupRoot); err == nil {
			if err := chownPathIfNeeded(backupRoot, uid, gid); err != nil {
				slog.Warn("could not set backup directory ownership", "path", backupRoot, "error", err)
			}
		} else if !os.IsNotExist(err) {
			slog.Warn("could not inspect backup directory ownership", "path", backupRoot, "error", err)
		}
	}
	return nil
}

func chownPathIfNeeded(path string, uid, gid int) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return os.Chown(path, uid, gid)
	}
	if int(stat.Uid) == uid && int(stat.Gid) == gid {
		return nil
	}
	if err := os.Chown(path, uid, gid); err != nil {
		return err
	}
	slog.Info("repaired application path ownership", "path", path,
		"old_uid", stat.Uid, "old_gid", stat.Gid, "new_uid", uid, "new_gid", gid)
	return nil
}

// EnsureServiceFile repairs a regular file's owner and permissions for the service identity.
func EnsureServiceFile(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	uid := os.Geteuid()
	if uid == 0 {
		account, err := user.Lookup(serviceAccountName)
		if err != nil {
			return fmt.Errorf("look up service account %q: %w", serviceAccountName, err)
		}
		uid, err = strconv.Atoi(account.Uid)
		if err != nil {
			return fmt.Errorf("service account %q has an invalid UID", serviceAccountName)
		}
		serviceGID, err := strconv.Atoi(account.Gid)
		if err != nil {
			return fmt.Errorf("service account %q has an invalid GID", serviceAccountName)
		}
		if err := os.Chown(path, uid, serviceGID); err != nil {
			return fmt.Errorf("set service file ownership: %w", err)
		}
	} else if stat, ok := info.Sys().(*syscall.Stat_t); ok && int(stat.Uid) != uid {
		return fmt.Errorf("%s is not owned by the service user", path)
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("set service file mode to %04o: %w", mode.Perm(), err)
	}
	return nil
}
