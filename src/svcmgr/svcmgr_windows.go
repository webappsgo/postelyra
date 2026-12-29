//go:build !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd

package svcmgr

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strings"

	"github.com/webappsgo/postelyra/src/paths"
)

// DropPrivileges is a no-op on platforms that use the operating system's service identity.
func DropPrivileges() error { return nil }

// ChownApplicationPaths is managed by the platform's service account permissions.
func ChownApplicationPaths(*paths.Paths) error { return nil }

// EnsureServiceFile rejects non-regular paths and repairs file permissions on Windows.
func EnsureServiceFile(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	account, err := user.Current()
	if err != nil {
		return fmt.Errorf("resolve current service identity: %w", err)
	}
	if account.Uid == "" {
		return fmt.Errorf("resolve current service identity: account has no SID")
	}
	command := exec.Command("icacls", path, "/inheritance:r", "/grant:r", "*"+account.Uid+":F", "SYSTEM:F", "Administrators:F")
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("protect service file ACL: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return os.Chmod(path, mode)
}
