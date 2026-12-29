package pidfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/webappsgo/postelyra/src/common"
)

// Check checks if a PID file exists and if the process is running
// Per AI.md PART 8 Step 11: Check PID file
// Returns (pid, isRunning, error)
func Check(pidPath string) (int, bool, error) {
	// Check if PID file exists
	data, err := os.ReadFile(pidPath)
	if err != nil {
		if os.IsNotExist(err) {
			// No PID file - not running
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("reading PID file: %w", err)
	}

	// Parse PID from file
	pidStr := strings.TrimSpace(string(data))
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 {
		// Invalid PID file - consider stale
		return 0, false, fmt.Errorf("invalid PID in file: %s", pidStr)
	}

	// Check if process is running
	// Per AI.md PART 8: Send signal 0 to check if process exists
	process, err := os.FindProcess(pid)
	if err != nil {
		// Process not found - stale PID
		return pid, false, nil
	}

	// Try to signal process (signal 0 = check existence)
	err = process.Signal(syscall.Signal(0))
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return pid, true, nil
		}
		// Process not running - stale PID
		return pid, false, nil
	}

	// Process exists and is running
	return pid, true, nil
}

// Write writes the current process ID to the PID file
// Per AI.md PART 8 Step 12: Write PID file
func Write(pidPath string) error {
	// Ensure directory exists
	dir := filepath.Dir(pidPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("creating PID directory: %w", err)
	}

	// Write PID to file
	pid := os.Getpid()
	data := fmt.Sprintf("%d\n", pid)
	perm := os.FileMode(0600)
	if os.Geteuid() == 0 {
		perm = 0644
	}
	file, err := os.OpenFile(pidPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf("writing PID file: %w", err)
	}
	if err := file.Chmod(perm); err != nil {
		common.CloseOnReturn(file, "close PID file after chmod failure")
		return fmt.Errorf("setting PID file permissions: %w", err)
	}
	if _, err := file.WriteString(data); err != nil {
		common.CloseOnReturn(file, "close PID file after write failure")
		return fmt.Errorf("writing PID file: %w", err)
	}
	if err := file.Sync(); err != nil {
		common.CloseOnReturn(file, "close PID file after sync failure")
		return fmt.Errorf("syncing PID file: %w", err)
	}
	return file.Close()
}

// Remove removes the PID file
// Per AI.md PART 8: Remove PID file during graceful shutdown
func Remove(pidPath string) error {
	if err := os.Remove(pidPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing PID file: %w", err)
	}
	return nil
}
