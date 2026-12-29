package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func acquirePIDFile(path string) (func(), error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("agent PID path must be absolute")
	}
	if err := ensurePrivateDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			if _, err := fmt.Fprintf(file, "%d\n", os.Getpid()); err != nil {
				_ = file.Close()
				_ = os.Remove(path)
				return nil, err
			}
			if err := file.Sync(); err != nil {
				_ = file.Close()
				_ = os.Remove(path)
				return nil, err
			}
			if err := file.Close(); err != nil {
				_ = os.Remove(path)
				return nil, err
			}
			return func() {
				data, readErr := os.ReadFile(path)
				if readErr == nil && strings.TrimSpace(string(data)) == strconv.Itoa(os.Getpid()) {
					_ = os.Remove(path)
				}
			}, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		info, statErr := os.Lstat(path)
		if statErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("agent PID path is not a regular file")
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, errors.New("existing agent PID file cannot be read")
		}
		pid, parseErr := strconv.Atoi(strings.TrimSpace(string(data)))
		if parseErr != nil || pid < 1 {
			return nil, errors.New("existing agent PID file is malformed")
		}
		running, processErr := processExists(pid)
		if processErr != nil {
			return nil, errors.New("cannot determine whether the existing agent process is running")
		}
		if running {
			return nil, errors.New("another agent process is already running")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	return nil, errors.New("cannot acquire agent PID file")
}
