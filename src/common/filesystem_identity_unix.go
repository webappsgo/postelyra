//go:build !windows

package common

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func FilesystemIdentity(path string) (string, error) {
	var stats unix.Stat_t
	if err := unix.Stat(path, &stats); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d", stats.Dev), nil
}
