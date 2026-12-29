//go:build !windows

package common

import (
	"os"
	"syscall"
)

func FileOwnedByCurrentUser(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()), nil
}
