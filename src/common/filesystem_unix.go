//go:build !windows

package common

import "golang.org/x/sys/unix"

func FilesystemCapacity(path string) (total, free, available uint64, err error) {
	var stats unix.Statfs_t
	if err = unix.Statfs(path, &stats); err != nil {
		return 0, 0, 0, err
	}
	return uint64(stats.Blocks) * uint64(stats.Bsize),
		uint64(stats.Bfree) * uint64(stats.Bsize),
		uint64(stats.Bavail) * uint64(stats.Bsize), nil
}
