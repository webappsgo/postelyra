//go:build !windows

package backup

import "github.com/webappsgo/postelyra/src/common"

func retentionVolumeCapacity(directory string) (uint64, error) {
	total, _, _, err := common.FilesystemCapacity(directory)
	return total, err
}
