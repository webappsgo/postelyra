//go:build windows

package common

import "golang.org/x/sys/windows"

func FilesystemCapacity(path string) (total, free, available uint64, err error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, 0, err
	}
	if err = windows.GetDiskFreeSpaceEx(name, &available, &total, &free); err != nil {
		return 0, 0, 0, err
	}
	return total, free, available, nil
}
