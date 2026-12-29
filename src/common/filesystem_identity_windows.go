//go:build windows

package common

import (
	"errors"
	"path/filepath"
	"strings"
)

func FilesystemIdentity(path string) (string, error) {
	volume := filepath.VolumeName(path)
	if volume == "" {
		return "", errors.New("filesystem volume is unavailable")
	}
	return strings.ToLower(volume), nil
}
