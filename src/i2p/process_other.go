//go:build !linux && !freebsd

package i2p

import (
	"errors"
	"os/exec"
)

func setParentDeathSignal(*exec.Cmd) {}

func processExecutablePath(int) (string, error) {
	return "", errors.New("process executable verification is unavailable on this platform")
}
