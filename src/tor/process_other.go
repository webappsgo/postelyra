//go:build !linux

package tor

import "os/exec"

func setParentDeathSignal(*exec.Cmd) {}
