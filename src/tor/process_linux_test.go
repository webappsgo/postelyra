//go:build linux

package tor

import (
	"os/exec"
	"syscall"
	"testing"
)

func TestTorChildUsesParentDeathSignal(t *testing.T) {
	command := exec.Command("true")
	setParentDeathSignal(command)
	if command.SysProcAttr == nil || command.SysProcAttr.Pdeathsig != syscall.SIGKILL {
		t.Fatal("Tor child does not have a parent-death signal")
	}
}
