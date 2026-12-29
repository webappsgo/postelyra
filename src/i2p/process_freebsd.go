//go:build freebsd

package i2p

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func setParentDeathSignal(*exec.Cmd) {}

func processExecutablePath(pid int) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "procstat", "-b", strconv.Itoa(pid)).Output()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == strconv.Itoa(pid) {
			return fields[len(fields)-1], nil
		}
	}
	return "", fmt.Errorf("procstat did not report executable for pid %d", pid)
}
