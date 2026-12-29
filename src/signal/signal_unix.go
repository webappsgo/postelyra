//go:build !windows

package signal

import (
	"os"
	osSignal "os/signal"
	"runtime"
	"syscall"
)

func notifyNative(channel chan os.Signal) {
	osSignal.Notify(channel, syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2)
	if runtime.GOOS == "linux" {
		osSignal.Notify(channel, syscall.Signal(37))
	}
	osSignal.Ignore(syscall.SIGHUP)
}

func stopNative(channel chan os.Signal) {
	osSignal.Stop(channel)
}

func isReopen(value os.Signal) bool { return value == syscall.SIGUSR1 }

func isStatusDump(value os.Signal) bool { return value == syscall.SIGUSR2 }
