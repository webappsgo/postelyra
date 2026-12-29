//go:build windows

package signal

import (
	"os"
	osSignal "os/signal"
)

func notifyNative(channel chan os.Signal) {
	osSignal.Notify(channel, os.Interrupt)
}

func stopNative(channel chan os.Signal) {
	osSignal.Stop(channel)
}

func isReopen(os.Signal) bool { return false }

func isStatusDump(os.Signal) bool { return false }
