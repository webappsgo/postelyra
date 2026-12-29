package signal

import "os"

// Notify registers the platform signals supported by the application.
func Notify(channel chan os.Signal) { notifyNative(channel) }

// Stop unregisters the channel from operating-system signal delivery.
func Stop(channel chan os.Signal) { stopNative(channel) }

// IsReopen reports whether signal requests log reopening.
func IsReopen(value os.Signal) bool { return isReopen(value) }

// IsStatusDump reports whether signal requests a status summary.
func IsStatusDump(value os.Signal) bool { return isStatusDump(value) }
