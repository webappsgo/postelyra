package signal

import (
	"os"
	"testing"
)

func TestSignalSubscriptionCanStop(t *testing.T) {
	channel := make(chan os.Signal, 1)
	Notify(channel)
	Stop(channel)
}
