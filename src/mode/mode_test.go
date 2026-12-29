package mode

import (
	"testing"
)

func TestAppModeAndDebugAreIndependent(t *testing.T) {
	SetAppMode("production")
	SetDebugEnabled(false)
	SetAppMode("development")
	if GetCurrentAppMode() != Development || IsDebugEnabled() {
		t.Fatalf("development mode state = %s, debug %t", GetCurrentAppMode(), IsDebugEnabled())
	}
	SetDebugEnabled(true)
	if GetAppModeString() != "development [debugging]" {
		t.Fatalf("debug display = %q", GetAppModeString())
	}
	SetAppMode("debug")
	if !IsDebugEnabled() || GetCurrentAppMode() != Debug {
		t.Fatal("debug mode did not enable the debug flag")
	}
	SetAppMode("production")
	SetDebugEnabled(false)
}
