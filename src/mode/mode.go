package mode

import (
	"os"
	"runtime"
	"strings"
	"sync/atomic"

	"github.com/webappsgo/postelyra/src/config"
)

type AppMode int32

const (
	Production AppMode = iota
	Development
	Debug
)

var currentMode atomic.Int32
var debugEnabled atomic.Bool

func (m AppMode) String() string {
	switch m {
	case Development:
		return "development"
	case Debug:
		return "debug"
	default:
		return "production"
	}
}

func SetAppMode(value string) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "dev", "devel", "development":
		currentMode.Store(int32(Development))
	case "debug":
		currentMode.Store(int32(Debug))
		SetDebugEnabled(true)
	default:
		currentMode.Store(int32(Production))
	}
	updateProfilingSettings()
}

func SetDebugEnabled(enabled bool) {
	debugEnabled.Store(enabled)
	updateProfilingSettings()
}

func updateProfilingSettings() {
	if debugEnabled.Load() {
		runtime.SetBlockProfileRate(1)
		runtime.SetMutexProfileFraction(1)
		return
	}
	runtime.SetBlockProfileRate(0)
	runtime.SetMutexProfileFraction(0)
}

func GetCurrentAppMode() AppMode { return AppMode(currentMode.Load()) }
func IsAppModeDev() bool         { return GetCurrentAppMode() == Development }
func IsAppModeProd() bool        { return GetCurrentAppMode() == Production }
func IsDebugEnabled() bool       { return debugEnabled.Load() }

func GetAppModeString() string {
	name := GetCurrentAppMode().String()
	if IsDebugEnabled() {
		name += " [debugging]"
	}
	return name
}

func FromEnv() {
	if value := strings.TrimSpace(os.Getenv("MODE")); value != "" {
		SetAppMode(value)
	}
	if raw, ok := os.LookupEnv("DEBUG"); ok {
		if value, err := config.ParseBool(raw, false); err == nil {
			SetDebugEnabled(value)
		}
	}
}
