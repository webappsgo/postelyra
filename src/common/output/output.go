// Package output applies terminal safety rules to ANSI color and emoji output.
package output

import (
	"os"
	"sync"

	"golang.org/x/term"
)

var emojiMu sync.RWMutex
var configuredEmoji *bool
var configuredColor *bool

// ConfigureColor stores the optional output.color preference.
func ConfigureColor(enabled *bool) {
	emojiMu.Lock()
	defer emojiMu.Unlock()
	configuredColor = copyBool(enabled)
}

// ConfigureEmoji stores the optional output.emoji preference for terminal output.
func ConfigureEmoji(enabled *bool) {
	emojiMu.Lock()
	defer emojiMu.Unlock()
	configuredEmoji = copyBool(enabled)
}

// EmojiEnabled reports whether decorative emoji may be written to stdout.
func EmojiEnabled() bool {
	emojiMu.RLock()
	var configured *bool
	if configuredEmoji != nil {
		value := *configuredEmoji
		configured = &value
	}
	emojiMu.RUnlock()
	return emojiEnabled(term.IsTerminal(int(os.Stdout.Fd())), os.Getenv("TERM"), os.Getenv("NO_COLOR") != "", configured)
}

func emojiEnabled(isTTY bool, terminal string, noColor bool, configured *bool) bool {
	if !isTTY || terminal == "dumb" || noColor {
		return false
	}
	if configured != nil {
		return *configured
	}
	return !noColor
}

// ColorEnabled reports whether ANSI color may be written to stdout.
func ColorEnabled(force *bool) bool {
	return ColorEnabledForTTY(term.IsTerminal(int(os.Stdout.Fd())), force)
}

// ColorEnabledForTTY applies color precedence to an explicit output stream.
func ColorEnabledForTTY(isTTY bool, force *bool) bool {
	emojiMu.RLock()
	configured := copyBool(configuredColor)
	emojiMu.RUnlock()
	return colorEnabled(isTTY, os.Getenv("TERM"), os.Getenv("NO_COLOR") != "", force, configured)
}

func colorEnabled(isTTY bool, terminal string, noColor bool, force, configured *bool) bool {
	if !isTTY || noColor {
		return false
	}
	if force != nil {
		return *force
	}
	if terminal == "dumb" {
		return false
	}
	if configured != nil {
		return *configured
	}
	return true
}

func copyBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	copyOf := *value
	return &copyOf
}
