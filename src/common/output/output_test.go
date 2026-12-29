package output

import (
	"os"
	"testing"
)

func TestEmojiEnabledUsesTTYAndPreferencePrecedence(t *testing.T) {
	allow := true
	deny := false
	cases := []struct {
		name       string
		isTTY      bool
		terminal   string
		noColor    bool
		configured *bool
		want       bool
	}{
		{name: "non terminal", isTTY: false, configured: &allow, want: false},
		{name: "dumb terminal", isTTY: true, terminal: "dumb", configured: &allow, want: false},
		{name: "no color blocks configured true", isTTY: true, noColor: true, configured: &allow, want: false},
		{name: "configured false", isTTY: true, configured: &deny, want: false},
		{name: "default respects no color", isTTY: true, noColor: true, want: false},
		{name: "default terminal", isTTY: true, want: true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := emojiEnabled(test.isTTY, test.terminal, test.noColor, test.configured); got != test.want {
				t.Errorf("emojiEnabled() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestColorEnabledOnlyForceOverridesTerminalPreferences(t *testing.T) {
	allow := true
	deny := false
	cases := []struct {
		name       string
		isTTY      bool
		terminal   string
		noColor    bool
		force      *bool
		configured *bool
		want       bool
	}{
		{name: "non terminal cannot force", isTTY: false, force: &allow, want: false},
		{name: "default respects no color", isTTY: true, noColor: true, want: false},
		{name: "default respects dumb terminal", isTTY: true, terminal: "dumb", want: false},
		{name: "force on overrides dumb terminal", isTTY: true, terminal: "dumb", force: &allow, want: true},
		{name: "no color blocks forced color", isTTY: true, terminal: "dumb", noColor: true, force: &allow, want: false},
		{name: "force no disables color", isTTY: true, force: &deny, want: false},
		{name: "no color blocks configured preference", isTTY: true, noColor: true, configured: &allow, want: false},
		{name: "configured preference cannot override dumb terminal", isTTY: true, terminal: "dumb", configured: &allow, want: false},
		{name: "default terminal", isTTY: true, want: true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := colorEnabled(test.isTTY, test.terminal, test.noColor, test.force, test.configured); got != test.want {
				t.Errorf("colorEnabled() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestColorPreferenceConfigurationCopiesValues(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "")
	original := true
	ConfigureColor(&original)
	original = false

	if !ColorEnabledForTTY(true, nil) {
		t.Fatal("configured color preference was not copied")
	}
	ConfigureColor(nil)
	if ColorEnabledForTTY(true, nil) != (os.Getenv("TERM") != "dumb" && os.Getenv("NO_COLOR") == "") {
		t.Fatal("cleared color preference did not restore terminal defaults")
	}
}

func TestEmojiPreferenceConfigurationCopiesAndClearsValues(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	original := true
	ConfigureEmoji(&original)
	original = false
	_ = EmojiEnabled()
	ConfigureEmoji(nil)
	if EmojiEnabled() {
		t.Fatal("default emoji preference ignored NO_COLOR")
	}
}

func TestCopyBoolPreservesNilAndCopiesValue(t *testing.T) {
	if copyBool(nil) != nil {
		t.Fatal("copyBool(nil) returned a value")
	}
	value := true
	copyOf := copyBool(&value)
	value = false
	if copyOf == nil || !*copyOf {
		t.Fatal("copyBool did not return an independent copy")
	}
}
