package main

import (
	"reflect"
	"testing"
)

func TestNormalizeClientUpdateArguments(t *testing.T) {
	tests := []struct {
		args []string
		want []string
	}{
		{args: []string{"--update"}, want: []string{"--update=yes"}},
		{args: []string{"--update", "check"}, want: []string{"--update=check"}},
		{args: []string{"--server", "https://mail.example", "--update", "yes"}, want: []string{"--server", "https://mail.example", "--update=yes"}},
	}
	for _, test := range tests {
		if got := normalizeUpdateArgs(test.args); !reflect.DeepEqual(got, test.want) {
			t.Errorf("normalizeUpdateArgs(%q) = %q, want %q", test.args, got, test.want)
		}
	}
}

func TestClientUpdateVersionChannels(t *testing.T) {
	for _, test := range []struct {
		version string
		channel string
	}{
		{version: "1.2.3", channel: "stable"},
		{version: "v2.0.0", channel: "stable"},
		{version: "20251205143022-beta", channel: "beta"},
		{version: "a1b2c3d", channel: "devel"},
		{version: "dev", channel: "devel"},
		{version: "not-a-version", channel: "invalid"},
	} {
		if got := versionChannel(test.version); got != test.channel {
			t.Errorf("versionChannel(%q) = %q, want %q", test.version, got, test.channel)
		}
	}
	if !versionDifferentOrNewer("1.2.9", "1.3.0") || versionDifferentOrNewer("1.3.0", "1.2.9") {
		t.Fatal("stable updates were not compared by numeric SemVer components")
	}
	if !minimumSatisfied("1.2.0", "1.2.1", "1.3.0") || minimumSatisfied("1.2.1", "1.2.1", "1.3.0") {
		t.Fatal("stable minimum version comparison is incorrect")
	}
	if !minimumSatisfied("20251205143021-beta", "20251205143022-beta", "20251206143022-beta") {
		t.Fatal("beta minimum version comparison is incorrect")
	}
	if !minimumSatisfied("a1b2c3d", "f1b2c3d", "c1b2c3d") {
		t.Fatal("devel minimum must require an exact commit ID")
	}
}
