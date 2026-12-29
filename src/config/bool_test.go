package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestOutputColorAcceptsAutomaticAndBooleanPreferences(t *testing.T) {
	for _, test := range []struct {
		input string
		want  OutputColor
	}{
		{input: "auto", want: "auto"},
		{input: "on", want: "on"},
		{input: "yes", want: "on"},
		{input: "1", want: "on"},
		{input: "off", want: "off"},
		{input: "no", want: "off"},
		{input: "0", want: "off"},
		{input: "purple", want: "auto"},
	} {
		t.Run(test.input, func(t *testing.T) {
			var value struct {
				Color OutputColor `yaml:"color"`
			}
			if err := yaml.Unmarshal([]byte("color: "+test.input+"\n"), &value); err != nil {
				t.Fatal(err)
			}
			if value.Color != test.want {
				t.Fatalf("color %q decoded as %q, want %q", test.input, value.Color, test.want)
			}
		})
	}
}

func TestBooleanConvenienceHelpers(t *testing.T) {
	for _, test := range []struct {
		name string
		fn   func(string) bool
		true string
		bad  string
	}{
		{name: "truthy", fn: IsTruthy, true: "oui", bad: "unknown"},
		{name: "falsy", fn: IsFalsy, true: "no", bad: "unknown"},
	} {
		if !test.fn(test.true) || test.fn(test.bad) {
			t.Errorf("%s helper did not classify known and unknown values", test.name)
		}
	}
	if got := ParseBoolOrDefault("feature", "invalid", true); !got {
		t.Fatal("ParseBoolOrDefault did not preserve its fallback")
	}
	if got := ParseBoolString("enabled"); got != "true" {
		t.Errorf("ParseBoolString(enabled) = %q", got)
	}
	if got := ParseBoolString("disabled"); got != "false" {
		t.Errorf("ParseBoolString(disabled) = %q", got)
	}
	if got := ParseBoolInt("yes"); got != 1 {
		t.Errorf("ParseBoolInt(yes) = %d", got)
	}
	if got := ParseBoolInt("no"); got != 0 {
		t.Errorf("ParseBoolInt(no) = %d", got)
	}
}
