package config

import "testing"

func TestNormalizeBaseURL(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{input: "", want: "/"},
		{input: "/", want: "/"},
		{input: "/postelyra/", want: "/postelyra"},
		{input: "/nested/panel", want: "/nested/panel"},
	}
	for _, test := range cases {
		got, err := NormalizeBaseURL(test.input)
		if err != nil || got != test.want {
			t.Errorf("NormalizeBaseURL(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
}

func TestNormalizeBaseURLRejectsUnsafePrefixes(t *testing.T) {
	for _, input := range []string{"postelyra", "/a/../b", "/a/./b", "/a//b", "/a?query", "/a#fragment", "/a%2fadmin", "/a\\b"} {
		if got, err := NormalizeBaseURL(input); err == nil {
			t.Errorf("NormalizeBaseURL(%q) = %q, want an error", input, got)
		}
	}
}
