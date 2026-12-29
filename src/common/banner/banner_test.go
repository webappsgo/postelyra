package banner

import (
	"strings"
	"testing"
)

func TestRenderAtWidthUsesResponsiveLayouts(t *testing.T) {
	banner := Banner{
		Groups: [][]Line{
			{{Icon: "🚀", Plain: "postelyra 1.2.3"}},
			{{Icon: "📡", Plain: "server: https://mail.example.test"}},
		},
		Micro: "postelyra mail.example.test",
	}
	for _, test := range []struct {
		name      string
		width     int
		decorated bool
		want      []string
		avoid     []string
	}{
		{"micro", 30, true, []string{"postelyra mail.example.test"}, []string{"🚀", "╭"}},
		{"plain", 50, false, []string{"postelyra 1.2.3", "server:"}, []string{"🚀", "📡", "╭"}},
		{"large", 70, true, []string{"🚀 postelyra", "📡 server:"}, []string{"╭"}},
		{"boxed", 100, true, []string{"╭", "├", "╰"}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := RenderAtWidth(banner, test.width, test.decorated)
			for _, value := range test.want {
				if !strings.Contains(got, value) {
					t.Errorf("render missing %q: %q", value, got)
				}
			}
			for _, value := range test.avoid {
				if strings.Contains(got, value) {
					t.Errorf("render contains %q: %q", value, got)
				}
			}
		})
	}
}

func TestRenderKeepsAfterLinesOutsideBox(t *testing.T) {
	got := RenderAtWidth(Banner{
		Groups: [][]Line{{{Icon: "🚀", Plain: "postelyra"}}},
		After:  []string{"Setup URL: https://mail.example.test/setup"},
	}, 100, true)
	if !strings.Contains(got, "╰") || !strings.HasSuffix(got, "Setup URL: https://mail.example.test/setup\n") {
		t.Fatalf("banner/disclosure layout = %q", got)
	}
	lastLine := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lastLine) < 2 || strings.HasPrefix(lastLine[len(lastLine)-1], "│") {
		t.Fatalf("post-banner disclosure was boxed: %q", got)
	}
}

func TestRenderFallsBackWhenBoxDoesNotFit(t *testing.T) {
	got := RenderAtWidth(Banner{Groups: [][]Line{{{Icon: "🚀", Plain: strings.Repeat("x", 90)}}}}, 80, true)
	if strings.Contains(got, "╭") || !strings.Contains(got, "🚀 "+strings.Repeat("x", 90)) {
		t.Fatalf("too-wide box did not use large layout: %q", got)
	}
}
