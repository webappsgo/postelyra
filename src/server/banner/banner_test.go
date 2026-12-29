package banner

import (
	"strings"
	"testing"
)

func TestRenderUsesRequiredWidthModes(t *testing.T) {
	info := ServerBannerInfo{
		AppName: "Postelyra", Version: "1.2.3", AppMode: "production",
		StartupDatetime: "December 02, 2026 at 12:00:00 EST",
		ListenPort:      8080,
		URLs:            []string{"https://mail.example.test/app"},
		OnionAddress:    "exampleonion.onion", I2PAddress: "example.i2p", SMTPAddress: "mail.example.test:587",
		SetupURL: "https://mail.example.test/app/server/admin/setup",
	}
	for _, test := range []struct {
		width int
		want  []string
		avoid []string
	}{
		{width: 30, want: []string{"Postelyra mail.example.test"}, avoid: []string{"production", "🚀", "\n\n"}},
		{width: 50, want: []string{"Postelyra v1.2.3", "production", "mail.example.test", "December", "exampleonion", "Setup URL:"}, avoid: []string{"🚀", "╭"}},
		{width: 70, want: []string{"🚀", "Listening on", "December", "http://exampleonion.onion", "http://example.i2p", "mail.example.test:587", "Setup URL:"}, avoid: []string{"╭"}},
		{width: 100, want: []string{"╭", "🚀", "Listening on", "December", "Setup URL:"}, avoid: []string{"POSTELYRA"}},
	} {
		output := Render(info, test.width, true, false)
		for _, value := range test.want {
			if !strings.Contains(output, value) {
				t.Errorf("width %d output missing %q: %q", test.width, value, output)
			}
		}
		for _, value := range test.avoid {
			if strings.Contains(output, value) {
				t.Errorf("width %d output contains %q: %q", test.width, value, output)
			}
		}
		for _, line := range strings.Split(strings.TrimSuffix(output, "\n"), "\n") {
			if strings.HasPrefix(line, "Admin token (shown once): ") || strings.HasPrefix(line, "Setup URL: ") {
				continue
			}
			if displayWidth(line) > test.width {
				t.Errorf("width %d line exceeds terminal width: %q", test.width, line)
			}
		}
	}
}

func TestRenderDisclosesGeneratedAdminTokenAfterBannerInEveryLayout(t *testing.T) {
	const token = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	info := ServerBannerInfo{
		AppName: "Postelyra", Version: "1.0", AppMode: "production",
		URLs: []string{"https://mail.example.test"}, AdminToken: token,
		SetupURL: "https://mail.example.test/server/administration/setup",
	}
	adminLine := "Admin token (shown once): " + token
	setupLine := "Setup URL: " + info.SetupURL
	for _, test := range []struct {
		name   string
		width  int
		emojis bool
	}{
		{name: "micro", width: 30, emojis: true},
		{name: "compact", width: 50, emojis: true},
		{name: "lines", width: 70, emojis: true},
		{name: "boxed", width: 100, emojis: true},
		{name: "plain", width: 80, emojis: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			output := Render(info, test.width, test.emojis, false)
			adminIndex, setupIndex := strings.Index(output, adminLine), strings.Index(output, setupLine)
			if adminIndex < 0 || setupIndex < 0 || adminIndex >= setupIndex {
				t.Fatalf("disclosures missing or out of order: %q", output)
			}
			if strings.Count(output, adminLine) != 1 || strings.Count(output, setupLine) != 1 {
				t.Fatalf("disclosures were repeated or wrapped: %q", output)
			}
			if strings.Contains(Render(ServerBannerInfo{AppName: info.AppName, Version: info.Version}, test.width, test.emojis, false), "Admin token") {
				t.Fatal("subsequent start disclosed a token that was not generated on this start")
			}
		})
	}
}

func TestOverlayURLUsesHTTPForNetworkLayerEncryption(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"example.onion", "http://example.onion"},
		{"example.b32.i2p", "http://example.b32.i2p"},
		{"http://example.onion", "http://example.onion"},
		{"", ""},
	} {
		if got := overlayURL(test.input); got != test.want {
			t.Errorf("overlayURL(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestRenderPlainModeOmitsDecorationsAndCredentials(t *testing.T) {
	output := Render(ServerBannerInfo{
		AppName: "Postelyra", Version: "2.0", AppMode: "debug",
		URLs:     []string{"http://mail.example.test:8080/"},
		SetupURL: "http://mail.example.test/server/admin/setup",
	}, 90, false, false)
	for _, forbidden := range []string{"🚀", "╭", "╮", "╰", "╯", "│", "─", "\x1b[", "token"} {
		if strings.Contains(output, forbidden) {
			t.Errorf("plain banner contains %q: %q", forbidden, output)
		}
	}
	if !strings.Contains(output, "Postelyra v2.0") || !strings.Contains(output, "Setup URL:") {
		t.Fatalf("plain banner lost required content: %q", output)
	}
}

func TestRenderDefaultsAppNameToPostelyra(t *testing.T) {
	output := Render(ServerBannerInfo{Version: "1.0"}, 40, false, false)
	if !strings.Contains(output, "Postelyra v1.0") {
		t.Fatalf("default banner identity = %q", output)
	}
}

func TestRenderAllowsForcedColorWithoutEmoji(t *testing.T) {
	output := Render(ServerBannerInfo{AppName: "Postelyra", Version: "1.0"}, 40, false, true)
	if strings.Contains(output, "🚀") || !strings.Contains(output, "\x1b[1;36m") {
		t.Fatalf("forced color should add ANSI without emoji: %q", output)
	}
}

func TestStartupPortExtractsOnlyNonDefaultPort(t *testing.T) {
	for _, test := range []struct{ raw, want string }{
		{"http://example.test:8080/base", "8080"},
		{"https://example.test/base", ""},
		{"http://[2001:db8::1]:8080/base", "8080"},
	} {
		if got := startupPort(test.raw); got != test.want {
			t.Errorf("startupPort(%q) = %q, want %q", test.raw, got, test.want)
		}
	}
}

func TestRenderStripsDefaultPortsFromCompactAndMicroLayouts(t *testing.T) {
	for _, test := range []struct {
		name string
		port int
		url  string
	}{
		{name: "http default", port: 80, url: "http://mail.example.test/"},
		{name: "https default", port: 443, url: "https://mail.example.test/"},
	} {
		t.Run(test.name, func(t *testing.T) {
			info := ServerBannerInfo{AppName: "Postelyra", Version: "1.0", ListenPort: test.port, URLs: []string{test.url}}
			for _, width := range []int{30, 50} {
				output := Render(info, width, true, false)
				if strings.Contains(output, ":80") || strings.Contains(output, ":443") {
					t.Errorf("width %d displayed a default port: %q", width, output)
				}
			}
		})
	}
}

func TestExtractHostPortOmitsSchemeDefaultPorts(t *testing.T) {
	for _, test := range []struct{ raw, want string }{
		{"http://mail.example.test:80/app", "mail.example.test"},
		{"https://mail.example.test:443/app", "mail.example.test"},
		{"http://mail.example.test:8080/app", "mail.example.test:8080"},
		{"https://[2001:db8::1]:443/app", "[2001:db8::1]"},
	} {
		if got := extractHostPort(test.raw); got != test.want {
			t.Errorf("extractHostPort(%q) = %q, want %q", test.raw, got, test.want)
		}
	}
}
