package theme

import (
	"strings"
	"testing"
)

func TestWebPaletteVariablesExposeSharedRoles(t *testing.T) {
	if ThemePaletteDark.Primary != "#e0c7ff" || ThemePaletteDark.Accent != "#ffb3d9" ||
		ThemePaletteDark.Error != "#ffb3b3" || ThemePaletteDark.Border != "#959bad" ||
		ThemePaletteDark.Muted != "#b8c0e0" {
		t.Fatalf("dark palette does not match AI.md: %+v", ThemePaletteDark)
	}
	if ThemePaletteLight.Warning != "#7d4e00" || ThemePaletteLight.Surface != "#ffffff" ||
		ThemePaletteLight.SurfaceAlt != "#f6f8fa" || ThemePaletteLight.Border != "#818b98" {
		t.Fatalf("light palette does not match AI.md: %+v", ThemePaletteLight)
	}
	for name, palette := range map[string]ThemePalette{"dark": ThemePaletteDark, "light": ThemePaletteLight} {
		css := WebCSSVariables(name)
		for _, role := range []struct{ key, value string }{
			{"--color-bg:", palette.Background}, {"--color-text:", palette.Foreground},
			{"--color-bg-card:", palette.Surface}, {"--color-bg-secondary:", palette.SurfaceAlt},
			{"--color-primary:", palette.Primary}, {"--color-secondary:", palette.Secondary},
			{"--color-accent:", palette.Accent}, {"--color-success:", palette.Success},
			{"--color-warning:", palette.Warning}, {"--color-error:", palette.Error},
			{"--color-info:", palette.Info}, {"--color-border:", palette.Border},
			{"--color-muted:", palette.Muted},
		} {
			if !strings.Contains(css, role.key+role.value) {
				t.Errorf("%s palette CSS missing %s%s: %s", name, role.key, role.value, css)
			}
		}
	}
}

func TestTerminalPalettesUseANSI16ColorIndices(t *testing.T) {
	for name, palette := range map[string]TerminalPalette{"dark": TerminalPaletteDark, "light": TerminalPaletteLight} {
		for role, value := range map[string]string{
			"foreground": palette.Foreground, "muted": palette.Muted, "primary": palette.Primary,
			"success": palette.Success, "warning": palette.Warning, "error": palette.Error,
			"info": palette.Info, "border": palette.Border,
		} {
			if value == "" {
				t.Errorf("%s terminal palette role %s is empty", name, role)
			}
			for _, digit := range value {
				if digit < '0' || digit > '9' {
					t.Errorf("%s terminal palette role %s is not an ANSI index: %q", name, role, value)
					break
				}
			}
		}
	}
}
