package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
)

func (s *Server) handleAccentCSS(w http.ResponseWriter, r *http.Request) {
	dark, light, ok := accentThemeColors(s.cfg.Web.UI.Accent)
	if !ok {
		http.NotFound(w, r)
		return
	}
	css := fmt.Sprintf("@layer tokens { :root { --color-primary: %s; --color-primary-bg: %s; } html.theme-light { --color-primary: %s; --color-primary-bg: %s; } @media (prefers-color-scheme: light) { html.theme-auto { --color-primary: %s; --color-primary-bg: %s; } } }\n",
		dark, accentTint(dark, 15), light, accentTint(light, 12), light, accentTint(light, 12))
	serveStaticAsset(w, r, "css/accent.css", "text/css; charset=utf-8", []byte(css), s.accentCSSStamp())
}

func (s *Server) accentCSSURL() string {
	if _, _, ok := accentThemeColors(s.cfg.Web.UI.Accent); !ok {
		return ""
	}
	return "/static/css/accent.css?v=" + s.accentCSSStamp()
}

func (s *Server) accentCSSStamp() string {
	digest := sha256.Sum256([]byte(s.cfg.Web.UI.Accent))
	return assetStamp() + "-" + hex.EncodeToString(digest[:8])
}

func accentThemeColors(value string) (string, string, bool) {
	rgb, ok := rgbFromHex(value)
	if !ok {
		return "", "", false
	}
	dark := accentForBackground(rgb, [3]float64{40.0 / 255, 42.0 / 255, 54.0 / 255}, true)
	light := accentForBackground(rgb, [3]float64{1, 1, 1}, false)
	return rgbHex(dark), rgbHex(light), true
}

func rgbFromHex(value string) ([3]float64, bool) {
	if len(value) != 7 || value[0] != '#' {
		return [3]float64{}, false
	}
	rgb := [3]float64{}
	for i := range rgb {
		component, err := strconv.ParseUint(value[1+i*2:3+i*2], 16, 8)
		if err != nil {
			return [3]float64{}, false
		}
		rgb[i] = float64(component) / 255
	}
	return rgb, true
}

func accentForBackground(rgb, background [3]float64, lighten bool) [3]float64 {
	if contrastRatio(rgb, background) >= 4.5 {
		return rgb
	}
	hue, saturation, lightness := rgbToHSL(rgb)
	for step := 1; step <= 100; step++ {
		adjusted := lightness + float64(step)/100
		if !lighten {
			adjusted = lightness - float64(step)/100
		}
		if adjusted < 0 || adjusted > 1 {
			break
		}
		candidate := hslToRGB(hue, saturation, adjusted)
		if contrastRatio(candidate, background) >= 4.5 {
			return candidate
		}
	}
	return rgb
}

func rgbToHSL(rgb [3]float64) (float64, float64, float64) {
	maximum := math.Max(rgb[0], math.Max(rgb[1], rgb[2]))
	minimum := math.Min(rgb[0], math.Min(rgb[1], rgb[2]))
	lightness := (maximum + minimum) / 2
	delta := maximum - minimum
	if delta == 0 {
		return 0, 0, lightness
	}
	saturation := delta / (1 - math.Abs(2*lightness-1))
	var hue float64
	switch maximum {
	case rgb[0]:
		hue = math.Mod((rgb[1]-rgb[2])/delta, 6)
	case rgb[1]:
		hue = (rgb[2]-rgb[0])/delta + 2
	default:
		hue = (rgb[0]-rgb[1])/delta + 4
	}
	hue *= 60
	if hue < 0 {
		hue += 360
	}
	return hue, saturation, lightness
}

func hslToRGB(hue, saturation, lightness float64) [3]float64 {
	chroma := (1 - math.Abs(2*lightness-1)) * saturation
	x := chroma * (1 - math.Abs(math.Mod(hue/60, 2)-1))
	match := lightness - chroma/2
	var rgb [3]float64
	switch {
	case hue < 60:
		rgb = [3]float64{chroma, x, 0}
	case hue < 120:
		rgb = [3]float64{x, chroma, 0}
	case hue < 180:
		rgb = [3]float64{0, chroma, x}
	case hue < 240:
		rgb = [3]float64{0, x, chroma}
	case hue < 300:
		rgb = [3]float64{x, 0, chroma}
	default:
		rgb = [3]float64{chroma, 0, x}
	}
	for i := range rgb {
		rgb[i] += match
	}
	return rgb
}

func contrastRatio(foreground, background [3]float64) float64 {
	luminance := func(rgb [3]float64) float64 {
		channel := func(value float64) float64 {
			if value <= 0.04045 {
				return value / 12.92
			}
			return math.Pow((value+0.055)/1.055, 2.4)
		}
		return 0.2126*channel(rgb[0]) + 0.7152*channel(rgb[1]) + 0.0722*channel(rgb[2])
	}
	a, b := luminance(foreground), luminance(background)
	if a < b {
		a, b = b, a
	}
	return (a + 0.05) / (b + 0.05)
}

func rgbHex(rgb [3]float64) string {
	return fmt.Sprintf("#%02x%02x%02x", int(math.Round(rgb[0]*255)), int(math.Round(rgb[1]*255)), int(math.Round(rgb[2]*255)))
}

func accentTint(value string, percent int) string {
	components := [3]int{}
	for i := range components {
		component, _ := strconv.ParseUint(strings.TrimPrefix(value[1+i*2:3+i*2], "#"), 16, 8)
		components[i] = int(component)
	}
	return fmt.Sprintf("rgb(%d %d %d / %d%%)", components[0], components[1], components[2], percent)
}
