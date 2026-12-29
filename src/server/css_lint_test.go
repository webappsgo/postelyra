package server

import (
	"io"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/tdewolff/parse/v2"
	cssparser "github.com/tdewolff/parse/v2/css"
	"github.com/webappsgo/postelyra/src/common/theme"
)

func TestEmbeddedCSSArchitectureContracts(t *testing.T) {
	commonCSS, err := webFiles.ReadFile("static/css/common.css")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`\.site-main\s*\{\s*flex:\s*1\s+0\s+auto;`).Match(commonCSS) {
		t.Error("common.css must use .site-main for the page-shell flex rule")
	}
	entries, err := webFiles.ReadDir("static/css")
	if err != nil {
		t.Fatal(err)
	}
	componentClasses := make(map[string]bool)
	styledClasses := make(map[string]bool)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".css") {
			continue
		}
		data, err := webFiles.ReadFile("static/css/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		classes := lintEmbeddedStylesheet(t, entry.Name(), data)
		for className := range classes {
			styledClasses[className] = true
		}
		if entry.Name() == "components.css" {
			componentClasses = classes
		}
	}
	if _, err := templates(); err != nil {
		t.Fatalf("embedded HTML templates do not parse: %v", err)
	}
	classAttributePattern := regexp.MustCompile(`(?s)\bclass\s*=\s*["']([^"']*)["']`)
	templateActionPattern := regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	err = fs.WalkDir(webFiles, "template", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".tmpl") {
			return nil
		}
		data, err := webFiles.ReadFile(path)
		if err != nil {
			return err
		}
		parsedMarkup := templateActionPattern.ReplaceAll(data, []byte(" "))
		for _, attribute := range classAttributePattern.FindAllSubmatch(parsedMarkup, -1) {
			classValue := string(attribute[1])
			classNames := strings.Fields(classValue)
			styledOnElement := false
			for _, className := range classNames {
				if styledClasses[className] {
					styledOnElement = true
				}
			}
			for _, className := range classNames {
				if styledClasses[className] || strings.HasPrefix(className, "page-") || strings.HasSuffix(className, "-") {
					continue
				}
				if styledOnElement && (strings.HasPrefix(className, "is-") || strings.HasPrefix(className, "has-") || strings.HasPrefix(className, "state-")) {
					continue
				}
				t.Errorf("%s uses markup class .%s that no project stylesheet styles", path, className)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, pageFile := range []string{"admin.css", "public.css"} {
		data, err := webFiles.ReadFile("static/css/" + pageFile)
		if err != nil {
			t.Fatal(err)
		}
		classes := extractCSSClasses(string(data))
		for className := range classes {
			if !strings.HasPrefix(className, "page-") && !componentClasses[className] {
				t.Errorf("%s uses uncataloged component class .%s", pageFile, className)
			}
		}
	}
}

type cssAtRule struct {
	name      string
	previous  string
	statement string
}

type cssRule struct {
	layer    string
	selector string
}

var (
	cssClassPattern                = regexp.MustCompile(`\.([A-Za-z_][A-Za-z0-9_-]*)`)
	cssIDPattern                   = regexp.MustCompile(`#([A-Za-z_][A-Za-z0-9_-]*)`)
	cssPseudoPattern               = regexp.MustCompile(`:{1,2}[A-Za-z_-][A-Za-z0-9_-]*`)
	cssAttributePattern            = regexp.MustCompile(`\[[^]]+\]`)
	cssDimensionPattern            = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])-?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:px|rem|em|ch|ex|vh|vw|vmin|vmax|%)(?:$|[^A-Za-z0-9_-])`)
	cssColorPattern                = regexp.MustCompile(`(?i)(#[0-9a-f]{3,8}\b|\b(?:rgb|rgba|hsl|hsla)\s*\()`)
	cssResponsivePercentagePattern = regexp.MustCompile(`(?i)calc\([^)]*[0-9]+(?:\.[0-9]+)?%`)
)

func lintEmbeddedStylesheet(t *testing.T, name string, data []byte) map[string]bool {
	t.Helper()
	classes := make(map[string]bool)
	parser := cssparser.NewParser(parse.NewInputBytes(data), false)
	layer := ""
	atRules := make([]cssAtRule, 0, 4)
	rules := make([]cssRule, 0, 2)
	for {
		grammar, _, tokenData := parser.Next()
		if parser.HasParseError() {
			t.Errorf("%s has invalid CSS: %v", name, parser.Err())
			break
		}
		if parser.Err() == io.EOF {
			break
		}
		switch grammar {
		case cssparser.BeginAtRuleGrammar:
			value := cssValueText(parser.Values())
			name := strings.ToLower(string(tokenData))
			frame := cssAtRule{name: name, statement: name + " " + value, previous: layer}
			atRules = append(atRules, frame)
			if name == "@layer" {
				layer = strings.TrimSpace(value)
			}
		case cssparser.EndAtRuleGrammar:
			if len(atRules) > 0 {
				frame := atRules[len(atRules)-1]
				atRules = atRules[:len(atRules)-1]
				if frame.name == "@layer" {
					layer = frame.previous
				}
			}
		case cssparser.BeginRulesetGrammar:
			selector := cssValueText(parser.Values())
			rules = append(rules, cssRule{layer: layer, selector: selector})
			if layer == "" {
				t.Errorf("%s has an unlayered selector %q", name, selector)
			}
			for className := range extractCSSClasses(selector) {
				classes[className] = true
			}
			checkCSSSelector(t, name, layer, selector)
		case cssparser.EndRulesetGrammar:
			if len(rules) > 0 {
				rules = rules[:len(rules)-1]
			}
		case cssparser.DeclarationGrammar, cssparser.CustomPropertyGrammar:
			if len(rules) == 0 {
				continue
			}
			property := strings.ToLower(strings.TrimSpace(string(tokenData)))
			value := strings.TrimSpace(cssValueText(parser.Values()))
			contextName := ""
			for _, atRule := range atRules {
				contextName += " " + atRule.statement
			}
			allowedImportant := strings.Contains(contextName, "@media") && (strings.Contains(contextName, "print") || strings.Contains(contextName, "prefers-reduced-motion") && strings.Contains(contextName, "reduce"))
			if strings.Contains(value, "!important") && (rules[len(rules)-1].layer != "utilities" || !allowedImportant) {
				t.Errorf("%s uses !important outside print or reduced-motion utilities (layer=%q at-rules=%q)", name, rules[len(rules)-1].layer, contextName)
			}
			if forbiddenPhysicalCSSProperty(property, value) {
				t.Errorf("%s uses physical property %q outside an allowed exception", name, property)
			}
			if rules[len(rules)-1].layer != "tokens" {
				if cssColorPattern.MatchString(value) {
					t.Errorf("%s writes a literal color in %s: %s", name, property, value)
				}
				if tokenBoundCSSProperty(property) && cssDimensionPattern.MatchString(value) && !cssResponsivePercentagePattern.MatchString(value) {
					t.Errorf("%s writes a literal size in %s: %s", name, property, value)
				}
			}
		}
	}
	return classes
}

func cssValueText(values []cssparser.Token) string {
	var output strings.Builder
	for _, value := range values {
		output.Write(value.Data)
	}
	return output.String()
}

func extractCSSClasses(selector string) map[string]bool {
	classes := make(map[string]bool)
	for _, match := range cssClassPattern.FindAllStringSubmatch(selector, -1) {
		classes[match[1]] = true
	}
	return classes
}

func checkCSSSelector(t *testing.T, name, layer, selector string) {
	t.Helper()
	if cssIDPattern.MatchString(selector) {
		t.Errorf("%s uses an ID selector in %q", name, selector)
	}
	if layer == "components" {
		for _, item := range strings.Split(selector, ",") {
			weighted := removeZeroSpecificityWhereFunctions(item)
			ids := len(cssIDPattern.FindAllString(weighted, -1))
			classes := len(cssClassPattern.FindAllString(weighted, -1)) + len(cssAttributePattern.FindAllString(weighted, -1))
			for _, pseudo := range cssPseudoPattern.FindAllString(weighted, -1) {
				if strings.HasPrefix(pseudo, "::") {
					continue
				}
				if pseudo != ":where" {
					classes++
				}
			}
			elements := cssSelectorElementCount(weighted)
			if ids > 0 || classes > 4 || elements > 1 {
				t.Errorf("%s component selector %q exceeds specificity (0,4,1)", name, item)
			}
		}
	}
	for _, match := range cssBareDescendantPattern.FindAllStringSubmatch(selector, -1) {
		if !cssOwnComponentElement(match[1], match[2]) {
			t.Errorf("%s styles bare %s under generic/foreign .%s in %q", name, match[2], match[1], selector)
		}
	}
}

func removeZeroSpecificityWhereFunctions(selector string) string {
	var output strings.Builder
	for index := 0; index < len(selector); {
		if !strings.HasPrefix(selector[index:], ":where(") {
			output.WriteByte(selector[index])
			index++
			continue
		}
		index += len(":where(")
		depth := 1
		for index < len(selector) && depth > 0 {
			switch selector[index] {
			case '(':
				depth++
			case ')':
				depth--
			}
			index++
		}
	}
	return output.String()
}

var cssBareDescendantPattern = regexp.MustCompile(`\.([A-Za-z_][A-Za-z0-9_-]*)\s+(?:[>+~]\s*)?([A-Za-z][A-Za-z0-9-]*)\b`)

func cssOwnComponentElement(parent, subject string) bool {
	allowed := map[string]map[string]bool{
		"toggle":           {"input": true, "label": true},
		"info-list":        {"dt": true, "dd": true},
		"data-table":       {"th": true, "td": true},
		"data-table-sm":    {"th": true, "td": true},
		"code-block-multi": {"pre": true, "code": true},
	}
	return allowed[parent][subject]
}

func cssSelectorElementCount(selector string) int {
	count := 0
	parts := regexp.MustCompile(`\s+|[>+~]`).Split(selector, -1)
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || part == "*" {
			continue
		}
		start := 0
		for start < len(part) && (part[start] == '.' || part[start] == '#' || part[start] == ':' || part[start] == '[') {
			switch part[start] {
			case '.', '#':
				start++
				for start < len(part) && (part[start] == '-' || part[start] == '_' || part[start] >= '0' && part[start] <= '9' || part[start] >= 'A' && part[start] <= 'Z' || part[start] >= 'a' && part[start] <= 'z') {
					start++
				}
			case ':':
				for start < len(part) && part[start] == ':' {
					start++
				}
				for start < len(part) && (part[start] == '-' || part[start] == '_' || part[start] >= 'A' && part[start] <= 'Z' || part[start] >= 'a' && part[start] <= 'z') {
					start++
				}
			case '[':
				if end := strings.IndexByte(part[start:], ']'); end >= 0 {
					start += end + 1
				} else {
					start = len(part)
				}
			}
		}
		if start == 0 && part[0] >= 'A' && part[0] <= 'z' {
			count++
		}
	}
	return count
}

func tokenBoundCSSProperty(property string) bool {
	return property == "font-size" || strings.HasPrefix(property, "margin") || strings.HasPrefix(property, "padding") || property == "gap" || property == "row-gap" || property == "column-gap" || property == "border-radius"
}

func forbiddenPhysicalCSSProperty(property, value string) bool {
	if property == "overflow-x" || property == "overflow-y" || property == "transform" {
		return false
	}
	switch property {
	case "inline-size", "block-size", "min-inline-size", "max-inline-size", "min-block-size", "max-block-size":
		return true
	case "left", "right", "margin-left", "margin-right", "padding-left", "padding-right", "border-left", "border-right", "border-left-color", "border-right-color", "border-left-style", "border-right-style", "border-left-width", "border-right-width", "border-top-left-radius", "border-top-right-radius", "border-bottom-left-radius", "border-bottom-right-radius", "inset-left", "inset-right", "inset":
		return true
	case "float", "clear":
		return value == "left" || value == "right"
	case "text-align":
		return value == "left" || value == "right"
	}
	return false
}

func TestCSSPropertyDirectionsFollowCurrentContract(t *testing.T) {
	for _, test := range []struct {
		property string
		value    string
		want     bool
	}{
		{property: "inline-size", value: "100%", want: true},
		{property: "max-block-size", value: "20rem", want: true},
		{property: "width", value: "100%", want: false},
		{property: "height", value: "auto", want: false},
		{property: "margin-inline-start", value: "1rem", want: false},
		{property: "clear", value: "left", want: true},
	} {
		if got := forbiddenPhysicalCSSProperty(test.property, test.value); got != test.want {
			t.Errorf("forbiddenPhysicalCSSProperty(%q, %q) = %t, want %t", test.property, test.value, got, test.want)
		}
	}
}

func TestEmbeddedCSSParsesAndUsesSharedPalette(t *testing.T) {
	entries, err := webFiles.ReadDir("static/css")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Fatalf("embedded handwritten CSS files = %d, want 4", len(entries))
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".css") {
			continue
		}
		name := "static/css/" + entry.Name()
		data, err := webFiles.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		parser := cssparser.NewParser(parse.NewInputBytes(data), false)
		for {
			parser.Next()
			if parser.HasParseError() {
				t.Errorf("%s has invalid CSS: %v", name, parser.Err())
				break
			}
			if parser.Err() == io.EOF {
				break
			}
		}
	}

	common, err := webFiles.ReadFile("static/css/common.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(common), "@layer reset, tokens, base, components, pages, utilities;") {
		t.Fatal("common.css must declare the canonical cascade order first")
	}
	for name, value := range map[string]string{
		"--color-bg":           theme.ThemePaletteDark.Background,
		"--color-text":         theme.ThemePaletteDark.Foreground,
		"--color-bg-card":      theme.ThemePaletteDark.Surface,
		"--color-bg-secondary": theme.ThemePaletteDark.SurfaceAlt,
		"--color-primary":      theme.ThemePaletteDark.Primary,
		"--color-secondary":    theme.ThemePaletteDark.Secondary,
		"--color-accent":       theme.ThemePaletteDark.Accent,
		"--color-success":      theme.ThemePaletteDark.Success,
		"--color-warning":      theme.ThemePaletteDark.Warning,
		"--color-error":        theme.ThemePaletteDark.Error,
		"--color-info":         theme.ThemePaletteDark.Info,
		"--color-border":       theme.ThemePaletteDark.Border,
		"--color-muted":        theme.ThemePaletteDark.Muted,
	} {
		pattern := regexp.MustCompile(regexp.QuoteMeta(name) + `\s*:\s*` + regexp.QuoteMeta(value) + `\s*;`)
		if !pattern.Match(common) {
			t.Errorf("common.css does not map %s to the shared dark palette value %s", name, value)
		}
	}
	light := string(common[strings.Index(string(common), "html.theme-light {"):])
	for name, value := range map[string]string{
		"--color-bg":           theme.ThemePaletteLight.Background,
		"--color-text":         theme.ThemePaletteLight.Foreground,
		"--color-bg-card":      theme.ThemePaletteLight.Surface,
		"--color-bg-secondary": theme.ThemePaletteLight.SurfaceAlt,
		"--color-primary":      theme.ThemePaletteLight.Primary,
		"--color-secondary":    theme.ThemePaletteLight.Secondary,
		"--color-accent":       theme.ThemePaletteLight.Accent,
		"--color-success":      theme.ThemePaletteLight.Success,
		"--color-warning":      theme.ThemePaletteLight.Warning,
		"--color-error":        theme.ThemePaletteLight.Error,
		"--color-info":         theme.ThemePaletteLight.Info,
		"--color-border":       theme.ThemePaletteLight.Border,
		"--color-muted":        theme.ThemePaletteLight.Muted,
	} {
		pattern := regexp.MustCompile(regexp.QuoteMeta(name) + `\s*:\s*` + regexp.QuoteMeta(value) + `\s*;`)
		if !pattern.MatchString(light) {
			t.Errorf("common.css does not map %s to the shared light palette value %s", name, value)
		}
	}
}
