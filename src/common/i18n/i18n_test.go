package i18n

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

var tokenPattern = regexp.MustCompile(`\{([A-Za-z][A-Za-z0-9_]*)\}`)
var templateTranslationPattern = regexp.MustCompile(`\{\{\s*tr\s+[^}]*?"([A-Za-z0-9_.-]+)"`)
var goTranslationPattern = regexp.MustCompile(`i18n\.Translate(?:PluralFormat|Plural|Format)?\s*\([^,]+,\s*"([A-Za-z0-9_.-]+)"`)
var javascriptTranslationPattern = regexp.MustCompile(`\b(?:t|tr|translate)\(\s*["']([A-Za-z0-9_.-]+)["']`)

func TestKeyConsistency(t *testing.T) {
	baseStrings := messages.strings[defaultLanguage]
	basePlurals := messages.plurals[defaultLanguage]
	baseKeys := catalogKeys(baseStrings, basePlurals)
	for _, locale := range registry {
		keys := catalogKeys(messages.strings[locale.Code], messages.plurals[locale.Code])
		if strings.Join(keys, "\n") != strings.Join(baseKeys, "\n") {
			t.Errorf("locale %s has message keys that differ from English", locale.Code)
		}
		for key, value := range messages.strings[locale.Code] {
			if strings.TrimSpace(value) == "" {
				t.Errorf("locale %s has empty message %q", locale.Code, key)
			}
		}
		for key, categories := range messages.plurals[locale.Code] {
			for _, category := range locale.Plurals {
				if strings.TrimSpace(categories[category]) == "" {
					t.Errorf("locale %s plural %q lacks %q", locale.Code, key, category)
				}
			}
			for category := range categories {
				if !contains(locale.Plurals, category) && (category != "zero" || contains(locale.Plurals, "zero")) {
					t.Errorf("locale %s plural %q has unsupported category %q", locale.Code, key, category)
				}
			}
		}
	}
	for key, english := range baseStrings {
		want := placeholders(english)
		for _, locale := range registry {
			if got := placeholders(messages.strings[locale.Code][key]); strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("locale %s message %q placeholders = %v, want %v", locale.Code, key, got, want)
			}
		}
	}
	for key, english := range basePlurals {
		want := withoutCount(placeholders(english["other"]))
		for _, locale := range registry {
			for category, value := range messages.plurals[locale.Code][key] {
				if got := withoutCount(placeholders(value)); strings.Join(got, ",") != strings.Join(want, ",") {
					t.Errorf("locale %s plural %q category %q placeholders = %v, want %v", locale.Code, key, category, got, want)
				}
			}
		}
	}
}

func TestLocalesFS(t *testing.T) {
	files, err := LocaleFiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != len(registry) {
		t.Fatalf("embedded locale count = %d, registry count = %d", len(files), len(registry))
	}
	for _, locale := range registry {
		file := "locales/" + locale.Code + ".json"
		data, err := localeFS.ReadFile(file)
		if err != nil {
			t.Errorf("read %s: %v", file, err)
			continue
		}
		var document map[string]any
		if err := json.Unmarshal(data, &document); err != nil {
			t.Errorf("decode %s: %v", file, err)
		}
	}
}

func TestSourceTranslationKeysExistInEnglish(t *testing.T) {
	root := repositoryRoot(t)
	patterns := []struct {
		extension string
		pattern   *regexp.Regexp
	}{
		{extension: ".tmpl", pattern: templateTranslationPattern},
		{extension: ".go", pattern: goTranslationPattern},
		{extension: ".rs", pattern: goTranslationPattern},
		{extension: ".js", pattern: javascriptTranslationPattern},
		{extension: ".ts", pattern: javascriptTranslationPattern},
		{extension: ".tsx", pattern: javascriptTranslationPattern},
	}
	err := filepath.WalkDir(filepath.Join(root, "src"), func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if filepath.Base(path) == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		for _, source := range patterns {
			if filepath.Ext(path) != source.extension {
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, match := range source.pattern.FindAllSubmatch(data, -1) {
				key := string(match[1])
				if strings.HasSuffix(key, ".") || strings.HasSuffix(key, "_") {
					continue
				}
				if _, exists := messages.strings[defaultLanguage][key]; exists {
					continue
				}
				if _, exists := messages.plurals[defaultLanguage][key]; exists {
					continue
				}
				relative, _ := filepath.Rel(root, path)
				t.Errorf("%s references missing English translation key %q", relative, key)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	directory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(directory, "go.mod")); err == nil {
			return directory
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			t.Fatal("could not find repository root containing go.mod")
		}
		directory = parent
	}
}

func TestLanguageNegotiationMiddlewareAndTranslations(t *testing.T) {
	handler := LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Language", Language(r))
		w.Header().Set("X-Direction", Direction(Language(r)))
		w.WriteHeader(http.StatusNoContent)
	}))
	cases := []struct {
		name, query, cookie, accept, want string
	}{
		{name: "query wins", query: "?lang=fr", cookie: "de", accept: "es", want: "fr"},
		{name: "region match", accept: "es-MX,fr;q=0.8", want: "es"},
		{name: "cookie", cookie: "ar", accept: "de", want: "ar"},
		{name: "unsupported query falls back", query: "?lang=ko", cookie: "de", want: "en"},
		{name: "default", want: "en"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/"+test.query, nil)
			if test.cookie != "" {
				request.AddCookie(&http.Cookie{Name: "lang", Value: test.cookie})
			}
			if test.accept != "" {
				request.Header.Set("Accept-Language", test.accept)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if got := response.Header().Get("X-Language"); got != test.want {
				t.Errorf("language = %q, want %q", got, test.want)
			}
			if test.query != "" && strings.Contains(test.query, "lang=fr") && len(response.Result().Cookies()) != 0 {
				t.Error("language middleware persisted a preference without consent")
			}
		})
	}
	if got := Translate("unsupported", "common.save"); got != "Save" {
		t.Errorf("unsupported language translation = %q", got)
	}
	if got := Translate("fr", "missing.key"); got != "missing.key" {
		t.Errorf("missing message fallback = %q", got)
	}
	if got := TranslateFormat("en", "common.page_x_of_y", map[string]string{"current": "2", "total": "5"}); got != "Page 2 of 5" {
		t.Errorf("formatted message = %q", got)
	}
	if got := TranslatePluralFormat("en", "plurals.items", 2, nil); got != "2 items" {
		t.Errorf("plural message = %q", got)
	}
	if got := Direction("ar"); got != "rtl" {
		t.Errorf("Arabic direction = %q", got)
	}
}

func catalogKeys(texts map[string]string, plurals map[string]map[string]string) []string {
	keys := make([]string, 0, len(texts)+len(plurals))
	for key := range texts {
		keys = append(keys, key)
	}
	for key := range plurals {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func placeholders(value string) []string {
	matches := tokenPattern.FindAllStringSubmatch(value, -1)
	result := make([]string, 0, len(matches))
	for _, match := range matches {
		result = append(result, match[1])
	}
	sort.Strings(result)
	return result
}

func withoutCount(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value != "count" {
			result = append(result, value)
		}
	}
	return result
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func TestFormatIntegerUsesLocaleGroupingWithoutFractionalDigits(t *testing.T) {
	if got := FormatInteger(1234567, "en"); got != "1,234,567" {
		t.Fatalf("FormatInteger(1234567, en) = %q, want 1,234,567", got)
	}
	if got := FormatInteger(0, "en"); got != "0" {
		t.Fatalf("FormatInteger(0, en) = %q, want 0", got)
	}
}

func TestPublicLocaleAndFallbackHelpers(t *testing.T) {
	if !IsSupported(" FR_ca ") || IsSupported("ko") {
		t.Fatal("locale support check did not normalize codes or reject unsupported codes")
	}
	if got := ParseAcceptLanguage("ko-KR, fr-CA;q=0.8"); got != "fr" {
		t.Fatalf("ParseAcceptLanguage() = %q, want fr", got)
	}
	if got := ParseAcceptLanguage("not a language header"); got != "en" {
		t.Fatalf("invalid Accept-Language = %q, want en", got)
	}
	if got, ok := MatchAcceptLanguage("not a language header"); ok || got != "" {
		t.Fatalf("MatchAcceptLanguage() = (%q, %t), want no match", got, ok)
	}
	if LangFromRequest(nil) != "en" || Language(nil) != "en" {
		t.Fatal("nil request did not use English")
	}
	if _, err := LocaleJSON("ko"); err == nil {
		t.Fatal("LocaleJSON accepted an unsupported language")
	}
	data, err := LocaleJSON("FR-ca")
	if err != nil || !json.Valid(data) {
		t.Fatalf("LocaleJSON(FR-ca) = valid=%v, err=%v", json.Valid(data), err)
	}
	locales := Registry()
	locales[0].Plurals[0] = "changed"
	if Registry()[0].Plurals[0] != "one" {
		t.Fatal("Registry exposed its internal plural slice")
	}
	if got := DefaultLanguages(); len(got) != len(registry) || got[0] != "en" {
		t.Fatalf("DefaultLanguages() = %v", got)
	}
}

func TestPluralFormattingAndLocaleFormatting(t *testing.T) {
	if got := TranslatePlural("ar", "plurals.items", 2); got != "عنصران" {
		t.Fatalf("Arabic dual plural = %q", got)
	}
	if got := TranslatePlural("en", "missing.plural", 2); got != "missing.plural" {
		t.Fatalf("missing plural = %q", got)
	}
	if got := TranslatePluralFormat("en", "plurals.items", 3, map[string]string{"count": "many"}); got != "many items" {
		t.Fatalf("plural format preserves explicit count = %q", got)
	}
	if got := TranslateFormat("en", "common.page_x_of_y", map[string]string{"current": "$5"}); got != "Page $5 of {total}" {
		t.Fatalf("literal/interpolated formatting = %q", got)
	}
	if got := FormatNumber(1234.5, "en"); got != "1,234.50" {
		t.Fatalf("FormatNumber() = %q", got)
	}
	if got := FormatNumber(1234.5, "unsupported"); got != "1,234.50" {
		t.Fatalf("unsupported FormatNumber() = %q", got)
	}
	if got := FormatTime(time.Date(2026, time.January, 2, 15, 4, 0, 0, time.UTC), "ar"); got == "" || !strings.Contains(got, "٢٠٢٦") {
		t.Fatalf("Arabic FormatTime() = %q", got)
	}
	if got := FormatDate(time.Date(2026, time.January, 2, 15, 4, 0, 0, time.UTC), "ar"); got == "" || !strings.Contains(got, "٢٠٢٦") {
		t.Fatalf("Arabic FormatDate() = %q", got)
	}
}

func TestPreferenceAndRequestTimeFormatting(t *testing.T) {
	value := time.Date(2026, time.January, 2, 15, 4, 5, 0, time.UTC)
	if got := FormatDatePreference(value, "en", "DD/MM/YYYY"); got != "02/01/2026" {
		t.Fatalf("date override = %q, want 02/01/2026", got)
	}
	if got := FormatTimePreference(value, "en", "auto", "24h"); got != "01/02/2026 15:04:05 UTC" {
		t.Fatalf("time override = %q, want 01/02/2026 15:04:05 UTC", got)
	}
	if got := FormatRequestTime(value, "en", "YYYY-MM-DD", "24h", "America/Los_Angeles", "America/New_York", false); got != "2026-01-02 07:04:05 PST" {
		t.Fatalf("account timezone = %q, want 2026-01-02 07:04:05 PST", got)
	}
	if got := FormatRequestTime(value, "en", "YYYY-MM-DD", "24h", "America/Los_Angeles", "America/New_York", true); got != "2026-01-02 15:04:05 UTC" {
		t.Fatalf("Tor timezone = %q, want UTC 2026-01-02 15:04:05 UTC", got)
	}
	if got := FormatRequestTime(value, "en", "YYYY-MM-DD", "24h", "", "America/New_York", false); got != "2026-01-02 10:04:05 EST" {
		t.Fatalf("server timezone fallback = %q, want 2026-01-02 10:04:05 EST", got)
	}
	if got := FormatRequestTime(value, "en", "YYYY-MM-DD", "24h", "Invalid/Zone", "America/New_York", false); got != "2026-01-02 10:04:05 EST" {
		t.Fatalf("invalid account timezone fallback = %q, want 2026-01-02 10:04:05 EST", got)
	}
	dateBoundary := time.Date(2026, time.January, 2, 1, 0, 0, 0, time.UTC)
	if got := FormatRequestDate(dateBoundary, "en", "auto", "America/Los_Angeles", "America/New_York", false); got != "01/01/2026" {
		t.Fatalf("request date timezone = %q, want 01/01/2026", got)
	}
}
