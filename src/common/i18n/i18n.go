// Package i18n provides the embedded locale registry and request-scoped language support.
package i18n

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

//go:embed locales/*.json
var localeFS embed.FS

var interpolationPattern = regexp.MustCompile(`\{([A-Za-z][A-Za-z0-9_]*)\}`)

const defaultLanguage = "en"

type contextKey struct{}

type localeMetadata struct {
	Language  string   `json:"language"`
	Name      string   `json:"name"`
	Native    string   `json:"native_name"`
	Direction string   `json:"direction"`
	Version   string   `json:"version"`
	Plurals   []string `json:"plural_categories"`
}

// Locale describes one complete, embedded language.
type Locale struct {
	Code       string
	Name       string
	NativeName string
	Direction  string
	Plurals    []string
}

type catalog struct {
	strings map[string]map[string]string
	plurals map[string]map[string]map[string]string
}

var registry = []Locale{
	{Code: "en", Name: "English", NativeName: "English", Direction: "ltr", Plurals: []string{"one", "other"}},
	{Code: "es", Name: "Spanish", NativeName: "Español", Direction: "ltr", Plurals: []string{"one", "other"}},
	{Code: "fr", Name: "French", NativeName: "Français", Direction: "ltr", Plurals: []string{"one", "other"}},
	{Code: "ar", Name: "Arabic", NativeName: "العربية", Direction: "rtl", Plurals: []string{"zero", "one", "two", "few", "many", "other"}},
	{Code: "de", Name: "German", NativeName: "Deutsch", Direction: "ltr", Plurals: []string{"one", "other"}},
	{Code: "it", Name: "Italian", NativeName: "Italiano", Direction: "ltr", Plurals: []string{"one", "many", "other"}},
}

var messages = loadCatalog()

func loadCatalog() catalog {
	result := catalog{strings: make(map[string]map[string]string), plurals: make(map[string]map[string]map[string]string)}
	for _, locale := range registry {
		data, err := localeFS.ReadFile("locales/" + locale.Code + ".json")
		if err != nil {
			panic(fmt.Sprintf("i18n: missing embedded locale %s: %v", locale.Code, err))
		}
		var tree map[string]any
		if err := json.Unmarshal(data, &tree); err != nil {
			panic(fmt.Sprintf("i18n: invalid embedded locale %s: %v", locale.Code, err))
		}
		var decoded struct {
			Meta localeMetadata `json:"meta"`
		}
		if err := json.Unmarshal(data, &decoded); err != nil {
			panic(fmt.Sprintf("i18n: invalid embedded locale metadata %s: %v", locale.Code, err))
		}
		result.strings[locale.Code] = make(map[string]string)
		result.plurals[locale.Code] = make(map[string]map[string]string)
		flatten(locale.Code, "", tree, &result)
		if decoded.Meta.Language != locale.Code || decoded.Meta.Name != locale.Name || decoded.Meta.Native != locale.NativeName || decoded.Meta.Direction != locale.Direction || !sameStrings(decoded.Meta.Plurals, locale.Plurals) {
			panic(fmt.Sprintf("i18n: locale metadata does not match registry for %s", locale.Code))
		}
	}
	return result
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func flatten(lang, prefix string, node map[string]any, target *catalog) {
	for key, value := range node {
		name := key
		if prefix != "" {
			name = prefix + "." + key
		}
		switch item := value.(type) {
		case string:
			target.strings[lang][name] = item
		case map[string]any:
			if isPluralMap(item) {
				values := make(map[string]string, len(item))
				for category, text := range item {
					if s, ok := text.(string); ok {
						values[category] = s
					}
				}
				target.plurals[lang][name] = values
				continue
			}
			flatten(lang, name, item, target)
		}
	}
}

func isPluralMap(value map[string]any) bool {
	if _, ok := value["other"]; !ok {
		return false
	}
	for key, item := range value {
		if !isPluralCategory(key) {
			return false
		}
		if _, ok := item.(string); !ok {
			return false
		}
	}
	return true
}

func isPluralCategory(value string) bool {
	switch value {
	case "zero", "one", "two", "few", "many", "other":
		return true
	default:
		return false
	}
}

// Registry returns a copy of the supported locale registry.
func Registry() []Locale {
	copyOf := make([]Locale, len(registry))
	for i, locale := range registry {
		copyOf[i] = locale
		copyOf[i].Plurals = append([]string(nil), locale.Plurals...)
	}
	return copyOf
}

// DefaultLanguages returns every language embedded in the binary.
func DefaultLanguages() []string {
	result := make([]string, len(registry))
	for i, locale := range registry {
		result[i] = locale.Code
	}
	return result
}

// IsSupported reports whether code has an embedded, registered locale.
func IsSupported(code string) bool {
	_, ok := localeByCode(normalize(code))
	return ok
}

// Direction returns the registered text direction, falling back to English.
func Direction(code string) string {
	if locale, ok := localeByCode(normalize(code)); ok {
		return locale.Direction
	}
	return "ltr"
}

// LocaleJSON returns the original embedded locale file for WebUI clients.
func LocaleJSON(code string) ([]byte, error) {
	code = normalize(code)
	if !IsSupported(code) {
		return nil, fmt.Errorf("unsupported language %q", code)
	}
	return localeFS.ReadFile("locales/" + code + ".json")
}

// LocaleFiles returns the embedded locale filenames in stable order.
func LocaleFiles() ([]string, error) {
	files, err := fs.Glob(localeFS, "locales/*.json")
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// LanguageMiddleware detects a request language and stores it in the context.
func LanguageMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lang := LangFromRequest(r)
		next.ServeHTTP(w, contextWithLanguage(r, lang))
	})
}

// LangFromRequest resolves ?lang=, the lang cookie, Accept-Language, then English.
func LangFromRequest(r *http.Request) string {
	if r == nil {
		return defaultLanguage
	}
	if r.URL != nil {
		if value := r.URL.Query().Get("lang"); value != "" {
			if code := normalize(value); IsSupported(code) {
				return code
			}
			return defaultLanguage
		}
	}
	if cookie, err := r.Cookie("lang"); err == nil && cookie.Value != "" {
		if code := normalize(cookie.Value); IsSupported(code) {
			return code
		}
		return defaultLanguage
	}
	return ParseAcceptLanguage(r.Header.Get("Accept-Language"))
}

// Language retrieves the language saved by LanguageMiddleware, or detects it directly.
func Language(r *http.Request) string {
	if r == nil {
		return defaultLanguage
	}
	if value, ok := r.Context().Value(contextKey{}).(string); ok && IsSupported(value) {
		return value
	}
	return LangFromRequest(r)
}

// ParseAcceptLanguage chooses the highest-quality supported language.
func ParseAcceptLanguage(header string) string {
	if code, ok := MatchAcceptLanguage(header); ok {
		return code
	}
	return defaultLanguage
}

// MatchAcceptLanguage returns the best supported language and whether the header matched.
func MatchAcceptLanguage(header string) (string, bool) {
	tags, _, err := language.ParseAcceptLanguage(header)
	if err == nil {
		matcher := language.NewMatcher(languageTags())
		for _, tag := range tags {
			_, index, confidence := matcher.Match(tag)
			if confidence != language.No && index >= 0 && index < len(registry) {
				return registry[index].Code, true
			}
		}
	}
	return "", false
}

// Translate looks up a key and falls back to English or the key itself.
func Translate(lang, key string) string {
	lang = supportedOrDefault(lang)
	if value, ok := messages.strings[lang][key]; ok {
		return value
	}
	if value, ok := messages.plurals[lang][key]; ok {
		return value["other"]
	}
	if value, ok := messages.strings[defaultLanguage][key]; ok {
		return value
	}
	if value, ok := messages.plurals[defaultLanguage][key]; ok {
		return value["other"]
	}
	return key
}

// TranslateFormat replaces named tokens literally; missing values remain visible.
func TranslateFormat(lang, key string, args map[string]string) string {
	return format(Translate(lang, key), args)
}

// TranslatePlural selects a CLDR plural category for count.
func TranslatePlural(lang, key string, count int) string {
	lang = supportedOrDefault(lang)
	texts, ok := messages.plurals[lang][key]
	if !ok {
		texts = messages.plurals[defaultLanguage][key]
	}
	if count == 0 && texts["zero"] != "" {
		return texts["zero"]
	}
	tag := language.Make(lang)
	category := pluralCategory(plural.Cardinal.MatchPlural(tag, count, 0, 0, 0, 0))
	if text, ok := texts[category]; ok {
		return text
	}
	if text, ok := texts["other"]; ok {
		return text
	}
	return key
}

// TranslatePluralFormat selects a plural form and interpolates its values.
func TranslatePluralFormat(lang, key string, count int, args map[string]string) string {
	copyOf := make(map[string]string, len(args)+1)
	for name, value := range args {
		copyOf[name] = value
	}
	if _, ok := copyOf["count"]; !ok {
		copyOf["count"] = strconv.Itoa(count)
	}
	return format(TranslatePlural(lang, key, count), copyOf)
}

func pluralCategory(form plural.Form) string {
	switch form {
	case plural.Zero:
		return "zero"
	case plural.One:
		return "one"
	case plural.Two:
		return "two"
	case plural.Few:
		return "few"
	case plural.Many:
		return "many"
	default:
		return "other"
	}
}

func format(value string, args map[string]string) string {
	return interpolationPattern.ReplaceAllStringFunc(value, func(token string) string {
		name := strings.TrimSuffix(strings.TrimPrefix(token, "{"), "}")
		if replacement, ok := args[name]; ok {
			return replacement
		}
		return token
	})
}

// FormatNumber formats a decimal using the requested locale.
func FormatNumber(value float64, lang string) string {
	locale, ok := localeByCode(supportedOrDefault(lang))
	if !ok {
		locale, _ = localeByCode(defaultLanguage)
	}
	return message.NewPrinter(language.Make(locale.Code)).Sprintf("%.2f", value)
}

// FormatInteger formats an integer with locale-specific grouping and digits.
func FormatInteger(value int64, lang string) string {
	locale, ok := localeByCode(supportedOrDefault(lang))
	if !ok {
		locale, _ = localeByCode(defaultLanguage)
	}
	return message.NewPrinter(language.Make(locale.Code)).Sprintf("%d", value)
}

// FormatTime formats a time using locale-specific Go reference layouts and digits.
func FormatTime(value time.Time, lang string) string {
	return FormatTimePreference(value, lang, "auto", "auto")
}

// FormatTimePreference formats a timestamp for display using account overrides.
// Timezone conversion belongs to the request-aware caller; this function only
// changes the rendered representation.
func FormatTimePreference(value time.Time, lang, dateFormat, timeFormat string) string {
	lang = supportedOrDefault(lang)
	dateLayout := Translate(lang, "format.date")
	timeLayout := Translate(lang, "format.time")
	dateTimeLayout := Translate(lang, "format.datetime")
	if dateLayout == "format.date" || dateLayout == "" {
		dateLayout = "01/02/2006"
	}
	if timeLayout == "format.time" || timeLayout == "" {
		timeLayout = "3:04 PM"
	}
	if dateTimeLayout == "format.datetime" || dateTimeLayout == "" {
		dateTimeLayout = dateLayout + " " + timeLayout
	}
	if dateFormat != "" && dateFormat != "auto" {
		switch dateFormat {
		case "YYYY-MM-DD":
			dateLayout = "2006-01-02"
		case "MM/DD/YYYY":
			dateLayout = "01/02/2006"
		case "DD/MM/YYYY":
			dateLayout = "02/01/2006"
		}
	}
	if timeFormat != "" && timeFormat != "auto" {
		switch timeFormat {
		case "24h":
			timeLayout = "15:04"
		case "12h":
			timeLayout = "3:04 PM"
		}
	}
	if dateFormat != "" && dateFormat != "auto" || timeFormat != "" && timeFormat != "auto" {
		selectedTimeLayout := timeLayout
		if timeFormat == "12h" {
			selectedTimeLayout = "3:04:05 PM MST"
		} else if timeFormat == "24h" || strings.Contains(timeLayout, "15") {
			selectedTimeLayout = "15:04:05 MST"
		} else if strings.Contains(timeLayout, "PM") {
			selectedTimeLayout = "3:04:05 PM MST"
		} else {
			selectedTimeLayout = "15:04:05 MST"
		}
		dateTimeLayout = dateLayout + " " + selectedTimeLayout
	}
	result := value.Format(dateTimeLayout)
	result = strings.ReplaceAll(result, "AM", Translate(lang, "format.am"))
	result = strings.ReplaceAll(result, "PM", Translate(lang, "format.pm"))
	return localizeDigits(result, lang)
}

// FormatDate formats a calendar date using the locale's date layout and digits.
func FormatDate(value time.Time, lang string) string {
	return FormatDatePreference(value, lang, "auto")
}

// FormatDatePreference formats a calendar date using its locale layout unless
// an account-specific date format is selected.
func FormatDatePreference(value time.Time, lang, dateFormat string) string {
	lang = supportedOrDefault(lang)
	dateLayout := Translate(lang, "format.date")
	if dateLayout == "format.date" || dateLayout == "" {
		dateLayout = "01/02/2006"
	}
	switch dateFormat {
	case "YYYY-MM-DD":
		dateLayout = "2006-01-02"
	case "MM/DD/YYYY":
		dateLayout = "01/02/2006"
	case "DD/MM/YYYY":
		dateLayout = "02/01/2006"
	}
	return localizeDigits(value.Format(dateLayout), lang)
}

// FormatRequestTime applies the caller's timezone policy before formatting.
// Tor traffic is always UTC; otherwise accountTimezone wins over serverTimezone.
func FormatRequestTime(value time.Time, lang, dateFormat, timeFormat, accountTimezone, serverTimezone string, tor bool) string {
	value = value.In(requestLocation(accountTimezone, serverTimezone, tor))
	return FormatTimePreference(value, lang, dateFormat, timeFormat)
}

// FormatRequestDate applies the request's timezone policy to a calendar date.
func FormatRequestDate(value time.Time, lang, dateFormat, accountTimezone, serverTimezone string, tor bool) string {
	value = value.In(requestLocation(accountTimezone, serverTimezone, tor))
	return FormatDatePreference(value, lang, dateFormat)
}

func requestLocation(accountTimezone, serverTimezone string, tor bool) *time.Location {
	if tor {
		return time.UTC
	}
	for _, timezone := range []string{accountTimezone, serverTimezone, "America/New_York"} {
		if location, err := time.LoadLocation(strings.TrimSpace(timezone)); err == nil && strings.TrimSpace(timezone) != "" {
			return location
		}
	}
	return time.UTC
}

func localizeDigits(value, lang string) string {
	digits := Translate(lang, "format.digits")
	if len([]rune(digits)) == 10 {
		var b strings.Builder
		for _, r := range value {
			if r >= '0' && r <= '9' {
				b.WriteRune([]rune(digits)[int(r-'0')])
			} else {
				b.WriteRune(r)
			}
		}
		value = b.String()
	}
	return value
}

func supportedOrDefault(lang string) string {
	lang = normalize(lang)
	if IsSupported(lang) {
		return lang
	}
	return defaultLanguage
}

func normalize(value string) string {
	value = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(value, "_", "-")))
	if strings.Contains(value, "-") {
		value = strings.SplitN(value, "-", 2)[0]
	}
	return value
}

func localeByCode(code string) (Locale, bool) {
	for _, locale := range registry {
		if locale.Code == code {
			return locale, true
		}
	}
	return Locale{}, false
}

func languageTags() []language.Tag {
	result := make([]language.Tag, len(registry))
	for i, locale := range registry {
		result[i] = language.Make(locale.Code)
	}
	return result
}

func contextWithLanguage(r *http.Request, lang string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), contextKey{}, lang))
}
