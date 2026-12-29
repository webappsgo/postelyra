package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/common/i18n"
)

type preferenceSyncResult struct {
	Theme           string            `json:"theme"`
	Lang            string            `json:"lang"`
	Prefs           map[string]string `json:"prefs"`
	Applied         []string          `json:"applied"`
	Ignored         []string          `json:"ignored"`
	ConsentRequired bool              `json:"consent_required,omitempty"`
	URL             string            `json:"url,omitempty"`
	Code            string            `json:"code,omitempty"`
}

type preferenceStateResponse struct {
	Theme string            `json:"theme"`
	Lang  string            `json:"lang"`
	Prefs map[string]string `json:"prefs"`
}

type preferenceExportResponse struct {
	Theme string            `json:"theme"`
	Lang  string            `json:"lang"`
	Prefs map[string]string `json:"prefs"`
	URL   string            `json:"url"`
	Code  string            `json:"code"`
}

func registerPreferenceSyncRoutes(registry *api.Registry, s *Server) {
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/server/preferences", OperationID: "getServerPreferences", Summary: "Read guest display preferences", Auth: "none", Listed: true, Personalized: true, Response: preferenceStateResponse{}, Handler: s.handlePreferencesAPI},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/preferences/sync", OperationID: "getServerPreferenceSync", Summary: "Export guest display preferences", Auth: "none", Listed: true, Personalized: true, Response: preferenceExportResponse{}, Handler: s.handlePreferencesAPI},
		{Method: http.MethodGet, Path: "/api/{api_version}/server/preferences/sync/import", OperationID: "importServerPreferences", Summary: "Import guest display preferences", Auth: "none", Listed: true, CookieWrite: true, Response: preferenceSyncResult{}, Handler: s.handlePreferencesAPI},
		{Method: http.MethodPost, Path: "/api/{api_version}/server/preferences", OperationID: "saveServerPreferences", Summary: "Save guest display preferences", Auth: "none", Listed: true, Request: map[string]string{"theme": "dark", "lang": "en"}, Response: preferenceSyncResult{}, Handler: s.handlePreferencesAPI},
	} {
		addAPIRoute(registry, route)
	}
}

func (s *Server) handlePreferencesAPI(w http.ResponseWriter, r *http.Request) {
	if api.IsImplicitHead(r) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/sync") {
		state := s.preferenceSyncState(r)
		fullURL, code := s.preferenceExport(r)
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": preferenceExportResponse{Theme: state.Theme, Lang: state.Lang, Prefs: state.Prefs, URL: fullURL, Code: code}})
		return
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/server/preferences") {
		state := s.preferenceSyncState(r)
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": preferenceStateResponse{Theme: state.Theme, Lang: state.Lang, Prefs: state.Prefs}})
		return
	}
	result := s.preferenceSyncState(r)
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/sync/import"):
		values := r.URL.Query()
		result = s.applyPreferenceValues(w, r, values, true)
	case r.Method == http.MethodPost:
		values := url.Values{}
		if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
			var input map[string]any
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&input) != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_JSON", "message": "A valid JSON body is required."})
				return
			}
			for key, value := range input {
				if text, ok := value.(string); ok {
					values.Set(key, text)
				} else {
					values.Set(key, "\x00")
				}
			}
		} else if parseBoundedForm(w, r) == nil {
			values = r.PostForm
		} else {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_FORM", "message": "A valid form body is required."})
			return
		}
		result = s.applyPreferenceValues(w, r, values, false)
		if len(result.Applied) == 0 && !result.ConsentRequired {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "No supplied preference value was valid."})
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
}

func (s *Server) preferenceSyncState(r *http.Request) preferenceSyncResult {
	theme := "dark"
	if cookie, err := r.Cookie("theme"); err == nil && validPreferenceTheme(cookie.Value) {
		theme = cookie.Value
	}
	lang := i18n.Language(r)
	if cookie, err := r.Cookie("lang"); err == nil {
		if canonical, ok := canonicalPreferenceLanguage(cookie.Value); ok {
			lang = canonical
		}
	}
	return preferenceSyncResult{Theme: theme, Lang: lang, Prefs: map[string]string{}, Applied: []string{}, Ignored: []string{}}
}

func (s *Server) preferenceExport(r *http.Request) (string, string) {
	state := s.preferenceSyncState(r)
	values := url.Values{"lang": {state.Lang}, "theme": {state.Theme}}
	query := values.Encode()
	path := "/server/preferences/sync/import?" + query
	fullURL := s.BuildURL(r, path)
	if fullURL == "" {
		fullURL = path
	}
	return fullURL, base64.RawURLEncoding.EncodeToString([]byte(query))
}

func (s *Server) applyPreferenceValues(w http.ResponseWriter, r *http.Request, supplied url.Values, importMode bool) preferenceSyncResult {
	result := s.preferenceSyncState(r)
	merged := url.Values{}
	if code := strings.TrimSpace(supplied.Get("code")); importMode && code != "" && len(code) <= 2048 {
		if parsed, err := decodePreferenceCode(code); err == nil {
			merged = parsed
		}
	}
	for key, values := range supplied {
		if key == "code" || key == "csrf_token" || key == "redirect" || key == "action" || key == "consent_form" || key == "consent_preferences" || key == "consent_analytics" || key == "ccpa_opt_out" {
			continue
		}
		merged[key] = values
	}
	keys := make([]string, 0, len(merged))
	for key := range merged {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) > 32 {
		keys = keys[:32]
	}
	valid := map[string]string{}
	for _, key := range keys {
		values := merged[key]
		if len(values) == 0 || len(values[0]) > 64 {
			result.Ignored = append(result.Ignored, key)
			continue
		}
		value := values[0]
		switch key {
		case "theme":
			if validPreferenceTheme(value) {
				valid[key] = value
			} else {
				result.Ignored = append(result.Ignored, key)
			}
		case "lang":
			if canonical, ok := canonicalPreferenceLanguage(value); ok {
				valid[key] = canonical
			} else {
				result.Ignored = append(result.Ignored, key)
			}
		default:
			result.Ignored = append(result.Ignored, key)
		}
	}
	consent, accepted := readCookieConsent(r)
	if !accepted || !consent.Preferences {
		if len(valid) > 0 {
			result.ConsentRequired = true
			for key := range valid {
				result.Ignored = append(result.Ignored, key)
			}
			valid = map[string]string{}
		}
	} else {
		for _, key := range []string{"theme", "lang"} {
			if value, ok := valid[key]; ok {
				s.setPreferenceCookie(w, r, key, value)
				result.Applied = append(result.Applied, key)
			}
		}
	}
	if value, ok := valid["theme"]; ok && accepted && consent.Preferences {
		result.Theme = value
	}
	if value, ok := valid["lang"]; ok && accepted && consent.Preferences {
		result.Lang = value
	}
	sort.Strings(result.Applied)
	sort.Strings(result.Ignored)
	return result
}

func (s *Server) savePreferenceConsent(w http.ResponseWriter, r *http.Request) {
	state := cookieConsentState{
		Essential: true, Preferences: formBool(r, "consent_preferences"),
		Analytics: formBool(r, "consent_analytics"), Timestamp: time.Now().Unix(),
	}
	if !s.cfg.Server.Privacy.Cookies.Preferences.Enabled {
		state.Preferences = false
	}
	if !s.cfg.Server.Privacy.Cookies.Analytics.Enabled {
		state.Analytics = false
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return
	}
	value := url.QueryEscape(string(encoded))
	s.setPreferenceCookie(w, r, "cookie_consent", value)
	replaceRequestCookie(r, "cookie_consent", value)
	if s.cfg.Server.Privacy.Data.Sold {
		if formBool(r, "ccpa_opt_out") {
			s.setPreferenceCookie(w, r, "ccpa_opt_out", "true")
			replaceRequestCookie(r, "ccpa_opt_out", "true")
		} else {
			http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "", Path: "/", MaxAge: 0, SameSite: http.SameSiteLaxMode, Secure: s.securePreferenceRequest(r)})
			removeRequestCookie(r, "ccpa_opt_out")
		}
	}
}

func replaceRequestCookie(r *http.Request, name, value string) {
	removeRequestCookie(r, name)
	r.AddCookie(&http.Cookie{Name: name, Value: value})
}

func removeRequestCookie(r *http.Request, name string) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, cookie := range cookies {
		if cookie.Name != name {
			r.AddCookie(cookie)
		}
	}
}

func preferenceCCPAOptOut(r *http.Request) bool {
	cookie, err := r.Cookie("ccpa_opt_out")
	return err == nil && cookie.Value == "true"
}

func (s *Server) handlePreferenceSyncPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		result := s.applyPreferenceValues(w, r, r.PostForm, true)
		target := preferenceRedirectTarget(r, "/server/preferences/sync")
		if result.ConsentRequired {
			parsed, _ := url.Parse(target)
			query := parsed.Query()
			query.Set("consent_required", "1")
			parsed.RawQuery = query.Encode()
			target = parsed.String()
		}
		w.Header().Set("Cache-Control", "no-store")
		writePreferenceRedirect(w, target)
		return
	}
	exportURL, code := s.preferenceExport(r)
	lang := i18n.Language(r)
	if clientType(r) == "json" {
		state := s.preferenceSyncState(r)
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": preferenceExportResponse{Theme: state.Theme, Lang: state.Lang, Prefs: state.Prefs, URL: exportURL, Code: code}})
		return
	}
	if clientType(r) == "text" {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		writeResponse(w, []byte("URL: "+exportURL+"\nCode: "+code+"\n"))
		return
	}
	s.renderPage(w, r, "preferences", pageData{
		Title: i18n.Translate(lang, "guest_preferences.sync"), Description: i18n.Translate(lang, "guest_preferences.sync_description"),
		Lead: i18n.Translate(lang, "guest_preferences.sync_description"), Parent: "/server/preferences", ParentLabel: i18n.Translate(lang, "guest_preferences.title"),
		PreferenceSyncPage: true, PreferenceSyncURL: exportURL, PreferenceSyncCode: code,
		Form: &adminForm{Action: "/server/preferences/sync", Submit: i18n.Translate(lang, "guest_preferences.import"), Fields: []adminFormField{{Name: "code", Label: i18n.Translate(lang, "guest_preferences.import_field")}}},
	})
}

func (s *Server) handlePreferenceSyncImport(w http.ResponseWriter, r *http.Request) {
	result := s.applyPreferenceValues(w, r, r.URL.Query(), true)
	target := preferenceRedirectTarget(r, "/")
	if result.ConsentRequired {
		parsed, _ := url.Parse(target)
		query := parsed.Query()
		query.Set("consent_required", "1")
		parsed.RawQuery = query.Encode()
		target = parsed.String()
	}
	w.Header().Set("Cache-Control", "no-store")
	writePreferenceRedirect(w, target)
}

func writePreferenceRedirect(w http.ResponseWriter, target string) {
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
}

func preferenceRedirectTarget(r *http.Request, fallback string) string {
	valid := func(value string) bool {
		if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.HasPrefix(value, "/\\") || strings.ContainsAny(value, "\r\n") {
			return false
		}
		parsed, err := url.Parse(value)
		if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Scheme != "" {
			return false
		}
		if parsed.Path == "/server/preferences" || strings.HasPrefix(parsed.Path, "/server/preferences/") {
			return false
		}
		return true
	}
	if candidate := r.FormValue("redirect"); valid(candidate) {
		return candidate
	}
	if candidate := r.Header.Get("Referer"); candidate != "" {
		parsed, err := url.Parse(candidate)
		if err == nil && strings.EqualFold(parsed.Host, r.Host) && valid((&url.URL{Path: parsed.Path, RawQuery: parsed.RawQuery}).String()) {
			return (&url.URL{Path: parsed.Path, RawQuery: parsed.RawQuery}).String()
		}
	}
	return fallback
}

func decodePreferenceCode(code string) (url.Values, error) {
	if index := strings.IndexByte(code, '?'); index >= 0 {
		code = code[index+1:]
	}
	trimmed := strings.TrimRight(code, "=")
	if strings.Contains(trimmed, "=") {
		return url.ParseQuery(code)
	}
	decoded, err := base64.URLEncoding.DecodeString(code)
	if err != nil {
		decoded, err = base64.RawURLEncoding.DecodeString(code)
	}
	if err != nil {
		return url.Values{}, err
	}
	return url.ParseQuery(string(decoded))
}

func validPreferenceTheme(value string) bool {
	return value == "dark" || value == "light" || value == "auto"
}

func canonicalPreferenceLanguage(value string) (string, bool) {
	for _, candidate := range i18n.DefaultLanguages() {
		if strings.EqualFold(candidate, value) {
			return candidate, true
		}
	}
	if base, _, ok := strings.Cut(value, "-"); ok {
		for _, candidate := range i18n.DefaultLanguages() {
			if strings.EqualFold(candidate, base) {
				return candidate, true
			}
		}
	}
	return "", false
}
