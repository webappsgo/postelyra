package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestDecodePreferenceCodeForms(t *testing.T) {
	query := "lang=fr&theme=light"
	encoded := base64.RawURLEncoding.EncodeToString([]byte(query))
	padded := base64.URLEncoding.EncodeToString([]byte(query))
	for _, input := range []string{
		query,
		encoded,
		padded,
		"https://example.test/server/preferences/sync/import?" + query,
	} {
		values, err := decodePreferenceCode(input)
		if err != nil || values.Get("lang") != "fr" || values.Get("theme") != "light" {
			t.Errorf("decodePreferenceCode(%q) = %v, %v", input, values, err)
		}
	}
}

func TestPreferenceImportConsentGateAndDirectValues(t *testing.T) {
	server := &Server{cfg: &config.Config{}}
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?code=bGFuZz1mciZ0aGVtZT1saWdodA&theme=dark", nil)
	response := httptest.NewRecorder()
	result := server.applyPreferenceValues(response, request, request.URL.Query(), true)
	if !result.ConsentRequired || len(result.Applied) != 0 || len(result.Ignored) != 2 || len(response.Result().Cookies()) != 0 {
		t.Fatalf("unconsented import = %#v, cookies=%v", result, response.Result().Cookies())
	}

	request = httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?code=bGFuZz1mciZ0aGVtZT1saWdodA&theme=dark", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"preferences":true,"timestamp":1}`)})
	response = httptest.NewRecorder()
	result = server.applyPreferenceValues(response, request, request.URL.Query(), true)
	if result.ConsentRequired || len(result.Applied) != 2 || result.Theme != "dark" || result.Lang != "fr" {
		t.Fatalf("consented import = %#v", result)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 2 || cookies[0].Path != "/" || cookies[0].MaxAge != 31536000 || cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("preference cookies = %#v", cookies)
	}
}

func TestPreferenceRedirectRejectsExternalTargets(t *testing.T) {
	for _, target := range []string{"//evil.example", `/\evil.example`, "https://evil.example/path", "/safe\r\nLocation: https://evil.example"} {
		r := httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?redirect="+url.QueryEscape(target), nil)
		if got := preferenceRedirectTarget(r, "/"); got != "/" {
			t.Errorf("unsafe redirect %q returned %q", target, got)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?redirect=%2Fserver%2Fabout%3Ffrom%3Dsync", nil)
	if got := preferenceRedirectTarget(r, "/"); got != "/server/about?from=sync" {
		t.Fatalf("safe redirect = %q", got)
	}
}

func TestPreferenceCodeLengthIsBounded(t *testing.T) {
	server := &Server{cfg: &config.Config{}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(strings.Repeat("a", 2049)))
	values := url.Values{"code": {strings.Repeat("a", 2049)}, "theme": {"light"}}
	response := httptest.NewRecorder()
	result := server.applyPreferenceValues(response, request, values, false)
	if len(result.Ignored) == 0 {
		t.Fatal("oversized code and unconsented theme should not be applied")
	}
}

func TestPreferenceSaveDoesNotImportCode(t *testing.T) {
	server := &Server{cfg: &config.Config{}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"preferences":true,"timestamp":1}`)})
	values := url.Values{"code": {base64.RawURLEncoding.EncodeToString([]byte("theme=light&lang=fr"))}}
	response := httptest.NewRecorder()
	result := server.applyPreferenceValues(response, request, values, false)
	if len(result.Applied) != 0 || len(result.Ignored) != 0 || result.Theme != "dark" || result.Lang != "en" || len(response.Result().Cookies()) != 0 {
		t.Fatalf("preference save imported its code field: result=%#v cookies=%v", result, response.Result().Cookies())
	}
}

func TestPreferenceAPIMirrorsStateExportAndWrites(t *testing.T) {
	cfg := testServer().cfg
	server := NewWithAuthenticator(cfg, nil, nil)
	request := func(method, target, body string, withConsent bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Accept", "application/json")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if withConsent {
			r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"preferences":true,"timestamp":1}`)})
		}
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, r)
		return response
	}
	state := request(http.MethodGet, "/api/v1/server/preferences", "", false)
	var stateBody map[string]any
	if err := json.Unmarshal(state.Body.Bytes(), &stateBody); err != nil {
		t.Fatal(err)
	}
	stateData, _ := stateBody["data"].(map[string]any)
	if state.Code != http.StatusOK || stateData["theme"] != "dark" || stateData["applied"] != nil {
		t.Fatalf("GET preferences = %d %s", state.Code, state.Body.String())
	}
	export := request(http.MethodGet, "/api/v1/server/preferences/sync", "", false)
	if export.Code != http.StatusOK || !strings.Contains(export.Body.String(), `"url"`) || !strings.Contains(export.Body.String(), `"code"`) {
		t.Fatalf("GET preferences sync = %d %s", export.Code, export.Body.String())
	}
	unconsented := request(http.MethodPost, "/api/v1/server/preferences", `{"theme":"light"}`, false)
	var unconsentedBody map[string]any
	if err := json.Unmarshal(unconsented.Body.Bytes(), &unconsentedBody); err != nil {
		t.Fatal(err)
	}
	unconsentedData, _ := unconsentedBody["data"].(map[string]any)
	if unconsented.Code != http.StatusOK || unconsentedData["consent_required"] != true || len(unconsented.Result().Cookies()) != 0 {
		t.Fatalf("unconsented preference write = %d %s cookies=%v", unconsented.Code, unconsented.Body.String(), unconsented.Result().Cookies())
	}
	time.Sleep(5500 * time.Millisecond)
	saved := request(http.MethodPost, "/api/v1/server/preferences", `{"theme":"light"}`, true)
	var savedBody map[string]any
	if err := json.Unmarshal(saved.Body.Bytes(), &savedBody); err != nil {
		t.Fatal(err)
	}
	data, _ := savedBody["data"].(map[string]any)
	if saved.Code != http.StatusOK || data["theme"] != "light" || len(saved.Result().Cookies()) != 1 || saved.Result().Cookies()[0].Name != "theme" {
		t.Fatalf("consented preference write = %d %#v cookies=%v", saved.Code, savedBody, saved.Result().Cookies())
	}
	invalid := request(http.MethodPost, "/api/v1/server/preferences", `{"theme":"blue"}`, true)
	if invalid.Code != http.StatusBadRequest || !strings.Contains(invalid.Body.String(), `"VALIDATION_FAILED"`) {
		t.Fatalf("invalid preference write = %d %s", invalid.Code, invalid.Body.String())
	}
}
