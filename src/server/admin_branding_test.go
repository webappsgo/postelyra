package server

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/paths"
)

func TestAdminBrandingPageAndAPIShareValidatedSettings(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Branding.Title = "postelyra"
	cfg.Server.SEO.TitleSeparator = " - "
	cfg.Server.SEO.OpenGraph.Enabled = true
	cfg.Server.SEO.OpenGraph.Type = "website"
	cfg.Server.SEO.Twitter.Enabled = true
	cfg.Server.SEO.Twitter.Card = "summary_large_image"
	cfg.Web.UI.Theme = "dark"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.SetApplicationPaths(&paths.Paths{Data: directory})

	get := httptest.NewRequest(http.MethodGet, "/server/administration/branding", nil)
	get.Header.Set("X-Test-Identity", "admin")
	get.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, get)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "name=\"csrf_token\"") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Branding and SEO") {
		t.Fatalf("GET branding editor = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	form := url.Values{
		"csrf_token": {"csrf"}, "title": {"Mail Operations"}, "tagline": {"Reliable mail"},
		"description": {"Mail server management"}, "logo": {"https://example.test/logo.png"}, "favicon": {"icon.svg"},
		"theme": {"light"}, "accent": {"#1177AA"}, "keywords": {"mail, hosting"}, "author": {"Example Org"},
		"og_image": {"https://example.test/share.png"}, "twitter_handle": {"@mail"}, "title_separator": {" | "},
		"meta_tags": {"application-name=Mail Operations\ncolor-scheme=light"}, "canonical": {"https://example.test"},
		"noindex": {"true"}, "opengraph_enabled": {"false"}, "opengraph_type": {"website"},
		"opengraph_site_name": {"Mail Operations"}, "twitter_enabled": {"true"},
		"twitter_card": {"summary"}, "twitter_creator": {"@maintainer"},
	}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/branding", strings.NewReader(form.Encode()))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/branding?saved=1" {
		t.Fatalf("POST branding form = %d location=%q body=%s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
	brandingPath := filepath.Join(directory, "server.d", "branding.yml")
	brandingInfo, err := os.Stat(brandingPath)
	if err != nil {
		t.Fatal(err)
	}
	if mode := brandingInfo.Mode().Perm(); mode != 0600 {
		t.Fatalf("branding.yml mode = %04o, want 0600", mode)
	}
	areaInfo, err := os.Stat(filepath.Dir(brandingPath))
	if err != nil {
		t.Fatal(err)
	}
	if mode := areaInfo.Mode().Perm(); mode != 0700 {
		t.Fatalf("server.d mode = %04o, want 0700", mode)
	}
	stored, err := os.ReadFile(brandingPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"title: Mail Operations", "noindex: true", "theme: light", "content:"} {
		if expected == "content:" {
			continue
		}
		if !strings.Contains(string(stored), expected) {
			t.Fatalf("branding.yml missing %q: %s", expected, stored)
		}
	}

	getAPI := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/branding", nil)
	getAPI.Header.Set("Authorization", "Bearer adm_test-token")
	getAPI.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, getAPI)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"title":"Mail Operations"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"theme":"light"`) {
		t.Fatalf("GET branding API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	patchBody := `{"branding":{"title":"API Brand"},"seo":{"noindex":false,"opengraph":{"enabled":true}}}`
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/branding", strings.NewReader(patchBody))
	patch.Header.Set("Authorization", "Bearer adm_test-token")
	patch.Header.Set("Content-Type", "application/json")
	patch.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, patch)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"title":"API Brand"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"noindex":false`) {
		t.Fatalf("PATCH branding API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	unknown := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/branding", strings.NewReader(`{"branding":{"unexpected":"value"}}`))
	unknown.Header.Set("Authorization", "Bearer adm_test-token")
	unknown.Header.Set("Content-Type", "application/json")
	unknown.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, unknown)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("PATCH unknown branding field = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	var settingsResponse struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &settingsResponse); err != nil || settingsResponse.Success {
		t.Fatalf("unknown-field response = %#v, error %v", settingsResponse, err)
	}
}

func TestBrandingImageUploadsArePrivateAndBounded(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })

	body := new(bytes.Buffer)
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("logo_upload", "logo.png")
	if err != nil {
		t.Fatal(err)
	}
	png := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0}
	if _, err := part.Write(png); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("csrf_token", "csrf"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/branding", body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	if err := parseBrandingForm(httptest.NewRecorder(), request); err != nil {
		t.Fatal(err)
	}
	server := &Server{applicationPaths: &paths.Paths{Data: directory}}
	uploads, err := server.saveBrandingUploads(request)
	if err != nil {
		t.Fatal(err)
	}
	name := uploads["logo_upload"]
	if name == "" || filepath.Base(name) != name || filepath.Ext(name) != ".png" {
		t.Fatalf("stored asset name = %q", name)
	}
	assetPath := filepath.Join(directory, "assets", name)
	info, err := os.Stat(assetPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("asset mode = %04o, want 0600", info.Mode().Perm())
	}
	assetDir, err := os.Stat(filepath.Dir(assetPath))
	if err != nil {
		t.Fatal(err)
	}
	if assetDir.Mode().Perm() != 0700 {
		t.Fatalf("asset directory mode = %04o, want 0700", assetDir.Mode().Perm())
	}
	if _, _, err := validateBrandingImage("image.svg", []byte(`<svg onload="alert(1)"></svg>`)); err == nil {
		t.Fatal("active SVG was accepted")
	}
}

func TestOversizedBrandingUploadDoesNotWriteAnyImage(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })
	body := new(bytes.Buffer)
	writer := multipart.NewWriter(body)
	for field, filename := range map[string]string{"logo_upload": "logo.png", "favicon_upload": "too-large.png"} {
		part, err := writer.CreateFormFile(field, filename)
		if err != nil {
			t.Fatal(err)
		}
		data := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0}
		if field == "favicon_upload" {
			data = bytes.Repeat([]byte{'x'}, maxBrandingUpload+1)
			copy(data, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
		}
		if _, err := part.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/branding", body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	if err := parseBrandingForm(httptest.NewRecorder(), request); err != nil {
		t.Fatal(err)
	}
	server := &Server{applicationPaths: &paths.Paths{Data: filepath.Join(directory, "data")}}
	if _, err := server.saveBrandingUploads(request); err == nil {
		t.Fatal("oversized branding upload was accepted")
	}
	if _, err := os.Stat(filepath.Join(directory, "data", "assets")); !os.IsNotExist(err) {
		t.Fatalf("asset directory exists after rejected upload: %v", err)
	}
}

func TestBrandingAssetMigrationMovesVerifiedFilesAndPreservesCollisions(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	legacyDirectory := filepath.Join(directory, "assets")
	if err := os.Mkdir(legacyDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDirectory, "logo.png"), []byte("legacy"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDirectory, "collision.png"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	dataDirectory := filepath.Join(directory, "data")
	if err := os.Mkdir(dataDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dataDirectory, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDirectory, "assets", "collision.png"), []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })
	server := &Server{applicationPaths: &paths.Paths{Data: dataDirectory}}
	server.migrateBrandingAssets()

	if got, err := os.ReadFile(filepath.Join(dataDirectory, "assets", "logo.png")); err != nil || string(got) != "legacy" {
		t.Fatalf("migrated asset = %q, error %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(legacyDirectory, "collision.png")); err != nil || string(got) != "old" {
		t.Fatalf("collision source = %q, error %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(dataDirectory, "assets", "collision.png")); err != nil || string(got) != "new" {
		t.Fatalf("collision destination = %q, error %v", got, err)
	}
	if _, err := os.Stat(legacyDirectory); err != nil {
		t.Fatalf("legacy directory should remain while a collision is present: %v", err)
	}
}

func TestAdminBrandingPageAcceptsMultipartImageUpload(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Branding.Title = "postelyra"
	cfg.Server.SEO.OpenGraph.Type = "website"
	cfg.Server.SEO.Twitter.Card = "summary_large_image"
	cfg.Web.UI.Theme = "dark"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	s.SetApplicationPaths(&paths.Paths{Data: directory})
	body := new(bytes.Buffer)
	writer := multipart.NewWriter(body)
	fields := map[string]string{"csrf_token": "csrf", "title": "Uploaded Brand", "tagline": "", "description": "", "logo": "", "favicon": "", "theme": "dark", "accent": "", "keywords": "", "author": "", "og_image": "", "twitter_handle": "", "title_separator": " - ", "meta_tags": "", "canonical": "", "noindex": "false", "opengraph_enabled": "true", "opengraph_type": "website", "opengraph_site_name": "Uploaded Brand", "twitter_enabled": "true", "twitter_card": "summary_large_image", "twitter_creator": ""}
	for name, value := range fields {
		if err := writer.WriteField(name, value); err != nil {
			t.Fatal(err)
		}
	}
	part, err := writer.CreateFormFile("logo_upload", "logo.png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/branding", body)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("multipart branding POST = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	name := cfg.Server.Branding.Logo
	if filepath.Base(name) != name || filepath.Ext(name) != ".png" {
		t.Fatalf("stored branding logo reference = %q", name)
	}
	if _, err := os.Stat(filepath.Join(directory, "assets", name)); err != nil {
		t.Fatalf("uploaded branding asset is missing: %v", err)
	}
}

func TestAdminBrandingRejectsInvalidCSRFAndImageReferences(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Branding.Title = "postelyra"
	cfg.Web.UI.Theme = "dark"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	form := url.Values{"csrf_token": {"wrong"}, "title": {"Mail Operations"}}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/branding", strings.NewReader(form.Encode()))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, post)
	if response.Code != http.StatusForbidden {
		t.Fatalf("POST invalid CSRF = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	for _, value := range []string{"http://example.test/logo.png", "../secret.png", "data:image/png;base64,%%%"} {
		if err := config.ValidateBrandingImageReference(value); err == nil {
			t.Errorf("image reference %q was accepted", value)
		}
	}
	oversized := "data:image/png;base64," + strings.Repeat("A", 349528)
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/branding", strings.NewReader(`{"branding":{"logo":"`+oversized+`"}}`))
	patch.Header.Set("Authorization", "Bearer adm_test-token")
	patch.Header.Set("Content-Type", "application/json")
	patch.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, patch)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized data URI PATCH = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
