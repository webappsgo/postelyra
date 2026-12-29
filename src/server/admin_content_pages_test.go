package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"gopkg.in/yaml.v3"
)

func TestAdminContentPageConfigSaveAndReset(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })

	for _, name := range []string{"about", "privacy", "terms"} {
		page, ok := adminContentPageFor(name)
		if !ok {
			t.Fatalf("page metadata missing for %q", name)
		}
		content := "## " + name + "\n\nSafe Markdown."
		if err := saveAdminContentPage(page, content); err != nil {
			t.Fatalf("save %s: %v", name, err)
		}
		got, err := readAdminContentPage(page)
		if err != nil || got != content {
			t.Fatalf("read %s = %q, %v", name, got, err)
		}
	}

	privacy, _ := adminContentPageFor("privacy")
	if err := deleteAdminContentPage(privacy); err != nil {
		t.Fatal(err)
	}
	if got, err := readAdminContentPage(privacy); err != nil || got != "" {
		t.Fatalf("reset privacy = %q, %v", got, err)
	}
	about, _ := adminContentPageFor("about")
	if got, err := readAdminContentPage(about); err != nil || !strings.Contains(got, "Safe Markdown") {
		t.Fatalf("reset removed unrelated about content: %q, %v", got, err)
	}
}

func TestAdminContentPagesIndexListsEveryStandardPage(t *testing.T) {
	s := NewWithAuthenticator(testServer().cfg, nil, panelTestAuth{})
	s.cfg.Server.AdminPath = "administration"
	request := httptest.NewRequest(http.MethodGet, "/server/administration/pages", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("User-Agent", "Mozilla/5.0")
	response := httptest.NewRecorder()
	s.handleAdminContentPagesIndex(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("content pages index status = %d, want %d", response.Code, http.StatusOK)
	}
	for _, page := range []string{"about", "privacy", "contact", "help", "terms"} {
		if !strings.Contains(response.Body.String(), "/server/administration/pages/"+page) {
			t.Errorf("content pages index does not link to %s", page)
		}
	}
}

func TestAdminContactSettingsSaveWritesTypedBooleanAndPreservesOtherRoles(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })
	pagesPath := filepath.Join(directory, "server.d", "pages.yml")
	if err := os.MkdirAll(filepath.Dir(pagesPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pagesPath, []byte("server:\n  contact:\n    abuse:\n      email: abuse@example.test\n    security:\n      email: security@example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}

	values := []adminContactConfigValue{
		{[]string{"server", "pages", "contact", "enabled"}, "true", true},
		{[]string{"server", "pages", "contact", "captcha"}, "hcaptcha", false},
		{[]string{"server", "pages", "contact", "success_message"}, "Received", false},
		{[]string{"server", "contact", "general", "email"}, "general@example.test", false},
	}
	if err := updateAdminContactConfigLocked(values); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(pagesPath)
	if err != nil {
		t.Fatal(err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	root := adminHelpRoot(&document)
	enabled := adminContentPathNode(root, []string{"server", "pages", "contact", "enabled"})
	if enabled == nil || enabled.Tag != "!!bool" || enabled.Value != "true" {
		t.Fatalf("enabled YAML node = %#v", enabled)
	}
	if !strings.Contains(string(data), "abuse@example.test") || !strings.Contains(string(data), "security@example.test") {
		t.Fatalf("contact role settings were not preserved: %s", data)
	}
}

func TestValidateAdminContentPage(t *testing.T) {
	for _, content := range []string{"", "plain text", "## Markdown"} {
		if err := validateAdminContentPage(content); err != nil {
			t.Errorf("valid content %q rejected: %v", content, err)
		}
	}
	if err := validateAdminContentPage(strings.Repeat("x", maxAdminContentPageSize+1)); err == nil {
		t.Error("oversized page content was accepted")
	}
	if err := validateAdminContentPage("invalid\x00content"); err == nil {
		t.Error("NUL-containing page content was accepted")
	}
}

func TestAdminContentPageRoutesPreviewSaveAndReset(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })

	server := NewWithAuthenticator(nil, nil, panelTestAuth{})
	adminPath := "/server/" + server.cfg.Server.AdminPath + "/pages/privacy"
	doRequest := func(method, path string, values url.Values) *httptest.ResponseRecorder {
		var body strings.Reader
		if values != nil {
			body.Reset(values.Encode())
		}
		request := httptest.NewRequest(method, path, &body)
		request.Header.Set("Accept", "text/html")
		request.Header.Set("X-Test-Identity", "admin")
		if values != nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, request)
		return response
	}

	page := doRequest(http.MethodGet, adminPath, nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Page content") || !strings.Contains(page.Body.String(), `id="main-content"`) {
		t.Fatalf("admin content page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}

	preview := doRequest(http.MethodPost, adminPath+"/preview", url.Values{"csrf_token": {"csrf"}, "content": {"## Safe preview\n\n<script>alert(1)</script>"}})
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "Safe preview") || strings.Contains(preview.Body.String(), "<script>alert(1)</script>") || !strings.Contains(preview.Body.String(), "Preview only. Nothing has been saved.") {
		t.Fatalf("content preview = %d %s", preview.Code, compactJSONBody(preview.Body.Bytes()))
	}

	invalidCSRF := doRequest(http.MethodPost, adminPath, url.Values{"csrf_token": {"invalid"}, "content": {"New privacy terms"}})
	if invalidCSRF.Code != http.StatusForbidden {
		t.Fatalf("content save with invalid CSRF = %d", invalidCSRF.Code)
	}
	saved := doRequest(http.MethodPost, adminPath, url.Values{"csrf_token": {"csrf"}, "content": {"## Updated privacy\n\nRetention details."}})
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != adminPath+"?saved=1" {
		t.Fatalf("content save = %d %q", saved.Code, saved.Header().Get("Location"))
	}

	wrongConfirmation := doRequest(http.MethodPost, adminPath+"/delete", url.Values{"csrf_token": {"csrf"}, "confirm": {"about"}})
	if wrongConfirmation.Code != http.StatusBadRequest {
		t.Fatalf("content reset with wrong confirmation = %d", wrongConfirmation.Code)
	}
	reset := doRequest(http.MethodPost, adminPath+"/delete", url.Values{"csrf_token": {"csrf"}, "confirm": {"privacy"}})
	if reset.Code != http.StatusSeeOther || reset.Header().Get("Location") != adminPath+"?reset=1" {
		t.Fatalf("content reset = %d %q", reset.Code, reset.Header().Get("Location"))
	}
	pageConfig, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), "server.d", "branding.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(pageConfig), "Updated privacy") {
		t.Fatalf("reset left custom privacy content in place: %s", pageConfig)
	}
}

func TestAdminContactPageRouteValidatesAndPersistsSettings(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })

	server := NewWithAuthenticator(nil, nil, panelTestAuth{})
	pagePath := "/server/" + server.cfg.Server.AdminPath + "/pages/contact"
	post := func(values url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, pagePath, strings.NewReader(values.Encode()))
		request.Header.Set("Accept", "text/html")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("X-Test-Identity", "admin")
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, request)
		return response
	}

	page := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, pagePath, nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "admin")
	server.router.ServeHTTP(page, request)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Contact form settings") || !strings.Contains(page.Body.String(), "abuse, security, or DPO") {
		t.Fatalf("admin contact page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}

	badCSRF := post(url.Values{"csrf_token": {"invalid"}, "enabled": {"true"}, "captcha": {"simple"}})
	if badCSRF.Code != http.StatusForbidden {
		t.Fatalf("contact settings with invalid CSRF = %d", badCSRF.Code)
	}
	invalidCaptcha := post(url.Values{"csrf_token": {"csrf"}, "enabled": {"true"}, "captcha": {"unknown"}})
	if invalidCaptcha.Code != http.StatusBadRequest {
		t.Fatalf("contact settings with invalid CAPTCHA = %d", invalidCaptcha.Code)
	}
	invalidRecipient := post(url.Values{"csrf_token": {"csrf"}, "enabled": {"true"}, "captcha": {"simple"}, "recipient_email": {"not-an-email"}})
	if invalidRecipient.Code != http.StatusBadRequest {
		t.Fatalf("contact settings with invalid recipient = %d", invalidRecipient.Code)
	}
	missingRecipient := post(url.Values{"csrf_token": {"csrf"}, "operation": {"test"}})
	if missingRecipient.Code != http.StatusBadRequest {
		t.Fatalf("test email without recipient = %d", missingRecipient.Code)
	}
	saved := post(url.Values{
		"csrf_token": {"csrf"}, "enabled": {"true"}, "captcha": {"hcaptcha"},
		"recipient_email": {"general@example.test"}, "success_message": {"Message received."},
	})
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != pagePath+"?saved=1" {
		t.Fatalf("contact settings save = %d %q", saved.Code, saved.Header().Get("Location"))
	}
	if !server.contactEnabled() || server.cfg.Server.Pages.Contact.Captcha != "hcaptcha" || server.cfg.Server.Contact.General.Email != "general@example.test" {
		t.Fatalf("contact settings were not applied to runtime config: %+v", server.cfg.Server.Pages.Contact)
	}
	content, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), "server.d", "pages.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(content, &document); err != nil {
		t.Fatal(err)
	}
	root := adminHelpRoot(&document)
	enabled := adminContentPathNode(root, []string{"server", "pages", "contact", "enabled"})
	if enabled == nil || enabled.Tag != "!!bool" || enabled.Value != "true" || !strings.Contains(string(content), "general@example.test") {
		t.Fatalf("saved contact configuration = %s", content)
	}
}
