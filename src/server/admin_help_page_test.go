package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestAdminHelpPageAndAPISaveSharedMarkdown(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  app_name: test\n  admin_path: administration\npage:\n  help:\n    content: |\n      Original help.\n    mcp: |\n      Original MCP guidance.\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Page.Help.Content = "Original help.\n"
	cfg.Page.Help.MCP = "Original MCP guidance.\n"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})

	get := httptest.NewRequest(http.MethodGet, "/server/administration/pages/help", nil)
	get.Header.Set("X-Test-Identity", "admin")
	get.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, get)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Original help.") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Original MCP guidance.") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "csrf_token") {
		t.Fatalf("GET help editor = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	form := url.Values{"csrf_token": {"csrf"}, "content": {"Updated **help**."}}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/pages/help", strings.NewReader(form.Encode()))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/pages/help?saved=1" {
		t.Fatalf("POST help editor = %d location=%q body=%s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
	s.cfg.Page.Help.Content = "Updated **help**."
	mcpForm := url.Values{"csrf_token": {"csrf"}, "mcp": {"Updated project MCP guidance."}}
	mcpPost := httptest.NewRequest(http.MethodPost, "/server/administration/pages/help", strings.NewReader(mcpForm.Encode()))
	mcpPost.Header.Set("X-Test-Identity", "admin")
	mcpPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, mcpPost)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/pages/help?mcp_saved=1" {
		t.Fatalf("POST MCP Help editor = %d location=%q body=%s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
	s.cfg.Page.Help.MCP = "Updated project MCP guidance."

	apiGet := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/pages/help", nil)
	apiGet.Header.Set("Authorization", "Bearer adm_test-token")
	apiGet.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, apiGet)
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Content string `json:"content"`
			MCP     string `json:"mcp"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || !result.OK || result.Data.Content != "Updated **help**." || result.Data.MCP != "Updated project MCP guidance." {
		t.Fatalf("GET help API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	apiPatch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/pages/help", strings.NewReader(`{"content":"API **help**."}`))
	apiPatch.Header.Set("Authorization", "Bearer adm_test-token")
	apiPatch.Header.Set("Content-Type", "application/json")
	apiPatch.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, apiPatch)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "API **help**.") {
		t.Fatalf("PATCH help API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	s.cfg.Page.Help.Content = "API **help**."

	stored, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(stored), "API **help**.") || !strings.Contains(string(stored), "Updated project MCP guidance.") {
		t.Fatalf("stored help content = %q, error %v", stored, err)
	}
	configInfo, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if configInfo.Mode().Perm() != 0600 {
		t.Fatalf("help config mode = %v", configInfo.Mode().Perm())
	}
	publicAPI := httptest.NewRequest(http.MethodGet, "/api/v1/server/help", nil)
	publicAPI.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, publicAPI)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"format":"markdown"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), "API **help**.") {
		t.Fatalf("GET public help API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	publicPage := httptest.NewRequest(http.MethodGet, "/server/help", nil)
	publicPage.Header.Set("Accept", "text/html")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, publicPage)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "<strong>help</strong>") || strings.Contains(compactJSONBody(response.Body.Bytes()), "API **help**.") {
		t.Fatalf("GET public help page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
