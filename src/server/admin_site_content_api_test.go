package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/config"
)

func TestAdminSiteContentAPIRoutesAndWrites(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previous) })

	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	router := chi.NewRouter()
	registry := api.NewRegistry(router, "v1", "administration")
	registerAdminSiteContentAPIRoutes(registry, s)
	if len(registry.Routes()) != 9 {
		t.Fatalf("registered content API routes = %d, want 9", len(registry.Routes()))
	}

	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer adm_test-token")
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	patch := request(http.MethodPatch, "/api/v1/server/administration/announcements", `{"web":{"announcements":{"enabled":true,"messages":[{"id":"release","type":"info","title":"Release","message":"New release","start":"","end":"","dismissible":true}]}}}`)
	if patch.Code != http.StatusOK || !strings.Contains(compactJSONBody(patch.Body.Bytes()), `"id":"release"`) {
		t.Fatalf("announcement PATCH = %d %s", patch.Code, compactJSONBody(patch.Body.Bytes()))
	}
	get := request(http.MethodGet, "/api/v1/server/administration/announcements", "")
	if get.Code != http.StatusOK || !strings.Contains(compactJSONBody(get.Body.Bytes()), `"enabled":true`) || !strings.Contains(compactJSONBody(get.Body.Bytes()), `"id":"release"`) {
		t.Fatalf("announcement GET = %d %s", get.Code, compactJSONBody(get.Body.Bytes()))
	}
	preview := request(http.MethodPost, "/api/v1/server/administration/pages/help/preview", `{"content":"<script>alert(1)</script>\n\n**safe**"}`)
	var previewBody struct {
		Data struct {
			HTML string `json:"html"`
		} `json:"data"`
	}
	if err := json.Unmarshal(preview.Body.Bytes(), &previewBody); err != nil {
		t.Fatalf("decode page preview: %v", err)
	}
	if preview.Code != http.StatusOK || strings.Contains(preview.Body.String(), "<script") || !strings.Contains(previewBody.Data.HTML, "<strong>safe</strong>") {
		t.Fatalf("page preview = %d %s", preview.Code, preview.Body.String())
	}
	badFooter := request(http.MethodPatch, "/api/v1/server/administration/footer", `{"html":false}`)
	if badFooter.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid footer PATCH = %d %s", badFooter.Code, badFooter.Body.String())
	}

	helpPatch := request(http.MethodPatch, "/api/v1/server/administration/pages/help", `{"content":"General Help content.","mcp":"Postelyra-specific MCP workflows."}`)
	if helpPatch.Code != http.StatusOK {
		t.Fatalf("Help PATCH with both fields = %d %s", helpPatch.Code, helpPatch.Body.String())
	}
	storedCombined, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"General Help content.", "Postelyra-specific MCP workflows."} {
		if !strings.Contains(string(storedCombined), expected) {
			t.Errorf("combined Help PATCH did not persist %q: %s", expected, storedCombined)
		}
	}
	s.cfg.Page.Help.Content = "General Help content."
	s.cfg.Page.Help.MCP = "Postelyra-specific MCP workflows."
	helpGet := request(http.MethodGet, "/api/v1/server/administration/pages/help", "")
	var helpResult struct {
		Data map[string]string `json:"data"`
	}
	if helpGet.Code != http.StatusOK || json.Unmarshal(helpGet.Body.Bytes(), &helpResult) != nil || helpResult.Data["content"] != "General Help content." || helpResult.Data["mcp"] != "Postelyra-specific MCP workflows." {
		t.Fatalf("Help GET after reload = %d %s", helpGet.Code, helpGet.Body.String())
	}
	helpMCPPatch := request(http.MethodPatch, "/api/v1/server/administration/pages/help", `{"mcp":"Updated MCP workflows."}`)
	if helpMCPPatch.Code != http.StatusOK || !strings.Contains(compactJSONBody(helpMCPPatch.Body.Bytes()), `"mcp":"Updated MCP workflows."`) {
		t.Fatalf("Help MCP-only PATCH = %d %s", helpMCPPatch.Code, helpMCPPatch.Body.String())
	}
	helpContentPatch := request(http.MethodPatch, "/api/v1/server/administration/pages/help", `{"content":"Updated general Help."}`)
	if helpContentPatch.Code != http.StatusOK || !strings.Contains(compactJSONBody(helpContentPatch.Body.Bytes()), `"content":"Updated general Help."`) {
		t.Fatalf("Help content-only PATCH = %d %s", helpContentPatch.Code, helpContentPatch.Body.String())
	}
	storedConfig, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"Updated general Help.", "Updated MCP workflows."} {
		if !strings.Contains(string(storedConfig), expected) {
			t.Errorf("merged Help configuration is missing %q: %s", expected, storedConfig)
		}
	}
}
