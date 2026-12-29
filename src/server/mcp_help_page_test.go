package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPHelpPageUsesRegisteredPageShellAndLiveTools(t *testing.T) {
	s := testServer()
	request := httptest.NewRequest(http.MethodGet, "https://panel.example.test/server/help/mcp", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /server/help/mcp = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if got := countVisibleHeadings(body, "h1"); got != 1 {
		t.Fatalf("MCP Help page has %d h1 elements, want one", got)
	}
	if got := strings.Count(body, `class="breadcrumb"`); got != 1 || !strings.Contains(body, `href="/server/help"`) {
		t.Fatalf("MCP Help page breadcrumb count=%d or target is wrong", got)
	}
	if response.Header().Get("X-Robots-Tag") != "index, follow" {
		t.Errorf("registered Help page X-Robots-Tag = %q", response.Header().Get("X-Robots-Tag"))
	}
	sections := []string{"overview", "endpoint", "authentication", "connect", "tools", "limits", "troubleshooting", "project"}
	previous := -1
	for _, id := range sections {
		position := strings.Index(body, `id="`+id+`"`)
		if position < 0 || position <= previous {
			t.Fatalf("MCP Help section %q missing or out of order", id)
		}
		previous = position
	}
	for _, expected := range []string{
		`class="page-header"`, `class="section-card"`,
		`class="copy-value long-string"`, `data-js-copy`,
		`id="mcp-claude-command"`, `id="mcp-client-config"`, `id="mcp-tools-list-curl"`,
		`MCP-Protocol-Version: 2026-07-28`, `Mcp-Method: tools/list`,
		"Postelyra is a first-party email platform with webmail and enterprise groupware",
		"Organizations own their mail domains and mailboxes",
		"$MCP_TOKEN",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("MCP Help page is missing %q", expected)
		}
	}
	if strings.Contains(body, "adm_test-token") || strings.Contains(body, "Bearer secret") {
		t.Fatal("MCP Help page leaked a credential")
	}
	for _, tool := range s.mcpHelpTools() {
		if !strings.Contains(body, "<code>"+tool.Name+"</code>") {
			t.Errorf("live MCP tool %q is not rendered", tool.Name)
		}
	}
}

func TestHelpHubAndAPIUseOneRegisteredHelpPageList(t *testing.T) {
	s := testServer()
	registered := registeredHelpPages(s.cfg)
	if len(registered) == 0 {
		t.Fatal("Help registry has no pages")
	}

	hub := httptest.NewRecorder()
	hubRequest := httptest.NewRequest(http.MethodGet, "/server/help", nil)
	hubRequest.Header.Set("Accept", "text/html")
	s.router.ServeHTTP(hub, hubRequest)
	if hub.Code != http.StatusOK {
		t.Fatalf("GET /server/help = %d: %s", hub.Code, hub.Body.String())
	}
	for _, page := range registered {
		link := `href="` + page.Path + `"`
		if got := strings.Count(hub.Body.String(), link); got != 1 {
			t.Errorf("Help hub renders %s %d times, want once", page.Path, got)
		}
	}

	api := httptest.NewRecorder()
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/help", nil)
	apiRequest.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(api, apiRequest)
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Pages []struct {
				Title string `json:"title"`
				Path  string `json:"path"`
			} `json:"pages"`
		} `json:"data"`
	}
	if api.Code != http.StatusOK || json.Unmarshal(api.Body.Bytes(), &result) != nil || !result.OK {
		t.Fatalf("GET /api/v1/server/help = %d: %s", api.Code, api.Body.String())
	}
	if len(result.Data.Pages) != len(registered) {
		t.Fatalf("Help API page count = %d, registry has %d", len(result.Data.Pages), len(registered))
	}
	for index, page := range registered {
		if result.Data.Pages[index].Path != page.Path || result.Data.Pages[index].Title == "" {
			t.Errorf("Help API page %d = %#v, registry entry %#v", index, result.Data.Pages[index], page)
		}
		pageResponse := httptest.NewRecorder()
		pageRequest := httptest.NewRequest(http.MethodGet, page.Path, nil)
		pageRequest.Header.Set("Accept", "text/html")
		s.router.ServeHTTP(pageResponse, pageRequest)
		if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Header().Get("Content-Type"), "text/html") {
			t.Errorf("registered Help page %s = %d (%s)", page.Path, pageResponse.Code, pageResponse.Header().Get("Content-Type"))
		}
	}
	sitemap := httptest.NewRecorder()
	sitemapRequest := httptest.NewRequest(http.MethodGet, "http://mail.example.test/sitemap.xml", nil)
	s.router.ServeHTTP(sitemap, sitemapRequest)
	for _, page := range registered {
		if strings.Contains(sitemap.Body.String(), page.Path) {
			t.Errorf("sitemap contains registered Help page %s", page.Path)
		}
	}
}
