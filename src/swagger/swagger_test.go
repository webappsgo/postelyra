package swagger

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/api"
)

func TestDocumentUsesRouteMetadataAndSchemas(t *testing.T) {
	routes := []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/items/{id}", OperationID: "getItem", Summary: "Get an item", Auth: "token", Listed: true, Response: struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		}{}, MountedWhen: "PART 35 Organizations enabled", Handler: http.NotFound},
		{Method: http.MethodDelete, Path: "/api/{api_version}/items/{id}", OperationID: "deleteItem", Summary: "Delete an item", Auth: "operator", Listed: false, Handler: http.NotFound},
	}
	document := Document(routes, "v3", "admin")
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, expected := range []string{"/api/v3/items/{id}", "getItem", "bearerAuth", "x-mounted-when", "PART 35 Organizations enabled", "\"id\":{\"format\":\"int64\",\"type\":\"integer\"}", "\"name\":{\"type\":\"string\"}"} {
		if !strings.Contains(text, expected) {
			t.Errorf("OpenAPI document missing %q: %s", expected, text)
		}
	}
	if strings.Contains(text, "deleteItem") {
		t.Fatalf("unlisted operation leaked into OpenAPI document: %s", text)
	}
}

func TestSwaggerThemeUsesSharedPaletteTokens(t *testing.T) {
	css := ThemeCSS()
	for _, expected := range []string{".swagger-ui", "var(--color-bg-card)", "var(--color-text)", "var(--color-primary)"} {
		if !strings.Contains(css, expected) {
			t.Errorf("Swagger theme is missing %q: %s", expected, css)
		}
	}
}

func TestMCPRouteDocumentsRawJSONRPCResponse(t *testing.T) {
	type mcpResponseContract struct {
		JSONRPC string `json:"jsonrpc"`
		ID      any    `json:"id"`
		Result  any    `json:"result,omitempty"`
		Error   any    `json:"error,omitempty"`
	}
	routes := []api.Route{{Method: http.MethodPost, Path: "/api/{api_version}/server/mcp", OperationID: "mcpEndpoint", Summary: "MCP", Auth: "token", Listed: true, Request: map[string]any{}, Response: mcpResponseContract{}}}
	paths := Document(routes, "v1", "admin")["paths"].(map[string]any)
	path := paths["/api/v1/server/mcp"].(map[string]any)
	post := path["post"].(map[string]any)
	responses := post["responses"].(map[string]any)
	success := responses["200"].(map[string]any)
	content := success["content"].(map[string]any)
	schema := content["application/json"].(map[string]any)["schema"].(map[string]any)
	properties := schema["properties"].(map[string]any)
	if _, wrapped := properties["ok"]; wrapped {
		t.Fatalf("MCP JSON-RPC response incorrectly uses the API envelope schema: %#v", schema)
	}
	if _, hasJSONRPC := properties["jsonrpc"]; !hasJSONRPC {
		t.Fatalf("MCP JSON-RPC response schema does not describe the protocol object: %#v", schema)
	}
}

func TestDocumentUsesMultipartRequestSchema(t *testing.T) {
	route := api.Route{
		Method:             http.MethodPost,
		Path:               "/api/{api_version}/users/avatar",
		OperationID:        "uploadUserAvatar",
		Summary:            "Upload an avatar",
		Auth:               "token",
		Listed:             true,
		Request:            map[string]any{},
		RequestContentType: "multipart/form-data",
		RequestSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"file": map[string]any{"type": "string", "format": "binary"}},
			"required":   []string{"file"},
		},
		Handler: http.NotFound,
	}
	document := Document([]api.Route{route}, "v1", "admin")
	paths := document["paths"].(map[string]any)
	path := paths["/api/v1/users/avatar"].(map[string]any)
	post := path["post"].(map[string]any)
	body := post["requestBody"].(map[string]any)
	content := body["content"].(map[string]any)
	if _, exists := content["application/json"]; exists {
		t.Fatalf("multipart request unexpectedly documents JSON content: %#v", content)
	}
	form := content["multipart/form-data"].(map[string]any)
	schema := form["schema"].(map[string]any)
	properties := schema["properties"].(map[string]any)
	file := properties["file"].(map[string]any)
	if file["format"] != "binary" {
		t.Fatalf("multipart file schema = %#v, want binary", file)
	}
}
