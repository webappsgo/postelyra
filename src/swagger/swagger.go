package swagger

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/webappsgo/postelyra/src/api"
)

var pathParameter = regexp.MustCompile(`\{([^}]+)\}`)

// Document builds the served OpenAPI document from the mounted route contract.
func Document(routes []api.Route, version, adminPath string) map[string]any {
	paths := make(map[string]any)
	for _, route := range routes {
		if !route.Listed {
			continue
		}
		path := strings.ReplaceAll(route.Path, "{api_version}", version)
		path = strings.ReplaceAll(path, "{admin_path}", adminPath)
		path = pathParameter.ReplaceAllString(path, `{$1}`)
		methods, _ := paths[path].(map[string]any)
		if methods == nil {
			methods = make(map[string]any)
			paths[path] = methods
		}
		parameters := make([]any, 0)
		for _, match := range pathParameter.FindAllStringSubmatch(path, -1) {
			parameters = append(parameters, map[string]any{"name": match[1], "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
		}
		for _, parameter := range route.QueryParams {
			typeName := parameter.Type
			if typeName == "" {
				typeName = "string"
			}
			parameters = append(parameters, map[string]any{"name": parameter.Name, "in": "query", "required": parameter.Required, "schema": map[string]any{"type": typeName}})
		}
		successStatus := route.SuccessStatus
		if successStatus < http.StatusOK || successStatus >= http.StatusMultipleChoices {
			successStatus = http.StatusOK
		}
		operation := map[string]any{
			"operationId": route.OperationID,
			"summary":     route.Summary,
			"parameters":  parameters,
			"responses": map[string]any{
				strconv.Itoa(successStatus): map[string]any{"description": "Successful response", "content": map[string]any{"application/json": map[string]any{"schema": responseSchema(route)}}},
				"default":                   map[string]any{"description": "Error response"},
			},
		}
		if route.MountedWhen != "" {
			operation["x-mounted-when"] = route.MountedWhen
		}
		if route.Auth == "token" || route.Auth == "owner" {
			operation["security"] = []any{map[string]any{"bearerAuth": []string{}}}
		}
		if route.Request != nil && (strings.EqualFold(route.Method, http.MethodPost) || strings.EqualFold(route.Method, http.MethodPut) || strings.EqualFold(route.Method, http.MethodPatch) || strings.EqualFold(route.Method, http.MethodDelete)) {
			contentType := strings.TrimSpace(route.RequestContentType)
			if contentType == "" {
				contentType = "application/json"
			}
			schema := route.RequestSchema
			if schema == nil {
				schema = Schema(route.Request)
			}
			operation["requestBody"] = map[string]any{"required": true, "content": map[string]any{contentType: map[string]any{"schema": schema}}}
		}
		methods[strings.ToLower(route.Method)] = operation
	}
	return map[string]any{
		"openapi":    "3.1.0",
		"info":       map[string]any{"title": "Mail Admin API", "version": version},
		"paths":      paths,
		"components": map[string]any{"securitySchemes": map[string]any{"bearerAuth": map[string]any{"type": "http", "scheme": "bearer"}}},
	}
}

func responseSchema(route api.Route) map[string]any {
	if strings.HasSuffix(route.Path, "/server/mcp") || route.Path == "/api/mcp" || route.Path == "/mcp" {
		return Schema(route.Response)
	}
	if strings.Contains(route.Path, "/healthz") {
		return Schema(route.Response)
	}
	if strings.Contains(route.Path, "/graphql") {
		return map[string]any{"type": "object", "properties": map[string]any{"data": map[string]any{"type": "object"}, "errors": map[string]any{"type": "array", "items": map[string]any{"type": "object"}}}}
	}
	return map[string]any{"type": "object", "required": []string{"ok", "data"}, "properties": map[string]any{"ok": map[string]any{"type": "boolean", "const": true}, "data": Schema(route.Response)}}
}

// Handler serves the generated JSON document.
func Handler(routes []api.Route, version, adminPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_ = json.NewEncoder(w).Encode(Document(routes, version, adminPath))
	}
}
