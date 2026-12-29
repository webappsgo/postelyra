package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/swagger"
)

const mcpProtocolVersion = "2026-07-28"

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  map[string]any  `json:"params"`
	Meta    map[string]any  `json:"_meta"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`
}

type mcpHelpTool struct {
	Name        string
	Description string
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *mcpError `json:"error,omitempty"`
}

type mcpToolResult struct {
	Content []map[string]any `json:"content"`
	IsError bool             `json:"isError,omitempty"`
}

var mcpPathParameter = regexp.MustCompile(`\{([^}]+)\}`)

type mcpDispatchContextKey struct{}

func (s *Server) registerMCPRoutes(registry *api.Registry) {
	routes := []api.Route{
		{Method: http.MethodPost, Path: "/api/{api_version}/server/mcp", OperationID: "mcpEndpoint", Summary: "Call the Model Context Protocol endpoint", Auth: "token", Listed: true, Request: mcpRequest{}, Response: mcpResponse{}, Handler: s.handleMCP},
		{Method: http.MethodPost, Path: "/api/mcp", OperationID: "mcpAlias", Summary: "Call the Model Context Protocol endpoint", Auth: "token", Listed: false, Request: mcpRequest{}, Response: mcpResponse{}, Handler: s.handleMCP},
		{Method: http.MethodPost, Path: "/mcp", OperationID: "mcpRootAlias", Summary: "Call the Model Context Protocol endpoint", Auth: "token", Listed: false, Request: mcpRequest{}, Response: mcpResponse{}, Handler: s.handleMCP},
	}
	for _, route := range routes {
		addAPIRoute(registry, route)
	}
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": "MCP supports POST only."})
		return
	}
	request, parsed := decodeMCPRequest(r)
	if !s.mcpOriginAllowed(r.Header.Get("Origin")) {
		if parsed {
			s.mcpError(w, http.StatusForbidden, jsonID(request.ID), -32003, "The request Origin is not allowed.")
		} else {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "ORIGIN_NOT_ALLOWED", "message": "The request Origin is not allowed."})
		}
		return
	}
	principal, ok := s.mcpBearerPrincipal(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		if parsed {
			s.mcpError(w, http.StatusUnauthorized, jsonID(request.ID), -32001, "A valid Bearer token is required.")
		} else {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "UNAUTHORIZED", "message": "A valid Bearer token is required."})
		}
		return
	}
	if !parsed {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_JSON", "message": "The JSON-RPC request could not be parsed."})
		return
	}
	if principal.Scope == "agent" {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		s.mcpError(w, http.StatusForbidden, jsonID(request.ID), -32003, "Agent tokens cannot access MCP.")
		return
	}
	protocolHeader := r.Header.Get("MCP-Protocol-Version")
	if request.Method == "initialize" || protocolHeader != "" && protocolHeader != mcpProtocolVersion {
		s.mcpError(w, http.StatusBadRequest, request.ID, -32042, "Unsupported protocol version; supported version is 2026-07-28.")
		return
	}
	if len(request.ID) == 0 || bytes.Equal(bytes.TrimSpace(request.ID), []byte("null")) {
		if protocolHeader == "" {
			s.mcpError(w, http.StatusBadRequest, nil, -32042, "Unsupported protocol version; supported version is 2026-07-28.")
			return
		}
		s.mcpError(w, http.StatusBadRequest, nil, -32600, "Invalid Request")
		return
	}
	bodyVersion, _ := request.Meta["io.modelcontextprotocol/protocolVersion"].(string)
	if request.JSONRPC != "2.0" {
		s.mcpError(w, http.StatusBadRequest, jsonID(request.ID), -32600, "Invalid Request")
		return
	}
	if protocolHeader == "" || bodyVersion != mcpProtocolVersion || r.Header.Get("Mcp-Method") != request.Method || request.Method == "" {
		s.mcpError(w, http.StatusBadRequest, request.ID, -32020, "HeaderMismatch")
		return
	}
	if request.Method == "tools/call" || request.Method == "resources/read" || request.Method == "prompts/get" {
		name, _ := request.Params["name"].(string)
		if request.Method == "resources/read" {
			name, _ = request.Params["uri"].(string)
		}
		if !s.mcpNameHeaderMatches(r.Header.Get("Mcp-Name"), name) {
			s.mcpError(w, http.StatusBadRequest, request.ID, -32020, "HeaderMismatch")
			return
		}
	}
	if request.Method != "tools/list" && request.Method != "tools/call" {
		s.mcpError(w, http.StatusNotFound, request.ID, -32601, "Method not found")
		return
	}
	switch request.Method {
	case "tools/list":
		tools := s.mcpTools(principal)
		writeJSON(w, http.StatusOK, mcpResponse{JSONRPC: "2.0", ID: jsonID(request.ID), Result: map[string]any{"tools": tools}})
	case "tools/call":
		result, status := s.callMCPTool(r, principal, request.Params)
		if status == http.StatusForbidden {
			s.mcpError(w, http.StatusForbidden, jsonID(request.ID), -32003, "The token cannot call this tool.")
			return
		}
		if status == http.StatusNotFound {
			s.mcpError(w, http.StatusNotFound, request.ID, -32602, "Unknown tool")
			return
		}
		writeJSON(w, http.StatusOK, mcpResponse{JSONRPC: "2.0", ID: jsonID(request.ID), Result: result})
	}
}

func decodeMCPRequest(r *http.Request) (mcpRequest, bool) {
	data, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return mcpRequest{}, false
	}
	var request mcpRequest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if decoder.Decode(&request) != nil {
		return mcpRequest{}, false
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return mcpRequest{}, false
	}
	return request, true
}

func (s *Server) mcpBearerPrincipal(r *http.Request) (Principal, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return Principal{}, false
	}
	parts := strings.Fields(values[0])
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return Principal{}, false
	}
	if principal, ok := s.operatorTokenPrincipal(r); ok {
		return principal, true
	}
	if s.auth == nil {
		return Principal{}, false
	}
	request := r.Clone(r.Context())
	request.Header = r.Header.Clone()
	request.Header.Del("Cookie")
	return s.auth.AuthenticateAPI(request)
}

func (s *Server) mcpOriginAllowed(origin string) bool {
	if origin == "" {
		return true
	}
	if s.isOwnOrigin(origin) {
		return true
	}
	if s.cfg.Server.PublicOrigin != "" {
		if normalized, ok := normalizedOrigin(s.cfg.Server.PublicOrigin); ok {
			if candidate, valid := normalizedOrigin(origin); valid && candidate == normalized {
				return true
			}
		}
	}
	if s.cfg.Web.CORS == nil || strings.TrimSpace(*s.cfg.Web.CORS) == "" || strings.TrimSpace(*s.cfg.Web.CORS) == "*" {
		return false
	}
	candidate, ok := normalizedOrigin(origin)
	if !ok {
		return false
	}
	for _, value := range strings.Split(*s.cfg.Web.CORS, ",") {
		if normalized, valid := normalizedOrigin(value); valid && normalized == candidate {
			return true
		}
	}
	return false
}

func (s *Server) mcpNameHeaderMatches(value, expected string) bool {
	if expected == "" || value == "" {
		return false
	}
	decoded, err := new(mime.WordDecoder).DecodeHeader(value)
	if err != nil {
		return false
	}
	return decoded == expected
}

func (s *Server) mcpError(w http.ResponseWriter, status int, id any, code int, message string) {
	writeJSON(w, status, mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: code, Message: message}})
}

func jsonID(raw json.RawMessage) any {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return nil
	}
	return value
}

func (s *Server) mcpTools(principal Principal) []mcpTool {
	routes := s.activeRouteSnapshot().apiRoutes.Routes()
	tools := make([]mcpTool, 0, len(routes))
	for _, route := range routes {
		if !mcpEligibleRoute(route) || !mcpPrincipalMayCall(principal, route) {
			continue
		}
		tools = append(tools, mcpTool{Name: route.OperationID, Description: route.Summary, InputSchema: mcpInputSchema(route), Annotations: mcpAnnotations(route.Method)})
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return tools
}

func (s *Server) mcpHelpTools() []mcpHelpTool {
	principal := Principal{Kind: "user", Scope: "read"}
	if !bool(s.cfg.Server.Users.Enabled) {
		principal.Kind = "admin"
	}
	tools := s.mcpTools(principal)
	result := make([]mcpHelpTool, 0, len(tools))
	for _, tool := range tools {
		result = append(result, mcpHelpTool{Name: tool.Name, Description: tool.Description})
	}
	return result
}

func mcpEligibleRoute(route api.Route) bool {
	path := strings.ToLower(route.Path)
	if route.Internal || route.CookieWrite || route.RedirectOnly || route.Handler == nil || route.Method == http.MethodOptions || route.Method == http.MethodHead {
		return false
	}
	if requestType, ok := route.Request.(string); ok && strings.Contains(strings.ToLower(requestType), "multipart/") {
		return false
	}
	if route.Auth == "service" || strings.Contains(path, "{api_version}/server/mcp") || path == "/api/mcp" || path == "/mcp" || strings.Contains(path, "/preferences/") || strings.HasSuffix(path, "/preferences") {
		return false
	}
	for _, fragment := range []string{"/auth/", "/login", "/logout", "/register", "/password", "/recovery", "/2fa", "/oauth", "/tokens", "/token/", "/token", "/passkey", "/webauthn", "/mfa", "/secret", "/credential", "/private-key"} {
		if strings.Contains(path, fragment) {
			return false
		}
	}
	summary := strings.ToLower(route.Summary + " " + route.OperationID)
	for _, term := range []string{"reveal secret", "disclose secret", "rotate token", "issue token", "create token", "reveal token", "login", "sign in", "register", "password reset", "private key", "credential secret"} {
		if strings.Contains(summary, term) {
			return false
		}
	}
	return route.Method == http.MethodGet || route.Method == http.MethodPost || route.Method == http.MethodPut || route.Method == http.MethodPatch || route.Method == http.MethodDelete
}

func mcpPrincipalMayCall(principal Principal, route api.Route) bool {
	if route.Auth == "operator" && principal.Kind != "admin" {
		return false
	}
	if principal.Scope == "read" && route.Method != http.MethodGet {
		return false
	}
	if principal.Scope == "read-write" && (route.Method == http.MethodDelete || route.Auth == "operator") {
		return false
	}
	if principal.Scope != "read" && principal.Scope != "read-write" && principal.Scope != "global" {
		return false
	}
	return true
}

func mcpAnnotations(method string) map[string]any {
	annotations := map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false}
	switch method {
	case http.MethodGet:
		annotations["readOnlyHint"] = true
	case http.MethodDelete:
		annotations["destructiveHint"] = true
		annotations["idempotentHint"] = true
	case http.MethodPut:
		annotations["idempotentHint"] = true
	}
	return annotations
}

func mcpInputSchema(route api.Route) map[string]any {
	properties := map[string]any{}
	required := make([]string, 0)
	for _, match := range mcpPathParameter.FindAllStringSubmatch(route.Path, -1) {
		if match[1] == "api_version" || match[1] == "admin_path" {
			continue
		}
		properties[match[1]] = map[string]any{"type": "string"}
		required = append(required, match[1])
	}
	for _, parameter := range route.QueryParams {
		typeName := parameter.Type
		if typeName == "" {
			typeName = "string"
		}
		properties[parameter.Name] = map[string]any{"type": typeName}
		if parameter.Required {
			required = append(required, parameter.Name)
		}
	}
	if route.Request != nil && route.Method != http.MethodGet {
		body := swagger.Schema(route.Request)
		if body["type"] == "object" {
			if bodyProperties, ok := body["properties"].(map[string]any); ok && len(bodyProperties) > 0 {
				for name, schema := range bodyProperties {
					properties[name] = schema
				}
				if bodyRequired, ok := body["required"].([]string); ok {
					required = append(required, bodyRequired...)
				}
			} else {
				properties["body"] = body
				required = append(required, "body")
			}
		} else {
			properties["body"] = body
			required = append(required, "body")
		}
	}
	sort.Strings(required)
	return map[string]any{"type": "object", "properties": properties, "required": uniqueStrings(required), "additionalProperties": false}
}

func (s *Server) callMCPTool(original *http.Request, principal Principal, params map[string]any) (mcpToolResult, int) {
	name, _ := params["name"].(string)
	arguments, _ := params["arguments"].(map[string]any)
	for _, route := range s.activeRouteSnapshot().apiRoutes.Routes() {
		if route.OperationID != name || !mcpEligibleRoute(route) {
			continue
		}
		if !mcpPrincipalMayCall(principal, route) {
			return mcpToolResult{}, http.StatusForbidden
		}
		path, query, body, err := mcpArguments(route, arguments, s.apiVersion(), s.cfg.Server.AdminPath)
		if err != nil {
			return mcpToolResult{Content: []map[string]any{{"type": "text", "text": err.Error()}}, IsError: true}, http.StatusOK
		}
		dispatchContext := context.WithValue(original.Context(), chi.RouteCtxKey, chi.NewRouteContext())
		request, err := http.NewRequestWithContext(dispatchContext, route.Method, path+query, body)
		if err != nil {
			return mcpToolResult{}, http.StatusInternalServerError
		}
		request.Header = original.Header.Clone()
		request.Header.Del("Cookie")
		request.Header.Del("Mcp-Session-Id")
		request.Header.Del("MCP-Protocol-Version")
		request.Header.Del("Mcp-Method")
		request.Header.Del("Mcp-Name")
		request.Header.Set("Accept", "application/json")
		request.Header.Set("User-Agent", original.UserAgent())
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		request.RemoteAddr = original.RemoteAddr
		request.Host = original.Host
		requestContext := context.WithValue(request.Context(), mcpDispatchContextKey{}, true)
		request = request.WithContext(contextWithPrincipal(requestContext, apiPrincipalContextKey{}, principal))
		request = WithAuditRequestMetadata(request, "mcp", mcpPeerIP(original), original.UserAgent())
		recorder := newMCPResponseRecorder()
		s.activeRouteSnapshot().router.ServeHTTP(recorder, request)
		payload := strings.TrimSpace(recorder.body.String())
		if payload == "" {
			payload = "{}"
		}
		return mcpToolResult{Content: []map[string]any{{"type": "text", "text": payload}}, IsError: recorder.status >= http.StatusBadRequest}, http.StatusOK
	}
	return mcpToolResult{}, http.StatusNotFound
}

func mcpArguments(route api.Route, arguments map[string]any, version, adminPath string) (string, string, io.Reader, error) {
	if arguments == nil {
		arguments = map[string]any{}
	}
	used := map[string]bool{}
	path := route.Path
	for _, match := range mcpPathParameter.FindAllStringSubmatch(route.Path, -1) {
		if match[1] == "api_version" {
			path = strings.ReplaceAll(path, "{api_version}", version)
			continue
		}
		if match[1] == "admin_path" {
			path = strings.ReplaceAll(path, "{admin_path}", adminPath)
			continue
		}
		value, exists := arguments[match[1]]
		if !exists {
			return "", "", nil, fmt.Errorf("missing required path argument %q", match[1])
		}
		segment := fmt.Sprint(value)
		if segment == "." || segment == ".." || strings.ContainsAny(segment, "/\\\x00\r\n") {
			return "", "", nil, fmt.Errorf("path argument %q contains an invalid path segment", match[1])
		}
		path = strings.ReplaceAll(path, "{"+match[1]+"}", url.PathEscape(segment))
		used[match[1]] = true
	}
	query := url.Values{}
	for _, parameter := range route.QueryParams {
		if value, ok := arguments[parameter.Name]; ok {
			query.Set(parameter.Name, fmt.Sprint(value))
			used[parameter.Name] = true
		} else if parameter.Required {
			return "", "", nil, fmt.Errorf("missing required query argument %q", parameter.Name)
		}
	}
	var bodyValue any
	if route.Request != nil && route.Method != http.MethodGet {
		schema := swagger.Schema(route.Request)
		properties, _ := schema["properties"].(map[string]any)
		if len(properties) > 0 {
			body := make(map[string]any)
			for name := range properties {
				if value, exists := arguments[name]; exists && !used[name] {
					body[name] = value
					used[name] = true
				}
			}
			bodyValue = body
		} else if value, exists := arguments["body"]; exists {
			bodyValue = value
			used["body"] = true
		} else {
			return "", "", nil, fmt.Errorf("missing required body argument")
		}
	}
	for key := range arguments {
		if !used[key] {
			return "", "", nil, fmt.Errorf("unknown argument %q", key)
		}
	}
	var reader io.Reader
	if bodyValue != nil {
		data, err := json.Marshal(bodyValue)
		if err != nil {
			return "", "", nil, err
		}
		reader = bytes.NewReader(data)
	}
	queryString := ""
	if encoded := query.Encode(); encoded != "" {
		queryString = "?" + encoded
	}
	return path, queryString, reader, nil
}

type mcpRecorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newMCPResponseRecorder() *mcpRecorder { return &mcpRecorder{header: make(http.Header)} }
func (r *mcpRecorder) Header() http.Header { return r.header }
func (r *mcpRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}
func (r *mcpRecorder) Write(value []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(value)
}

func mcpPeerIP(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err == nil {
		return host
	}
	return request.RemoteAddr
}

func (s *Server) handleMCPHelpAPI(w http.ResponseWriter, r *http.Request) {
	tools := s.mcpHelpTools()
	docs := make([]map[string]string, 0, len(tools))
	for _, tool := range tools {
		docs = append(docs, map[string]string{"name": tool.Name, "description": tool.Description})
	}
	project := strings.TrimSpace(s.cfg.Page.Help.MCP)
	if project == "" {
		project = mcpProjectHelpFallback(tools)
	}
	base := s.mcpBaseURL(r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"enabled": true, "url": base + "/api/" + s.apiVersion() + "/server/mcp", "aliases": []string{base + "/api/mcp", base + "/mcp"}, "auth": map[string]string{"scheme": "Bearer"}, "tools": docs, "project": project}})
}

func (s *Server) mcpBaseURL(r *http.Request) string {
	resolved := s.BuildURL(r, "/")
	if strings.HasSuffix(resolved, "/") {
		return strings.TrimSuffix(resolved, "/")
	}
	return resolved
}

func mcpProjectHelpFallback(tools []mcpHelpTool) string {
	var content strings.Builder
	content.WriteString("Postelyra is a first-party email platform with webmail and enterprise groupware. Its native mail platform handles mail delivery and mailbox access; compatible external services are administered during migration. Organizations own their mail domains and mailboxes, and each tool enforces the Bearer token's owner and organization scope.\n\n")
	content.WriteString("Use the live operations below for mail administration. Provide every required path argument exactly as listed by the tool schema, and request a write only when needed. Destructive and operator-only operations require a token that the corresponding API route permits.\n\n")
	if len(tools) == 0 {
		content.WriteString("No read-scope tools are currently available to a standard token. Check the token scope and the server's enabled API routes.\n")
		return content.String()
	}
	content.WriteString("### Available read tools\n\n| Tool | Operation and guidance |\n|---|---|\n")
	for _, tool := range tools {
		content.WriteString("| `" + tool.Name + "` | " + strings.ReplaceAll(tool.Description, "|", "\\|") + " |\n")
	}
	content.WriteString("\n### Example requests\n\n")
	if operation := mcpToolByTerm(tools, "domain"); operation != "" {
		content.WriteString("- `Use " + operation + " to show the mail domains visible to my account and explain their current settings.`\n")
	}
	if operation := mcpToolByTerm(tools, "privacyalias"); operation != "" {
		content.WriteString("- `Use " + operation + " to list my privacy aliases and identify which ones are enabled.`\n")
	}
	if operation := mcpToolByTerm(tools, "delivery"); operation != "" {
		content.WriteString("- `Use " + operation + " to review delivery outcomes for the period supported by its input schema.`\n")
	}
	content.WriteString("\nPrivacy aliases route incoming mail to their owner's mailbox and allow replies through the alias from the owner's normal mail client. Never ask for message bodies: Postelyra does not expose mailbox reading or message composition. Organization data is isolated by API ownership checks. This project defines no MCP resources or prompts.\n")
	return content.String()
}

func mcpToolByTerm(tools []mcpHelpTool, term string) string {
	for _, tool := range tools {
		if strings.Contains(strings.ToLower(tool.Name+" "+tool.Description), term) {
			return tool.Name
		}
	}
	return ""
}

func contextWithPrincipal(ctx context.Context, key apiPrincipalContextKey, principal Principal) context.Context {
	return context.WithValue(ctx, key, principal)
}

func isMCPDispatch(ctx context.Context) bool {
	marked, _ := ctx.Value(mcpDispatchContextKey{}).(bool)
	return marked
}

func (s *Server) mcpRateLimitRequest(request *http.Request) *http.Request {
	path := request.URL.Path
	if !s.isMCPPath(path) {
		return request
	}
	rateRequest := request.Clone(request.Context())
	rateRequest.URL = new(url.URL)
	*rateRequest.URL = *request.URL
	if request.Header.Get("Mcp-Method") == "tools/list" {
		rateRequest.Method = http.MethodGet
		rateRequest.URL.Path = s.apiBasePath() + "/server/mcp"
		rateRequest.URL.RawPath = ""
		rateRequest.URL.RawQuery = ""
		return rateRequest
	}
	if request.Header.Get("Mcp-Method") != "tools/call" {
		return rateRequest
	}
	name, err := new(mime.WordDecoder).DecodeHeader(request.Header.Get("Mcp-Name"))
	if err != nil {
		return rateRequest
	}
	for _, route := range s.activeRouteSnapshot().apiRoutes.Routes() {
		if route.OperationID != name {
			continue
		}
		rateRequest.Method = route.Method
		rateRequest.URL.Path = strings.ReplaceAll(route.Path, "{api_version}", s.apiVersion())
		rateRequest.URL.Path = strings.ReplaceAll(rateRequest.URL.Path, "{admin_path}", s.cfg.Server.AdminPath)
		rateRequest.URL.RawPath = ""
		rateRequest.URL.RawQuery = ""
		return rateRequest
	}
	return rateRequest
}

func (s *Server) isMCPPath(path string) bool {
	if path == "/mcp" || path == "/api/mcp" {
		return true
	}
	return s != nil && s.cfg != nil && path == s.apiBasePath()+"/server/mcp"
}
