package graphqlapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/api"
)

func TestHandlerServesReadOnlyGraphQLOverPostAndGet(t *testing.T) {
	data := map[string]any{
		"about":   map[string]any{"name": "postelyra", "description": "Mail administration", "version": "1.2.3", "features": []string{"mail"}},
		"version": map[string]any{"version": "1.2.3", "commit": "abc1234", "buildDate": "now", "goVersion": "go1.27", "platform": "linux/amd64"},
	}
	handler := Handler(data, nil, "v1", "administration")
	post := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ serverAbout { name version } serverVersion { commit } }"}`))
	request.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(post, request)
	if post.Code != http.StatusOK || !strings.Contains(post.Body.String(), `"name":"postelyra"`) || !strings.Contains(post.Body.String(), `"commit":"abc1234"`) {
		t.Fatalf("POST GraphQL = %d %s", post.Code, post.Body.String())
	}
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?query=%7BserverAbout%7Bname%7D%7D", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"name":"postelyra"`) {
		t.Fatalf("GET GraphQL = %d %s", get.Code, get.Body.String())
	}
	mutation := httptest.NewRecorder()
	handler.ServeHTTP(mutation, httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"mutation { serverAbout { name } }"}`)))
	if mutation.Code != http.StatusOK || !strings.Contains(mutation.Body.String(), `"errors"`) {
		t.Fatalf("mutation response = %d %s", mutation.Code, mutation.Body.String())
	}
}

func TestGraphQLExcludesNonPublicReadRoutes(t *testing.T) {
	for _, auth := range []string{"owner", "operator", "token", "service"} {
		route := api.Route{
			Method: http.MethodGet, Path: "/api/{api_version}/things", OperationID: "getThing", Summary: "Get thing", Auth: auth, Listed: true,
			Handler: func(http.ResponseWriter, *http.Request) {},
		}
		handler := Handler(map[string]any{}, []api.Route{route}, "v2", "administration")
		request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ getThing }"}`))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Cannot query field") {
			t.Errorf("%s-auth route query = %d %s", auth, response.Code, response.Body.String())
		}
	}
	for _, excluded := range []struct {
		name  string
		route api.Route
	}{
		{"cookie-writing", api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/preferences/sync/import", OperationID: "importPreferences", Summary: "Import preferences", Auth: "none", Listed: true, CookieWrite: true}},
		{"personalized", api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/preferences", OperationID: "getServerPreferences", Summary: "Get preferences", Auth: "none", Listed: true, Personalized: true}},
	} {
		excluded.route.Handler = func(http.ResponseWriter, *http.Request) {}
		handler := Handler(map[string]any{}, []api.Route{excluded.route}, "v2", "administration")
		request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ `+graphFieldName(excluded.route.OperationID)+` }"}`))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Cannot query field") {
			t.Errorf("%s GET route query = %d %s", excluded.name, response.Code, response.Body.String())
		}
	}
}

func TestGraphQLExposesAPIRootAsAField(t *testing.T) {
	route := api.Route{
		Method: http.MethodGet, Path: "/api/{api_version}", OperationID: "getAPIRoot", Summary: "Get API discovery", Auth: "none", Listed: true,
		Response: struct {
			Name string `json:"name"`
		}{},
		Handler: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"postelyra"}}`))
		},
	}
	handler := Handler(map[string]any{}, []api.Route{route}, "v1", "administration")
	request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ apiRoot { name } }"}`))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"name":"postelyra"`) {
		t.Fatalf("API root GraphQL response = %d %s", response.Code, response.Body.String())
	}
}

func TestHealthQueryNormalizesDynamicChecksAndStats(t *testing.T) {
	route := api.Route{
		Method: http.MethodGet, Path: "/api/{api_version}/server/healthz", OperationID: "getServerHealth", Summary: "Get server health", Auth: "none", Listed: true,
		Handler: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":{"status":"healthy","checks":{"database":"ok","mail_queue":"degraded"},"stats":{"requests_total":12,"mailboxes":3}}}`))
		},
	}
	handler := Handler(map[string]any{}, []api.Route{route}, "v2", "administration")
	request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ health { status checks { name status message } stats { name value } } }"}`))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var result map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"errors"`) {
		t.Fatalf("health query = %d %s", response.Code, response.Body.String())
	}
	data, _ := result["data"].(map[string]any)
	health, _ := data["health"].(map[string]any)
	checks, _ := health["checks"].([]any)
	stats, _ := health["stats"].([]any)
	if health["status"] != "healthy" || len(checks) != 2 || len(stats) != 2 {
		t.Fatalf("health query data = %#v", health)
	}
	firstCheck, _ := checks[0].(map[string]any)
	firstStat, _ := stats[0].(map[string]any)
	if firstCheck["name"] != "database" || firstCheck["status"] != "ok" || firstCheck["message"] != "" || firstStat["name"] != "mailboxes" || firstStat["value"] != float64(3) {
		t.Fatalf("normalized checks and stats = %#v %#v", checks, stats)
	}
}

func TestSchemaSDLReflectsPublicQueriesAndNormalizedHealthTypes(t *testing.T) {
	routes := []api.Route{
		{Method: http.MethodGet, Path: "/api/{api_version}/server/healthz", OperationID: "getServerHealth", Summary: "Get server health", Auth: "none", Listed: true, Handler: func(http.ResponseWriter, *http.Request) {}},
		{Method: http.MethodGet, Path: "/api/healthz", OperationID: "getHealthAlias", Summary: "Get health alias", Auth: "none", Listed: true, Handler: func(http.ResponseWriter, *http.Request) {}},
		{Method: http.MethodGet, Path: "/api/{api_version}/users", OperationID: "getUsers", Summary: "List users", Auth: "token", Listed: true, Handler: func(http.ResponseWriter, *http.Request) {}},
	}
	output := SchemaSDL(routes, "v1", "administration")
	for _, expected := range []string{"health: Health", "checks: [HealthCheck!]", "stats: [HealthStat!]", "name: String!", "value: Int"} {
		if !strings.Contains(output, expected) {
			t.Errorf("GraphQL SDL does not contain %q:\n%s", expected, output)
		}
	}
	if strings.Contains(output, "getUsers") || strings.Contains(output, "getServerHealth") {
		t.Fatalf("GraphQL SDL exposes a protected route or raw health object:\n%s", output)
	}
	if strings.Count(output, "health: Health") != 1 || strings.Contains(output, "healthAlias") {
		t.Fatalf("GraphQL SDL should expose one canonical health field:\n%s", output)
	}
	if strings.Contains(output, "JSON") {
		t.Fatalf("GraphQL SDL must not expose a JSON scalar:\n%s", output)
	}
}

func TestGraphQLDynamicMapUsesSortedKeyValueEntries(t *testing.T) {
	route := api.Route{
		Method: http.MethodGet, Path: "/api/{api_version}/maps", OperationID: "getMaps", Summary: "Get a dynamic map", Auth: "none", Listed: true,
		Response: map[string]string{},
		Handler: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":{"west":"W","east":"E"}}`))
		},
	}
	handler := Handler(map[string]any{}, []api.Route{route}, "v1", "administration")
	request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ maps { key value } }"}`))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var result map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	data, _ := result["data"].(map[string]any)
	entries, _ := data["maps"].([]any)
	first, _ := entries[0].(map[string]any)
	if response.Code != http.StatusOK || len(entries) != 2 || first["key"] != "east" || first["value"] != "E" {
		t.Fatalf("dynamic map GraphQL response = %d %#v", response.Code, result)
	}
}

func TestGraphQLDynamicIntegerMapUsesTypedKeyValueEntries(t *testing.T) {
	route := api.Route{
		Method: http.MethodGet, Path: "/api/{api_version}/counts", OperationID: "getCounts", Summary: "Get dynamic counts", Auth: "none", Listed: true,
		Response: map[string]int{},
		Handler: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":{"west":2,"east":1}}`))
		},
	}
	handler := Handler(map[string]any{}, []api.Route{route}, "v1", "administration")
	request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ counts { key value } }"}`))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var result map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	data, _ := result["data"].(map[string]any)
	entries, _ := data["counts"].([]any)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"errors"`) || len(entries) != 2 {
		t.Fatalf("integer map GraphQL response = %d %#v", response.Code, result)
	}
	first, _ := entries[0].(map[string]any)
	if first["key"] != "east" || first["value"] != float64(1) {
		t.Fatalf("integer map GraphQL response = %d %#v", response.Code, result)
	}
}

func TestGraphFieldNamesFollowOperationIDMapping(t *testing.T) {
	for operationID, want := range map[string]string{
		"getHealth":      "health",
		"getAPIRoot":     "apiRoot",
		"listOrgMembers": "orgMembers",
		"getItem":        "item",
		"readUserData":   "userData",
		"fetchURL":       "url",
	} {
		if got := graphFieldName(operationID); got != want {
			t.Errorf("graphFieldName(%q) = %q, want %q", operationID, got, want)
		}
	}
}

func TestGraphQLErrorContainsRESTStatus(t *testing.T) {
	route := api.Route{
		Method: http.MethodGet, Path: "/api/{api_version}/private", OperationID: "getPrivate", Summary: "Get private data", Auth: "none", Listed: true,
		Handler: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"ok":false,"error":"FORBIDDEN","message":"Denied."}`))
		},
	}
	handler := Handler(map[string]any{}, []api.Route{route}, "v1", "administration")
	request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ private }"}`))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var result struct {
		Errors []struct {
			Extensions map[string]any `json:"extensions"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || len(result.Errors) != 1 {
		t.Fatalf("GraphQL error = %s err=%v", response.Body.String(), err)
	}
	if result.Errors[0].Extensions["code"] != "FORBIDDEN" || result.Errors[0].Extensions["status"] != float64(http.StatusForbidden) {
		t.Fatalf("GraphQL error extensions = %#v", result.Errors[0].Extensions)
	}
}

func TestHandlerRejectsMalformedAndOverLimitRequests(t *testing.T) {
	handler := Handler(map[string]any{}, nil, "v1", "administration")
	for name, body := range map[string]string{
		"invalid JSON":     `{"query":`,
		"unbalanced query": `{"query":"{ serverAbout { name }"}`,
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(body)))
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"ok":false`) {
			t.Errorf("%s response = %d %s", name, response.Code, response.Body.String())
		}
	}
	deep := `{"query":"{` + strings.Repeat(" field {", 13) + " value " + strings.Repeat("}", 13) + `}"}`
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(deep)))
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "QUERY_LIMIT_EXCEEDED") {
		t.Fatalf("deep query response = %d %s", response.Code, response.Body.String())
	}
	wide := `{"query":"{` + strings.Repeat(" field", 101) + " }" + `"}`
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(wide)))
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "QUERY_LIMIT_EXCEEDED") {
		t.Fatalf("wide query response = %d %s", response.Code, response.Body.String())
	}
}
