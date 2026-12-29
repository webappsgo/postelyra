package graphqlapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/graphql-go/graphql"
	"github.com/webappsgo/postelyra/src/api"
)

type graphqlRequestKey struct{}

func resolveAbout(p graphql.ResolveParams) (any, error) {
	return p.Source.(map[string]any)["about"], nil
}

func resolveVersion(p graphql.ResolveParams) (any, error) {
	return p.Source.(map[string]any)["version"], nil
}

func prepareHealthResult(value any) map[string]any {
	source, ok := value.(map[string]any)
	if !ok {
		return map[string]any{}
	}
	result := map[string]any{
		"project":        prepareGraphResult(source["project"]),
		"status":         source["status"],
		"pendingRestart": source["pending_restart"],
		"restartReason":  source["restart_reason"],
		"maintenance":    prepareGraphResult(source["maintenance"]),
		"version":        source["version"],
		"goVersion":      source["go_version"],
		"build":          prepareGraphResult(source["build"]),
		"uptime":         source["uptime"],
		"mode":           source["mode"],
		"timestamp":      source["timestamp"],
		"cluster":        prepareGraphResult(source["cluster"]),
		"features":       prepareGraphResult(source["features"]),
		"publicIps":      prepareGraphResult(source["public_ips"]),
	}
	result["checks"] = namedHealthChecks(source["checks"])
	result["stats"] = namedHealthStats(source["stats"])
	return result
}

func prepareGraphResult(value any) any {
	switch item := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(item))
		for key, nested := range item {
			name := lowerCamel(key)
			if name == "avatar" || name == "urls" {
				if entries, ok := graphMapEntries(nested); ok {
					result[name] = entries
					continue
				}
			}
			result[name] = prepareGraphResult(nested)
		}
		return result
	case []any:
		result := make([]any, len(item))
		for index, nested := range item {
			result[index] = prepareGraphResult(nested)
		}
		return result
	default:
		return value
	}
}

func graphMapEntries(value any) ([]map[string]any, bool) {
	entries := []map[string]any{}
	switch item := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(item))
		for key := range item {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			entries = append(entries, map[string]any{"key": key, "value": item[key]})
		}
		return entries, true
	case map[string]string:
		keys := make([]string, 0, len(item))
		for key := range item {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			entries = append(entries, map[string]any{"key": key, "value": item[key]})
		}
		return entries, true
	default:
		return nil, false
	}
}

func prepareGraphResultForSchema(value, schema any) any {
	if value == nil || schema == nil {
		return value
	}
	typeOfSchema := reflect.TypeOf(schema)
	for typeOfSchema.Kind() == reflect.Pointer {
		typeOfSchema = typeOfSchema.Elem()
	}
	switch typeOfSchema.Kind() {
	case reflect.Map:
		if typeOfSchema.Key().Kind() != reflect.String {
			return value
		}
		if typeOfSchema.Elem().Kind() == reflect.Interface {
			if example, ok := schema.(map[string]any); ok && len(example) > 0 {
				actual, _ := value.(map[string]any)
				result := make(map[string]any, len(actual))
				for key, item := range actual {
					exampleValue, exists := example[key]
					if !exists {
						exampleValue = item
					}
					result[lowerCamel(key)] = prepareGraphResultForSchema(item, exampleValue)
				}
				return result
			}
		}
		if entries, ok := graphMapEntries(value); ok {
			return entries
		}
	case reflect.Struct:
		if typeOfSchema.PkgPath() == "time" && typeOfSchema.Name() == "Time" {
			return value
		}
		actual, ok := value.(map[string]any)
		if !ok {
			return value
		}
		result := make(map[string]any, len(actual))
		for index := 0; index < typeOfSchema.NumField(); index++ {
			field := typeOfSchema.Field(index)
			if field.PkgPath != "" {
				continue
			}
			jsonName, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if jsonName == "-" {
				continue
			}
			if jsonName == "" {
				jsonName = field.Name
			}
			item, exists := actual[jsonName]
			if !exists {
				continue
			}
			result[lowerCamel(jsonName)] = prepareGraphResultForSchema(item, reflect.New(field.Type).Elem().Interface())
		}
		return result
	case reflect.Slice, reflect.Array:
		items, ok := value.([]any)
		if !ok {
			return value
		}
		result := make([]any, len(items))
		itemSchema := reflect.New(typeOfSchema.Elem()).Elem().Interface()
		for index, item := range items {
			result[index] = prepareGraphResultForSchema(item, itemSchema)
		}
		return result
	}
	return prepareGraphResult(value)
}

func namedHealthChecks(value any) []map[string]string {
	checks, ok := value.(map[string]any)
	if !ok {
		return []map[string]string{}
	}
	names := make([]string, 0, len(checks))
	for name := range checks {
		names = append(names, name)
	}
	sort.Strings(names)
	result := make([]map[string]string, 0, len(names))
	for _, name := range names {
		check := map[string]string{"name": name, "status": "", "message": ""}
		switch value := checks[name].(type) {
		case string:
			check["status"] = value
		case map[string]any:
			if status, ok := value["status"]; ok {
				check["status"] = fmt.Sprint(status)
			}
			if message, ok := value["message"]; ok {
				check["message"] = fmt.Sprint(message)
			}
		default:
			check["status"] = fmt.Sprint(value)
		}
		result = append(result, check)
	}
	return result
}

func namedHealthStats(value any) []map[string]any {
	stats, ok := value.(map[string]any)
	if !ok {
		return []map[string]any{}
	}
	names := make([]string, 0, len(stats))
	for name := range stats {
		names = append(names, name)
	}
	sort.Strings(names)
	result := make([]map[string]any, 0, len(names))
	for _, name := range names {
		result = append(result, map[string]any{"name": name, "value": stats[name]})
	}
	return result
}

func executeReadRoute(p graphql.ResolveParams, route api.Route, version, adminPath string) (any, error) {
	request, ok := p.Context.Value(graphqlRequestKey{}).(*http.Request)
	if !ok {
		return nil, graphError{message: "GraphQL request context is unavailable.", code: "INTERNAL_ERROR", status: http.StatusInternalServerError}
	}
	path := strings.ReplaceAll(route.Path, "{api_version}", version)
	path = strings.ReplaceAll(path, "{admin_path}", adminPath)
	routeContext := chi.NewRouteContext()
	for _, match := range routeParam.FindAllStringSubmatch(route.Path, -1) {
		if match[1] == "api_version" || match[1] == "admin_path" {
			continue
		}
		value, exists := p.Args[lowerCamel(match[1])]
		if !exists {
			return nil, graphError{message: "A required API path parameter is missing.", code: "BAD_USER_INPUT", status: http.StatusBadRequest}
		}
		path = strings.ReplaceAll(path, "{"+match[1]+"}", url.PathEscape(fmt.Sprint(value)))
		routeContext.URLParams.Add(match[1], fmt.Sprint(value))
	}
	query := url.Values{}
	for _, parameter := range route.QueryParams {
		value, exists := p.Args[lowerCamel(parameter.Name)]
		if !exists || value == nil {
			continue
		}
		if values, ok := value.([]any); ok {
			for _, item := range values {
				query.Add(parameter.Name, fmt.Sprint(item))
			}
		} else {
			query.Set(parameter.Name, fmt.Sprint(value))
		}
	}
	requestCopy := request.Clone(request.Context())
	requestCopy = requestCopy.WithContext(context.WithValue(requestCopy.Context(), chi.RouteCtxKey, routeContext))
	requestCopy.Method = http.MethodGet
	requestCopy.URL = &url.URL{Path: path, RawQuery: query.Encode()}
	requestCopy.Header = request.Header.Clone()
	requestCopy.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	route.Handler.ServeHTTP(response, requestCopy)
	if response.Code >= http.StatusBadRequest {
		var apiError struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(response.Body.Bytes(), &apiError)
		message := apiError.Message
		if message == "" {
			message = http.StatusText(response.Code)
		}
		code := apiError.Error
		if code == "" {
			code = "API_REQUEST_FAILED"
		}
		return nil, graphError{message: message, code: code, status: response.Code}
	}
	var payload any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		return nil, graphError{message: "The API returned an invalid JSON response.", code: "INVALID_API_RESPONSE", status: http.StatusBadGateway}
	}
	if envelope, ok := payload.(map[string]any); ok {
		if data, exists := envelope["data"]; exists {
			return data, nil
		}
	}
	return payload, nil
}

type graphError struct {
	message string
	code    string
	status  int
}

func (e graphError) Error() string { return e.message }
func (e graphError) Extensions() map[string]interface{} {
	return map[string]interface{}{"code": e.code, "status": e.status}
}
