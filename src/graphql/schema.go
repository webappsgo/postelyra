package graphqlapi

import (
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/graphql-go/graphql"
	"github.com/webappsgo/postelyra/src/api"
)

var routeParam = regexp.MustCompile(`\{([^}]+)\}`)

func schema(routes []api.Route, version, adminPath string) graphql.Schema {
	about := graphql.NewObject(graphql.ObjectConfig{Name: "About", Fields: graphql.Fields{
		"name":        &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"description": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"version":     &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"features":    &graphql.Field{Type: graphql.NewList(graphql.String)},
	}})
	versionType := graphql.NewObject(graphql.ObjectConfig{Name: "Version", Fields: graphql.Fields{
		"version":   &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"commit":    &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"buildDate": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"goVersion": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"platform":  &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
	}})
	healthCheck := graphql.NewObject(graphql.ObjectConfig{Name: "HealthCheck", Fields: graphql.Fields{
		"name":    &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"status":  &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"message": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
	}})
	healthProject := graphObject("HealthProject", map[string]graphql.Output{"name": graphql.String, "tagline": graphql.String, "description": graphql.String})
	healthBuild := graphObject("HealthBuild", map[string]graphql.Output{"commit": graphql.String, "date": graphql.String})
	healthCluster := graphObject("HealthCluster", map[string]graphql.Output{"enabled": graphql.Boolean, "status": graphql.String, "primary": graphql.String, "nodes": graphql.NewList(graphql.String), "nodeCount": graphql.Int, "role": graphql.String})
	healthNetwork := graphObject("HealthNetwork", map[string]graphql.Output{"enabled": graphql.Boolean, "running": graphql.Boolean, "state": graphql.String, "status": graphql.String, "hostname": graphql.String, "provider": graphql.String})
	healthFeatures := graphObject("HealthFeatures", map[string]graphql.Output{
		"tor": healthNetwork, "i2p": healthNetwork,
		"cache": graphObject("HealthCache", map[string]graphql.Output{"fallback": graphql.Boolean}),
		"geoip": graphql.String, "multiUser": graphql.Boolean, "organizations": graphql.Boolean, "customDomains": graphql.Boolean,
	})
	healthSelfHealing := graphObject("HealthSelfHealing", map[string]graphql.Output{"enabled": graphql.Boolean, "exhausted": graphql.Boolean, "attempts": graphql.Int, "lastAttempt": graphql.String, "nextAttempt": graphql.String})
	healthMaintenance := graphObject("HealthMaintenance", map[string]graphql.Output{"reason": graphql.String, "message": graphql.String, "since": graphql.String, "selfHealing": healthSelfHealing})
	healthPublicIPs := graphObject("HealthPublicIPs", map[string]graphql.Output{"ipv4": graphql.String, "ipv6": graphql.String, "lastChecked": graphql.String})
	healthStat := graphql.NewObject(graphql.ObjectConfig{Name: "HealthStat", Fields: graphql.Fields{
		"name":  &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"value": &graphql.Field{Type: graphql.Int},
	}})
	health := graphql.NewObject(graphql.ObjectConfig{Name: "Health", Fields: graphql.Fields{
		"project":        &graphql.Field{Type: healthProject},
		"status":         &graphql.Field{Type: graphql.String},
		"pendingRestart": &graphql.Field{Type: graphql.Boolean},
		"restartReason":  &graphql.Field{Type: graphql.NewList(graphql.String)},
		"maintenance":    &graphql.Field{Type: healthMaintenance},
		"version":        &graphql.Field{Type: graphql.String},
		"goVersion":      &graphql.Field{Type: graphql.String},
		"build":          &graphql.Field{Type: healthBuild},
		"uptime":         &graphql.Field{Type: graphql.String},
		"mode":           &graphql.Field{Type: graphql.String},
		"timestamp":      &graphql.Field{Type: graphql.String},
		"cluster":        &graphql.Field{Type: healthCluster},
		"features":       &graphql.Field{Type: healthFeatures},
		"checks":         &graphql.Field{Type: graphql.NewList(graphql.NewNonNull(healthCheck))},
		"stats":          &graphql.Field{Type: graphql.NewList(graphql.NewNonNull(healthStat))},
		"publicIps":      &graphql.Field{Type: healthPublicIPs},
	}})
	fields := graphql.Fields{
		"serverAbout":   &graphql.Field{Type: about, Resolve: resolveAbout},
		"serverVersion": &graphql.Field{Type: versionType, Resolve: resolveVersion},
	}
	fieldNames := make(map[string]int)
	for _, route := range routes {
		if isPublicGraphQLRead(route) && !isHealthRoute(route) {
			fieldNames[graphFieldName(route.OperationID)]++
		}
	}
	for _, route := range routes {
		if !isPublicGraphQLRead(route) {
			continue
		}
		if isHealthRoute(route) && !isCanonicalHealthRoute(route) {
			continue
		}
		fieldName := graphFieldName(route.OperationID)
		if isHealthRoute(route) {
			fieldName = "health"
		}
		if fieldNames[fieldName] > 1 {
			fieldName = lowerCamel(route.OperationID)
		}
		if isHealthRoute(route) {
			registered := route
			fields[fieldName] = &graphql.Field{Type: health, Resolve: func(p graphql.ResolveParams) (any, error) {
				result, err := executeReadRoute(p, registered, version, adminPath)
				if err != nil {
					return nil, err
				}
				return prepareHealthResult(result), nil
			}, Description: registered.Summary}
			continue
		}
		if route.OperationID == "getServerAbout" || route.OperationID == "getServerVersion" {
			registered := route
			var resultType graphql.Output = graphql.NewNonNull(about)
			if route.OperationID == "getServerVersion" {
				resultType = versionType
			}
			fields[fieldName] = &graphql.Field{Type: resultType, Description: route.Summary, Resolve: func(p graphql.ResolveParams) (any, error) {
				result, err := executeReadRoute(p, registered, version, adminPath)
				if err != nil {
					return nil, err
				}
				return prepareGraphResult(result), nil
			}}
			continue
		}
		args := graphql.FieldConfigArgument{}
		for _, variable := range routeParam.FindAllStringSubmatch(route.Path, -1) {
			if variable[1] == "api_version" || variable[1] == "admin_path" {
				continue
			}
			args[lowerCamel(variable[1])] = &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)}
		}
		for _, parameter := range route.QueryParams {
			argumentType := graphScalarType(parameter.Type)
			if parameter.Required {
				argumentType = graphql.NewNonNull(argumentType)
			}
			args[lowerCamel(parameter.Name)] = &graphql.ArgumentConfig{Type: argumentType}
		}
		registered := route
		fields[fieldName] = &graphql.Field{Type: graphOutputType(registered.Response, exportedTypeName(fieldName)), Args: args, Description: registered.Summary, Resolve: func(p graphql.ResolveParams) (any, error) {
			result, err := executeReadRoute(p, registered, version, adminPath)
			if err != nil {
				return nil, err
			}
			return prepareGraphResultForSchema(result, registered.Response), nil
		}}
	}
	query := graphql.NewObject(graphql.ObjectConfig{Name: "Query", Fields: fields})
	result, err := graphql.NewSchema(graphql.SchemaConfig{Query: query})
	if err != nil {
		panic(err)
	}
	return result
}

func isHealthRoute(route api.Route) bool {
	return strings.HasSuffix(strings.TrimSuffix(route.Path, "/"), "/healthz") || strings.TrimSuffix(route.Path, "/") == "/healthz"
}

func isCanonicalHealthRoute(route api.Route) bool {
	return strings.TrimSuffix(route.Path, "/") == "/api/{api_version}/server/healthz"
}

func graphScalarType(typeName string) graphql.Input {
	switch strings.ToLower(typeName) {
	case "integer", "int":
		return graphql.Int
	case "number", "float":
		return graphql.Float
	case "boolean", "bool":
		return graphql.Boolean
	default:
		return graphql.String
	}
}

func graphOutputType(value any, typeName string) graphql.Output {
	if value == nil {
		return graphql.String
	}
	t := reflect.TypeOf(value)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.PkgPath() == "time" && t.Name() == "Time" {
		return graphql.String
	}
	switch t.Kind() {
	case reflect.String:
		return graphql.String
	case reflect.Bool:
		return graphql.Boolean
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return graphql.Int
	case reflect.Float32, reflect.Float64:
		return graphql.Float
	case reflect.Slice, reflect.Array:
		item := reflect.New(t.Elem()).Elem().Interface()
		return graphql.NewList(graphOutputType(item, typeName+"Item"))
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return graphql.NewList(graphMapEntryType(typeName, graphql.String))
		}
		fields := graphql.Fields{}
		if values, ok := value.(map[string]any); ok {
			for fieldName, fieldValue := range values {
				name := lowerCamel(fieldName)
				fields[name] = &graphql.Field{Type: graphOutputType(fieldValue, typeName+exportedTypeName(name))}
			}
		} else if len(fields) == 0 && t.Elem().Kind() == reflect.Interface {
			return graphql.NewList(graphMapEntryType(typeName, graphql.String))
		} else {
			return graphql.NewList(graphMapEntryType(typeName, graphOutputType(reflect.New(t.Elem()).Elem().Interface(), typeName+"Value")))
		}
		if len(fields) == 0 {
			return graphql.NewList(graphMapEntryType(typeName, graphql.String))
		}
		return graphql.NewObject(graphql.ObjectConfig{Name: typeName, Fields: fields})
	case reflect.Struct:
		fields := graphql.Fields{}
		for index := 0; index < t.NumField(); index++ {
			field := t.Field(index)
			if field.PkgPath != "" {
				continue
			}
			jsonName, options, _ := strings.Cut(field.Tag.Get("json"), ",")
			if jsonName == "-" {
				continue
			}
			if jsonName == "" {
				jsonName = field.Name
			}
			name := lowerCamel(jsonName)
			fieldType := reflect.New(field.Type).Elem().Interface()
			outputType := graphOutputType(fieldType, typeName+exportedTypeName(name))
			if !strings.Contains(options, "omitempty") && field.Type.Kind() != reflect.Pointer {
				outputType = graphql.NewNonNull(outputType)
			}
			fields[name] = &graphql.Field{Type: outputType}
		}
		if len(fields) == 0 {
			return graphql.String
		}
		return graphql.NewObject(graphql.ObjectConfig{Name: typeName, Fields: fields})
	default:
		return graphql.String
	}
}

func graphObject(name string, fields map[string]graphql.Output) *graphql.Object {
	result := graphql.Fields{}
	for key, value := range fields {
		result[key] = &graphql.Field{Type: value}
	}
	return graphql.NewObject(graphql.ObjectConfig{Name: name, Fields: result})
}

func graphMapEntryType(name string, valueType graphql.Output) *graphql.Object {
	return graphql.NewObject(graphql.ObjectConfig{Name: name + "Entry", Fields: graphql.Fields{
		"key":   &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"value": &graphql.Field{Type: valueType},
	}})
}

func exportedTypeName(name string) string {
	parts := strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' })
	for index := range parts {
		if parts[index] == "" {
			continue
		}
		parts[index] = strings.ToUpper(parts[index][:1]) + parts[index][1:]
	}
	result := strings.Join(parts, "")
	if result == "" {
		return "Type" + strconv.Itoa(len(name))
	}
	return result
}

func isPublicGraphQLRead(route api.Route) bool {
	return route.Method == http.MethodGet && route.Listed && route.Auth == "none" && !route.Internal && !route.CookieWrite && !route.Personalized && !route.RedirectOnly && strings.HasPrefix(route.Path, "/api/") && !strings.Contains(route.Path, "/graphql") && !strings.Contains(route.Path, "/swagger") && route.Binary == ""
}

func graphFieldName(operationID string) string {
	name := lowerCamel(operationID)
	for _, prefix := range []string{"get", "list", "read", "fetch"} {
		if strings.HasPrefix(name, prefix) && len(name) > len(prefix) {
			return lowerCamel(name[len(prefix):])
		}
	}
	return name
}

func lowerCamel(name string) string {
	parts := strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' || r == ' ' })
	if len(parts) == 0 {
		return name
	}
	result := decapitalizeAcronym(parts[0])
	for _, part := range parts[1:] {
		if part == "" {
			continue
		}
		result += capitalizeWord(part)
	}
	return result
}

func decapitalizeAcronym(value string) string {
	runes := []rune(value)
	end := 0
	for end < len(runes) && runes[end] >= 'A' && runes[end] <= 'Z' {
		if end+1 < len(runes) && runes[end+1] >= 'a' && runes[end+1] <= 'z' {
			if end == 0 {
				end++
			}
			break
		}
		end++
	}
	if end == 0 {
		return strings.ToLower(string(runes[:1])) + string(runes[1:])
	}
	return strings.ToLower(string(runes[:end])) + string(runes[end:])
}

func capitalizeWord(value string) string {
	runes := []rune(value)
	if len(runes) == 0 {
		return value
	}
	return strings.ToUpper(string(runes[:1])) + string(runes[1:])
}
