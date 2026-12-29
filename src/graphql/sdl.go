package graphqlapi

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/graphql-go/graphql"
	"github.com/webappsgo/postelyra/src/api"
)

// SchemaSDL renders the code-first schema as a deterministic GraphQL SDL snapshot.
func SchemaSDL(routes []api.Route, version, adminPath string) string {
	apiSchema := schema(routes, version, adminPath)
	query := apiSchema.QueryType()
	typeNames := make([]string, 0, len(apiSchema.TypeMap()))
	types := apiSchema.TypeMap()
	for name, value := range types {
		if strings.HasPrefix(name, "__") {
			continue
		}
		switch value.(type) {
		case *graphql.Object, *graphql.Scalar:
			typeNames = append(typeNames, name)
		}
	}
	sort.Strings(typeNames)
	var output strings.Builder
	output.WriteString("schema {\n  query: ")
	output.WriteString(query.Name())
	output.WriteString("\n}\n\n")
	for _, name := range typeNames {
		switch value := types[name].(type) {
		case *graphql.Scalar:
			if !isBuiltInScalar(name) {
				fmt.Fprintf(&output, "scalar %s\n\n", name)
			}
		case *graphql.Object:
			fmt.Fprintf(&output, "type %s {\n", name)
			fieldNames := make([]string, 0, len(value.Fields()))
			for fieldName := range value.Fields() {
				fieldNames = append(fieldNames, fieldName)
			}
			sort.Strings(fieldNames)
			for _, fieldName := range fieldNames {
				field := value.Fields()[fieldName]
				if field.Description != "" {
					fmt.Fprintf(&output, "  %s\n", strconv.Quote(field.Description))
				}
				fmt.Fprintf(&output, "  %s", fieldName)
				if len(field.Args) > 0 {
					args := append([]*graphql.Argument(nil), field.Args...)
					sort.Slice(args, func(i, j int) bool { return args[i].Name() < args[j].Name() })
					output.WriteByte('(')
					for index, arg := range args {
						if index > 0 {
							output.WriteString(", ")
						}
						fmt.Fprintf(&output, "%s: %s", arg.Name(), arg.Type.String())
					}
					output.WriteByte(')')
				}
				fmt.Fprintf(&output, ": %s\n", field.Type.String())
			}
			output.WriteString("}\n\n")
		}
	}
	return strings.TrimRight(output.String(), "\n") + "\n"
}

func isBuiltInScalar(name string) bool {
	switch name {
	case "String", "Boolean", "Int", "Float", "ID":
		return true
	default:
		return false
	}
}
