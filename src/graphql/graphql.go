package graphqlapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"unicode"

	"github.com/graphql-go/graphql"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/common"
)

type input struct {
	Query         string         `json:"query"`
	Variables     map[string]any `json:"variables"`
	OperationName string         `json:"operationName"`
}

// Handler serves read-only GraphQL queries via POST and GET.
func Handler(data map[string]any, routes []api.Route, version, adminPath string) http.HandlerFunc {
	apiSchema := schema(routes, version, adminPath)
	return func(w http.ResponseWriter, r *http.Request) {
		request, err := readInput(r)
		if err != nil {
			status := http.StatusBadRequest
			if _, ok := err.(*methodError); ok {
				status = http.StatusMethodNotAllowed
				w.Header().Set("Allow", "GET, POST")
			}
			writeRequestError(w, status, "INVALID_REQUEST", err.Error())
			return
		}
		if strings.TrimSpace(request.Query) == "" {
			if r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("GraphQL endpoint. Add a query parameter to execute a read-only query.\n"))
				return
			}
			writeRequestError(w, http.StatusBadRequest, "INVALID_REQUEST", "A GraphQL query is required.")
			return
		}
		if !withinLimits(request.Query) {
			writeRequestError(w, http.StatusBadRequest, "QUERY_LIMIT_EXCEEDED", "The GraphQL query exceeds the depth or field limit.")
			return
		}
		ctx := context.WithValue(r.Context(), graphqlRequestKey{}, r)
		result := graphql.Do(graphql.Params{Schema: apiSchema, RequestString: request.Query, VariableValues: request.Variables, OperationName: request.OperationName, Context: ctx, RootObject: data})
		for i := range result.Errors {
			if result.Errors[i].Extensions == nil {
				result.Errors[i].Extensions = map[string]any{"code": "GRAPHQL_EXECUTION_ERROR"}
			}
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(result)
	}
}

func readInput(r *http.Request) (input, error) {
	if r.Method == http.MethodGet {
		query := r.URL.Query()
		variables, err := parseVariables(query.Get("variables"))
		return input{Query: query.Get("query"), Variables: variables, OperationName: query.Get("operationName")}, err
	}
	if r.Method != http.MethodPost {
		return input{}, &methodError{}
	}
	defer common.CloseOnReturn(r.Body, "close GraphQL request body")
	data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	if err != nil || len(data) > 1<<20 {
		return input{}, &bodyError{}
	}
	var value input
	if err := json.Unmarshal(data, &value); err != nil {
		return input{}, &bodyError{}
	}
	return value, nil
}

type methodError struct{}

func (*methodError) Error() string { return "Only GET and POST are supported." }

type bodyError struct{}

func (*bodyError) Error() string {
	return "The request body must be valid GraphQL JSON no larger than 1 MiB."
}

func parseVariables(value string) (map[string]any, error) {
	if value == "" {
		return nil, nil
	}
	var variables map[string]any
	if err := json.Unmarshal([]byte(value), &variables); err != nil {
		return nil, &bodyError{}
	}
	return variables, nil
}

func withinLimits(query string) bool {
	depth, maxDepth, fields, parens := 0, 0, 0, 0
	inString, escaped, inComment := false, false, false
	characters := []rune(query)
	for index := 0; index < len(characters); index++ {
		char := characters[index]
		if inComment {
			if char == '\n' {
				inComment = false
			}
			continue
		}
		if inString {
			if escaped {
				escaped = false
			} else if char == '\\' {
				escaped = true
			} else if char == '"' {
				inString = false
			}
			continue
		}
		if char == '#' {
			inComment = true
			continue
		}
		if char == '"' {
			inString = true
			continue
		}
		if char == '(' {
			parens++
			continue
		}
		if char == ')' {
			parens--
			continue
		}
		if char == '{' {
			depth++
			if depth > maxDepth {
				maxDepth = depth
			}
		} else if char == '}' {
			depth--
		} else if depth > 0 && parens == 0 && (unicode.IsLetter(char) || char == '_') && (index == 0 || characters[index-1] != '$') {
			end := index + 1
			for end < len(characters) && (unicode.IsLetter(characters[end]) || unicode.IsDigit(characters[end]) || characters[end] == '_') {
				end++
			}
			word := string(characters[index:end])
			switch word {
			case "true", "false", "null", "on":
			default:
				fields++
			}
			index = end - 1
		}
		if depth < 0 || parens < 0 || maxDepth > 12 || fields > 100 || len(query) > 10000 {
			return false
		}
	}
	return depth == 0 && parens == 0 && !inString
}

func writeRequestError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": code, "message": message})
}
