package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
)

type implicitHeadContextKey struct{}

// WithImplicitHead marks a GET dispatched on behalf of an original HEAD request.
func WithImplicitHead(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), implicitHeadContextKey{}, true))
}

// IsImplicitHead reports whether a request is a GET internally dispatched for HEAD.
func IsImplicitHead(r *http.Request) bool {
	marked, _ := r.Context().Value(implicitHeadContextKey{}).(bool)
	return marked
}

// ErrInvalidRoute identifies a malformed or duplicate API route contract.
var ErrInvalidRoute = errors.New("invalid API route")

// Route is the contract used to mount and describe one API operation.
type Route struct {
	Method             string
	Path               string
	OperationID        string
	Summary            string
	Auth               string
	Listed             bool
	Request            any
	RequestContentType string
	RequestSchema      any
	Response           any
	QueryParams        []Parameter
	SuccessStatus      int
	Primary            string
	Message            string
	Binary             string
	Internal           bool
	CookieWrite        bool
	Personalized       bool
	RedirectOnly       bool
	MountedWhen        string
	Handler            http.HandlerFunc
}

// Parameter describes one documented query parameter shared by OpenAPI and GraphQL.
type Parameter struct {
	Name     string
	Type     string
	Required bool
}

// Registry mounts API routes and retains their contract metadata.
type Registry struct {
	router     chi.Router
	apiVersion string
	adminPath  string
	routes     []Route
	seen       map[string]struct{}
	seenIDs    map[string]struct{}
}

// NewRegistry creates a route registry for one configured API version.
func NewRegistry(router chi.Router, apiVersion, adminPath string) *Registry {
	return &Registry{router: router, apiVersion: apiVersion, adminPath: adminPath, seen: make(map[string]struct{}), seenIDs: make(map[string]struct{})}
}

// Add mounts one route and records its API contract.
func (r *Registry) Add(route Route) error {
	if r == nil || r.router == nil || route.Handler == nil || route.Method == "" || route.Path == "" || route.OperationID == "" || route.Summary == "" {
		return ErrInvalidRoute
	}
	switch route.Auth {
	case "none", "owner", "operator", "token", "service":
	default:
		return fmt.Errorf("%w: unsupported auth mode %q", ErrInvalidRoute, route.Auth)
	}
	if route.Listed && (route.Auth == "operator" || route.Auth == "service") {
		return fmt.Errorf("%w: privileged route %s cannot be listed", ErrInvalidRoute, route.OperationID)
	}
	if route.Internal && route.Listed {
		return fmt.Errorf("%w: internal route %s cannot be listed", ErrInvalidRoute, route.OperationID)
	}
	path := strings.ReplaceAll(route.Path, "{api_version}", r.apiVersion)
	path = strings.ReplaceAll(path, "{admin_path}", r.adminPath)
	if strings.Contains(path, "{api_version}") || strings.Contains(path, "{admin_path}") {
		return fmt.Errorf("%w: unresolved path variable in %s", ErrInvalidRoute, route.Path)
	}
	key := strings.ToUpper(route.Method) + " " + path
	if _, exists := r.seen[key]; exists {
		return fmt.Errorf("%w: duplicate %s", ErrInvalidRoute, key)
	}
	if _, exists := r.seenIDs[route.OperationID]; exists {
		return fmt.Errorf("%w: duplicate operation ID %s", ErrInvalidRoute, route.OperationID)
	}
	r.seen[key] = struct{}{}
	r.seenIDs[route.OperationID] = struct{}{}
	r.router.Method(route.Method, path, route.Handler)
	if strings.EqualFold(route.Method, http.MethodGet) {
		r.router.Method(http.MethodHead, path, implicitHeadHandler(route.Handler))
	}
	r.routes = append(r.routes, route)
	return nil
}

// Routes returns a copy of the registered route contracts.
func (r *Registry) Routes() []Route {
	return append([]Route(nil), r.routes...)
}

type headResponseWriter struct {
	response http.ResponseWriter
	status   int
	length   int
}

func (w *headResponseWriter) Header() http.Header {
	return w.response.Header()
}

func (w *headResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *headResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.length += len(body)
	return len(body), nil
}

func (w *headResponseWriter) flush() {
	header := w.response.Header()
	header.Del("Set-Cookie")
	if _, exists := header[http.CanonicalHeaderKey("Content-Length")]; !exists && w.status != http.StatusNoContent && w.status != http.StatusNotModified {
		header.Set("Content-Length", fmt.Sprint(w.length))
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.response.WriteHeader(w.status)
}

func implicitHeadHandler(get http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		request := r.Clone(r.Context())
		request.Method = http.MethodGet
		request = WithImplicitHead(request)
		response := &headResponseWriter{response: w}
		get(response, request)
		response.flush()
	}
}
