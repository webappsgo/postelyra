package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestRegistryMountsAndReturnsTheContract(t *testing.T) {
	router := chi.NewRouter()
	registry := NewRegistry(router, "v2", "admin-panel")
	route := Route{
		Method:      http.MethodGet,
		Path:        "/api/{api_version}/server/{admin_path}/items",
		OperationID: "listItems",
		Summary:     "List items",
		Auth:        "none",
		Listed:      true,
		Handler: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		},
	}
	if err := registry.Add(route); err != nil {
		t.Fatalf("Add: %v", err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v2/server/admin-panel/items", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("mounted handler status = %d, want %d", response.Code, http.StatusNoContent)
	}
	registered := registry.Routes()
	if len(registered) != 1 || registered[0].Path != route.Path || registered[0].OperationID != route.OperationID {
		t.Fatalf("registered contract = %#v", registered)
	}
	registered[0].Summary = "mutated copy"
	if registry.Routes()[0].Summary != route.Summary {
		t.Fatal("Routes returned the registry's backing slice")
	}
}

func TestRegistryProvidesSideEffectFreeHeadForGetRoutes(t *testing.T) {
	router := chi.NewRouter()
	registry := NewRegistry(router, "v1", "admin")
	getMethod := ""
	route := Route{
		Method:      http.MethodGet,
		Path:        "/api/{api_version}/items",
		OperationID: "listItems",
		Summary:     "List items",
		Auth:        "none",
		Handler: func(w http.ResponseWriter, r *http.Request) {
			getMethod = r.Method
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"items-v1"`)
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "rotated"})
			w.WriteHeader(http.StatusAccepted)
			if _, err := w.Write([]byte(`{"items":[]}`)); err != nil {
				t.Errorf("write response body: %v", err)
			}
		},
	}
	if err := registry.Add(route); err != nil {
		t.Fatalf("Add: %v", err)
	}

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodHead, "/api/v1/items", nil))
	if response.Code != http.StatusAccepted {
		t.Fatalf("HEAD status = %d, want %d", response.Code, http.StatusAccepted)
	}
	if response.Body.Len() != 0 {
		t.Fatalf("HEAD body = %q, want empty", response.Body.String())
	}
	if response.Header().Get("Content-Type") != "application/json" || response.Header().Get("ETag") != `"items-v1"` {
		t.Fatalf("HEAD representation headers = %#v", response.Header())
	}
	if response.Header().Get("Content-Length") != `12` {
		t.Fatalf("HEAD Content-Length = %q, want 12", response.Header().Get("Content-Length"))
	}
	if response.Header().Get("Set-Cookie") != "" {
		t.Fatalf("HEAD unexpectedly set a cookie: %#v", response.Header().Values("Set-Cookie"))
	}
	if getMethod != http.MethodGet {
		t.Fatalf("implicit HEAD handler observed method %q, want GET", getMethod)
	}
	if registered := registry.Routes(); len(registered) != 1 {
		t.Fatalf("implicit HEAD changed public route inventory: %#v", registered)
	}
}

func TestRegistryRejectsMalformedDuplicateAndPrivilegedRoutes(t *testing.T) {
	newRoute := func(method, path, id, auth string, listed bool) Route {
		return Route{Method: method, Path: path, OperationID: id, Summary: "Test route", Auth: auth, Listed: listed, Handler: http.NotFound}
	}
	t.Run("missing handler metadata", func(t *testing.T) {
		registry := NewRegistry(chi.NewRouter(), "v1", "admin")
		if err := registry.Add(Route{}); err == nil {
			t.Fatal("Add accepted an empty route")
		}
	})
	t.Run("duplicate method and path", func(t *testing.T) {
		registry := NewRegistry(chi.NewRouter(), "v1", "admin")
		if err := registry.Add(newRoute(http.MethodGet, "/api/v1/items", "listItems", "none", true)); err != nil {
			t.Fatal(err)
		}
		if err := registry.Add(newRoute(http.MethodGet, "/api/v1/items", "getItems", "none", true)); err == nil {
			t.Fatal("Add accepted a duplicate method and path")
		}
	})
	t.Run("duplicate operation ID", func(t *testing.T) {
		registry := NewRegistry(chi.NewRouter(), "v1", "admin")
		if err := registry.Add(newRoute(http.MethodGet, "/api/v1/items", "listItems", "none", true)); err != nil {
			t.Fatal(err)
		}
		if err := registry.Add(newRoute(http.MethodPost, "/api/v1/items", "listItems", "none", true)); err == nil {
			t.Fatal("Add accepted a duplicate operation ID")
		}
	})
	t.Run("invalid auth mode", func(t *testing.T) {
		registry := NewRegistry(chi.NewRouter(), "v1", "admin")
		if err := registry.Add(newRoute(http.MethodGet, "/api/v1/items", "listItems", "cookie", false)); err == nil {
			t.Fatal("Add accepted an unsupported auth mode")
		}
	})
	t.Run("listed operator route", func(t *testing.T) {
		registry := NewRegistry(chi.NewRouter(), "v1", "admin")
		if err := registry.Add(newRoute(http.MethodGet, "/api/v1/items", "listItems", "operator", true)); err == nil {
			t.Fatal("Add listed an operator-only route")
		}
	})
	t.Run("listed internal route", func(t *testing.T) {
		registry := NewRegistry(chi.NewRouter(), "v1", "admin")
		route := newRoute(http.MethodGet, "/api/v1/internal", "getInternal", "none", true)
		route.Internal = true
		if err := registry.Add(route); err == nil {
			t.Fatal("Add listed an internal route")
		}
	})
}
