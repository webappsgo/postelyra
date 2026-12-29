package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClusterDiscoverySendsSelectedLocale(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Language"); got != "de" {
			t.Errorf("Accept-Language = %q, want de", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"cluster":{"primary":"","nodes":[]}}}`))
	}))
	defer server.Close()
	cfg := &cliConfig{}
	cfg.Server.Primary = server.URL
	client := apiClient{cfg: cfg, language: "de"}
	if _, _, err := client.request(context.Background(), http.MethodGet, apiPath(cfg, "server/about"), nil); err != nil {
		t.Fatalf("request after cluster discovery: %v", err)
	}
}
