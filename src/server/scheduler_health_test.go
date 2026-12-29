package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestSelfHealthCheckUsesTheLocalListenerAndConfiguredBasePath(t *testing.T) {
	checks := 0
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checks++
		if r.URL.Path != "/panel/server/healthz" || r.UserAgent() != "postelyra-scheduler-healthcheck/1.0" {
			t.Errorf("self-health request path=%q user-agent=%q", r.URL.Path, r.UserAgent())
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer listener.Close()
	cfg := &config.Config{}
	cfg.Server.BaseURL = "/panel/"
	s := New(cfg, nil)
	s.configureSelfHealthTarget(listener.Listener, false)
	if err := s.SelfHealthCheck(context.Background()); err != nil {
		t.Fatalf("SelfHealthCheck() error = %v", err)
	}
	if checks != 1 {
		t.Fatalf("self-health requests = %d, want 1", checks)
	}
}

func TestSelfHealthCheckReportsServerFailure(t *testing.T) {
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer listener.Close()
	cfg := &config.Config{}
	s := New(cfg, nil)
	s.configureSelfHealthTarget(listener.Listener, false)
	if err := s.SelfHealthCheck(context.Background()); err == nil {
		t.Fatal("SelfHealthCheck() accepted an unavailable health endpoint")
	}
}
