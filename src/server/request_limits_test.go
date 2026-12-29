package server

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestActiveRequestLimitRejectsWithoutWaiting(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Limits.MaxActiveRequests = 1
	server := &Server{cfg: cfg}
	started := make(chan struct{})
	release := make(chan struct{})
	handler := server.activeRequestLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	first := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
		close(firstDone)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first request did not begin")
	}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	if second.Code != http.StatusServiceUnavailable || second.Header().Get("Retry-After") != "1" {
		t.Fatalf("second request = %d, Retry-After %q", second.Code, second.Header().Get("Retry-After"))
	}
	close(release)
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first request did not finish")
	}
}

func TestActiveRequestLimitAppliesConfiguredBodySize(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Limits.MaxActiveRequests = 1
	cfg.Server.Limits.MaxBodySize = "3B"
	server := &Server{cfg: cfg}
	handler := server.activeRequestLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/test", strings.NewReader("four"))
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", response.Code)
	}
}

func TestConfiguredLimitDurationUsesDefaultForInvalidValues(t *testing.T) {
	if got := configuredLimitDuration("2m", time.Second); got != 2*time.Minute {
		t.Fatalf("configured duration = %s, want 2m", got)
	}
	if got := configuredLimitDuration("0s", 30*time.Second); got != 30*time.Second {
		t.Fatalf("invalid duration fallback = %s, want 30s", got)
	}
}

func TestFileUploadRequestClassification(t *testing.T) {
	for _, request := range []*http.Request{
		httptest.NewRequest(http.MethodPost, "/server/administration/branding", strings.NewReader("")),
		httptest.NewRequest(http.MethodPost, "/api/v1/server/certificate", strings.NewReader("")),
	} {
		request.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
		if !isFileUploadRequest(request) {
			t.Fatalf("multipart request %s was not classified as upload", request.URL.Path)
		}
	}
	if isFileUploadRequest(httptest.NewRequest(http.MethodGet, "/server/assets/logo.png", nil)) {
		t.Fatal("GET asset request was classified as upload")
	}
}
