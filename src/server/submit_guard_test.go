package server

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/paths"
)

func TestInFlightSubmitMiddlewareReplaysConcurrentResponse(t *testing.T) {
	server := &Server{
		cfg:         &config.Config{},
		submitGuard: newInFlightSubmitGuard(),
		applicationPaths: &paths.Paths{
			Temp: t.TempDir(),
		},
	}
	started := make(chan struct{})
	release := make(chan struct{})
	var executions atomic.Int32
	handler := server.inFlightSubmitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		executions.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		if string(body) != "action=save" {
			t.Errorf("unexpected request body %q", body)
		}
		close(started)
		<-release
		w.Header().Add("Set-Cookie", "result=done; Path=/")
		w.Header().Set("Location", "/saved")
		w.WriteHeader(http.StatusSeeOther)
		_, _ = io.WriteString(w, "saved")
	}))

	request := func() *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader("action=save"))
		req.AddCookie(&http.Cookie{Name: "admin_session", Value: "session-value"})
		handler.ServeHTTP(recorder, req)
		return recorder
	}
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- request() }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first request did not reach the handler")
	}
	second := make(chan *httptest.ResponseRecorder, 1)
	go func() { second <- request() }()
	deadline := time.Now().Add(time.Second)
	probe := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader("action=save"))
	probe.AddCookie(&http.Cookie{Name: "admin_session", Value: "session-value"})
	bodyHash := sha256.Sum256([]byte("action=save"))
	key := submitGuardKey(probe, bodyHash[:], "", "")
	for {
		server.submitGuard.mu.Lock()
		entry := server.submitGuard.entries[key]
		waiting := 0
		if entry != nil {
			waiting = entry.waiters
		}
		server.submitGuard.mu.Unlock()
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second request did not join the in-flight submission")
		}
		time.Sleep(time.Millisecond)
	}
	close(release)

	responses := []*httptest.ResponseRecorder{<-first, <-second}
	for _, response := range responses {
		if response.Code != http.StatusSeeOther || response.Body.String() != "saved" {
			t.Fatalf("unexpected replayed response: status=%d body=%q", response.Code, response.Body.String())
		}
		if response.Header().Get("Location") != "/saved" || len(response.Header().Values("Set-Cookie")) != 1 {
			t.Fatalf("response headers were not replayed: %v", response.Header())
		}
	}
	if executions.Load() != 1 {
		t.Fatalf("handler ran %d times, want once", executions.Load())
	}
}

func TestInFlightSubmitMiddlewareDoesNotReplayCompletedRequests(t *testing.T) {
	server := &Server{
		cfg:              &config.Config{},
		submitGuard:      newInFlightSubmitGuard(),
		applicationPaths: &paths.Paths{Temp: t.TempDir()},
	}
	var executions atomic.Int32
	handler := server.inFlightSubmitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, fmt.Sprint(executions.Add(1)))
	}))
	for expected := int32(1); expected <= 2; expected++ {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader("action=save"))
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Body.String() != fmt.Sprint(expected) {
			t.Fatalf("completed request %d replayed stale response: status=%d body=%q", expected, response.Code, response.Body.String())
		}
	}
	if executions.Load() != 2 {
		t.Fatalf("handler ran %d times, want 2", executions.Load())
	}
}

func TestSubmitGuardKeyScopesIdentityPathAndBody(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader("save"))
	request.AddCookie(&http.Cookie{Name: "owner", Value: "owner-a"})
	base := submitGuardKey(request, []byte("body"))
	otherOwner := request.Clone(request.Context())
	otherOwner.Header.Set("Cookie", "owner=owner-b")
	otherPath := request.Clone(request.Context())
	otherPath.URL.Path = "/other"
	if base == submitGuardKey(otherOwner, []byte("body")) || base == submitGuardKey(otherPath, []byte("body")) || base == submitGuardKey(request, []byte("other")) {
		t.Fatal("submit guard key did not include identity, path, and body")
	}
}

func TestInFlightSubmitMiddlewareDoesNotCacheOneShotTokenSubmissions(t *testing.T) {
	for _, path := range []string{
		"/api/v1/server/auth/verify",
		"/server/auth/verify/token",
		"/server/auth/activate/token",
		"/server/auth/invite/user/token",
		"/orgs/invite/accept/token",
		"/orgs/acme/email/verify/token",
		"/server/auth/password/reset?token=secret",
	} {
		t.Run(path, func(t *testing.T) {
			server := &Server{cfg: &config.Config{}, submitGuard: newInFlightSubmitGuard(), applicationPaths: &paths.Paths{Temp: t.TempDir()}}
			var executions atomic.Int32
			handler := server.inFlightSubmitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, fmt.Sprint(executions.Add(1)))
			}))
			for range 2 {
				response := httptest.NewRecorder()
				request := httptest.NewRequest(http.MethodPost, path, strings.NewReader("token=secret"))
				handler.ServeHTTP(response, request)
				if response.Body.String() != fmt.Sprint(executions.Load()) {
					t.Fatalf("one-shot submission replayed a prior response: %q", response.Body.String())
				}
			}
			if executions.Load() != 2 {
				t.Fatalf("one-shot handler ran %d times, want 2", executions.Load())
			}
		})
	}
}
