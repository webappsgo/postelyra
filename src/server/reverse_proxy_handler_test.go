package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestReverseProxyHandlerPreservesRequestAndReplacesForwardingHeaders(t *testing.T) {
	type observedRequest struct {
		method string
		uri    string
		body   string
		host   string
		proto  string
		forIP  string
		realIP string
	}
	observed := make(chan observedRequest, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read upstream request body: %v", err)
		}
		observed <- observedRequest{
			method: r.Method, uri: r.RequestURI, body: string(body),
			host: r.Header.Get("X-Forwarded-Host"), proto: r.Header.Get("X-Forwarded-Proto"),
			forIP: r.Header.Get("X-Forwarded-For"), realIP: r.Header.Get("X-Real-IP"),
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "upstream response")
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse test upstream URL: %v", err)
	}
	transport := newReverseProxyTransport()
	handler := newReverseProxyHandler(target, transport, "app.example.net:443", "192.0.2.25", 1<<20)
	request := httptest.NewRequest(http.MethodPost, "https://app.example.net/path/kept?query=kept", strings.NewReader("message body"))
	request.RemoteAddr = "192.0.2.25:43210"
	request.Header.Set("Forwarded", "for=198.51.100.8;proto=http")
	request.Header.Set("X-Forwarded-For", "198.51.100.8")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "upstream response" || !response.Flushed {
		t.Fatalf("proxy response = %d %q", response.Code, response.Body.String())
	}
	got := <-observed
	want := observedRequest{
		method: http.MethodPost, uri: "/path/kept?query=kept", body: "message body",
		host: "app.example.net:443", proto: "https", forIP: "192.0.2.25", realIP: "192.0.2.25",
	}
	if got != want {
		t.Fatalf("upstream request = %#v, want %#v", got, want)
	}
}

func TestReverseProxyPreservesEndToEndResponseAndRemovesHopByHopHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-End-To-End", "preserved")
		w.Header().Set("Connection", "X-Internal-Hop")
		w.Header().Set("X-Internal-Hop", "removed")
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, "accepted upstream body")
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse test upstream URL: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://app.example.net/status", nil)
	response := httptest.NewRecorder()
	newReverseProxyHandler(target, newReverseProxyTransport(), "app.example.net", "192.0.2.25", 1<<20).ServeHTTP(response, request)

	if response.Code != http.StatusAccepted || response.Body.String() != "accepted upstream body" {
		t.Fatalf("proxy response = %d %q, want %d and upstream body", response.Code, response.Body.String(), http.StatusAccepted)
	}
	if got := response.Header().Get("X-End-To-End"); got != "preserved" {
		t.Fatalf("end-to-end response header = %q, want preserved", got)
	}
	for _, header := range []string{"Connection", "X-Internal-Hop"} {
		if got := response.Header().Get(header); got != "" {
			t.Errorf("hop-by-hop response header %s = %q, want removed", header, got)
		}
	}
}

func TestReverseProxyPreservesRequestTargetEscapingAndDotSegments(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{name: "encoded reserved slash and dot segment", path: "/a/%2e%2e/b?x=%2F"},
		{name: "literal dot segments", path: "/a/../b?x=../y"},
		{name: "repeated percent encoding", path: "/a/%252e%252e/b?q=%2f"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			observed := make(chan string, 1)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				observed <- r.RequestURI
				w.WriteHeader(http.StatusNoContent)
			}))
			defer upstream.Close()
			target, err := url.Parse(upstream.URL)
			if err != nil {
				t.Fatalf("parse test upstream URL: %v", err)
			}
			request := httptest.NewRequest(http.MethodGet, "https://app.example.net"+test.path, nil)
			response := httptest.NewRecorder()
			newReverseProxyHandler(target, newReverseProxyTransport(), "app.example.net", "192.0.2.25", 1<<20).ServeHTTP(response, request)
			if response.Code != http.StatusNoContent {
				t.Fatalf("proxy response = %d %q", response.Code, response.Body.String())
			}
			if got := <-observed; got != test.path {
				t.Fatalf("upstream request target = %q, want %q", got, test.path)
			}
		})
	}
}

func TestReverseProxyRejectsChunkedBodyBeyondLimit(t *testing.T) {
	upstreamBytes := make(chan int64, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count, _ := io.Copy(io.Discard, r.Body)
		upstreamBytes <- count
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse test upstream URL: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://app.example.net/upload", strings.NewReader("123456"))
	request.ContentLength = -1
	request.TransferEncoding = []string{"chunked"}
	response := httptest.NewRecorder()
	newReverseProxyHandler(target, newReverseProxyTransport(), "app.example.net", "192.0.2.25", 5).ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized chunked request status = %d, want 413 (%s)", response.Code, response.Body.String())
	}
	select {
	case count := <-upstreamBytes:
		if count > 5 {
			t.Fatalf("upstream received %d bytes, exceeding the 5-byte limit", count)
		}
	case <-time.After(time.Second):
		t.Fatal("the upstream did not finish reading the bounded request")
	}
}

type proxyDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *proxyDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	return nil
}

func TestProxyStreamingResponseWriterRefreshesWriteDeadline(t *testing.T) {
	response := &proxyDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	writer := &proxyStreamingResponseWriter{ResponseWriter: response, writeTimeout: time.Minute}
	writer.WriteHeader(http.StatusOK)
	if _, err := writer.Write([]byte("first chunk")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := writer.FlushError(); err != nil {
		t.Fatalf("FlushError: %v", err)
	}
	if len(response.deadlines) != 3 {
		t.Fatalf("write deadline refresh count = %d, want 3", len(response.deadlines))
	}
	for _, deadline := range response.deadlines {
		if !deadline.After(time.Now()) {
			t.Fatalf("write deadline is not in the future: %v", deadline)
		}
	}
	if !response.Flushed {
		t.Fatal("stream flush did not reach the response writer")
	}
}
