package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestHTTPServerHandoffKeepsListenerBound(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handoff := newListenerHandoff(listener)
	defer func() { _ = handoff.close() }()
	address := listener.Addr().String()
	entered, release := make(chan struct{}), make(chan struct{})
	start := func(body string, hold bool) *http.Server {
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if hold {
				close(entered)
				<-release
			}
			_, _ = io.WriteString(w, body)
		})}
		go func() { _ = server.Serve(handoff.view()) }()
		return server
	}
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	fetch := func(expected string) {
		response, err := client.Get("http://" + address)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != expected {
			t.Fatalf("response = %q, want %q", data, expected)
		}
	}
	first := start("first", true)
	firstResponse := make(chan error, 1)
	go func() {
		response, err := client.Get("http://" + address)
		if err != nil {
			firstResponse <- err
			return
		}
		defer func() { _ = response.Body.Close() }()
		data, err := io.ReadAll(response.Body)
		if err == nil && string(data) != "first" {
			err = fmt.Errorf("response = %q, want first", data)
		}
		firstResponse <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first server did not receive the request")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	shutdown := make(chan error, 1)
	go func() { shutdown <- first.Shutdown(ctx) }()
	close(release)
	if err := <-firstResponse; err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := <-shutdown; err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	second := start("second", false)
	fetch("second")
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := second.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestListenerHandoffCloseClosesUnservedConnections(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handoff := newListenerHandoff(listener)
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		_ = handoff.close()
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	deadline := time.Now().Add(time.Second)
	for len(handoff.accepted) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(handoff.accepted) == 0 {
		_ = handoff.close()
		t.Fatal("handoff did not accept the client connection")
	}
	if err := handoff.close(); err != nil {
		t.Fatalf("close listener handoff: %v", err)
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 1)
	if _, err := client.Read(buffer); err == nil {
		t.Fatal("unserved accepted connection remained open after shutdown")
	}
}
