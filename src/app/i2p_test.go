package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestReadI2PHealthStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"features":{"i2p":{"state":"running","provider":"i2pd"}}}`))
	}))
	defer server.Close()
	state, provider := readI2PHealthStatus(server.URL)
	if state != "running" || provider != "i2pd" {
		t.Fatalf("I2P health snapshot = %q (%q)", state, provider)
	}
}
