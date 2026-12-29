package server

import (
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestI2PRetryBackoffCapsAtFiveMinutes(t *testing.T) {
	delay := 5 * time.Second
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 300 * time.Second, 300 * time.Second}
	for _, expected := range want {
		delay = nextI2PRetryDelay(delay)
		if delay != expected {
			t.Fatalf("next I2P retry delay = %s, want %s", delay, expected)
		}
	}
}

func TestI2PHealthOmitsCheckWhenDisabledOrUnavailable(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.I2P = config.DefaultI2PConfig()
	server := New(cfg, nil)
	server.setI2PState("disabled")
	network, check := server.i2pHealthSnapshot()
	if network.State != "disabled" || network.Enabled || check != "" {
		t.Fatalf("disabled I2P health = %+v check=%q", network, check)
	}
	enabled := config.Boolean(true)
	cfg.Server.I2P.Enabled = &enabled
	server.setI2PState("no_provider")
	network, check = server.i2pHealthSnapshot()
	if network.State != "no_provider" || network.Enabled || network.Running || network.Status != "disabled" || network.Provider != "none" || check != "" {
		t.Fatalf("no-provider I2P health = %+v check=%q", network, check)
	}
}
