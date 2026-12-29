package cache

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/webappsgo/postelyra/src/config"
	appmetrics "github.com/webappsgo/postelyra/src/server/metrics"
)

func TestMemoryCacheGetSetDelete(t *testing.T) {
	metrics, err := appmetrics.New(appmetrics.Options{ProjectName: "postelyra"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(config.CacheConfig{Type: "memory", Prefix: "test:"})
	if err != nil {
		t.Fatal(err)
	}
	client.SetMetrics(metrics)
	ctx := context.Background()
	if _, err := client.Get(ctx, "missing"); err != ErrMiss {
		t.Fatalf("Get missing = %v, want ErrMiss", err)
	}
	if err := client.Set(ctx, "key", "value", time.Minute); err != nil {
		t.Fatal(err)
	}
	if got, err := client.Get(ctx, "key"); err != nil || got != "value" {
		t.Fatalf("Get key = %q, %v; want value", got, err)
	}
	if err := client.Delete(ctx, "key"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get(ctx, "key"); err != ErrMiss {
		t.Fatalf("Get deleted key = %v, want ErrMiss", err)
	}
	if got := testutil.ToFloat64(metrics.CacheHits.WithLabelValues("application")); got != 1 {
		t.Errorf("cache hits = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.CacheMisses.WithLabelValues("application")); got != 2 {
		t.Errorf("cache misses = %v, want 2", got)
	}
}

func TestDisabledCacheIsNoop(t *testing.T) {
	client, err := New(config.CacheConfig{Type: "none"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := client.Get(ctx, "key"); err != ErrMiss {
		t.Fatalf("Get disabled cache = %v, want ErrMiss", err)
	}
	if err := client.Set(ctx, "key", "value", 0); err != nil {
		t.Fatalf("Set disabled cache: %v", err)
	}
	if err := client.Delete(ctx, "key"); err != nil {
		t.Fatalf("Delete disabled cache: %v", err)
	}
}

func TestNewRemoteCacheDoesNotRequireBackendDuringStartup(t *testing.T) {
	client, err := New(config.CacheConfig{
		Type:    "redis",
		Host:    "127.0.0.1",
		Port:    1,
		Timeout: "50ms",
	})
	if err != nil {
		t.Fatalf("New rejected an unavailable optional backend: %v", err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := client.Ping(ctx); err == nil {
		t.Fatal("Ping succeeded without a cache backend")
	}
}

func TestProbeSerializesSharedKeyAndDeletesIt(t *testing.T) {
	client, err := New(config.CacheConfig{Type: "memory", Prefix: "shared:"})
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	errorsFound := make(chan error, 12)
	for range 12 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			errorsFound <- client.Check(ctx)
		}()
	}
	workers.Wait()
	close(errorsFound)
	for err := range errorsFound {
		if err != nil {
			t.Errorf("cache probe: %v", err)
		}
	}
	if _, err := client.Get(context.Background(), "healthz:probe"); err != ErrMiss {
		t.Fatalf("probe key remains after checks: %v", err)
	}
}

func TestCacheConfigurationValidationAndMemoryExpiry(t *testing.T) {
	if _, err := New(config.CacheConfig{Type: "unknown"}); err == nil {
		t.Fatal("New accepted an unsupported cache type")
	}
	if _, err := New(config.CacheConfig{Type: "memory", TTL: "0s"}); err == nil {
		t.Fatal("New accepted a non-positive default TTL")
	}
	if _, err := New(config.CacheConfig{Type: "memory", TTL: "invalid"}); err == nil {
		t.Fatal("New accepted an invalid default TTL")
	}
	client, err := New(config.CacheConfig{Type: "memory", Prefix: "expires:", TTL: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	if got := client.ttl; got != time.Hour {
		t.Fatalf("configured TTL = %s, want 1h", got)
	}
	if err := client.Set(context.Background(), "default", "value", 0); err != nil {
		t.Fatal(err)
	}
	if got, err := client.Get(context.Background(), "default"); err != nil || got != "value" {
		t.Fatalf("default TTL Get() = %q, %v", got, err)
	}
	client.mu.Lock()
	client.values["expires:old"] = memoryValue{value: "expired", expiresAt: time.Now().Add(-time.Second)}
	client.mu.Unlock()
	if _, err := client.Get(context.Background(), "old"); err != ErrMiss {
		t.Fatalf("expired Get() error = %v, want ErrMiss", err)
	}
	client.mu.RLock()
	_, retained := client.values["expires:old"]
	client.mu.RUnlock()
	if retained {
		t.Fatal("expired cache entry was not removed")
	}
}

func TestNilCacheClientReturnsDisabled(t *testing.T) {
	var client *Client
	if _, err := client.Get(context.Background(), "key"); err != ErrDisabled {
		t.Fatalf("nil Get() error = %v, want ErrDisabled", err)
	}
	if err := client.Set(context.Background(), "key", "value", time.Minute); err != ErrDisabled {
		t.Fatalf("nil Set() error = %v, want ErrDisabled", err)
	}
	if err := client.Delete(context.Background(), "key"); err != ErrDisabled {
		t.Fatalf("nil Delete() error = %v, want ErrDisabled", err)
	}
	if err := client.Check(context.Background()); err != ErrDisabled {
		t.Fatalf("nil Check() error = %v, want ErrDisabled", err)
	}
	if err := client.Ping(context.Background()); err != ErrDisabled {
		t.Fatalf("nil Ping() error = %v, want ErrDisabled", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("nil Close(): %v", err)
	}
}

func TestRedisOptionsBuildsURLAndClusterSettings(t *testing.T) {
	options, cluster, err := redisOptions(config.CacheConfig{URL: "valkey://operator:secret@cache.example.test:6380/3"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if cluster != nil || options == nil || options.Addr != "cache.example.test:6380" || options.Username != "operator" || options.Password != "secret" || options.DB != 3 {
		t.Fatalf("Valkey URL options = %#v, cluster=%#v", options, cluster)
	}
	if options.PoolSize != 10 {
		t.Fatalf("default pool size = %d, want 10", options.PoolSize)
	}
	options, cluster, err = redisOptions(config.CacheConfig{URL: "unix:///var/run/valkey.sock", Cluster: config.Boolean(true)}, "")
	if err == nil || options != nil || cluster != nil {
		t.Fatalf("Unix cluster without node addresses = %#v, %#v, %v; want error", options, cluster, err)
	}
	_, cluster, err = redisOptions(config.CacheConfig{Host: "cache.example.test", Port: 6379, Cluster: config.Boolean(true), ClusterNodes: []string{" cache-1:6379 ", "", "cache-2:6379"}, PoolSize: 20, MinIdle: 2}, "")
	if err != nil || cluster == nil || len(cluster.Addrs) != 2 || cluster.PoolSize != 20 || cluster.MinIdleConns != 2 {
		t.Fatalf("cluster options = %#v, err=%v", cluster, err)
	}
	_, cluster, err = redisOptions(config.CacheConfig{Host: "cache.example.test", Port: 6379, Cluster: config.Boolean(true)}, "")
	if err != nil || cluster == nil || len(cluster.Addrs) != 1 || cluster.Addrs[0] != "cache.example.test:6379" {
		t.Fatalf("default cluster address = %#v, err=%v", cluster, err)
	}
}

func TestRedisOptionsUsesCacheHostUnixSocketAndSeparateCredentials(t *testing.T) {
	options, cluster, err := redisOptions(config.CacheConfig{Host: "unix:///run/valkey/valkey.sock", Port: 6380, Username: "operator", Password: "secret", DB: 4}, "")
	if err != nil || cluster != nil || options == nil {
		t.Fatalf("redisOptions() = %#v, %#v, %v", options, cluster, err)
	}
	if options.Network != "unix" || options.Addr != "/run/valkey/valkey.sock" || options.Username != "operator" || options.Password != "secret" || options.DB != 4 {
		t.Fatalf("Unix socket options = %#v", options)
	}
	for _, host := range []string{"unix:///", "unix://relative.sock"} {
		if _, _, err := redisOptions(config.CacheConfig{Host: host}, ""); err == nil {
			t.Errorf("redisOptions accepted invalid socket host %q", host)
		}
	}
}

func TestRedisOptionsRejectsInvalidURLsAndTLSFiles(t *testing.T) {
	for _, rawURL := range []string{"http://cache.example.test", "unix:///", "unix://relative.sock"} {
		if _, _, err := redisOptions(config.CacheConfig{URL: rawURL}, ""); err == nil {
			t.Errorf("redisOptions accepted URL %q", rawURL)
		}
	}
	if _, _, err := redisOptions(config.CacheConfig{TLSCert: "client.crt"}, t.TempDir()); err == nil || !strings.Contains(err.Error(), "configured together") {
		t.Fatalf("TLS certificate without key error = %v", err)
	}
	if _, _, err := redisOptions(config.CacheConfig{TLSCA: "../outside.pem"}, t.TempDir()); err == nil {
		t.Fatal("redisOptions accepted a TLS CA path traversal")
	}
	if _, _, err := redisOptions(config.CacheConfig{TLSCA: "ca.pem"}, t.TempDir()); err == nil {
		t.Fatal("redisOptions accepted a missing TLS directory")
	}
	configDirectory := t.TempDir()
	sslDirectory := filepath.Join(configDirectory, "ssl")
	if err := os.Mkdir(sslDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sslDirectory, "ca.pem"), []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := redisOptions(config.CacheConfig{TLSCA: "ca.pem"}, configDirectory); err == nil || !strings.Contains(err.Error(), "no certificates") {
		t.Fatalf("invalid CA error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(sslDirectory, "client.key"), []byte("private"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := cacheTLSPath(configDirectory, "client.key", true); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("private-key permission error = %v", err)
	}
	if _, err := cacheTLSPath(configDirectory, "../ca.pem", false); err == nil {
		t.Fatal("cacheTLSPath accepted a traversal")
	}
	if err := os.Remove(filepath.Join(sslDirectory, "ca.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(sslDirectory, "client.key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(sslDirectory); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(configDirectory, sslDirectory); err != nil {
		t.Fatal(err)
	}
	if _, err := cacheTLSPath(configDirectory, "ca.pem", false); err == nil {
		t.Fatal("cacheTLSPath accepted a symlink SSL directory")
	}
}
