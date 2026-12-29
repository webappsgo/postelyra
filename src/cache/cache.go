package cache

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/webappsgo/postelyra/src/config"
	appmetrics "github.com/webappsgo/postelyra/src/server/metrics"
)

var ErrDisabled = errors.New("cache is disabled")
var ErrMiss = errors.New("cache key not found")

type memoryValue struct {
	value     string
	expiresAt time.Time
}

// Client provides memory and Valkey/Redis cache operations.
type Client struct {
	remote   redis.UniversalClient
	values   map[string]memoryValue
	mu       sync.RWMutex
	prefix   string
	ttl      time.Duration
	disabled bool
	metrics  *appmetrics.Metrics
}

// SetMetrics attaches process metrics to cache operations.
func (c *Client) SetMetrics(metrics *appmetrics.Metrics) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.metrics = metrics
	c.mu.Unlock()
}

func (c *Client) recordHit(found bool) {
	c.mu.RLock()
	metrics := c.metrics
	c.mu.RUnlock()
	if metrics == nil {
		return
	}
	if found {
		metrics.RecordCacheHit("application")
	} else {
		metrics.RecordCacheMiss("application")
	}
}

// New validates and connects the configured cache backend.
func New(settings config.CacheConfig, configDirectories ...string) (*Client, error) {
	client := &Client{values: make(map[string]memoryValue), prefix: settings.Prefix}
	if client.prefix == "" {
		client.prefix = "postelyra:"
	}
	if settings.TTL != "" {
		ttl, err := time.ParseDuration(settings.TTL)
		if err != nil || ttl <= 0 {
			return nil, errors.New("cache ttl must be a positive duration")
		}
		client.ttl = ttl
	} else {
		client.ttl = time.Hour
	}
	switch strings.ToLower(strings.TrimSpace(settings.Type)) {
	case "", "memory":
		return client, nil
	case "none":
		client.disabled = true
		return client, nil
	case "valkey", "redis":
	default:
		return nil, fmt.Errorf("unsupported cache type %q", settings.Type)
	}
	configDirectory := ""
	if len(configDirectories) > 0 {
		configDirectory = configDirectories[0]
	}
	options, clusterOptions, err := redisOptions(settings, configDirectory)
	if err != nil {
		return nil, err
	}
	if clusterOptions != nil {
		client.remote = redis.NewClusterClient(clusterOptions)
	} else {
		client.remote = redis.NewClient(options)
	}
	return client, nil
}

func redisOptions(settings config.CacheConfig, configDirectory string) (*redis.Options, *redis.ClusterOptions, error) {
	timeout, err := time.ParseDuration(settings.Timeout)
	if err != nil || timeout <= 0 {
		timeout = 5 * time.Second
	}
	poolSize := settings.PoolSize
	if poolSize <= 0 {
		poolSize = 10
	}
	minIdle := settings.MinIdle
	if minIdle < 0 {
		minIdle = 0
	}
	var options *redis.Options
	if strings.TrimSpace(settings.URL) != "" {
		rawURL := strings.TrimSpace(settings.URL)
		parsed, err := url.Parse(rawURL)
		if err != nil {
			return nil, nil, errors.New("cache URL is invalid")
		}
		if parsed.Scheme == "unix" {
			if !filepath.IsAbs(parsed.Path) || parsed.Path == "/" {
				return nil, nil, errors.New("cache unix socket URL must contain an absolute socket path")
			}
			options = &redis.Options{Network: "unix", Addr: filepath.Clean(parsed.Path)}
		} else {
			rawURL = strings.Replace(rawURL, "valkey://", "redis://", 1)
			rawURL = strings.Replace(rawURL, "valkeys://", "rediss://", 1)
			options, err = redis.ParseURL(rawURL)
			if err != nil {
				return nil, nil, errors.New("cache URL is invalid")
			}
		}
	} else {
		host := strings.TrimSpace(settings.Host)
		if strings.HasPrefix(host, "unix://") {
			socketPath := strings.TrimPrefix(host, "unix://")
			if !filepath.IsAbs(socketPath) || socketPath == "/" {
				return nil, nil, errors.New("cache unix socket host must contain an absolute socket path")
			}
			options = &redis.Options{Network: "unix", Addr: filepath.Clean(socketPath), Username: settings.Username, Password: settings.Password, DB: settings.DB}
		} else {
			options = &redis.Options{Network: "tcp", Addr: net.JoinHostPort(host, strconv.Itoa(settings.Port)), Username: settings.Username, Password: settings.Password, DB: settings.DB}
		}
	}
	if options.PoolSize == 0 {
		options.PoolSize = poolSize
		options.MinIdleConns = minIdle
	}
	options.DialTimeout = timeout
	options.ReadTimeout = timeout
	options.WriteTimeout = timeout
	if bool(settings.TLS) || options.TLSConfig != nil || settings.TLSCA != "" || settings.TLSCert != "" || settings.TLSKey != "" {
		tlsSettings := &tls.Config{MinVersion: tls.VersionTLS12}
		if options.TLSConfig != nil {
			tlsSettings = options.TLSConfig.Clone()
		}
		skipVerify := true
		if settings.TLSSkipVerify != nil {
			skipVerify = bool(*settings.TLSSkipVerify)
		}
		if settings.TLSCA != "" {
			skipVerify = false
			caPath, err := cacheTLSPath(configDirectory, settings.TLSCA, false)
			if err != nil {
				return nil, nil, err
			}
			pem, err := os.ReadFile(caPath)
			if err != nil {
				return nil, nil, fmt.Errorf("read cache CA certificate: %w", err)
			}
			roots, err := x509.SystemCertPool()
			if err != nil || roots == nil {
				roots = x509.NewCertPool()
			}
			if !roots.AppendCertsFromPEM(pem) {
				return nil, nil, errors.New("cache CA file contains no certificates")
			}
			tlsSettings.RootCAs = roots
		}
		if settings.TLSCert != "" || settings.TLSKey != "" {
			if settings.TLSCert == "" || settings.TLSKey == "" {
				return nil, nil, errors.New("cache client certificate and key must be configured together")
			}
			certPath, err := cacheTLSPath(configDirectory, settings.TLSCert, false)
			if err != nil {
				return nil, nil, err
			}
			keyPath, err := cacheTLSPath(configDirectory, settings.TLSKey, true)
			if err != nil {
				return nil, nil, err
			}
			certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				return nil, nil, fmt.Errorf("load cache client certificate: %w", err)
			}
			tlsSettings.Certificates = []tls.Certificate{certificate}
		}
		tlsSettings.InsecureSkipVerify = skipVerify
		options.TLSConfig = tlsSettings
	}
	if strings.TrimSpace(settings.Password) != "" && options.Password == "" {
		options.Password = settings.Password
	}
	if strings.TrimSpace(settings.Username) != "" && options.Username == "" {
		options.Username = settings.Username
	}
	if settings.DB != 0 && options.DB == 0 {
		options.DB = settings.DB
	}
	if bool(settings.Cluster) {
		addrs := make([]string, 0, len(settings.ClusterNodes))
		for _, address := range settings.ClusterNodes {
			if strings.TrimSpace(address) != "" {
				addrs = append(addrs, strings.TrimSpace(address))
			}
		}
		if len(addrs) == 0 {
			if options.Network == "unix" {
				return nil, nil, errors.New("cache cluster requires at least one node address")
			}
			addrs = []string{options.Addr}
		}
		cluster := &redis.ClusterOptions{Addrs: addrs, Username: options.Username, Password: options.Password, PoolSize: options.PoolSize, MinIdleConns: options.MinIdleConns, DialTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout, TLSConfig: options.TLSConfig}
		return nil, cluster, nil
	}
	return options, nil, nil
}

func cacheTLSPath(configDirectory, name string, privateKey bool) (string, error) {
	if configDirectory == "" {
		return "", errors.New("cache TLS files require a config directory")
	}
	clean := filepath.Clean(name)
	if filepath.IsAbs(name) || clean == "." || clean == ".." || strings.ContainsAny(clean, `/\\`) {
		return "", errors.New("cache TLS file must be a name inside config_dir/ssl")
	}
	base := filepath.Join(configDirectory, "ssl")
	baseInfo, err := os.Lstat(base)
	if err != nil || !baseInfo.IsDir() || baseInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("cache TLS directory must be a real directory")
	}
	path := filepath.Join(base, clean)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("cache TLS file must be an existing regular file")
	}
	if privateKey && info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("cache TLS private key permissions must be 0600 or stricter")
	}
	return path, nil
}

// Get retrieves a cached string value.
func (c *Client) Get(ctx context.Context, key string) (string, error) {
	if c == nil {
		return "", ErrDisabled
	}
	if c.disabled {
		c.recordHit(false)
		return "", ErrMiss
	}
	key = c.prefix + key
	if c.remote != nil {
		value, err := c.remote.Get(ctx, key).Result()
		if errors.Is(err, redis.Nil) {
			c.recordHit(false)
			return "", ErrMiss
		}
		c.recordHit(err == nil)
		return value, err
	}
	c.mu.RLock()
	item, ok := c.values[key]
	c.mu.RUnlock()
	if !ok {
		c.recordHit(false)
		return "", ErrMiss
	}
	if !item.expiresAt.IsZero() && time.Now().After(item.expiresAt) {
		c.mu.Lock()
		delete(c.values, key)
		c.mu.Unlock()
		c.recordHit(false)
		return "", ErrMiss
	}
	c.recordHit(true)
	return item.value, nil
}

// Set stores a string value for the supplied duration or configured default TTL.
func (c *Client) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if c == nil {
		return ErrDisabled
	}
	if c.disabled {
		return nil
	}
	if ttl <= 0 {
		ttl = c.ttl
	}
	key = c.prefix + key
	if c.remote != nil {
		return c.remote.Set(ctx, key, value, ttl).Err()
	}
	c.mu.Lock()
	c.values[key] = memoryValue{value: value, expiresAt: time.Now().Add(ttl)}
	c.mu.Unlock()
	return nil
}

// Delete removes a cached key.
func (c *Client) Delete(ctx context.Context, key string) error {
	if c == nil {
		return ErrDisabled
	}
	if c.disabled {
		return nil
	}
	key = c.prefix + key
	if c.remote != nil {
		return c.remote.Del(ctx, key).Err()
	}
	c.mu.Lock()
	delete(c.values, key)
	c.mu.Unlock()
	return nil
}

// Check runs an isolated SET, GET, and DEL health probe on the shared probe key.
func (c *Client) Check(ctx context.Context) error {
	if c == nil {
		return ErrDisabled
	}
	if c.disabled {
		return nil
	}
	var randomValue [24]byte
	if _, err := rand.Read(randomValue[:]); err != nil {
		return fmt.Errorf("generate cache probe token: %w", err)
	}
	token := hex.EncodeToString(randomValue[:])
	key := c.prefix + "healthz:probe"
	for {
		acquired, err := c.setProbeLock(ctx, key, token, 5*time.Second)
		if err != nil {
			return err
		}
		if acquired {
			break
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		_ = c.deleteProbeLock(cleanupCtx, key, token)
	}()
	value, err := c.Get(ctx, "healthz:probe")
	if err != nil {
		return err
	}
	if value != token {
		return errors.New("cache health probe returned a different value")
	}
	return nil
}

func (c *Client) setProbeLock(ctx context.Context, key, token string, ttl time.Duration) (bool, error) {
	if c.remote != nil {
		return c.remote.SetNX(ctx, key, token, ttl).Result()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if current, ok := c.values[key]; ok && (current.expiresAt.IsZero() || time.Now().Before(current.expiresAt)) {
		return false, nil
	}
	c.values[key] = memoryValue{value: token, expiresAt: time.Now().Add(ttl)}
	return true, nil
}

func (c *Client) deleteProbeLock(ctx context.Context, key, token string) error {
	if c.remote != nil {
		const script = `if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("DEL", KEYS[1]) else return 0 end`
		return redis.NewScript(script).Run(ctx, c.remote, []string{key}, token).Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if current, ok := c.values[key]; ok && current.value == token {
		delete(c.values, key)
	}
	return nil
}

// Ping checks the cache backend availability.
func (c *Client) Ping(ctx context.Context) error {
	if c == nil {
		return ErrDisabled
	}
	if c.disabled {
		return nil
	}
	if c.remote == nil {
		return nil
	}
	return c.remote.Ping(ctx).Err()
}

// Close releases the remote cache connection pool.
func (c *Client) Close() error {
	if c == nil || c.remote == nil {
		return nil
	}
	return c.remote.Close()
}
