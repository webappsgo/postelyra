package logger

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/postelyra/src/common"
)

// LokiConfig contains the credentials and bounded queue settings for a Loki sink.
type LokiConfig struct {
	Enabled       bool
	PushURL       string
	TenantID      string
	AuthType      string
	BearerToken   string
	Username      string
	Password      string
	Labels        map[string]string
	BatchSize     int
	FlushInterval time.Duration
	QueueCapacity int
	IncludeDebug  bool
}

// LokiDeliveryStatus is a local snapshot safe to expose from the metrics API.
type LokiDeliveryStatus struct {
	Enabled         bool
	State           string
	QueueDepth      int
	LastSuccessAt   *time.Time
	LastFailureCode *string
}

type remoteEvent struct {
	time  time.Time
	level string
	line  string
}

type remoteLoki struct {
	config LokiConfig
	queue  chan remoteEvent
	stop   chan struct{}
	done   chan struct{}
	client *http.Client

	mu              sync.RWMutex
	state           string
	pending         int
	lastSuccessAt   *time.Time
	lastFailureCode *string
}

var remoteDropped atomic.Uint64
var remoteDropObserver atomic.Pointer[func()]
var configuredRemoteSecrets atomic.Pointer[[]string]

// ConfigureLoki enables or disables the asynchronous Loki sink on the global logger.
func ConfigureLoki(cfg LokiConfig) error {
	if global == nil {
		return errors.New("logger is not initialized")
	}
	var next *remoteLoki
	if cfg.Enabled {
		created, err := newRemoteLoki(cfg)
		if err != nil {
			return err
		}
		next = created
	}
	global.mu.Lock()
	previous := global.remote
	global.remote = next
	global.mu.Unlock()
	if previous != nil {
		previous.close()
	}
	return nil
}

// SetRemoteDropObserver installs a callback for remote queue drops.
func SetRemoteDropObserver(observer func()) {
	if observer == nil {
		remoteDropObserver.Store(nil)
		return
	}
	remoteDropObserver.Store(&observer)
}

// RemoteDroppedEvents returns the process-wide count of dropped remote events.
func RemoteDroppedEvents() uint64 { return remoteDropped.Load() }

// SetRemoteLogSecrets replaces values scrubbed before an event reaches any sink.
func SetRemoteLogSecrets(values []string) {
	secrets := append([]string(nil), values...)
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	configuredRemoteSecrets.Store(&secrets)
}

func redactRemoteLine(value string) string {
	secrets := configuredRemoteSecrets.Load()
	if secrets == nil {
		return value
	}
	for _, secret := range *secrets {
		if secret != "" {
			value = strings.ReplaceAll(value, secret, "[REDACTED]")
		}
	}
	return value
}

func (l *Logger) forwardRemoteLocked(level, line string) {
	event := remoteEvent{time: time.Now(), level: level, line: redactRemoteLine(line)}
	dropped := l.remote != nil && l.remote.enqueue(event)
	dropped = l.remoteSyslog != nil && l.remoteSyslog.enqueue(event) || dropped
	if dropped && time.Since(l.remoteWarningAt) >= time.Minute {
		l.remoteWarningAt = time.Now()
		if l.serverLog != nil {
			if _, err := fmt.Fprintln(l.serverLog, l.formatText(time.Now().Format("2006-01-02 15:04:05"), WarnLevel, "remote log queue full; newest event dropped", nil)); err != nil {
				common.ReportCleanupError("write remote logging warning", err)
			}
		}
	}
}

// LokiStatus returns the current local queue and delivery snapshot.
func LokiStatus() LokiDeliveryStatus {
	if global == nil {
		return LokiDeliveryStatus{State: "disabled"}
	}
	global.mu.Lock()
	remote := global.remote
	global.mu.Unlock()
	if remote == nil {
		return LokiDeliveryStatus{State: "disabled"}
	}
	return remote.status()
}

func newRemoteLoki(cfg LokiConfig) (*remoteLoki, error) {
	parsed, err := url.ParseRequestURI(strings.TrimSpace(cfg.PushURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !strings.HasSuffix(strings.TrimRight(parsed.Path, "/"), "/loki/api/v1/push") {
		return nil, errors.New("loki push URL must be an HTTP(S) URL ending in /loki/api/v1/push")
	}
	if cfg.BatchSize < 1 || cfg.BatchSize > 10000 || cfg.QueueCapacity < cfg.BatchSize || cfg.FlushInterval <= 0 {
		return nil, errors.New("invalid Loki batching or queue settings")
	}
	switch cfg.AuthType {
	case "none":
	case "bearer":
		if strings.TrimSpace(cfg.BearerToken) == "" {
			return nil, errors.New("loki bearer token is required")
		}
	case "basic":
		if strings.TrimSpace(cfg.Username) == "" || cfg.Password == "" {
			return nil, errors.New("loki basic username and password are required")
		}
	default:
		return nil, errors.New("loki auth type must be none, bearer, or basic")
	}
	labels := make(map[string]string, len(cfg.Labels))
	for key, value := range cfg.Labels {
		key = strings.TrimSpace(key)
		if key == "" || strings.ContainsAny(key, " \t\r\n{}=,") || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n\x00") {
			return nil, errors.New("invalid Loki label")
		}
		labels[key] = value
	}
	if len(labels) == 0 {
		labels["service"] = "postelyra"
	}
	cfg.Labels = labels
	remote := &remoteLoki{config: cfg, queue: make(chan remoteEvent, cfg.QueueCapacity), stop: make(chan struct{}), done: make(chan struct{}), client: &http.Client{Timeout: 10 * time.Second}, state: "idle"}
	go remote.run()
	return remote, nil
}

func (r *remoteLoki) enqueue(event remoteEvent) bool {
	if event.level == "debug" && !r.config.IncludeDebug {
		return false
	}
	for _, secret := range []string{r.config.BearerToken, r.config.Username, r.config.Password} {
		if secret != "" {
			event.line = strings.ReplaceAll(event.line, secret, "[REDACTED]")
		}
	}
	select {
	case r.queue <- event:
		return false
	default:
		remoteDropped.Add(1)
		if observer := remoteDropObserver.Load(); observer != nil && *observer != nil {
			(*observer)()
		}
		r.setFailure("queue_full")
		return true
	}
}

func (r *remoteLoki) run() {
	defer close(r.done)
	ticker := time.NewTicker(r.config.FlushInterval)
	defer ticker.Stop()
	pending := make([]remoteEvent, 0, r.config.BatchSize)
	for {
		select {
		case <-r.stop:
			return
		case <-ticker.C:
			if len(pending) > 0 {
				r.deliver(pending)
				r.setPending(0)
				pending = make([]remoteEvent, 0, r.config.BatchSize)
			}
		case event := <-r.queue:
			pending = append(pending, event)
			r.setPending(len(pending))
			if len(pending) >= r.config.BatchSize {
				r.deliver(pending)
				r.setPending(0)
				pending = make([]remoteEvent, 0, r.config.BatchSize)
			}
		}
	}
}

func (r *remoteLoki) deliver(batch []remoteEvent) {
	r.setState("sending")
	wait := 250 * time.Millisecond
	for {
		err := r.send(batch)
		if err == nil {
			now := time.Now().UTC()
			r.mu.Lock()
			r.state, r.lastSuccessAt, r.lastFailureCode = "idle", &now, nil
			r.mu.Unlock()
			return
		}
		failureCode := classifyRemoteError(err)
		r.setFailure(failureCode)
		if !shouldRetryRemoteError(err) {
			return
		}
		select {
		case <-r.stop:
			return
		case <-time.After(wait):
		}
		if wait < 30*time.Second {
			wait *= 2
			if wait > 30*time.Second {
				wait = 30 * time.Second
			}
		}
	}
}

func (r *remoteLoki) send(batch []remoteEvent) error {
	labels := make(map[string]string, len(r.config.Labels))
	for key, value := range r.config.Labels {
		labels[key] = value
	}
	type stream struct {
		Stream map[string]string `json:"stream"`
		Values [][2]string       `json:"values"`
	}
	values := make([][2]string, 0, len(batch))
	for _, event := range batch {
		values = append(values, [2]string{fmt.Sprint(event.time.UnixNano()), event.line})
	}
	body, err := json.Marshal(struct {
		Streams []stream `json:"streams"`
	}{Streams: []stream{{Stream: labels, Values: values}}})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, r.config.PushURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	if r.config.TenantID != "" {
		request.Header.Set("X-Scope-OrgID", r.config.TenantID)
	}
	switch r.config.AuthType {
	case "bearer":
		request.Header.Set("Authorization", "Bearer "+r.config.BearerToken)
	case "basic":
		request.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(r.config.Username+":"+r.config.Password)))
	}
	response, err := r.client.Do(request)
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(response.Body, "close remote Loki response")
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return remoteStatusError(response.StatusCode)
	}
	return nil
}

type remoteStatusError int

func (e remoteStatusError) Error() string { return fmt.Sprintf("remote sink returned HTTP %d", int(e)) }

func shouldRetryRemoteError(err error) bool {
	var status remoteStatusError
	if errors.As(err, &status) {
		code := int(status)
		return code == http.StatusTooManyRequests || code >= 500
	}
	return true
}

func classifyRemoteError(err error) string {
	var status remoteStatusError
	if errors.As(err, &status) {
		switch int(status) {
		case http.StatusUnauthorized, http.StatusForbidden:
			return "unauthorized"
		case http.StatusTooManyRequests:
			return "rate_limited"
		default:
			return "invalid_response"
		}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	return "connection"
}

func (r *remoteLoki) setState(state string) {
	r.mu.Lock()
	r.state = state
	r.mu.Unlock()
}

func (r *remoteLoki) setPending(pending int) {
	r.mu.Lock()
	r.pending = pending
	r.mu.Unlock()
}

func (r *remoteLoki) setFailure(code string) {
	r.mu.Lock()
	r.state = "error"
	r.lastFailureCode = &code
	r.mu.Unlock()
}

func (r *remoteLoki) status() LokiDeliveryStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var success *time.Time
	if r.lastSuccessAt != nil {
		value := *r.lastSuccessAt
		success = &value
	}
	var failure *string
	if r.lastFailureCode != nil {
		value := *r.lastFailureCode
		failure = &value
	}
	return LokiDeliveryStatus{Enabled: true, State: r.state, QueueDepth: len(r.queue) + r.pending, LastSuccessAt: success, LastFailureCode: failure}
}

func (r *remoteLoki) close() {
	close(r.stop)
	<-r.done
}
