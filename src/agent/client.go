package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"runtime"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/mailrelay"
)

type Client struct {
	Config Config
	Token  string
	HTTP   *http.Client
}

type APIResponse struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error string          `json:"error"`
}

type Enrollment struct {
	AgentID    string `json:"agent_id"`
	Name       string `json:"name"`
	Scope      string `json:"scope"`
	KeyID      string `json:"kid"`
	PublicKey  string `json:"public_key"`
	ServerTime string `json:"server_time"`
}

type HealthResponse struct {
	Cluster struct {
		Primary string   `json:"primary"`
		Nodes   []string `json:"nodes"`
	} `json:"cluster"`
}

type MailHandoffAcknowledgement struct {
	AgentID     string `json:"agent_id"`
	QueueID     string `json:"queue_id"`
	Disposition string `json:"disposition"`
}

func NewClient(cfg Config, token string) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	timeout, _ := time.ParseDuration(cfg.Server.Timeout)
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, Proxy: http.ProxyFromEnvironment}
	return &Client{Config: cfg, Token: token, HTTP: &http.Client{Timeout: timeout, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *Client) scopeBase() (string, error) {
	if strings.TrimSpace(c.Config.Server.Primary) == "" {
		return "", errors.New("server.primary is required")
	}
	base := strings.TrimRight(c.Config.Server.Primary, "/") + "/api/" + c.Config.Server.APIVersion
	switch {
	case strings.HasPrefix(c.Token, "adm_"):
		return base + "/server/" + url.PathEscape(c.Config.Server.AdminPath) + "/agents", nil
	case strings.HasPrefix(c.Token, "usr_"):
		return base + "/users/agents", nil
	case strings.HasPrefix(c.Token, "org_"):
		if !validOrganizationSlug(c.Config.Auth.Org) {
			return "", errors.New("organization token requires auth.org")
		}
		return base + "/orgs/" + url.PathEscape(c.Config.Auth.Org) + "/agents", nil
	default:
		return "", errors.New("agent token has an unsupported scope")
	}
}

func (c *Client) request(ctx context.Context, method, target string, body any, authenticated bool, idempotent bool, result any) error {
	var data []byte
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		data = encoded
	}
	attempts := 1
	if idempotent {
		attempts += c.Config.Server.Retry
	}
	delay, _ := time.ParseDuration(c.Config.Server.RetryDelay)
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		parsedURL, parseErr := url.Parse(target)
		if parseErr != nil || parsedURL.Hostname() == "" || parsedURL.User != nil {
			return errors.New("agent request URL is invalid")
		}
		if authenticated && parsedURL.Scheme != "https" {
			return errors.New("agent credentials may only be sent over HTTPS")
		}
		request, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(data))
		if err != nil {
			return err
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Accept-Language", c.Config.Lang)
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if authenticated {
			if c.Token == "" {
				return errors.New("agent token is unavailable")
			}
			request.Header.Set("Authorization", "Bearer "+c.Token)
		}
		response, err := c.HTTP.Do(request)
		if err != nil {
			lastErr = err
		} else {
			responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
			_ = response.Body.Close()
			if readErr != nil {
				lastErr = readErr
			} else if len(responseBody) > 1<<20 {
				lastErr = errors.New("server response exceeded size limit")
			} else if response.StatusCode >= 200 && response.StatusCode < 300 {
				if result != nil && len(responseBody) != 0 {
					var envelope APIResponse
					if json.Unmarshal(responseBody, &envelope) == nil && envelope.OK {
						if len(envelope.Data) > 0 && string(envelope.Data) != "null" {
							if err := json.Unmarshal(envelope.Data, result); err != nil {
								return errors.New("server response data has an invalid schema")
							}
						}
					} else if err := json.Unmarshal(responseBody, result); err != nil {
						return errors.New("server response has an invalid schema")
					}
				}
				return nil
			} else {
				var envelope APIResponse
				if json.Unmarshal(responseBody, &envelope) == nil && envelope.Error != "" {
					lastErr = agentErrorf("agent.cli.error.server_request_failed_with_code", "server request failed with HTTP {status} ({code})", map[string]string{"status": fmt.Sprint(response.StatusCode), "code": envelope.Error}, nil)
				} else {
					lastErr = agentErrorf("agent.cli.error.server_request_failed", "server request failed with HTTP {status}", map[string]string{"status": fmt.Sprint(response.StatusCode)}, nil)
				}
				if response.StatusCode != http.StatusTooManyRequests && response.StatusCode != 502 && response.StatusCode != 503 && response.StatusCode != 504 {
					return lastErr
				}
			}
		}
		if attempt+1 < attempts {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			if delay < 15*time.Second {
				delay *= 2
				if delay > 30*time.Second {
					delay = 30 * time.Second
				}
			}
		}
	}
	return lastErr
}

func (c *Client) Register(ctx context.Context, version string) (Enrollment, error) {
	base, err := c.scopeBase()
	if err != nil {
		return Enrollment{}, err
	}
	hostname := c.Config.Identity.Hostname
	if hostname == "" {
		hostname, err = hostName()
		if err != nil {
			return Enrollment{}, err
		}
	}
	name := c.Config.Identity.DisplayName
	if name == "" {
		name = hostname
	}
	body := map[string]any{"hostname": hostname, "os": runtimeOS(), "arch": runtimeArch(), "version": version, "tags": c.Config.Identity.Tags, "interval_seconds": durationSeconds(c.Config.Collection.Interval), "display_name": name}
	var response Enrollment
	err = c.request(ctx, http.MethodPost, base+"/register", body, true, false, &response)
	if err != nil {
		return Enrollment{}, err
	}
	if response.AgentID == "" || response.KeyID == "" || response.PublicKey == "" {
		return Enrollment{}, errors.New("registration response omitted required agent identity or signing key")
	}
	return response, nil
}

func (c *Client) Policy(ctx context.Context, after int64) ([]json.RawMessage, error) {
	base, err := c.scopeBase()
	if err != nil {
		return nil, err
	}
	var items []json.RawMessage
	err = c.request(ctx, http.MethodGet, base+"/policy?after_seq="+fmt.Sprint(after), nil, true, true, &items)
	return items, err
}

func (c *Client) Heartbeat(ctx context.Context, body any) error {
	base, err := c.scopeBase()
	if err != nil {
		return err
	}
	return c.request(ctx, http.MethodPost, base+"/heartbeat", body, true, false, nil)
}

func (c *Client) Report(ctx context.Context, samples []json.RawMessage) error {
	base, err := c.scopeBase()
	if err != nil {
		return err
	}
	return c.request(ctx, http.MethodPost, base+"/report", map[string]any{"samples": samples}, true, false, nil)
}

func (c *Client) HandoffMail(ctx context.Context, agentID, queueID, envelopeFrom string, envelopeTo []string, message []byte) (MailHandoffAcknowledgement, error) {
	ack := MailHandoffAcknowledgement{}
	if agentID == "" || len(agentID) > 128 || queueID == "" || len(queueID) > 128 ||
		strings.ContainsAny(agentID+queueID+envelopeFrom, "\r\n\x00") || len(envelopeFrom) > 254 ||
		len(envelopeTo) == 0 || len(envelopeTo) > 100 || len(message) == 0 || len(message) > mailrelay.MaxMessageBytes {
		return ack, errors.New("agent mail handoff input is invalid")
	}
	for _, recipient := range envelopeTo {
		if recipient == "" || len(recipient) > 254 || strings.ContainsAny(recipient, "\r\n\x00") {
			return ack, errors.New("agent mail handoff recipient is invalid")
		}
	}
	base, err := c.scopeBase()
	if err != nil {
		return ack, err
	}
	target := base + "/mail/handoff"
	parsedURL, parseErr := url.Parse(target)
	if parseErr != nil || parsedURL.Hostname() == "" || parsedURL.User != nil {
		return ack, errors.New("agent mail handoff URL is invalid")
	}
	if parsedURL.Scheme != "https" {
		return ack, errors.New("agent credentials may only be sent over HTTPS")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(message))
	if err != nil {
		return ack, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "message/rfc822")
	request.Header.Set("Authorization", "Bearer "+c.Token)
	request.Header.Set("X-Postelyra-Agent-ID", agentID)
	request.Header.Set("X-Postelyra-Queue-ID", queueID)
	request.Header.Set("X-Postelyra-Envelope-From", envelopeFrom)
	for _, recipient := range envelopeTo {
		request.Header.Add("X-Postelyra-Envelope-To", recipient)
	}
	response, err := c.HTTP.Do(request)
	if err != nil {
		return ack, err
	}
	defer func() { _ = response.Body.Close() }()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if err != nil {
		return ack, err
	}
	if len(responseBody) > 1<<20 {
		return ack, errors.New("server response exceeded size limit")
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusAccepted {
		var envelope APIResponse
		if json.Unmarshal(responseBody, &envelope) == nil && envelope.Error != "" {
			return ack, fmt.Errorf("mail handoff failed with HTTP %d (%s)", response.StatusCode, envelope.Error)
		}
		return ack, fmt.Errorf("mail handoff failed with HTTP %d", response.StatusCode)
	}
	var envelope struct {
		OK   bool                       `json:"ok"`
		Data MailHandoffAcknowledgement `json:"data"`
	}
	if err := json.Unmarshal(responseBody, &envelope); err != nil || !envelope.OK || envelope.Data.AgentID != agentID || envelope.Data.QueueID != queueID || (envelope.Data.Disposition != "accepted" && envelope.Data.Disposition != "dsn_queued" && envelope.Data.Disposition != "dsn_suppressed") {
		return ack, errors.New("server returned an invalid mail handoff acknowledgement")
	}
	return envelope.Data, nil
}

func (c *Client) Healthz(ctx context.Context, candidate string) (HealthResponse, error) {
	parsed, err := url.Parse(candidate)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Hostname() == "" || parsed.User != nil {
		return HealthResponse{}, errors.New("cluster candidate URL is invalid")
	}
	target := *parsed
	target.Path = path.Join(strings.TrimSuffix(parsed.Path, "/"), "api", c.Config.Server.APIVersion, "server", "healthz")
	var response HealthResponse
	if err := c.request(ctx, http.MethodGet, target.String(), nil, false, true, &response); err != nil {
		return HealthResponse{}, err
	}
	return response, nil
}

func hostName() (string, error) { return os.Hostname() }
func durationSeconds(value string) int {
	d, _ := time.ParseDuration(value)
	n := int(d.Seconds())
	if n < 1 {
		return 60
	}
	return n
}
func runtimeOS() string   { return runtime.GOOS }
func runtimeArch() string { return runtime.GOARCH }
