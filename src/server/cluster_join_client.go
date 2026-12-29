package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (s *Server) requestClusterBootstrap(ctx context.Context, endpoint, adminPath, hostname, token string) (bootstrap NodeBootstrap, resultErr error) {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" && parsed.Path != "/" {
		return bootstrap, fmt.Errorf("existing node URL must be an HTTPS origin")
	}
	apiVersion := strings.Trim(strings.TrimSpace(s.cfg.Server.APIVersion), "/")
	adminPath = strings.Trim(strings.TrimSpace(adminPath), "/")
	if adminPath == "" {
		adminPath = "administration"
	}
	if apiVersion == "" || !validJoinAdminPath(adminPath) {
		return bootstrap, fmt.Errorf("API version and valid primary admin path are required")
	}
	parsed.Path = "/api/" + url.PathEscape(apiVersion) + "/server/" + url.PathEscape(adminPath) + "/nodes/join"
	return s.requestClusterBootstrapAt(ctx, parsed.String(), hostname, token)
}

func (s *Server) requestClusterBootstrapAt(ctx context.Context, endpoint, hostname, token string) (bootstrap NodeBootstrap, resultErr error) {
	parsed, err := parseClusterAutomationURL(endpoint, true)
	if err != nil || !strings.HasPrefix(parsed.Path, "/api/") || !strings.HasSuffix(parsed.Path, "/nodes/join") {
		return bootstrap, fmt.Errorf("cluster join URL is invalid")
	}
	body, err := json.Marshal(nodeJoinRequest{Token: token, Version: currentBuild.Version, Hostname: hostname})
	if err != nil {
		return bootstrap, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, parsed.String(), bytes.NewReader(body))
	if err != nil {
		return bootstrap, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return bootstrap, fmt.Errorf("existing node could not be reached securely")
	}
	defer func() {
		if err := response.Body.Close(); err != nil && resultErr == nil {
			resultErr = fmt.Errorf("close existing node response: %w", err)
		}
	}()
	if response.StatusCode != http.StatusOK {
		return bootstrap, fmt.Errorf("existing node rejected the join request with status %d", response.StatusCode)
	}
	var envelope struct {
		OK   bool          `json:"ok"`
		Data NodeBootstrap `json:"data"`
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 1<<20))
	if err := decoder.Decode(&envelope); err != nil || !envelope.OK {
		return bootstrap, fmt.Errorf("existing node returned an invalid bootstrap response")
	}
	return envelope.Data, nil
}

func validJoinAdminPath(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z', character >= 'A' && character <= 'Z', character >= '0' && character <= '9', character == '-', character == '_':
		default:
			return false
		}
	}
	return true
}
