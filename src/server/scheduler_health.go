package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
)

func (s *Server) configureSelfHealthTarget(listener net.Listener, useTLS bool) {
	if listener == nil || s.cfg == nil {
		return
	}
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return
	}
	dialHost := host
	if address := net.ParseIP(host); address != nil && address.IsUnspecified() {
		if address.To4() != nil {
			dialHost = "127.0.0.1"
		} else {
			dialHost = "::1"
		}
	}
	serverName := strings.TrimSpace(s.cfg.Server.FQDN)
	if serverName == "" {
		serverName = dialHost
	}
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	basePath := strings.TrimRight(strings.TrimSpace(s.cfg.Server.BaseURL), "/")
	s.selfHealthURL = fmt.Sprintf("%s://%s%s/server/healthz", scheme, net.JoinHostPort(serverName, port), basePath)
	s.selfHealthDial = net.JoinHostPort(dialHost, port)
	s.selfHealthServer = serverName
}

// SelfHealthCheck verifies that the local listener can serve its public health route.
func (s *Server) SelfHealthCheck(ctx context.Context) error {
	if s.selfHealthURL == "" || s.selfHealthDial == "" {
		return fmt.Errorf("local health endpoint is unavailable")
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		dialer := net.Dialer{Timeout: 2 * time.Second}
		return dialer.DialContext(ctx, network, s.selfHealthDial)
	}}
	if strings.HasPrefix(s.selfHealthURL, "https://") {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: s.selfHealthServer}
		if certificate := s.globalTLSCertificateSnapshot(); certificate != nil && len(certificate.Certificate) > 0 {
			leaf, err := x509.ParseCertificate(certificate.Certificate[0])
			if err != nil {
				return fmt.Errorf("parse local health certificate: %w", err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(leaf)
			tlsConfig.RootCAs = roots
		}
		transport.TLSClientConfig = tlsConfig
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.selfHealthURL, nil)
	if err != nil {
		return fmt.Errorf("create local health request: %w", err)
	}
	request.Header.Set("User-Agent", "postelyra-scheduler-healthcheck/1.0")
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("request local health endpoint: %w", err)
	}
	defer common.CloseOnReturn(response.Body, "close self-health response")
	if _, err := io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20)); err != nil {
		return fmt.Errorf("read local health response: %w", err)
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("local health endpoint returned HTTP %d", response.StatusCode)
	}
	return nil
}
