package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func (s *Server) reverseProxyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.serveConfiguredReverseProxy(w, r) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) serveConfiguredReverseProxy(w http.ResponseWriter, r *http.Request) bool {
	if s.db == nil || !s.db.HasServerStore() || s.domains == nil {
		return false
	}
	host, _, valid := validURLHost(r.Host)
	if !valid {
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	route, err := s.db.GetEnabledReverseProxyRouteByHostname(ctx, host)
	if err == sql.ErrNoRows {
		return false
	}
	if err != nil {
		http.Error(w, "Reverse proxy route is temporarily unavailable.", http.StatusServiceUnavailable)
		return true
	}
	domain, err := s.domains.GetAny(ctx, host)
	if err != nil || domain.ID != route.DomainID || domain.Name != route.Hostname || domain.Status != "active" || domain.VerificationStatus != "verified" {
		http.NotFound(w, r)
		return true
	}
	if domain.SSLStatus != "active" || domain.SSLExpiresAt == nil || !domain.SSLExpiresAt.After(time.Now()) {
		http.Error(w, "The custom domain certificate is unavailable.", http.StatusServiceUnavailable)
		return true
	}
	if r.TLS == nil {
		target := "https://" + route.Hostname + r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
		return true
	}
	maxBodySize := int64(10 << 20)
	if s.cfg != nil {
		if configured, parseErr := config.ParseByteSize(s.cfg.Server.Limits.MaxBodySize); parseErr == nil {
			maxBodySize = configured
		}
	}
	if r.ContentLength > maxBodySize {
		http.Error(w, "The request body exceeds the configured limit.", http.StatusRequestEntityTooLarge)
		return true
	}
	upstream, err := parseReverseProxyUpstream(route.Upstream)
	if err != nil {
		http.Error(w, "The configured upstream is invalid.", http.StatusBadGateway)
		return true
	}
	s.reverseProxyTransportOnce.Do(func() {
		s.reverseProxyTransport = newReverseProxyTransport()
	})
	writeTimeout := 30 * time.Second
	if s.cfg != nil {
		writeTimeout = configuredLimitDuration(s.cfg.Server.Limits.WriteTimeout, writeTimeout)
	}
	streamWriter := &proxyStreamingResponseWriter{ResponseWriter: w, writeTimeout: writeTimeout}
	newReverseProxyHandler(upstream, s.reverseProxyTransport, r.Host, s.reverseProxyClientIP(r), maxBodySize).ServeHTTP(streamWriter, r)
	return true
}

func (s *Server) reverseProxyClientIP(r *http.Request) string {
	ip := parseRemoteIP(r.RemoteAddr)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return ""
	}
	return ip.String()
}

func newReverseProxyHandler(target *url.URL, transport http.RoundTripper, requestHost, clientIP string, maxBodySize int64) http.Handler {
	return &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Rewrite: func(request *httputil.ProxyRequest) {
			if maxBodySize > 0 && request.Out.Body != nil {
				request.Out.Body = http.MaxBytesReader(nil, request.Out.Body, maxBodySize)
			}
			request.SetURL(target)
			request.Out.Host = target.Host
			for _, header := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Real-IP"} {
				request.Out.Header.Del(header)
			}
			request.Out.Header.Set("X-Forwarded-Host", requestHost)
			request.Out.Header.Set("X-Forwarded-Proto", "https")
			if clientIP != "" {
				request.Out.Header.Set("X-Forwarded-For", clientIP)
				request.Out.Header.Set("X-Real-IP", clientIP)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			var maxBytesError *http.MaxBytesError
			if errors.As(err, &maxBytesError) {
				http.Error(w, "The request body exceeds the configured limit.", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "The private upstream is unavailable.", http.StatusBadGateway)
		},
	}
}

type proxyStreamingResponseWriter struct {
	http.ResponseWriter
	writeTimeout time.Duration
}

func (w *proxyStreamingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *proxyStreamingResponseWriter) WriteHeader(status int) {
	w.refreshWriteDeadline()
	w.ResponseWriter.WriteHeader(status)
}

func (w *proxyStreamingResponseWriter) Write(body []byte) (int, error) {
	w.refreshWriteDeadline()
	return w.ResponseWriter.Write(body)
}

func (w *proxyStreamingResponseWriter) Flush() {
	_ = w.FlushError()
}

func (w *proxyStreamingResponseWriter) FlushError() error {
	w.refreshWriteDeadline()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *proxyStreamingResponseWriter) refreshWriteDeadline() {
	if w.writeTimeout <= 0 {
		return
	}
	_ = http.NewResponseController(w.ResponseWriter).SetWriteDeadline(time.Now().Add(w.writeTimeout))
}
