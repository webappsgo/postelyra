package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func configuredLimitDuration(value string, fallback time.Duration) time.Duration {
	duration, err := config.ParseDuration(strings.TrimSpace(value))
	if err != nil || duration <= 0 {
		return fallback
	}
	return duration
}

func (s *Server) activeRequestLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := config.DefaultMaxActiveRequests()
		if s != nil && s.cfg != nil && s.cfg.Server.Limits.MaxActiveRequests > 0 {
			limit = s.cfg.Server.Limits.MaxActiveRequests
		}
		active := s.activeHTTPRequests.Add(1)
		if active > int64(limit) {
			s.activeHTTPRequests.Add(-1)
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "REQUEST_CAPACITY", "message": "The server is busy. Retry the request shortly."})
			return
		}
		defer s.activeHTTPRequests.Add(-1)

		if r.Body != nil {
			maxBytes := int64(10 << 20)
			if s != nil && s.cfg != nil {
				if configured, err := config.ParseByteSize(s.cfg.Server.Limits.MaxBodySize); err == nil {
					maxBytes = configured
				}
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		}
		next.ServeHTTP(w, r)
	})
}

func isFileUploadRequest(r *http.Request) bool {
	if r == nil || (r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch) {
		return false
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	if contentType == "multipart/form-data" {
		return true
	}
	path := strings.ToLower(r.URL.Path)
	return strings.Contains(path, "/upload") || strings.Contains(path, "/import") || strings.HasSuffix(path, "/certificate") || strings.HasSuffix(path, "/csv")
}
