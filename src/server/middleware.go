package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"time"

	chimiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/webappsgo/postelyra/src/blocklist"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/customdomain"
	"github.com/webappsgo/postelyra/src/logger"
)

type requestSecurityContextKey uint8

const allowlistedContextKey requestSecurityContextKey = 1

type customDomainContextKey struct{}
type apiTextContextKey struct{}

func (s *Server) buildStampHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Build", assetStamp())
		next.ServeHTTP(&htmlMetadataResponseWriter{ResponseWriter: w, request: r}, r)
	})
}

type htmlMetadataResponseWriter struct {
	http.ResponseWriter
	request *http.Request
	wrote   bool
}

func (w *htmlMetadataResponseWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	if strings.HasPrefix(strings.ToLower(w.Header().Get("Content-Type")), "text/html") {
		if w.Header().Get("Cache-Control") == "" {
			w.Header().Set("Cache-Control", "no-store")
		}
		if w.Header().Get("ETag") == "" {
			w.Header().Set("ETag", `"`+assetStamp()+":"+w.request.URL.Path+`"`)
		}
		if status >= http.StatusOK && status < http.StatusMultipleChoices && w.request.Method == http.MethodGet && isTopLevelNavigation(w.request) {
			setVersionPurgeCookie(w.ResponseWriter, w.request)
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *htmlMetadataResponseWriter) Write(body []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *htmlMetadataResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *htmlMetadataResponseWriter) Flush() {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *htmlMetadataResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("response writer does not support hijacking")
	}
	return hijacker.Hijack()
}

func (w *htmlMetadataResponseWriter) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

func normalizeRequestHost(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// CustomDomainFromContext returns the active tenant binding resolved from the request host.
func CustomDomainFromContext(ctx context.Context) (customdomain.Domain, bool) {
	domain, ok := ctx.Value(customDomainContextKey{}).(customdomain.Domain)
	return domain, ok
}

type requestRateLimiter interface {
	AllowRateRequest(*http.Request, string, int, time.Duration) (bool, int64, error)
}

type accessLogResponseWriter struct {
	http.ResponseWriter
	status int
	size   int
	wrote  bool
}

func (w *accessLogResponseWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.status = status
	w.wrote = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *accessLogResponseWriter) Write(body []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	size, err := w.ResponseWriter.Write(body)
	w.size += size
	return size, err
}

func (w *accessLogResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *accessLogResponseWriter) Flush() {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *accessLogResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("response writer does not support hijacking")
	}
	if !w.wrote {
		w.status = http.StatusSwitchingProtocols
		w.wrote = true
	}
	return hijacker.Hijack()
}

func (w *accessLogResponseWriter) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

func (s *Server) accessLogMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		capture := &accessLogResponseWriter{ResponseWriter: w}
		next.ServeHTTP(capture, r)
		status := capture.status
		if status == 0 {
			status = http.StatusOK
		}
		if successfulHealthAccess(r.Method, r.URL.Path, status) {
			return
		}
		redactedURI := redactOneTimeTokenURL(r.URL.RequestURI())
		parsedURI, parseErr := url.ParseRequestURI(redactedURI)
		path, query := redactedURI, ""
		if parseErr == nil {
			path = parsedURI.Path
			query = parsedURI.RawQuery
		}
		country, asn := "", ""
		if s.geoIP != nil && logger.AccessNeedsGeoIP() {
			if clientIP := net.ParseIP(profileClientIP(r)); clientIP != nil {
				if result, err := s.geoIP.Lookup(clientIP); err == nil {
					country = result.Country.Code()
					if result.ASN.ASN != 0 {
						asn = fmt.Sprint(result.ASN.ASN)
					}
				}
			}
		}
		protocol := ""
		if r.TLS != nil {
			protocol = tlsVersionName(r.TLS.Version)
		}
		logger.LogAccessEvent(logger.AccessEvent{Time: time.Now(), RemoteIP: profileClientIP(r), Method: r.Method, Path: path, Query: query, Protocol: r.Proto, Status: status, Bytes: capture.size, Latency: time.Since(started), UserAgent: r.UserAgent(), Referer: redactOneTimeTokenURL(r.Referer()), RequestID: chimiddleware.GetReqID(r.Context()), FQDN: r.Host, TLSVersion: protocol, Country: country, ASN: asn})
	})
}

func successfulHealthAccess(method, path string, status int) bool {
	if method != http.MethodGet || status < http.StatusOK || status >= http.StatusMultipleChoices {
		return false
	}
	switch path {
	case "/server/healthz", "/api/healthz", "/healthz":
		return true
	}
	if !strings.HasPrefix(path, "/api/") {
		return false
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	return len(parts) == 4 && parts[0] == "api" && parts[1] != "" && parts[2] == "server" && parts[3] == "healthz"
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}

func redactOneTimeTokenURL(value string) string {
	if value == "" {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return "[redacted]"
	}
	segments := strings.Split(parsed.Path, "/")
	redactIndex := -1
	switch {
	case len(segments) > 4 && segments[1] == "orgs" && segments[2] == "invite" && segments[3] == "accept":
		redactIndex = 4
	case len(segments) > 5 && segments[1] == "orgs" && segments[3] == "email" && segments[4] == "verify":
		redactIndex = 5
	case len(segments) > 5 && segments[1] == "server" && segments[2] == "auth" && segments[3] == "invite":
		redactIndex = 5
	case len(segments) > 4 && segments[1] == "server" && segments[2] == "auth" && segments[3] == "verify":
		redactIndex = 4
	case len(segments) > 5 && segments[1] == "server" && segments[2] == "auth" && segments[3] == "password" && segments[4] == "reset":
		redactIndex = 5
	case len(segments) > 5 && segments[1] == "server" && segments[2] == "auth" && segments[3] == "email" && segments[4] == "verify":
		redactIndex = 5
	}
	if redactIndex < 0 || segments[redactIndex] == "" {
		return value
	}
	segments[redactIndex] = "[redacted]"
	parsed.Path = strings.Join(segments, "/")
	parsed.RawPath = ""
	if parsed.IsAbs() {
		return parsed.String()
	}
	return parsed.RequestURI()
}

type authenticationFailureLimiter interface {
	AuthFailureLocked(*http.Request) (bool, int64, error)
	RecordAPIAuthFailure(*http.Request) (bool, int64, error)
}

type apiTokenFailureLimiter interface {
	RecordAPITokenFailure(*http.Request) (bool, int64, error)
}

func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isMCPDispatch(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		if r.Context().Value(allowlistedContextKey) == true {
			next.ServeHTTP(w, r)
			return
		}
		rateRequest := s.mcpRateLimitRequest(r)
		if limiter, ok := s.auth.(authenticationFailureLimiter); ok {
			locked, retryAfter, err := limiter.AuthFailureLocked(r)
			if err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": map[string]string{"code": "AUTH_LIMIT_UNAVAILABLE", "message": "Authentication protection is temporarily unavailable."}})
				return
			}
			if locked {
				s.recordAuthMetric("password", "blocked")
				if retryAfter < 1 {
					retryAfter = 1
				}
				w.Header().Set("Retry-After", fmt.Sprint(retryAfter))
				writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "RATE_LIMITED", "message": "Too many requests"})
				return
			}
		}
		limiter, ok := s.auth.(requestRateLimiter)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		ipIdentity := "ip:" + clientIPForRateLimit(r)
		globalIdentity := ipIdentity
		classIdentity := ipIdentity
		var authenticatedPrincipal *Principal
		strictEndpoint := strings.Contains(rateRequest.URL.Path, "/tokens") || strings.Contains(rateRequest.URL.Path, "/restore")
		if bearer := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(bearer), "bearer ") {
			if principal, valid := s.auth.AuthenticateAPI(r); valid {
				authenticatedPrincipal = &principal
				token := strings.TrimSpace(bearer[len("Bearer "):])
				digest := sha256.Sum256([]byte(token))
				globalIdentity = "token:" + hex.EncodeToString(digest[:])
				classIdentity = globalIdentity
				if strictEndpoint {
					classIdentity = fmt.Sprintf("owner:%s:%d", principal.Kind, principal.ID)
				}
				r = r.WithContext(context.WithValue(r.Context(), apiPrincipalContextKey{}, principal))
				rateRequest = rateRequest.WithContext(r.Context())
			} else if limiter, ok := s.auth.(apiTokenFailureLimiter); ok {
				blocked, retryAfter, err := limiter.RecordAPITokenFailure(r)
				if err != nil {
					writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "AUTH_LIMIT_UNAVAILABLE", "message": "Authentication protection is temporarily unavailable."})
					return
				}
				if blocked {
					if retryAfter < 1 {
						retryAfter = 1
					}
					w.Header().Set("Retry-After", fmt.Sprint(retryAfter))
					writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "RATE_LIMITED", "message": "Too many requests"})
					return
				}
			}
		}
		if strictEndpoint && classIdentity == ipIdentity {
			if principal, valid := s.auth.Authenticate(r); valid && principal.ID > 0 {
				authenticatedPrincipal = &principal
				classIdentity = fmt.Sprintf("owner:%s:%d", principal.Kind, principal.ID)
			}
		}
		uploadRequest := isFileUploadRequest(rateRequest)
		if uploadRequest {
			if authenticatedPrincipal == nil {
				if principal, valid := s.auth.Authenticate(r); valid && principal.ID > 0 {
					authenticatedPrincipal = &principal
				}
			}
			if authenticatedPrincipal != nil {
				classIdentity = fmt.Sprintf("upload:%s:%d:ip:%s", authenticatedPrincipal.Kind, authenticatedPrincipal.ID, clientIPForRateLimit(r))
			}
		}
		limitName := "per_ip"
		if classIdentity != ipIdentity {
			limitName = "per_user"
		}
		limit, window := s.cfg.Server.RateLimit.Read.Requests, time.Duration(s.cfg.Server.RateLimit.Read.Window)*time.Second
		if limit < 1 || window <= 0 {
			limit, window = 120, time.Minute
		}
		if rateRequest.Method != http.MethodGet && rateRequest.Method != http.MethodHead && rateRequest.Method != http.MethodOptions {
			limit, window = s.cfg.Server.RateLimit.Write.Requests, time.Duration(s.cfg.Server.RateLimit.Write.Window)*time.Second
			if limit < 1 || window <= 0 {
				limit, window = 10, time.Minute
			}
		}
		if isHealthRequest(rateRequest.URL.Path) {
			limit, window = s.cfg.Server.RateLimit.Health.Requests, time.Duration(s.cfg.Server.RateLimit.Health.Window)*time.Second
			if limit < 1 || window <= 0 {
				limit, window = 120, time.Minute
			}
		}
		if strictEndpoint {
			limitName = "per_endpoint"
			limit, window = s.cfg.Server.RateLimit.Strict.Requests, time.Duration(s.cfg.Server.RateLimit.Strict.Window)*time.Second
			if limit < 1 || window <= 0 {
				limit, window = 10, 15*time.Minute
			}
		}
		if uploadRequest && !strictEndpoint {
			limitName = "file_upload"
			limit, window = s.cfg.Server.RateLimit.FileUpload.Requests, time.Duration(s.cfg.Server.RateLimit.FileUpload.Window)*time.Second
			if limit < 1 || window <= 0 {
				limit, window = 10, time.Hour
			}
		}
		globalKey := stableRateLimitKey("global:" + globalIdentity)
		globalBurst := s.cfg.Server.RateLimit.GlobalBurst
		if globalBurst < 1 {
			globalBurst = 240
		}
		allowed, retryAfter, err := limiter.AllowRateRequest(rateRequest, globalKey, globalBurst, time.Minute)
		if err == nil && allowed {
			allowed, retryAfter, err = limiter.AllowRateRequest(rateRequest, stableRateLimitKey("class:"+classIdentity+":"+rateLimitClass(rateRequest)), limit, window)
		}
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": map[string]string{"code": "RATE_LIMIT_UNAVAILABLE", "message": "Request protection is temporarily unavailable."}})
			return
		}
		if !allowed {
			if metrics := s.currentMetrics(); metrics != nil {
				metrics.RecordRateLimit(limitName, "limited")
			}
			if retryAfter < 1 {
				retryAfter = 1
			}
			w.Header().Set("Retry-After", fmt.Sprint(retryAfter))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "RATE_LIMITED", "message": "Too many requests"})
			return
		}
		if metrics := s.currentMetrics(); metrics != nil {
			metrics.RecordRateLimit(limitName, "allowed")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) maintenanceMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := s.maintenanceSnapshot()
		apiHealthPath := s.apiBasePath() + "/server/healthz"
		maintenanceDashboardPath := "/server/" + s.cfg.Server.AdminPath + "/maintenance"
		dashboardRequest := r.Method == http.MethodGet && r.URL.Path == maintenanceDashboardPath
		dashboardAllowed := dashboardRequest && (maintenanceDashboardAvailable(state) || s.authenticationDatabaseAvailable(r.Context()))
		if databaseUnavailableMaintenance(state) && !isMaintenanceHealthPath(r.URL.Path, apiHealthPath) && !dashboardAllowed && !s.anyOperationalDatabaseAvailable(r.Context()) {
			writeMaintenanceUnavailable(w, state)
			return
		}
		if state.Reason == "backup_restore" && r.URL.Path != "/healthz" && r.URL.Path != "/server/healthz" && r.URL.Path != "/api/healthz" && r.URL.Path != apiHealthPath {
			writeMaintenanceUnavailable(w, state)
			return
		}
		clusterIdentityPath := apiHealthPath[:len(apiHealthPath)-len("/healthz")] + "/cluster/identity"
		if state.Reason == "cluster_join" && !isMaintenanceHealthPath(r.URL.Path, apiHealthPath) && r.URL.Path != clusterIdentityPath {
			writeMaintenanceUnavailable(w, state)
			return
		}
		if state.Reason != "" && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			writeMaintenanceUnavailable(w, state)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func databaseUnavailableMaintenance(state maintenanceState) bool {
	switch state.Reason {
	case "database_connection", "server_database_connection", "users_database_connection":
		return true
	default:
		return false
	}
}

func isMaintenanceHealthPath(path, apiHealthPath string) bool {
	return path == "/healthz" || path == "/server/healthz" || path == "/api/healthz" || path == "/api/healthz.txt" ||
		path == apiHealthPath || path == apiHealthPath+".txt"
}

func (s *Server) authenticationDatabaseAvailable(ctx context.Context) bool {
	if s.db == nil || !s.db.HasUsersStore() {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return s.db.PingUsers(probeCtx) == nil
}

func (s *Server) anyOperationalDatabaseAvailable(ctx context.Context) bool {
	if s.db == nil {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return s.db.PingServer(probeCtx) == nil || s.db.PingUsers(probeCtx) == nil
}

func writeMaintenanceUnavailable(w http.ResponseWriter, state maintenanceState) {
	w.Header().Set("Retry-After", "30")
	w.Header().Set("X-Maintenance-Mode", "true")
	w.Header().Set("X-Maintenance-Reason", state.Reason)
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{
		"ok":      false,
		"error":   "MAINTENANCE",
		"message": "Server is in maintenance mode due to: " + state.Message,
		"details": map[string]any{"reason": state.Reason, "self_healing": !state.Exhausted, "exhausted": state.Exhausted, "attempts": state.Attempts},
	})
}

func (s *Server) requireAdminOrMaintenance(next http.Handler) http.Handler {
	admin := s.requireAdmin(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.maintenanceSnapshot().Reason == "" {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if err := s.updateCriticalComponentState(ctx, false); err != nil {
				log.Printf("[ERROR] Critical component health check failed: %v", err)
			}
		}
		if maintenanceDashboardAvailable(s.maintenanceSnapshot()) {
			next.ServeHTTP(w, r)
			return
		}
		admin.ServeHTTP(w, r)
	})
}

func maintenanceDashboardAvailable(state maintenanceState) bool {
	switch state.Reason {
	case "database_connection", "server_database_connection", "users_database_connection", "users_database_write":
		return true
	default:
		return false
	}
}

func (s *Server) apiPrincipalForRequest(r *http.Request) (Principal, bool) {
	if principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal); ok {
		return principal, true
	}
	if principal, ok := s.operatorTokenPrincipal(r); ok {
		return principal, true
	}
	if s.auth != nil {
		if principal, ok := s.auth.AuthenticateAPI(r); ok {
			return principal, true
		}
	}
	if s.validClusterAPIKey(r) {
		return Principal{Username: "cluster_api_key", Kind: "admin", Scope: "global"}, true
	}
	return Principal{}, false
}

func (s *Server) operatorTokenPrincipal(r *http.Request) (Principal, bool) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return Principal{}, false
	}
	if !s.operatorTokenMatches(parts[1]) {
		return Principal{}, false
	}
	return Principal{Username: "operator", Kind: "admin", Role: "admin", Scope: "global"}, true
}

func (s *Server) setOperatorTokenHash(token string) {
	hash := sha256.Sum256([]byte(token))
	s.operatorTokenMu.Lock()
	s.operatorTokenHash = hash
	s.operatorTokenMu.Unlock()
}

func (s *Server) operatorTokenMatches(token string) bool {
	if token == "" {
		return false
	}
	provided := sha256.Sum256([]byte(token))
	s.operatorTokenMu.RLock()
	valid := subtle.ConstantTimeCompare(provided[:], s.operatorTokenHash[:]) == 1
	s.operatorTokenMu.RUnlock()
	return valid
}

func (s *Server) apiPrincipalForRequestCheck(r *http.Request) (Principal, bool) {
	if principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal); ok {
		return principal, true
	}
	if principal, ok := s.operatorTokenPrincipal(r); ok {
		return principal, true
	}
	if s.auth != nil {
		if authenticator, ok := s.auth.(sideEffectFreeAPIAuthenticator); ok {
			if principal, valid := authenticator.AuthenticateAPICheck(r); valid {
				return principal, true
			}
		} else if principal, valid := s.auth.AuthenticateAPI(r); valid {
			return principal, true
		}
	}
	if s.validClusterAPIKey(r) {
		return Principal{Username: "cluster_api_key", Kind: "admin", Scope: "global"}, true
	}
	return Principal{}, false
}

func (s *Server) rejectInvalidBearer(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		if limiter, ok := s.auth.(authenticationFailureLimiter); ok {
			locked, retryAfter, err := limiter.RecordAPIAuthFailure(r)
			if err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": map[string]string{"code": "AUTH_LIMIT_UNAVAILABLE", "message": "Authentication protection is temporarily unavailable."}})
				return
			}
			if locked {
				if retryAfter < 1 {
					retryAfter = 1
				}
				w.Header().Set("Retry-After", fmt.Sprint(retryAfter))
				writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "RATE_LIMITED", "message": "Too many requests"})
				return
			}
		}
	}
	challenge := `Bearer realm="postelyra"`
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		challenge += `, error="invalid_token"`
	}
	writeBearerError(w, http.StatusUnauthorized, "INVALID_TOKEN", "A valid bearer token is required.", challenge)
}

func clientIPForRateLimit(r *http.Request) string {
	if r.Context().Value(i2pRequestContextKey{}) == true {
		return "i2p"
	}
	if ip := parseRemoteIP(r.RemoteAddr); ip != nil {
		return ip.String()
	}
	return "unknown"
}

func stableRateLimitKey(value string) string {
	return value
}

func isHealthRequest(path string) bool {
	return path == "/healthz" || path == "/server/healthz" || strings.HasSuffix(path, "/server/healthz") || path == "/api/healthz"
}

func rateLimitClass(r *http.Request) string {
	if isFileUploadRequest(r) {
		return "file_upload"
	}
	if isHealthRequest(r.URL.Path) {
		return "health"
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return "read"
	}
	return "write"
}

func (s *Server) trustedRealIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer := parseRemoteIP(r.RemoteAddr)
		if peer != nil && addressTrusted(peer, s.cfg.Server.TrustedProxies) {
			r = r.WithContext(context.WithValue(r.Context(), originalPeerContextKey{}, append(net.IP(nil), peer...)))
			forwarded := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
			current := peer
			for index := len(forwarded) - 1; index >= 0; index-- {
				if !addressTrusted(current, s.cfg.Server.TrustedProxies) {
					break
				}
				candidate := net.ParseIP(strings.TrimSpace(forwarded[index]))
				if candidate == nil {
					break
				}
				current = candidate
			}
			r.RemoteAddr = current.String()
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) allowlistMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowed := false
		if r.Context().Value(i2pRequestContextKey{}) != true {
			ip := parseRemoteIP(r.RemoteAddr)
			allowed = s.isAllowlisted(ip)
			if allowed {
				s.releaseAutoIPBlock(ip)
			} else {
				blocked, err := s.isIPBlocked(ip)
				if err != nil {
					writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SECURITY_STORAGE_UNAVAILABLE", "message": "Network security checks are temporarily unavailable."})
					return
				}
				if blocked {
					logger.Security("security.ip_block_request_denied", ip.String())
					writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "IP_BLOCKED", "message": "This request is not available from your network."})
					return
				}
			}
		}
		ctx := context.WithValue(r.Context(), allowlistedContextKey, allowed)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) blocklistMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		manager := s.blocklists
		if manager == nil || !manager.Enabled() || r.Context().Value(allowlistedContextKey) == true {
			next.ServeHTTP(w, r)
			return
		}
		ip := parseRemoteIP(r.RemoteAddr)
		if ip != nil {
			result, err := manager.CheckIP(ip.String())
			if err == nil && result.Blocked {
				s.blocklistDenied(w, r, result.MatchedLists, result.MatchedRange, ip.String())
				return
			}
		}
		targets, err := blocklist.RequestDomainTargets(r)
		if err != nil {
			s.writeFailure(w, r, http.StatusRequestEntityTooLarge, "The request body exceeds the security inspection limit.")
			return
		}
		if sources := manager.CheckDomains(targets); len(sources) > 0 {
			s.blocklistDenied(w, r, sources, "", ipString(ip))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) blocklistDenied(w http.ResponseWriter, r *http.Request, sources []string, matchedRange, clientIP string) {
	manager := s.blocklists
	settings := manager.Config()
	manager.RecordBlocked()
	if settings.LogBlocked {
		logger.Security("blocklist.ip_blocked", clientIP)
	}
	s.auditRequest(r, "blocklist.ip_blocked", "system", map[string]any{"ip": clientIP, "path": r.URL.Path, "matched_list": sources, "matched_range": matchedRange})
	if settings.Action == "drop" {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			panic(http.ErrAbortHandler)
		}
		connection, _, err := hijacker.Hijack()
		if err != nil || connection == nil {
			panic(http.ErrAbortHandler)
		}
		if closeErr := connection.Close(); closeErr != nil {
			logger.Warn("failed to close blocked client connection")
		}
		return
	}
	message := settings.RejectMessage
	if message == "" {
		message = i18n.Translate(i18n.LangFromRequest(r), "errors.forbidden")
	}
	s.writeFailure(w, r, http.StatusForbidden, message)
}

func ipString(ip net.IP) string {
	if ip == nil {
		return "unknown"
	}
	return ip.String()
}

func (s *Server) geoIPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !geoIPEnabled(s.cfg) || r.Context().Value(allowlistedContextKey) == true || r.Context().Value(i2pRequestContextKey{}) == true || s.torRequestHost(r) != "" {
			next.ServeHTTP(w, r)
			return
		}
		ip := parseRemoteIP(r.RemoteAddr)
		if s.geoIP == nil {
			s.logGeoIPUnavailable()
			next.ServeHTTP(w, r)
			return
		}
		blocked, country, available := s.geoIP.CountryPolicy(ip, false, s.cfg.Server.GeoIP.DenyCountries, s.cfg.Server.GeoIP.AllowCountries, s.cfg.Server.GeoIP.UnknownBehavior, false, s.cfg.Server.GeoIP.TorBehavior)
		if !available {
			s.logGeoIPUnavailable()
		}
		if blocked {
			clientIP := "unknown"
			if ip != nil {
				clientIP = ip.String()
			}
			logger.Security("geoip.country_block:"+country, clientIP)
			s.writeFailure(w, r, http.StatusForbidden, "This request is not available from your network.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) logGeoIPUnavailable() {
	now := time.Now()
	s.geoIPUnavailableMu.Lock()
	defer s.geoIPUnavailableMu.Unlock()
	if now.Sub(s.geoIPUnavailableLog) < time.Minute {
		return
	}
	s.geoIPUnavailableLog = now
	logger.Warn("geoip_unavailable: GeoIP lookup failed open for this request")
}

func (s *Server) customDomainMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.i2pRequestHost(r) != "" || s.torRequestHost(r) != "" {
			next.ServeHTTP(w, r)
			return
		}
		if s.isConfiguredURLHost(r.Host) {
			next.ServeHTTP(w, r)
			return
		}
		domain := customdomain.Domain{}
		err := customdomain.ErrNotFound
		if s.domainResolver != nil {
			domain, err = s.domainResolver.Resolve(r.Context(), r.Host)
		}
		if errors.Is(err, customdomain.ErrNotFound) {
			if s.domains != nil {
				if inactive, lookupErr := s.domains.GetAny(r.Context(), r.Host); lookupErr == nil {
					s.renderInactiveCustomDomainStatus(w, r, inactive)
					return
				}
			}
			if len(configuredDomains()) > 0 {
				s.writeFailure(w, r, http.StatusNotFound, "This host is not configured for postelyra.")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if err != nil {
			s.writeFailure(w, r, http.StatusInternalServerError, "The custom domain could not be resolved.")
			return
		}
		orgSlug, hasOrgNamespace := customDomainOrgSlugFromPath(r.URL.Path)
		if domain.OwnerType == "user" && hasOrgNamespace || domain.OwnerType == "org" && customDomainUserNamespace(r.URL.Path) {
			s.writeFailure(w, r, http.StatusNotFound, "The requested tenant resource was not found.")
			return
		}
		if domain.OwnerType == "org" {
			if hasOrgNamespace && (orgSlug == "" || s.db == nil || !s.db.HasUsersStore()) {
				s.writeFailure(w, r, http.StatusNotFound, "The organization resource was not found.")
				return
			}
			if hasOrgNamespace {
				query := `SELECT slug FROM orgs WHERE id=?`
				if s.db.Driver() == "pgx" {
					query = `SELECT slug FROM orgs WHERE id=$1`
				}
				var ownerSlug string
				if err := usersRow(r.Context(), s.db, query, domain.OwnerID).Scan(&ownerSlug); err != nil || orgSlug != ownerSlug {
					s.writeFailure(w, r, http.StatusNotFound, "The organization resource was not found.")
					return
				}
			}
		}
		ctx := context.WithValue(r.Context(), customDomainContextKey{}, domain)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func customDomainOrgSlugFromPath(path string) (string, bool) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	orgIndex := -1
	if len(parts) >= 1 && parts[0] == "orgs" {
		orgIndex = 0
	} else if len(parts) >= 3 && parts[0] == "api" && parts[2] == "orgs" {
		orgIndex = 2
	}
	if orgIndex < 0 {
		return "", false
	}
	if len(parts) <= orgIndex+1 {
		return "", true
	}
	return parts[orgIndex+1], true
}

func customDomainUserNamespace(path string) bool {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	return len(parts) > 0 && (parts[0] == "users" || len(parts) >= 3 && parts[0] == "api" && parts[2] == "users")
}

func geoIPEnabled(cfg *config.Config) bool {
	return cfg != nil
}

func parseRemoteIP(remote string) net.IP {
	if host, _, err := net.SplitHostPort(remote); err == nil {
		return net.ParseIP(host)
	}
	return net.ParseIP(remote)
}

func addressTrusted(ip net.IP, networks []string) bool {
	if ip == nil {
		return false
	}
	for _, network := range networks {
		network = strings.TrimSpace(network)
		if parsed := net.ParseIP(network); parsed != nil && parsed.Equal(ip) {
			return true
		}
		_, subnet, err := net.ParseCIDR(network)
		if err == nil && subnet.Contains(ip) {
			return true
		}
	}
	return false
}

func clientType(r *http.Request) string {
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "application/json") {
		return "json"
	}
	if strings.Contains(accept, "text/html") {
		return "html"
	}
	if strings.Contains(accept, "text/plain") {
		return "text"
	}
	userAgent := strings.ToLower(strings.TrimSpace(r.UserAgent()))
	if strings.Contains(userAgent, "postelyra-cli/") {
		return "json"
	}
	if userAgent == "" || strings.Contains(userAgent, "curl/") || strings.Contains(userAgent, "wget/") || strings.Contains(userAgent, "httpie/") || strings.Contains(userAgent, "python-requests/") || strings.Contains(userAgent, "go-http-client/") {
		return "text"
	}
	if strings.Contains(userAgent, "lynx") || strings.Contains(userAgent, "w3m") || strings.Contains(userAgent, "links/") {
		return "html"
	}
	return "html"
}

func (s *Server) apiTextExtension(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && strings.HasSuffix(r.URL.Path, ".txt") {
			r.URL.Path = strings.TrimSuffix(r.URL.Path, ".txt")
			r.URL.RawPath = ""
			r.Header.Set("Accept", "text/plain")
			r = r.WithContext(context.WithValue(r.Context(), apiTextContextKey{}, true))
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) adminHTMLContentNegotiation(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg != nil {
			adminRoot := "/server/" + strings.Trim(s.cfg.Server.AdminPath, "/")
			if r.URL.Path == adminRoot || strings.HasPrefix(r.URL.Path, adminRoot+"/") {
				r.Header.Set("Accept", "text/html")
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) apiContentNegotiation(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.isMCPPath(r.URL.Path) {
			r.Header.Set("Accept", "application/json")
			next.ServeHTTP(w, r)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/mcp" {
			next.ServeHTTP(w, r)
			return
		}
		mode := apiResponseMode(r)
		if mode == "text" {
			r.Header.Set("Accept", "text/plain")
			recorder := httptest.NewRecorder()
			next.ServeHTTP(recorder, r)
			result := recorder.Result()
			for key, values := range result.Header {
				for _, value := range values {
					w.Header().Add(key, value)
				}
			}
			body := recorder.Body.Bytes()
			contentType := strings.ToLower(result.Header.Get("Content-Type"))
			if result.StatusCode >= 200 && result.StatusCode < 300 && r.Context().Value(apiTextContextKey{}) == true && !strings.Contains(contentType, "json") && !strings.HasPrefix(contentType, "text/plain") && !json.Valid(body) {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte("ERROR: NOT_FOUND: This endpoint has no text representation.\n"))
				return
			}
			if strings.Contains(contentType, "json") || json.Valid(body) {
				body = apiTextBody(body, result.StatusCode)
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Del("Content-Length")
			}
			w.WriteHeader(result.StatusCode)
			_, _ = w.Write(body)
			return
		}
		r.Header.Set("Accept", "application/json")
		next.ServeHTTP(w, r)
	})
}

func apiResponseMode(r *http.Request) string {
	if r.Context().Value(apiTextContextKey{}) == true {
		return "text"
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "application/json") {
		return "json"
	}
	if strings.Contains(accept, "text/plain") {
		return "text"
	}
	if isOurCliClient(r) {
		return "json"
	}
	if isNonInteractiveClient(r) || isTextBrowser(r) {
		return "text"
	}
	return "json"
}

func isOurCliClient(r *http.Request) bool {
	return strings.HasPrefix(strings.ToLower(r.UserAgent()), "postelyra-cli/")
}

func isTextBrowser(r *http.Request) bool {
	ua := strings.ToLower(r.UserAgent())
	for _, name := range []string{"lynx/", "w3m/", "links ", "links/", "elinks/", "browsh/", "carbonyl/", "netsurf"} {
		if strings.Contains(ua, name) {
			return true
		}
	}
	return false
}

func isHttpTool(r *http.Request) bool {
	ua := strings.ToLower(strings.TrimSpace(r.UserAgent()))
	for _, name := range []string{
		"curl/", "wget/", "httpie/", "xh/", "hurl/", "libcurl/",
		"python-requests/", "python-urllib/", "python-httpx/", "aiohttp/", "urllib3/",
		"go-http-client/", "go-resty/", "fasthttp", "reqwest/", "ureq/", "hyper/",
		"axios/", "node-fetch/", "undici", "superagent/", "deno/", "bun/",
		"okhttp/", "apache-httpclient/", "java/", "guzzlehttp/", "libwww-perl/", "lwp-trivial/", "faraday", "dart/", "windowspowershell/",
		"postmanruntime/", "insomnia/", "bruno-runtime/", "k6/",
	} {
		if strings.Contains(ua, name) {
			return true
		}
	}
	return false
}

func isNonInteractiveClient(r *http.Request) bool {
	return !isOurCliClient(r) && !isTextBrowser(r) && isHttpTool(r)
}

func apiTextBody(body []byte, status int) []byte {
	if len(bytes.TrimSpace(body)) == 0 {
		return []byte("OK\n")
	}
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		return body
	}
	if status >= 400 {
		if fields, ok := value.(map[string]any); ok {
			code, _ := fields["code"].(string)
			message, _ := fields["message"].(string)
			if message == "" {
				message, _ = fields["error"].(string)
			}
			if code == "" {
				code = "REQUEST_FAILED"
			}
			if message == "" {
				message = http.StatusText(status)
			}
			return []byte(fmt.Sprintf("ERROR: %s: %s\n", code, message))
		}
		return []byte(fmt.Sprintf("ERROR: REQUEST_FAILED: %s\n", http.StatusText(status)))
	}
	if envelope, ok := value.(map[string]any); ok {
		if success, exists := envelope["ok"].(bool); exists && !success {
			code, _ := envelope["code"].(string)
			message, _ := envelope["message"].(string)
			if message == "" {
				message, _ = envelope["error"].(string)
			}
			if code == "" {
				code = "REQUEST_FAILED"
			}
			return []byte(fmt.Sprintf("ERROR: %s: %s\n", code, message))
		}
		if data, exists := envelope["data"]; exists {
			value = data
		}
	}
	var output strings.Builder
	apiTextValue(&output, value, "", true)
	if output.Len() == 0 {
		output.WriteString("OK\n")
	}
	return []byte(output.String())
}

func apiTextValue(output *strings.Builder, value any, prefix string, root bool) {
	switch typed := value.(type) {
	case map[string]any:
		if root {
			output.WriteString("OK\n")
		}
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			name := key
			if prefix != "" {
				name = prefix + "." + key
			}
			apiTextValue(output, typed[key], name, false)
		}
	case []any:
		if root {
			fmt.Fprintf(output, "OK: %d items found\n", len(typed))
		}
		for _, item := range typed {
			if _, isMap := item.(map[string]any); isMap {
				apiTextValue(output, item, prefix, false)
				output.WriteByte('\n')
			} else {
				fmt.Fprintf(output, "%s\n", apiTextScalar(item))
			}
		}
	case string:
		if prefix == "" {
			output.WriteString(typed)
			output.WriteByte('\n')
		} else {
			fmt.Fprintf(output, "%s: %s\n", prefix, strings.ReplaceAll(typed, "\n", " "))
		}
	default:
		if prefix != "" {
			fmt.Fprintf(output, "%s: %s\n", prefix, apiTextScalar(typed))
		} else {
			fmt.Fprintf(output, "%s\n", apiTextScalar(typed))
		}
	}
}

func apiTextScalar(value any) string {
	if text, ok := value.(string); ok {
		return strings.ReplaceAll(strings.ReplaceAll(text, "\t", " "), "\n", " ")
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func (s *Server) normalizeURL(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p != "/" && strings.HasSuffix(p, "/") {
			canonical := strings.TrimSuffix(p, "/")
			target := canonical
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusMovedPermanently)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) pathSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.Contains(p, "\\") || strings.Contains(p, "//") || strings.ContainsRune(p, 0) || strings.Contains(strings.ToLower(r.URL.RawPath), "%2f") || strings.Contains(strings.ToLower(r.URL.RawPath), "%5c") {
			s.writeFailure(w, r, http.StatusBadRequest, "The request path is invalid.")
			return
		}
		for _, segment := range strings.Split(p, "/") {
			if segment == "." || segment == ".." {
				s.writeFailure(w, r, http.StatusBadRequest, "The request path is invalid.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		scriptHosts, connectHosts, imageHosts := s.trackingCSPHosts(r)
		webOrigins, _, _ := s.resolveCORSOrigins(s.currentWebSettings().CORS)
		connectHosts = append(connectHosts, webOrigins...)
		connectHosts = uniqueStrings(connectHosts)
		scriptSrc := append([]string{"'self'"}, scriptHosts...)
		connectSrc := append([]string{"'self'"}, connectHosts...)
		imageSrc := append([]string{"'self'", "data:"}, imageHosts...)
		if s.cfg.Web.CSP.Enabled == nil || bool(*s.cfg.Web.CSP.Enabled) {
			header.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; img-src "+strings.Join(imageSrc, " ")+"; style-src 'self'; script-src "+strings.Join(scriptSrc, " ")+"; connect-src "+strings.Join(connectSrc, " "))
		}
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "SAMEORIGIN")
		header.Set("X-XSS-Protection", "1; mode=block")
		header.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		header.Set("X-Permitted-Cross-Domain-Policies", "none")
		header.Set("Origin-Agent-Cluster", "?1")
		header.Set("Cross-Origin-Opener-Policy", "unsafe-none")
		header.Set("Cross-Origin-Embedder-Policy", "unsafe-none")
		header.Set("Cross-Origin-Resource-Policy", "cross-origin")
		permissionsPolicy := []string{
			"accelerometer=()", "autoplay=(self)", "camera=()", "display-capture=()",
			"encrypted-media=(self)", "fullscreen=(self)", "geolocation=()", "gyroscope=()",
			"hid=()", "idle-detection=()", "magnetometer=()", "microphone=()", "midi=()",
			"payment=(self)", "picture-in-picture=(self)", "publickey-credentials-get=(self)",
			"screen-wake-lock=()", "serial=()", "storage-access=(self)", "usb=()", "xr-spatial-tracking=()",
		}
		header.Set("Permissions-Policy", strings.Join(permissionsPolicy, ", "))
		fqdn := "localhost"
		if s.cfg != nil && strings.TrimSpace(s.cfg.Server.FQDN) != "" {
			fqdn = strings.TrimSpace(s.cfg.Server.FQDN)
		}
		reportBase := "https://" + fqdn + "/api/" + s.apiVersion() + "/server/reports/"
		defaultReportURL := reportBase + "default"
		nelReportURL := reportBase + "nel"
		header.Set("Reporting-Endpoints", `default="`+defaultReportURL+`", nel="`+nelReportURL+`"`)
		header.Set("Report-To", `[{"group":"default","max_age":10886400,"endpoints":[{"url":"`+defaultReportURL+`"}]},{"group":"nel","max_age":10886400,"endpoints":[{"url":"`+nelReportURL+`"}]}]`)
		if s.cfg.Web.Headers.NELEnabled == nil || bool(*s.cfg.Web.Headers.NELEnabled) {
			maxAge := 2592000
			if s.cfg.Web.Headers.NELMaxAgeSeconds != nil {
				maxAge = *s.cfg.Web.Headers.NELMaxAgeSeconds
			}
			includeSubdomains := s.cfg.Web.Headers.NELIncludeSubdomains == nil || bool(*s.cfg.Web.Headers.NELIncludeSubdomains)
			sampleRate := 1.0
			if s.cfg.Web.Headers.NELSampleRate != nil {
				sampleRate = *s.cfg.Web.Headers.NELSampleRate
			}
			header.Set("NEL", fmt.Sprintf(`{"report_to":"nel","max_age":%d,"include_subdomains":%t,"failure_fraction":%g}`, maxAge, includeSubdomains, sampleRate))
		}
		if requestID := chimiddleware.GetReqID(r.Context()); requestID != "" {
			header.Set("X-Request-ID", requestID)
		}
		publicIndexable := r.URL.Path == "/" || r.URL.Path == "/server/about" || r.URL.Path == "/server/help" || r.URL.Path == "/server/privacy" || r.URL.Path == "/server/terms" || isRegisteredHelpPage(r.URL.Path, s.cfg)
		if publicIndexable && !s.cfg.Server.SEO.NoIndex {
			header.Set("X-Robots-Tag", "index, follow")
		} else {
			header.Set("X-Robots-Tag", "noindex, nofollow")
		}
		if r.TLS != nil && (s.cfg.Web.HSTS.Enabled == nil || bool(*s.cfg.Web.HSTS.Enabled)) {
			maxAge := 63072000
			if s.cfg.Web.HSTS.MaxAgeSeconds != nil {
				maxAge = *s.cfg.Web.HSTS.MaxAgeSeconds
			}
			if maxAge > 0 {
				policy := fmt.Sprintf("max-age=%d", maxAge)
				includeSubdomains := s.cfg.Web.HSTS.IncludeSubdomains == nil || bool(*s.cfg.Web.HSTS.IncludeSubdomains)
				preload := s.cfg.Web.HSTS.Preload == nil || bool(*s.cfg.Web.HSTS.Preload)
				if includeSubdomains {
					policy += "; includeSubDomains"
				}
				if preload && includeSubdomains && maxAge >= 31536000 {
					policy += "; preload"
				}
				header.Set("Strict-Transport-Security", policy)
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("http.request_recovered method=%q path=%q", r.Method, r.URL.Path)
				writeFallbackError(w, r, http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	s.writeFailure(w, r, http.StatusNotFound, "The requested page could not be found.")
}

func (s *Server) handleMethodNotAllowed(w http.ResponseWriter, r *http.Request) {
	if s.isMCPPath(r.URL.Path) {
		w.Header().Set("Allow", http.MethodPost)
	}
	s.writeFailure(w, r, http.StatusMethodNotAllowed, "This request method is not supported for the page.")
}

func (s *Server) writeFailure(w http.ResponseWriter, r *http.Request, status int, message string) {
	switch clientType(r) {
	case "json":
		code := "INTERNAL_ERROR"
		switch status {
		case http.StatusBadRequest:
			code = "BAD_REQUEST"
		case http.StatusUnauthorized:
			code = "UNAUTHORIZED"
		case http.StatusForbidden:
			code = "FORBIDDEN"
		case http.StatusNotFound:
			code = "NOT_FOUND"
		case http.StatusMethodNotAllowed:
			code = "METHOD_NOT_ALLOWED"
		case http.StatusConflict:
			code = "CONFLICT"
		case http.StatusServiceUnavailable:
			code = "UNAVAILABLE"
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": code, "message": message})
	case "html":
		w.Header().Set("Cache-Control", "no-store")
		theme := themeFromRequest(r, s.cfg.Web.UI.Theme)
		lang := i18n.LangFromRequest(r)
		data := pageData{Lang: lang, Direction: i18n.Direction(lang), Title: http.StatusText(status), Description: message, Lead: message, SectionTitle: "Request not completed", Paragraphs: []string{message}, CSRF: s.csrfToken(w, r), Consent: consentAccepted(r), Theme: theme, NextTheme: nextTheme(theme), ToastDuration: s.cfg.Server.Notifications.WebUI.Duration, ToastWarningDuration: s.cfg.Server.Notifications.WebUI.WarningDuration, RuntimeCSSURL: s.runtimeCSSURL(), AccentCSSURL: s.accentCSSURL(), BuildStamp: assetStamp()}
		s.applySharedShellToPageData(w, r, &data)
		s.applyPageBranding(r, &data)
		tmpl, err := templates()
		if err == nil {
			var out strings.Builder
			if err = tmpl.ExecuteTemplate(&out, "error", data); err == nil {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(status)
				body := strings.TrimSpace(out.String())
				if !strings.HasSuffix(body, "</html>") {
					body += "</html>"
				}
				writeResponse(w, []byte(body+"\n"))
				return
			}
		}
		writeFallbackError(w, r, status)
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		writeResponse(w, []byte(message+"\n"))
	}
}

func writeFallbackError(w http.ResponseWriter, r *http.Request, status int) {
	mode := clientType(r)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		mode = apiResponseMode(r)
	}
	if mode == "json" {
		writeJSON(w, status, map[string]any{"ok": false, "error": "INTERNAL_ERROR", "message": "The request could not be completed."})
		return
	}
	if mode != "html" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		message := http.StatusText(status) + "\nThe request could not be completed.\n"
		if strings.HasPrefix(r.URL.Path, "/api/") {
			message = "ERROR: INTERNAL_ERROR: The request could not be completed.\n"
		}
		writeResponse(w, []byte(message))
		return
	}
	theme := "auto"
	if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
		theme = cookie.Value
	}
	lang := html.EscapeString(i18n.LangFromRequest(r))
	pathCSS := "/static/css/common.css"
	publicCSS := "/static/css/public.css"
	body := "<!DOCTYPE html><html lang=\"" + lang + "\" dir=\"" + html.EscapeString(i18n.Direction(i18n.LangFromRequest(r))) + "\" class=\"theme-" + html.EscapeString(theme) + "\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>" + html.EscapeString(http.StatusText(status)) + "</title><link rel=\"stylesheet\" href=\"" + pathCSS + "\"><link rel=\"stylesheet\" href=\"" + publicCSS + "\"></head><body><main id=\"main-content\" class=\"site-main\"><h1>" + html.EscapeString(http.StatusText(status)) + "</h1><p>The request could not be completed.</p><a href=\"/\">Home</a></main></body></html>\n"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	writeResponse(w, []byte(body))
}

func writeResponse(w http.ResponseWriter, body []byte) {
	if _, err := w.Write(body); err != nil {
		log.Printf("http.response_write_failed error=%q", err.Error())
	}
}
