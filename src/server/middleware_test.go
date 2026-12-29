package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/customdomain"
	"github.com/webappsgo/postelyra/src/database"
)

type rejectingRateAuth struct {
	panelTestAuth
	calls    int
	classKey string
	limit    int
	window   time.Duration
}

func TestRecovererReturnsNegotiatedFallback(t *testing.T) {
	s := testServer()
	for _, test := range []struct {
		path, accept, contentType, contains string
	}{{"/broken", "text/html", "text/html", "theme-dark"}, {"/broken", "application/json", "application/json", `"ok": false`}, {"/api/v1/broken", "", "application/json", `"ok": false`}, {"/api/v1/broken", "text/plain", "text/plain", "ERROR: INTERNAL_ERROR"}} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		request.Header.Set("Accept", test.accept)
		if test.accept == "text/html" {
			request.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
		}
		response := httptest.NewRecorder()
		s.recoverer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("private panic detail") })).ServeHTTP(response, request)
		if response.Code != http.StatusInternalServerError || !strings.Contains(response.Header().Get("Content-Type"), test.contentType) || !strings.Contains(response.Body.String(), test.contains) || strings.Contains(response.Body.String(), "private panic detail") {
			t.Fatalf("panic fallback for %s = %d %q %s", test.accept, response.Code, response.Header().Get("Content-Type"), response.Body.String())
		}
	}
}

func TestAdminPagesStayHTMLForTextClients(t *testing.T) {
	server := testServer()
	request := httptest.NewRequest(http.MethodGet, "/server/administration/mail/graphs", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	server.adminHTMLContentNegotiation(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := clientType(r); got != "html" {
			t.Errorf("admin page client type = %q, want html", got)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("admin page response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
}

type recordingRateAuth struct {
	panelTestAuth
	keys    []string
	limits  []int
	windows []time.Duration
}

func TestAccessLogResponseWriterCapturesStatusAndSize(t *testing.T) {
	recorder := httptest.NewRecorder()
	writer := &accessLogResponseWriter{ResponseWriter: recorder}
	writer.WriteHeader(http.StatusCreated)
	if _, err := writer.Write([]byte("created")); err != nil {
		t.Fatal(err)
	}
	if writer.status != http.StatusCreated || writer.size != len("created") || compactJSONBody(recorder.Body.Bytes()) != "created" {
		t.Fatalf("captured response status=%d size=%d body=%q", writer.status, writer.size, compactJSONBody(recorder.Body.Bytes()))
	}
	writer.WriteHeader(http.StatusInternalServerError)
	if writer.status != http.StatusCreated {
		t.Fatalf("second status overwrote first status: %d", writer.status)
	}
}

func TestHTMLFailureUsesRequestedDocumentLanguage(t *testing.T) {
	server := testServer()
	request := httptest.NewRequest(http.MethodGet, "/missing?lang=es", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.writeFailure(response, request, http.StatusNotFound, "No encontrada.")
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), `<html lang="es" dir="ltr"`) ||
		!strings.Contains(response.Body.String(), `class="site-brand"`) || !strings.Contains(response.Body.String(), `href="/server/preferences#language" lang="es">Español</a>`) {
		t.Fatalf("localized error response = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestRedactOneTimeTokenURL(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input string
		want  string
	}{
		{name: "organization invitation", input: "/orgs/invite/accept/secret-token?next=%2Forgs", want: "/orgs/invite/accept/%5Bredacted%5D?next=%2Forgs"},
		{name: "organization email verification", input: "/orgs/acme/email/verify/secret-token", want: "/orgs/acme/email/verify/%5Bredacted%5D"},
		{name: "user email verification", input: "/server/auth/verify/secret-token", want: "/server/auth/verify/%5Bredacted%5D"},
		{name: "absolute password reset referrer", input: "https://mail.example.test/server/auth/password/reset/secret-token", want: "https://mail.example.test/server/auth/password/reset/%5Bredacted%5D"},
		{name: "ordinary request", input: "/orgs/example/settings", want: "/orgs/example/settings"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := redactOneTimeTokenURL(tt.input); got != tt.want {
				t.Fatalf("redactOneTimeTokenURL(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func (a *recordingRateAuth) AllowRateRequest(_ *http.Request, key string, limit int, window time.Duration) (bool, int64, error) {
	a.keys = append(a.keys, key)
	a.limits = append(a.limits, limit)
	a.windows = append(a.windows, window)
	return true, 0, nil
}

func TestCustomDomainMiddlewareAddsVerifiedTenantBinding(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "custom-host.db")
	cfg.Server.Users.Enabled = config.Boolean(true)
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO custom_domains (owner_type,owner_id,domain,verification_status,verification_token,status) VALUES ('org',5,'panel.example.net','verified','secret','active')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO custom_domains (owner_type,owner_id,domain,verification_status,verification_token,status) VALUES ('user',7,'user.example.net','verified','secret','active')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO orgs (id,slug,name,owner_id) VALUES (5,'acme','Acme',7)`); err != nil {
		t.Fatal(err)
	}
	s := New(cfg, db)
	var resolved customdomain.Domain
	handler := s.customDomainMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		resolved, _ = CustomDomainFromContext(r.Context())
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://panel.example.net/", nil))
	if resolved.Name != "panel.example.net" || resolved.OwnerType != "org" || resolved.OwnerID != 5 {
		t.Fatalf("resolved custom host tenant = %#v", resolved)
	}
	for _, tc := range []struct {
		path       string
		wantStatus int
	}{
		{path: "/orgs/acme", wantStatus: http.StatusOK},
		{path: "/orgs/another", wantStatus: http.StatusNotFound},
		{path: "/api/v1/orgs/acme", wantStatus: http.StatusOK},
		{path: "/api/v1/orgs/another", wantStatus: http.StatusNotFound},
		{path: "/api/v1/orgs", wantStatus: http.StatusNotFound},
	} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "http://panel.example.net"+tc.path, nil)
		handler.ServeHTTP(response, request)
		if response.Code != tc.wantStatus {
			t.Errorf("custom-host path %s = %d, want %d", tc.path, response.Code, tc.wantStatus)
		}
	}
	resolved = customdomain.Domain{}
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://main.example.net/", nil))
	if resolved.Name != "" {
		t.Fatalf("unknown host unexpectedly received tenant binding: %#v", resolved)
	}
	if _, ok := CustomDomainFromContext(context.Background()); ok {
		t.Fatal("empty context unexpectedly had a custom domain")
	}
	s.auth = customDomainLifecycleAuth{}
	userHandler := s.customDomainMiddleware(s.requireUserFamily(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	for _, tc := range []struct {
		host, identity, path string
		wantStatus           int
	}{
		{host: "user.example.net", identity: "user", path: "/users", wantStatus: http.StatusNoContent},
		{host: "user.example.net", identity: "other-user", path: "/users", wantStatus: http.StatusNotFound},
		{host: "user.example.net", identity: "user", path: "/orgs/acme", wantStatus: http.StatusNotFound},
		{host: "panel.example.net", identity: "user", path: "/users", wantStatus: http.StatusNotFound},
	} {
		request := httptest.NewRequest(http.MethodGet, "http://"+tc.host+tc.path, nil)
		request.Header.Set("X-Test-Identity", tc.identity)
		response := httptest.NewRecorder()
		userHandler.ServeHTTP(response, request)
		if response.Code != tc.wantStatus {
			t.Errorf("custom host %s with identity %s at %s = %d, want %d", tc.host, tc.identity, tc.path, response.Code, tc.wantStatus)
		}
	}
	apiHandler := s.requireUserAPI(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		token      string
		wantStatus int
	}{
		{token: "Bearer domain-user-token", wantStatus: http.StatusNoContent},
		{token: "Bearer domain-other-user-token", wantStatus: http.StatusNotFound},
	} {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/users/settings", nil)
		request.Header.Set("Authorization", tc.token)
		request = request.WithContext(context.WithValue(request.Context(), customDomainContextKey{}, customdomain.Domain{OwnerType: "user", OwnerID: 7}))
		response := httptest.NewRecorder()
		apiHandler.ServeHTTP(response, request)
		if response.Code != tc.wantStatus {
			t.Errorf("custom user-domain API token %s = %d, want %d", tc.token, response.Code, tc.wantStatus)
		}
	}
}

func TestCustomDomainMiddlewareSurfacesInactiveAndRejectsUnknownHosts(t *testing.T) {
	t.Setenv("DOMAIN", "main.example.net")
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "custom-host-status.db")
	cfg.Server.FQDN = "reference-only.example.net"
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO custom_domains (owner_type,owner_id,domain,verification_status,verification_token,status) VALUES ('org',5,'pending.example.net','pending','secret','pending')`); err != nil {
		t.Fatal(err)
	}
	s := New(cfg, db)
	nextCalls := 0
	handler := s.customDomainMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalls++ }))
	for _, tc := range []struct {
		host       string
		wantStatus int
		wantCalls  int
	}{
		{host: "pending.example.net", wantStatus: http.StatusServiceUnavailable},
		{host: "unknown.example.net", wantStatus: http.StatusNotFound},
		{host: "main.example.net", wantStatus: http.StatusOK, wantCalls: 1},
	} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/", nil)
		handler.ServeHTTP(response, request)
		if response.Code != tc.wantStatus || nextCalls != tc.wantCalls {
			t.Errorf("host %s = status %d next calls %d, want %d and %d", tc.host, response.Code, nextCalls, tc.wantStatus, tc.wantCalls)
		}
		if tc.host == "pending.example.net" && !strings.Contains(response.Body.String(), "Custom domain unavailable") {
			t.Errorf("inactive custom domain response omitted its status page: %s", response.Body.String())
		}
	}
}

func (a *rejectingRateAuth) AllowRateRequest(_ *http.Request, key string, limit int, window time.Duration) (bool, int64, error) {
	a.calls++
	if a.calls == 2 {
		a.classKey = key
		a.limit = limit
		a.window = window
		return false, 23, nil
	}
	return true, 0, nil
}

func TestRateLimitMiddlewareSetsRetryResponse(t *testing.T) {
	authenticator := &rejectingRateAuth{}
	s := testServer()
	s.auth = authenticator
	called := false
	handler := s.rateLimitMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.RemoteAddr = "198.51.100.24:443"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if called || response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") != "23" || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"RATE_LIMITED"`) || strings.Contains(compactJSONBody(response.Body.Bytes()), "retry_after") {
		t.Fatalf("limited request called=%v status=%d retry=%q body=%s", called, response.Code, response.Header().Get("Retry-After"), compactJSONBody(response.Body.Bytes()))
	}
	if authenticator.limit != 120 || authenticator.window != time.Minute || !strings.Contains(authenticator.classKey, "198.51.100.24") {
		t.Fatalf("read policy/key = (%d, %s, %q)", authenticator.limit, authenticator.window, authenticator.classKey)
	}
}

func TestAllowlistedRequestsBypassRateLimitsWithoutBypassingRouteAuthentication(t *testing.T) {
	authenticator := &rejectingRateAuth{}
	s := testServer()
	s.auth = authenticator
	s.cfg.Server.Security.Allowlist = []config.AllowlistConfigEntry{{CIDR: "198.51.100.24/32"}}
	called := false
	handler := s.allowlistMiddleware(s.rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Context().Value(allowlistedContextKey) != true {
			t.Error("allowlist context was not passed to the route")
		}
	})))
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.RemoteAddr = "198.51.100.24:443"
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if !called || authenticator.calls != 0 {
		t.Fatalf("allowlisted request called route=%v rate limit checks=%d", called, authenticator.calls)
	}
}

func TestStrictSessionTokenRateLimitUsesOwnerAndIPGlobalIdentity(t *testing.T) {
	authenticator := &recordingRateAuth{}
	s := testServer()
	s.auth = authenticator
	handler := s.rateLimitMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	request := httptest.NewRequest(http.MethodPost, "/server/administration/security/tokens", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.RemoteAddr = "198.51.100.24:443"
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if len(authenticator.keys) != 2 {
		t.Fatalf("rate limiter calls = %d, want global and class limits", len(authenticator.keys))
	}
	if want := "global:ip:198.51.100.24"; authenticator.keys[0] != want {
		t.Fatalf("global rate key = %q, want client-IP key %q", authenticator.keys[0], want)
	}
	if want := "class:owner:admin:7:write"; authenticator.keys[1] != want {
		t.Fatalf("strict rate key = %q, want owner key %q", authenticator.keys[1], want)
	}
	if authenticator.limits[1] != 10 || authenticator.windows[1] != 15*time.Minute {
		t.Fatalf("strict policy = (%d, %s), want (10, 15m)", authenticator.limits[1], authenticator.windows[1])
	}
}

func TestFileUploadsUsePerPrincipalAndClientIPLimit(t *testing.T) {
	authenticator := &recordingRateAuth{}
	s := testServer()
	s.auth = authenticator
	s.cfg.Server.RateLimit.FileUpload.Requests = 10
	s.cfg.Server.RateLimit.FileUpload.Window = 3600
	handler := s.rateLimitMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	request := httptest.NewRequest(http.MethodPost, "/server/administration/branding", strings.NewReader("upload"))
	request.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
	request.Header.Set("X-Test-Identity", "admin")
	request.RemoteAddr = "198.51.100.24:443"
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if len(authenticator.keys) != 2 {
		t.Fatalf("rate limiter calls = %d, want global and upload limits", len(authenticator.keys))
	}
	if authenticator.limits[1] != 10 || authenticator.windows[1] != time.Hour || !strings.Contains(authenticator.keys[1], "upload:admin:7:ip:198.51.100.24") || !strings.HasSuffix(authenticator.keys[1], ":file_upload") {
		t.Fatalf("upload policy/key = (%d, %s, %q)", authenticator.limits[1], authenticator.windows[1], authenticator.keys[1])
	}
}
