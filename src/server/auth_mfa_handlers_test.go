package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
)

type mfaHandlerAuthenticator struct {
	panelTestAuth
	err error
}

func (a mfaHandlerAuthenticator) CompletePartialSession(_ http.ResponseWriter, _ *http.Request, partial, code, recovery string) (auth.PartialSessionResult, error) {
	if a.err != nil {
		return auth.PartialSessionResult{}, a.err
	}
	if partial != "" || code != "123456" && recovery != "recovery-key" {
		return auth.PartialSessionResult{}, auth.ErrPartialSessionInvalid
	}
	return auth.PartialSessionResult{Principal: auth.Principal{ID: 7, Username: "operator", Kind: "operator"}, RemainingKeys: 3}, nil
}

func TestLoginMFAChallengeRedirectsAndConsumesPartialSession(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	server := NewWithAuthenticator(cfg, nil, mfaHandlerAuthenticator{})
	request := httptest.NewRequest(http.MethodGet, "/server/auth/2fa", nil)
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("challenge without partial cookie = %d, location=%q", response.Code, response.Header().Get("Location"))
	}

	request = httptest.NewRequest(http.MethodGet, "/server/auth/2fa", nil)
	request.Header.Set("Accept", "text/html")
	request.AddCookie(&http.Cookie{Name: "partial_session", Value: "partial-once"})
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `name="totp_code"`) {
		t.Fatalf("challenge page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	request = httptest.NewRequest(http.MethodPost, "/server/auth/2fa", strings.NewReader("totp_code=123456"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "partial_session", Value: "partial-once"})
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("challenge without CSRF = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	request = httptest.NewRequest(http.MethodPost, "/server/auth/2fa", strings.NewReader("csrf_token=csrf&totp_code=123456"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "partial_session", Value: "partial-once"})
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration" {
		t.Fatalf("successful challenge = %d location=%q body=%s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
}

func TestLoginMFAChallengeErrorsAndRecovery(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	for _, test := range []struct {
		name       string
		path       string
		method     string
		body       string
		auth       Authenticator
		wantStatus int
		wantHeader string
		wantBody   string
	}{
		{name: "rate limited factor", path: "/server/auth/2fa", method: http.MethodPost, body: "csrf_token=csrf&totp_code=123456", auth: mfaHandlerAuthenticator{err: auth.ErrRateLimited}, wantStatus: http.StatusTooManyRequests, wantHeader: "900"},
		{name: "missing authenticator", path: "/server/auth/2fa", method: http.MethodPost, body: "csrf_token=csrf&totp_code=123456", auth: panelTestAuth{}, wantStatus: http.StatusServiceUnavailable},
		{name: "recovery wrong method", path: "/server/auth/recovery/use", method: http.MethodGet, auth: mfaHandlerAuthenticator{}, wantStatus: http.StatusMethodNotAllowed},
		{name: "recovery rate limited", path: "/server/auth/recovery/use", method: http.MethodPost, body: "csrf_token=csrf&recovery_code=recovery-key", auth: mfaHandlerAuthenticator{err: auth.ErrRateLimited}, wantStatus: http.StatusTooManyRequests, wantHeader: "900"},
		{name: "invalid recovery", path: "/server/auth/recovery/use", method: http.MethodPost, body: "csrf_token=csrf&recovery_code=recovery-key", auth: mfaHandlerAuthenticator{err: errors.New("invalid factor")}, wantStatus: http.StatusOK, wantBody: "invalid or expired"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := NewWithAuthenticator(cfg, nil, test.auth)
			request := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if test.path == "/server/auth/2fa" {
				request.AddCookie(&http.Cookie{Name: "partial_session", Value: "partial-once"})
			}
			response := httptest.NewRecorder()
			server.router.ServeHTTP(response, request)
			if response.Code != test.wantStatus || test.wantHeader != "" && response.Header().Get("Retry-After") != test.wantHeader || test.wantBody != "" && !strings.Contains(compactJSONBody(response.Body.Bytes()), test.wantBody) {
				t.Fatalf("MFA response = %d retry=%q body=%s", response.Code, response.Header().Get("Retry-After"), compactJSONBody(response.Body.Bytes()))
			}
		})
	}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/recovery/use", strings.NewReader(url.Values{"csrf_token": {"csrf"}, "recovery_code": {"recovery-key"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	NewWithAuthenticator(cfg, nil, mfaHandlerAuthenticator{}).router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration" {
		t.Fatalf("successful recovery = %d location=%q body=%s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
}
