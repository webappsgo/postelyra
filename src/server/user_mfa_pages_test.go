package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
)

type userMFATestAuth struct {
	panelTestAuth
	pending       bool
	enabled       bool
	remaining     int
	statusErr     error
	beginErr      error
	pendingErr    error
	enableErr     error
	regenerateErr error
	regenerations int
	acks          int
}

func (a *userMFATestAuth) UserTOTPStatus(context.Context, int64) (bool, int, error) {
	return a.enabled, a.remaining, a.statusErr
}
func (a *userMFATestAuth) BeginUserTOTPSetup(context.Context, int64, string) (string, string, error) {
	return "secret", "otpauth://totp/test", a.beginErr
}
func (a *userMFATestAuth) PendingTOTPSetup(context.Context, string, int64) (string, string, error) {
	return "secret", "otpauth://totp/test", a.pendingErr
}
func (a *userMFATestAuth) EnableUserTOTPWithAcknowledgment(context.Context, int64, string) (auth.RecoveryKeyIssuance, error) {
	if a.enableErr != nil {
		return auth.RecoveryKeyIssuance{}, a.enableErr
	}
	a.pending = true
	return auth.RecoveryKeyIssuance{Codes: []string{"a1b2c3d4-e5f6"}, AcknowledgmentID: "ack-id", PendingAcknowledgment: true}, nil
}

func TestUserTOTPVerificationSurfacesPendingStorageFailure(t *testing.T) {
	manager := &userMFATestAuth{enableErr: auth.ErrInvalidTOTPCode, pendingErr: context.DeadlineExceeded}
	cfg := &config.Config{}
	cfg.Server.Users.Enabled = config.Boolean(true)
	s := NewWithAuthenticator(cfg, nil, manager)
	request := httptest.NewRequest(http.MethodPost, "/users/security/2fa/verify", strings.NewReader(url.Values{"csrf_token": {"csrf"}, "totp_code": {"123456"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "user")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("verification page status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
}

func TestUserTOTPSetupDistinguishesReauthenticationFromStorageFailure(t *testing.T) {
	for _, test := range []struct {
		name       string
		beginErr   error
		wantStatus int
		wantBody   string
	}{
		{name: "wrong password", beginErr: auth.ErrAccountReauthenticationFailed, wantStatus: http.StatusOK, wantBody: "Two-factor setup could not be started. Verify your password and try again."},
		{name: "storage failure", beginErr: context.DeadlineExceeded, wantStatus: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager := &userMFATestAuth{beginErr: test.beginErr}
			cfg := &config.Config{}
			cfg.Server.Users.Enabled = config.Boolean(true)
			s := NewWithAuthenticator(cfg, nil, manager)
			request := httptest.NewRequest(http.MethodPost, "/users/security/2fa/start", strings.NewReader(url.Values{"csrf_token": {"csrf"}, "current_password": {"test-password"}}.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("Accept", "text/html")
			request.Header.Set("X-Test-Identity", "user")
			response := httptest.NewRecorder()
			s.router.ServeHTTP(response, request)
			if response.Code != test.wantStatus || test.wantBody != "" && !strings.Contains(response.Body.String(), test.wantBody) {
				t.Fatalf("setup response = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
			}
		})
	}
}
func (a *userMFATestAuth) AcknowledgeRecoveryKeys(_ context.Context, _ string, _ int64, id string, acknowledged bool) error {
	if !a.pending || id != "ack-id" || !acknowledged {
		return context.Canceled
	}
	a.pending = false
	a.enabled = true
	a.acks++
	return nil
}
func (a *userMFATestAuth) RegenerateUserRecoveryCodes(context.Context, int64, string) ([]string, error) {
	a.regenerations++
	if a.regenerateErr != nil {
		return nil, a.regenerateErr
	}
	return []string{"01234567-89ab"}, nil
}
func (a *userMFATestAuth) DisableUserTOTP(context.Context, int64, string, string) error {
	a.enabled = false
	return nil
}

func TestUserTOTPEnrollmentRequiresExplicitRecoveryAcknowledgment(t *testing.T) {
	auth := &userMFATestAuth{}
	cfg := &config.Config{}
	cfg.Server.Users.Enabled = config.Boolean(true)
	s := NewWithAuthenticator(cfg, nil, auth)
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Accept", "text/html")
		request.Header.Set("X-Test-Identity", "user")
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, request)
		return response
	}
	localized := httptest.NewRequest(http.MethodGet, "/users/security/2fa?lang=es", nil)
	localized.Header.Set("Accept", "text/html")
	localized.Header.Set("X-Test-Identity", "user")
	localizedResponse := httptest.NewRecorder()
	s.router.ServeHTTP(localizedResponse, localized)
	for _, value := range []string{"Autenticación en dos pasos", "Configurar aplicación de autenticación"} {
		if localizedResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(localizedResponse.Body.Bytes()), value) {
			t.Fatalf("localized two-factor page missing %q: %d %s", value, localizedResponse.Code, compactJSONBody(localizedResponse.Body.Bytes()))
		}
	}
	if !strings.Contains(localizedResponse.Body.String(), `name="current_password"`) {
		t.Fatal("TOTP enrollment form does not use the documented current_password field")
	}
	started := post("/users/security/2fa/start", url.Values{"csrf_token": {"csrf"}, "current_password": {"current"}})
	if started.Code != http.StatusOK || !strings.Contains(started.Body.String(), "secret") {
		t.Fatalf("TOTP setup with current_password = %d %s", started.Code, compactJSONBody(started.Body.Bytes()))
	}
	response := post("/users/security/2fa", url.Values{"csrf_token": {"csrf"}, "operation": {"enable"}, "totp_code": {"123456"}})
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "a1b2c3d4-e5f6") || !auth.pending || auth.enabled {
		t.Fatalf("TOTP confirmation must only create pending setup and display recovery key once: code=%d pending=%t enabled=%t body=%s", response.Code, auth.pending, auth.enabled, compactJSONBody(response.Body.Bytes()))
	}
	badAck := post("/users/security/recovery-keys/ack", url.Values{"csrf_token": {"csrf"}, "acknowledged": {"false"}})
	if badAck.Code != http.StatusBadRequest || !auth.pending || auth.enabled || auth.acks != 0 {
		t.Fatalf("unconfirmed recovery-key acknowledgment changed enrollment: code=%d pending=%t enabled=%t acks=%d", badAck.Code, auth.pending, auth.enabled, auth.acks)
	}
	ack := post("/users/security/recovery-keys/ack", url.Values{"csrf_token": {"csrf"}, "acknowledgement_id": {"ack-id"}, "acknowledged": {"true"}})
	if ack.Code != http.StatusSeeOther || auth.pending || !auth.enabled || auth.acks != 1 {
		t.Fatalf("confirmed recovery-key acknowledgment did not activate enrollment: code=%d pending=%t enabled=%t acks=%d", ack.Code, auth.pending, auth.enabled, auth.acks)
	}
}

func TestUserMFAAPIRequiresRegularUserWriteScope(t *testing.T) {
	auth := &userMFATestAuth{}
	cfg := &config.Config{}
	cfg.Server.Users.Enabled = config.Boolean(true)
	s := NewWithAuthenticator(cfg, nil, auth)
	request := func(token string) *httptest.ResponseRecorder {
		httpRequest := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/2fa/verify", strings.NewReader(`{"code":"123456"}`))
		httpRequest.Header.Set("Content-Type", "application/json")
		httpRequest.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		s.router.ServeHTTP(response, httpRequest)
		return response
	}
	readOnly := request("usr_read-token")
	if readOnly.Code != http.StatusForbidden || auth.pending {
		t.Fatalf("read-only user token enabled MFA: code=%d pending=%t", readOnly.Code, auth.pending)
	}
	admin := request("adm_test-token")
	if admin.Code != http.StatusForbidden || auth.pending {
		t.Fatalf("admin token enabled regular-user MFA: code=%d pending=%t", admin.Code, auth.pending)
	}
	writer := request("usr_rw-token")
	if writer.Code != http.StatusOK || !strings.Contains(compactJSONBody(writer.Body.Bytes()), "a1b2c3d4-e5f6") || !auth.pending || auth.enabled {
		t.Fatalf("regular-user writer token did not create pending enrollment: code=%d pending=%t enabled=%t body=%s", writer.Code, auth.pending, auth.enabled, compactJSONBody(writer.Body.Bytes()))
	}
}

func TestUserMFAAPIRecoveryRegenerationReturnsUnavailableOnStorageFailure(t *testing.T) {
	for _, test := range []struct {
		name       string
		err        error
		wantStatus int
	}{
		{name: "invalid code", err: auth.ErrInvalidTOTPCode, wantStatus: http.StatusBadRequest},
		{name: "storage failure", err: context.DeadlineExceeded, wantStatus: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager := &userMFATestAuth{enabled: true, remaining: 5, regenerateErr: test.err}
			cfg := &config.Config{}
			cfg.Server.Users.Enabled = config.Boolean(true)
			server := NewWithAuthenticator(cfg, nil, manager)
			request := httptest.NewRequest(http.MethodPost, "/api/v1/users/security/recovery/regenerate", strings.NewReader(`{"code":"123456"}`))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer usr_rw-token")
			response := httptest.NewRecorder()
			server.router.ServeHTTP(response, request)
			if response.Code != test.wantStatus || manager.regenerations != 1 {
				t.Fatalf("API regeneration response = %d, calls=%d, want status %d", response.Code, manager.regenerations, test.wantStatus)
			}
		})
	}
}

func TestUserRecoveryPageRequiresMFAAndOnlyShowsFreshKeysOnce(t *testing.T) {
	for _, test := range []struct {
		name          string
		method        string
		form          url.Values
		enabled       bool
		remaining     int
		statusErr     error
		regenerateErr error
		wantStatus    int
		wantBody      string
		wantCalls     int
	}{
		{name: "disabled account has no regeneration form", method: http.MethodGet, wantStatus: http.StatusOK, wantBody: "Not enabled"},
		{name: "few remaining keys show warning", method: http.MethodGet, enabled: true, remaining: 2, wantStatus: http.StatusOK, wantBody: "recovery keys remain"},
		{name: "status errors fail closed", method: http.MethodGet, statusErr: context.DeadlineExceeded, wantStatus: http.StatusServiceUnavailable},
		{name: "invalid csrf does not regenerate", method: http.MethodPost, enabled: true, form: url.Values{"csrf_token": {"invalid"}, "totp_code": {"123456"}}, wantStatus: http.StatusForbidden},
		{name: "valid regeneration displays the fresh key", method: http.MethodPost, enabled: true, remaining: 5, form: url.Values{"csrf_token": {"csrf"}, "totp_code": {"123456"}}, wantStatus: http.StatusOK, wantBody: "01234567-89ab", wantCalls: 1},
		{name: "invalid code preserves the status page", method: http.MethodPost, enabled: true, remaining: 5, regenerateErr: auth.ErrInvalidTOTPCode, form: url.Values{"csrf_token": {"csrf"}, "totp_code": {"123456"}}, wantStatus: http.StatusOK, wantCalls: 1},
		{name: "storage failure returns unavailable", method: http.MethodPost, enabled: true, remaining: 5, regenerateErr: context.DeadlineExceeded, form: url.Values{"csrf_token": {"csrf"}, "totp_code": {"123456"}}, wantStatus: http.StatusServiceUnavailable, wantCalls: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager := &userMFATestAuth{enabled: test.enabled, remaining: test.remaining, statusErr: test.statusErr, regenerateErr: test.regenerateErr}
			server := NewWithAuthenticator(nil, nil, manager)
			var body strings.Reader
			body.Reset("")
			if test.form != nil {
				body.Reset(test.form.Encode())
			}
			request := httptest.NewRequest(test.method, "/users/security/recovery", &body)
			request.Header.Set("Accept", "text/html")
			request.Header.Set("X-Test-Identity", "user")
			if test.form != nil {
				request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			response := httptest.NewRecorder()
			server.router.ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("recovery page status = %d, want %d: %s", response.Code, test.wantStatus, compactJSONBody(response.Body.Bytes()))
			}
			if test.wantBody != "" && !strings.Contains(compactJSONBody(response.Body.Bytes()), test.wantBody) {
				t.Errorf("recovery page omitted %q: %s", test.wantBody, compactJSONBody(response.Body.Bytes()))
			}
			if manager.regenerations != test.wantCalls {
				t.Errorf("recovery regeneration calls = %d, want %d", manager.regenerations, test.wantCalls)
			}
		})
	}
}
