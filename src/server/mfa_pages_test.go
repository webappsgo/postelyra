package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
)

type adminMFATestAuth struct {
	panelTestAuth
	beginErr      error
	regenerateErr error
	regenerations int
	disables      int
}

func (a *adminMFATestAuth) TOTPStatus(context.Context, int64) (bool, int, error) {
	return false, 0, nil
}

func (a *adminMFATestAuth) BeginTOTPSetup(context.Context, int64, string) (string, string, error) {
	return "", "", a.beginErr
}

func (*adminMFATestAuth) PendingTOTPSetup(context.Context, string, int64) (string, string, error) {
	return "", "", auth.ErrTOTPSetupNotPending
}

func (*adminMFATestAuth) EnableTOTPWithAcknowledgment(context.Context, int64, string) (auth.RecoveryKeyIssuance, error) {
	return auth.RecoveryKeyIssuance{}, errors.New("unexpected enable call")
}

func (*adminMFATestAuth) AcknowledgeRecoveryKeys(context.Context, string, int64, string, bool) error {
	return errors.New("unexpected acknowledgment call")
}

func (a *adminMFATestAuth) RegenerateRecoveryCodes(context.Context, int64, string) ([]string, error) {
	a.regenerations++
	if a.regenerateErr != nil {
		return nil, a.regenerateErr
	}
	return []string{"01234567-89ab"}, nil
}

func (a *adminMFATestAuth) DisableTOTP(context.Context, int64, string, string) error {
	a.disables++
	return errors.New("unexpected disable call")
}

func TestAdminTOTPDisableRouteRequiresCurrentPasswordBeforeFactorCheck(t *testing.T) {
	manager := &adminMFATestAuth{}
	server := NewWithAuthenticator(testServer().cfg, nil, manager)
	request := httptest.NewRequest(http.MethodPost, "/server/administration/panel-user/profile/security/totp/disable", strings.NewReader(url.Values{
		"csrf_token": {"csrf"}, "current_password": {"wrong"}, "totp_code": {"123456"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || manager.disables != 0 {
		t.Fatalf("TOTP disable response = %d, manager calls=%d", response.Code, manager.disables)
	}
}

func TestAdminRecoveryKeysRouteRequiresCurrentPassword(t *testing.T) {
	manager := &adminMFATestAuth{}
	server := NewWithAuthenticator(testServer().cfg, nil, manager)
	request := httptest.NewRequest(http.MethodPost, "/server/administration/panel-user/profile/security/totp/recovery-keys", strings.NewReader(url.Values{
		"csrf_token": {"csrf"}, "current_password": {"wrong"}, "totp_code": {"123456"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || manager.regenerations != 0 {
		t.Fatalf("recovery-key replacement = %d, manager calls=%d", response.Code, manager.regenerations)
	}
}

func TestAdminSecurityPageRendersArabicDirectionAndNamedNotificationLink(t *testing.T) {
	manager := &adminMFATestAuth{}
	server := NewWithAuthenticator(testServer().cfg, nil, manager)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/panel-user/profile/security?lang=ar", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `<html lang="ar" dir="rtl"`) {
		t.Fatalf("Arabic Server Admin security page = %d, direction missing: %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	const notificationLabel = `class="page-admin-notification-link" href="/server/administration/panel-user/notifications" aria-label="`
	labelStart := strings.Index(body, notificationLabel)
	if labelStart < 0 {
		t.Fatalf("notification link or accessible name is missing: %s", compactJSONBody(response.Body.Bytes()))
	}
	labelStart += len(notificationLabel)
	if labelEnd := strings.IndexByte(body[labelStart:], '"'); labelEnd <= 0 {
		t.Fatalf("notification link has an empty accessible name: %s", compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminTOTPSetupDistinguishesReauthenticationFromStorageFailure(t *testing.T) {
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
			manager := &adminMFATestAuth{beginErr: test.beginErr}
			cfg := &config.Config{}
			s := NewWithAuthenticator(cfg, nil, manager)
			request := httptest.NewRequest(http.MethodPost, "/server/administration/panel-user/profile/security/totp/setup", strings.NewReader(url.Values{
				"csrf_token": {"csrf"},
				"password":   {"test-password"},
			}.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("Accept", "text/html")
			request.Header.Set("X-Test-Identity", "admin")
			response := httptest.NewRecorder()
			s.router.ServeHTTP(response, request)
			if response.Code != test.wantStatus || test.wantBody != "" && !strings.Contains(response.Body.String(), test.wantBody) {
				t.Fatalf("setup response = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
			}
		})
	}
}
