package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/auth"
)

type apiLoginTestAuth struct {
	panelTestAuth
	partial bool
}

func (a *apiLoginTestAuth) LoginAPI(_ *http.Request, identifier, password string) (string, string, error) {
	if identifier != "member@example.test" || password != "correct-password" {
		return "", "", auth.ErrMFARequired
	}
	if a.partial {
		return "", "partial-once", nil
	}
	return "usr_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef", "", nil
}

func (a *apiLoginTestAuth) CompletePartialSession(_ http.ResponseWriter, _ *http.Request, partial, code, recovery string) (auth.PartialSessionResult, error) {
	if partial != "partial-once" || code != "123456" || recovery != "" {
		return auth.PartialSessionResult{}, auth.ErrPartialSessionInvalid
	}
	return auth.PartialSessionResult{Principal: auth.Principal{ID: 7, Username: "member", Kind: "user", Role: "member"}, RemainingKeys: 9}, nil
}

func (*apiLoginTestAuth) CreatePartialLoginToken(context.Context, auth.Principal) (string, error) {
	return "usr_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef", nil
}

func TestAuthLoginAPIReturnsBearerOrPartialWithoutCookies(t *testing.T) {
	for _, test := range []struct {
		name    string
		partial bool
		want    string
	}{
		{name: "complete", want: `"token":"usr_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"`},
		{name: "requires MFA", partial: true, want: `"partial_token":"partial-once"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			authenticator := &apiLoginTestAuth{partial: test.partial}
			s := NewWithAuthenticator(nil, nil, authenticator)
			request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"identifier":"member@example.test","password":"correct-password"}`))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			s.router.ServeHTTP(response, request)
			if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), test.want) {
				t.Fatalf("API login = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
			}
			if len(response.Result().Cookies()) != 0 {
				t.Fatalf("API login set cookies: %#v", response.Result().Cookies())
			}
		})
	}
}

func TestAuthFactorAPIConsumesPartialAndReturnsFullToken(t *testing.T) {
	s := NewWithAuthenticator(nil, nil, &apiLoginTestAuth{partial: true})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/2fa", strings.NewReader(`{"partial_token":"partial-once","code":"123456"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"token":"usr_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"`) {
		t.Fatalf("API MFA completion = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
