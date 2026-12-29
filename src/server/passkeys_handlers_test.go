package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/auth"
)

type handlerPasskeyManager struct {
	panelTestAuth
	beginError  error
	finishError error
	keys        []auth.PasskeyInfo
	beginCalls  int
	renames     int
	revocations int
}

func (m *handlerPasskeyManager) BeginPasskeyRegistration(context.Context, string, int64, string, string, []string, ...string) (auth.PasskeyCeremony, error) {
	m.beginCalls++
	return auth.PasskeyCeremony{ID: "ceremony", Request: nil}, m.beginError
}

func (m *handlerPasskeyManager) FinishPasskeyRegistrationWithAcknowledgment(context.Context, string, string, *http.Request) (auth.RecoveryKeyIssuance, error) {
	return auth.RecoveryKeyIssuance{Codes: []string{"recovery-key"}, AcknowledgmentID: "ack-id", PendingAcknowledgment: true}, m.finishError
}

func (m *handlerPasskeyManager) BeginPasskeyLogin(context.Context, string, int64, string, []string, ...string) (auth.PasskeyCeremony, error) {
	return auth.PasskeyCeremony{ID: "login-ceremony"}, m.beginError
}

func (m *handlerPasskeyManager) BeginPasskeyPartialLogin(context.Context, string, string, []string) (auth.PasskeyCeremony, error) {
	return auth.PasskeyCeremony{ID: "partial-ceremony"}, m.beginError
}

func (m *handlerPasskeyManager) BeginPasskeyPartialLoginCookie(context.Context, *http.Request, string, []string) (auth.PasskeyCeremony, error) {
	return auth.PasskeyCeremony{ID: "cookie-ceremony"}, m.beginError
}

func (m *handlerPasskeyManager) CompletePasskeyLogin(http.ResponseWriter, *http.Request, string) (auth.PasskeyLoginResult, error) {
	return auth.PasskeyLoginResult{Principal: Principal{Kind: "user"}, Token: "usr_test-token", RemainingKeys: 2}, m.finishError
}

func (m *handlerPasskeyManager) CompletePasskeyPartialSession(http.ResponseWriter, *http.Request, string, string) (auth.PasskeyLoginResult, error) {
	return auth.PasskeyLoginResult{Principal: Principal{Kind: "admin"}, Token: "adm_test-token", RemainingKeys: 1}, m.finishError
}

func (m *handlerPasskeyManager) Passkeys(context.Context, string, int64) ([]auth.PasskeyInfo, error) {
	return m.keys, nil
}

func (m *handlerPasskeyManager) RenamePasskey(context.Context, string, int64, string, string) error {
	m.renames++
	return nil
}

func (m *handlerPasskeyManager) RevokePasskey(context.Context, string, int64, string) error {
	m.revocations++
	return nil
}

func (*handlerPasskeyManager) TOTPStatus(context.Context, int64) (bool, int, error) {
	return false, 0, nil
}

func (*handlerPasskeyManager) BeginTOTPSetup(context.Context, int64, string) (string, string, error) {
	return "", "", nil
}

func (*handlerPasskeyManager) PendingTOTPSetup(context.Context, string, int64) (string, string, error) {
	return "", "", nil
}

func (*handlerPasskeyManager) EnableTOTPWithAcknowledgment(context.Context, int64, string) (auth.RecoveryKeyIssuance, error) {
	return auth.RecoveryKeyIssuance{}, nil
}

func (*handlerPasskeyManager) AcknowledgeRecoveryKeys(context.Context, string, int64, string, bool) error {
	return nil
}

func (*handlerPasskeyManager) RegenerateRecoveryCodes(context.Context, int64, string) ([]string, error) {
	return nil, nil
}

func (*handlerPasskeyManager) DisableTOTP(context.Context, int64, string, string) error {
	return nil
}

func TestPasskeyHandlersCoverSetupLoginVerificationAndManagement(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	manager := &handlerPasskeyManager{keys: []auth.PasskeyInfo{{ID: "key-1", Name: "Work key", CreatedAt: 1}}}
	s.auth = manager
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,enabled,verified) VALUES ('passkey-user','passkey@example.test','unused',1,1)`); err != nil {
		t.Fatal(err)
	}
	adminSetup := passkeyHandlerRequest(http.MethodPost, "https://mail.example.test/server/administration/panel-user/profile/security/passkey/setup", `{"password":"current","csrf_token":"csrf"}`, "admin", true)
	adminSetup.AddCookie(&http.Cookie{Name: "admin_session", Value: "admin-session-binding"})
	adminSetup = passkeyRouteParam(adminSetup, "admin_username", "panel-user")
	setupResponse := httptest.NewRecorder()
	s.handleAdminPasskeySetup(setupResponse, adminSetup)
	if setupResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(setupResponse.Body.Bytes()), "ceremony") {
		t.Fatalf("admin passkey setup = %d %s", setupResponse.Code, compactJSONBody(setupResponse.Body.Bytes()))
	}

	userSetup := httptest.NewRecorder()
	userSetupRequest := passkeyHandlerRequest(http.MethodPost, "https://mail.example.test/users/security/passkeys/registration/start", `{"current_password":"current","csrf_token":"csrf"}`, "user", true)
	userSetupRequest.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session-binding"})
	s.handleUserPasskeySetup(userSetup, userSetupRequest)
	if userSetup.Code != http.StatusOK {
		t.Fatalf("user passkey setup = %d %s", userSetup.Code, compactJSONBody(userSetup.Body.Bytes()))
	}
	registrationBody := `{"ceremony_id":"ceremony","name":"Laptop","csrf_token":"csrf","credential":{}}`
	registration := httptest.NewRecorder()
	s.handleAdminPasskeyRegister(registration, passkeyRouteParam(passkeyHandlerRequest(http.MethodPost, "https://mail.example.test/server/administration/panel-user/profile/security/passkey/register", registrationBody, "admin", false), "admin_username", "panel-user"))
	if registration.Code != http.StatusOK || !strings.Contains(compactJSONBody(registration.Body.Bytes()), "recovery-key") {
		t.Fatalf("admin passkey registration = %d %s", registration.Code, compactJSONBody(registration.Body.Bytes()))
	}
	userRegistration := httptest.NewRecorder()
	s.handleUserPasskeyRegister(userRegistration, passkeyHandlerRequest(http.MethodPost, "https://mail.example.test/users/security/passkeys/registration/complete", `{"challenge_id":"ceremony","name":"Laptop","csrf_token":"csrf","credential":{}}`, "user", false))
	if userRegistration.Code != http.StatusOK {
		t.Fatalf("user passkey registration = %d %s", userRegistration.Code, compactJSONBody(userRegistration.Body.Bytes()))
	}

	challenge := httptest.NewRecorder()
	s.handlePasskeyChallenge(challenge, passkeyHandlerRequest(http.MethodPost, "https://mail.example.test/server/auth/passkey/challenge", `{"identifier":"passkey@example.test","csrf_token":"csrf"}`, "user", true))
	if challenge.Code != http.StatusOK || !strings.Contains(compactJSONBody(challenge.Body.Bytes()), "login-ceremony") {
		t.Fatalf("passkey challenge = %d %s", challenge.Code, compactJSONBody(challenge.Body.Bytes()))
	}
	partialChallenge := httptest.NewRecorder()
	s.handlePasskeyChallenge(partialChallenge, passkeyHandlerRequest(http.MethodPost, "https://mail.example.test/api/v1/server/auth/passkey/challenge", `{"partial_token":"partial-token"}`, "", false))
	if partialChallenge.Code != http.StatusOK || !strings.Contains(compactJSONBody(partialChallenge.Body.Bytes()), "partial-ceremony") {
		t.Fatalf("partial passkey challenge = %d %s", partialChallenge.Code, compactJSONBody(partialChallenge.Body.Bytes()))
	}

	apiVerify := httptest.NewRecorder()
	s.handlePasskeyVerify(apiVerify, passkeyHandlerRequest(http.MethodPost, "https://mail.example.test/api/v1/server/auth/passkey/verify", `{"ceremony_id":"ceremony","credential":{}}`, "", false))
	if apiVerify.Code != http.StatusOK || !strings.Contains(compactJSONBody(apiVerify.Body.Bytes()), "usr_test-token") {
		t.Fatalf("API passkey verification = %d %s", apiVerify.Code, compactJSONBody(apiVerify.Body.Bytes()))
	}
	webVerify := httptest.NewRecorder()
	s.handlePasskeyVerify(webVerify, passkeyHandlerRequest(http.MethodPost, "https://mail.example.test/server/auth/passkey/verify", `{"ceremony_id":"ceremony","credential":{},"csrf_token":"csrf","redirect":"/users/settings"}`, "", false))
	var verifyResult struct {
		Data struct {
			Redirect string `json:"redirect"`
		} `json:"data"`
	}
	if err := json.Unmarshal(webVerify.Body.Bytes(), &verifyResult); err != nil || webVerify.Code != http.StatusOK || verifyResult.Data.Redirect != "/users/settings" {
		t.Fatalf("web passkey verification = %d %s, err=%v", webVerify.Code, compactJSONBody(webVerify.Body.Bytes()), err)
	}

	page := httptest.NewRecorder()
	pageRequest := passkeyHandlerRequest(http.MethodGet, "https://mail.example.test/users/security/passkeys", "", "user", false)
	pageRequest.Header.Set("Accept", "text/html")
	s.handleUserPasskeysPage(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(compactJSONBody(page.Body.Bytes()), "Work key") {
		t.Fatalf("user passkey page = %d %s", page.Code, compactJSONBody(page.Body.Bytes()))
	}
	manage := httptest.NewRecorder()
	manageRequest := passkeyHandlerRequest(http.MethodPost, "https://mail.example.test/server/administration/panel-user/profile/security/passkey/key-1/rename", url.Values{"csrf_token": {"csrf"}, "name": {"Travel key"}}.Encode(), "admin", false)
	manageRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	manageRoute := chi.NewRouteContext()
	manageRoute.URLParams.Add("admin_username", "panel-user")
	manageRoute.URLParams.Add("passkey_id", "key-1")
	manageRequest = manageRequest.WithContext(context.WithValue(manageRequest.Context(), chi.RouteCtxKey, manageRoute))
	s.handleAdminPasskeyManage(manage, manageRequest)
	if manage.Code != http.StatusSeeOther || manager.renames != 1 {
		t.Fatalf("admin passkey rename = %d, calls=%d body=%s", manage.Code, manager.renames, compactJSONBody(manage.Body.Bytes()))
	}
}

func TestAdminSecurityPageRendersCanonicalPasskeyActions(t *testing.T) {
	manager := &handlerPasskeyManager{keys: []auth.PasskeyInfo{{ID: "key-1", Name: "Work key", CreatedAt: 1}}}
	server := NewWithAuthenticator(testServer().cfg, nil, manager)
	request := httptest.NewRequest(http.MethodGet, "https://mail.example.test/server/administration/panel-user/profile/security", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `action="/server/administration/panel-user/profile/security/passkey/key-1/rename"`) || !strings.Contains(body, `action="/server/administration/panel-user/profile/security/passkey/key-1/delete"`) || !strings.Contains(body, `name="current_password"`) {
		t.Fatalf("admin security page passkey actions = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminPasskeyRenameAPIReturnsMetadataAndRejectsInvalidNames(t *testing.T) {
	manager := &handlerPasskeyManager{keys: []auth.PasskeyInfo{{ID: "key-1", Name: "Work key", CreatedAt: 123, LastUsed: int64Pointer(456)}}}
	server := NewWithAuthenticator(testServer().cfg, nil, manager)
	for _, test := range []struct {
		name       string
		body       string
		wantStatus int
		wantBody   string
	}{
		{name: "rename", body: `{"name":"Travel key"}`, wantStatus: http.StatusOK, wantBody: `"created_at":123`},
		{name: "reject control character", body: `{"name":"Bad\u0001name"}`, wantStatus: http.StatusUnprocessableEntity, wantBody: `"error":"INVALID_NAME"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := passkeyHandlerRequest(http.MethodPatch, "https://mail.example.test/api/v1/server/administration/panel-user/profile/security/passkey/key-1", test.body, "", false)
			request.Header.Set("Authorization", "Bearer adm_test-token")
			route := chi.NewRouteContext()
			route.URLParams.Add("admin_username", "panel-user")
			route.URLParams.Add("passkey_id", "key-1")
			request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, route))
			response := httptest.NewRecorder()
			server.handleAdminPasskeyAPI(response, request)
			if response.Code != test.wantStatus || !strings.Contains(compactJSONBody(response.Body.Bytes()), test.wantBody) {
				t.Fatalf("passkey rename API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
			}
		})
	}
}

func int64Pointer(value int64) *int64 {
	return &value
}

func TestPasskeySetupFormReturnsNoJavaScriptMessageWithoutStartingCeremony(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	manager := &handlerPasskeyManager{}
	s.auth = manager
	request := httptest.NewRequest(http.MethodPost, "https://mail.example.test/users/security/passkeys/setup", strings.NewReader("csrf_token=csrf&password=current"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("X-Test-Identity", "user")
	response := httptest.NewRecorder()
	s.handleUserPasskeySetup(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "Passkey registration needs JavaScript") {
		t.Fatalf("no-JavaScript passkey setup = %d %s", response.Code, response.Body.String())
	}
	if manager.beginCalls != 0 {
		t.Fatalf("no-JavaScript form started %d WebAuthn ceremonies", manager.beginCalls)
	}
}

func TestAdminPasskeyDeleteRouteRequiresCurrentPassword(t *testing.T) {
	manager := &handlerPasskeyManager{}
	server := NewWithAuthenticator(testServer().cfg, nil, manager)
	request := passkeyHandlerRequest(http.MethodPost, "https://mail.example.test/server/administration/panel-user/profile/security/passkey/key-1/delete", url.Values{
		"csrf_token": {"csrf"}, "current_password": {"wrong"},
	}.Encode(), "admin", false)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || manager.revocations != 0 {
		t.Fatalf("admin passkey delete = %d, revocations=%d", response.Code, manager.revocations)
	}
}

func TestAdminPasskeyAPIRejectsMissingCredentialsBeforeHidingIdentity(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	s.auth = &handlerPasskeyManager{}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/steward/profile/security/passkeys", nil)
	response := httptest.NewRecorder()
	s.handleAdminPasskeyAPI(response, request)
	if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("missing admin passkey credentials = %d %s, want a challenged 401", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func passkeyHandlerRequest(method, target, body, identity string, csrfHeader bool) *http.Request {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	request.TLS = &tls.ConnectionState{}
	request.Header.Set("Content-Type", "application/json")
	if identity != "" {
		request.Header.Set("X-Test-Identity", identity)
	}
	if csrfHeader {
		request.Header.Set("X-CSRF-Token", "csrf")
	}
	return request
}

func passkeyRouteParam(request *http.Request, key, value string) *http.Request {
	route := chi.NewRouteContext()
	route.URLParams.Add(key, value)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, route))
}
