package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/auth"
)

type setupAPIContractStub struct{ panelTestAuth }

func (setupAPIContractStub) SetupRequired() (bool, error) { return true, nil }
func (setupAPIContractStub) VerifySetupToken(token string) error {
	if token != "0123456789abcdef0123456789abcdef" {
		return errors.New("invalid setup token")
	}
	return nil
}
func (setupAPIContractStub) CreateSetupAccount(context.Context, string, string, string, string) (int64, error) {
	return 7, nil
}
func (setupAPIContractStub) GenerateSetupAPIToken(context.Context, string) (string, error) {
	return "adm_01234567890123456789012345678901", nil
}
func (setupAPIContractStub) SetupWorkflowStep(string) (int, error) { return 1, nil }
func (setupAPIContractStub) SaveSetupConfiguration(context.Context, string, string, string, string, string) error {
	return nil
}
func (setupAPIContractStub) SaveSetupSecurity(context.Context, string, string, bool) error {
	return nil
}
func (setupAPIContractStub) SaveSetupServices(context.Context, string, string, bool) error {
	return nil
}
func (setupAPIContractStub) CompleteSetupWorkflow(http.ResponseWriter, *http.Request, string) error {
	return nil
}
func (setupAPIContractStub) BeginSetupTOTPSetup(context.Context, string) (string, string, error) {
	return "JBSWY3DPEHPK3PXP", "otpauth://totp/postelyra:test?secret=JBSWY3DPEHPK3PXP", nil
}
func (setupAPIContractStub) EnableSetupTOTP(context.Context, string, string) (auth.RecoveryKeyIssuance, error) {
	return auth.RecoveryKeyIssuance{Codes: []string{"recovery-key"}, AcknowledgmentID: "ack-id", PendingAcknowledgment: true}, nil
}
func (setupAPIContractStub) AcknowledgeSetupTOTP(context.Context, string, string, bool) error {
	return nil
}

func TestSetupAPIRoutesRequireBearerAndExposeCanonicalWizardTargets(t *testing.T) {
	router := chi.NewRouter()
	registry := api.NewRegistry(router, "v1", "administration")
	s := &Server{auth: setupAPIContractStub{}}
	registerSetupAPIRoutes(registry, s)

	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/setup", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("setup status without token = %d, want 401", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/verify", strings.NewReader(`{"token":"0123456789abcdef0123456789abcdef"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("setup token in request body = %d, want 401", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/verify", nil)
	request.Header.Set("X-Setup-Token", "0123456789abcdef0123456789abcdef")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("legacy setup-token header = %d, want 401", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/verify", nil)
	request.Header.Set("Authorization", "Bearer 0123456789abcdef0123456789abcdef")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("canonical setup verifier URL = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/account", strings.NewReader(`{"username":"steward","email":"admin@example.test","password":"correct horse battery staple"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer 0123456789abcdef0123456789abcdef")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"admin_id":7`) {
		t.Fatalf("create setup account = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

}

func TestSetupAPIRoutesCoverWizardOperations(t *testing.T) {
	router := chi.NewRouter()
	registry := api.NewRegistry(router, "v1", "administration")
	registerSetupAPIRoutes(registry, &Server{auth: setupAPIContractStub{}})
	token := "0123456789abcdef0123456789abcdef"
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, r)
		return response
	}
	tests := []struct {
		method string
		path   string
		body   string
		status int
	}{
		{http.MethodGet, "/api/v1/server/administration/setup", "", http.StatusOK},
		{http.MethodPost, "/api/v1/server/administration/setup/verify", "", http.StatusOK},
		{http.MethodPost, "/api/v1/server/administration/setup/account", `{"username":"steward","email":"admin@example.test","password":"correct horse battery staple"}`, http.StatusCreated},
		{http.MethodPost, "/api/v1/server/administration/setup/token", "", http.StatusCreated},
		{http.MethodPost, "/api/v1/server/administration/setup/config", `{"app_name":"Mail Admin","fqdn":"mail.example.test","mode":"production","timezone":"UTC"}`, http.StatusOK},
		{http.MethodPost, "/api/v1/server/administration/setup/security", `{"backup_encryption_password":"correct horse battery staple","enable_totp":true}`, http.StatusOK},
		{http.MethodPost, "/api/v1/server/administration/setup/services", `{"https_mode":"required","enable_multi_user":true}`, http.StatusOK},
		{http.MethodPost, "/api/v1/server/administration/setup/complete", "", http.StatusOK},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			response := request(test.method, test.path, test.body)
			if response.Code != test.status {
				t.Fatalf("setup request = %d %s; want %d", response.Code, compactJSONBody(response.Body.Bytes()), test.status)
			}
		})
	}
	badAccount := request(http.MethodPost, "/api/v1/server/administration/setup/account", `{"username":"","password":""}`)
	if badAccount.Code != http.StatusBadRequest {
		t.Fatalf("invalid account request = %d, want 400", badAccount.Code)
	}
	invalidJSON := request(http.MethodPost, "/api/v1/server/administration/setup/config", `{`)
	if invalidJSON.Code != http.StatusBadRequest {
		t.Fatalf("malformed config request = %d, want 400", invalidJSON.Code)
	}
}

func TestSetupAPITOTPUsesSetupBearerAndBoundAcknowledgment(t *testing.T) {
	router := chi.NewRouter()
	registry := api.NewRegistry(router, "v1", "administration")
	registerSetupAPIRoutes(registry, &Server{auth: setupAPIContractStub{}})
	token := "0123456789abcdef0123456789abcdef"
	post := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, r)
		return response
	}
	setup := post("/api/v1/server/administration/setup/totp/setup", "{}")
	if setup.Code != http.StatusOK || !strings.Contains(compactJSONBody(setup.Body.Bytes()), `"qr_code":"`) {
		t.Fatalf("setup TOTP start = %d %s", setup.Code, compactJSONBody(setup.Body.Bytes()))
	}
	verify := post("/api/v1/server/administration/setup/totp/verify", `{"code":"123456"}`)
	if verify.Code != http.StatusOK || !strings.Contains(compactJSONBody(verify.Body.Bytes()), `"acknowledgement_id":"ack-id"`) {
		t.Fatalf("setup TOTP verify = %d %s", verify.Code, compactJSONBody(verify.Body.Bytes()))
	}
	ack := post("/api/v1/server/administration/setup/totp/recovery-keys/ack", `{"acknowledgement_id":"ack-id","acknowledged":true}`)
	if ack.Code != http.StatusOK || !strings.Contains(compactJSONBody(ack.Body.Bytes()), `"enabled":true`) {
		t.Fatalf("setup TOTP acknowledgment = %d %s", ack.Code, compactJSONBody(ack.Body.Bytes()))
	}
}
