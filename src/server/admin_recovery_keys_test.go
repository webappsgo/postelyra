package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

const adminRecoveryTestPassword = "recovery test password 123"

type adminRecoveryTestIdentity struct {
	*auth.Service
}

type adminRecoveryPasskeyTestIdentity struct {
	*adminRecoveryTestIdentity
	completedChallenge string
	credentialPresent  bool
}

func (a *adminRecoveryPasskeyTestIdentity) CompletePasskeyReauthentication(_ context.Context, userType string, userID int64, challengeID string, request *http.Request, _ ...string) error {
	if userType != "admin" || userID != 7 || request == nil {
		return auth.ErrAccountReauthenticationFailed
	}
	a.completedChallenge = challengeID
	a.credentialPresent = request.Body != nil
	return nil
}

func (a *adminRecoveryTestIdentity) Authenticate(r *http.Request) (Principal, bool) {
	return (panelTestAuth{}).Authenticate(r)
}

func (a *adminRecoveryTestIdentity) AuthenticateAPI(r *http.Request) (Principal, bool) {
	return (panelTestAuth{}).AuthenticateAPI(r)
}

func newAdminRecoveryTestServer(t *testing.T, withPasskey bool) (*Server, *database.DB, *auth.Service) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.AdminPath = "administration"
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	passwordHash, err := auth.HashPassword(adminRecoveryTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (id,username,password,email,role,is_primary,enabled) VALUES (7,'panel-user',?,'admin@example.test','admin',1,1)`, passwordHash); err != nil {
		t.Fatal(err)
	}
	if withPasskey {
		if _, err := testUsersStore(t, db).Exec(`INSERT INTO passkeys (id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state) VALUES ('passkey-row','credential-passkey-row','admin',7,'test key','cHVibGlj','mail.example.test','{}','active')`); err != nil {
			t.Fatal(err)
		}
	}
	identity, err := auth.New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return NewWithAuthenticator(cfg, db, &adminRecoveryTestIdentity{Service: identity}), db, identity
}

func TestAdminRecoveryKeysAllowPasswordOnlyWhenNoSecondFactorExists(t *testing.T) {
	server, _, _ := newAdminRecoveryTestServer(t, false)
	path := "/api/v1/server/administration/panel-user/profile/security/totp/recovery-keys"
	withoutPassword := sendProfileAPIRequest(server, http.MethodPost, path, `{}`)
	if withoutPassword.Code != http.StatusUnauthorized {
		t.Fatalf("recovery-key regeneration without password = %d, want %d", withoutPassword.Code, http.StatusUnauthorized)
	}

	response := sendProfileAPIRequest(server, http.MethodPost, path, `{"current_password":"`+adminRecoveryTestPassword+`"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("password-only recovery-key regeneration = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var result struct {
		Data struct {
			RecoveryKeys []string `json:"recovery_keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode recovery-key response: %v", err)
	}
	if len(result.Data.RecoveryKeys) == 0 {
		t.Fatal("password-only regeneration returned no recovery keys")
	}

	page := httptest.NewRequest(http.MethodGet, "/server/administration/panel-user/profile/security", nil)
	page.Header.Set("Accept", "text/html")
	page.Header.Set("X-Test-Identity", "admin")
	pageResponse := httptest.NewRecorder()
	server.router.ServeHTTP(pageResponse, page)
	form := adminRecoveryForm(t, pageResponse, "/server/administration/panel-user/profile/security/totp/recovery-keys")
	if !strings.Contains(form, `name="current_password"`) || strings.Contains(form, `name="totp_code"`) || strings.Contains(form, `data-challenge-url=`) {
		t.Fatalf("password-only recovery form has the wrong reauthentication fields: %s", form)
	}
}

func TestAdminRecoveryKeysRequireAndAcceptTOTPWhenEnabled(t *testing.T) {
	server, db, identity := newAdminRecoveryTestServer(t, false)
	ctx := context.Background()
	secret, _, err := identity.BeginTOTPSetup(ctx, 7, adminRecoveryTestPassword)
	if err != nil {
		t.Fatalf("begin TOTP setup: %v", err)
	}
	code, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate TOTP code: %v", err)
	}
	issuance, err := identity.EnableTOTPWithAcknowledgment(ctx, 7, code)
	if err != nil {
		t.Fatalf("enable TOTP: %v", err)
	}
	if err := identity.AcknowledgeRecoveryKeys(ctx, "admin", 7, issuance.AcknowledgmentID, true); err != nil {
		t.Fatalf("acknowledge initial recovery keys: %v", err)
	}
	counter := time.Now().Unix() / 30
	if _, err := testUsersStore(t, db).Exec(`UPDATE totp_secrets SET last_used=? WHERE user_type='admin' AND user_id=?`, counter-1, 7); err != nil {
		t.Fatalf("reset enrollment TOTP counter for replacement test: %v", err)
	}

	path := "/api/v1/server/administration/panel-user/profile/security/totp/recovery-keys"
	withoutCode := sendProfileAPIRequest(server, http.MethodPost, path, `{"current_password":"`+adminRecoveryTestPassword+`"}`)
	if withoutCode.Code != http.StatusUnauthorized {
		t.Fatalf("TOTP-protected regeneration without code = %d, want %d", withoutCode.Code, http.StatusUnauthorized)
	}

	code, err = totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate current TOTP code: %v", err)
	}
	response := sendProfileAPIRequest(server, http.MethodPost, path, `{"current_password":"`+adminRecoveryTestPassword+`","totp_code":"`+code+`"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("TOTP recovery-key regeneration = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	page := httptest.NewRequest(http.MethodGet, "/server/administration/panel-user/profile/security", nil)
	page.Header.Set("Accept", "text/html")
	page.Header.Set("X-Test-Identity", "admin")
	pageResponse := httptest.NewRecorder()
	server.router.ServeHTTP(pageResponse, page)
	form := adminRecoveryForm(t, pageResponse, "/server/administration/panel-user/profile/security/totp/recovery-keys")
	if !strings.Contains(form, `name="current_password"`) || !strings.Contains(form, `name="totp_code"`) || strings.Contains(form, `data-challenge-url=`) {
		t.Fatalf("TOTP recovery form has the wrong reauthentication fields: %s", form)
	}
}

func TestAdminPasskeyOnlyRecoveryRequiresAssertionAndOffersWebChallenge(t *testing.T) {
	server, _, _ := newAdminRecoveryTestServer(t, true)
	path := "/api/v1/server/administration/panel-user/profile/security/totp/recovery-keys"
	response := sendProfileAPIRequest(server, http.MethodPost, path, `{"current_password":"`+adminRecoveryTestPassword+`"}`)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("passkey-only regeneration without assertion = %d, want %d", response.Code, http.StatusUnauthorized)
	}

	page := httptest.NewRequest(http.MethodGet, "/server/administration/panel-user/profile/security", nil)
	page.Header.Set("Accept", "text/html")
	page.Header.Set("X-Test-Identity", "admin")
	pageResponse := httptest.NewRecorder()
	server.router.ServeHTTP(pageResponse, page)
	form := adminRecoveryForm(t, pageResponse, "/server/administration/panel-user/profile/security/totp/recovery-keys")
	if !strings.Contains(form, `name="current_password"`) || !strings.Contains(form, `data-challenge-url="/server/administration/panel-user/profile/security/reauthenticate/passkey/challenge"`) || !strings.Contains(form, `data-user-privacy-passkey`) {
		t.Fatalf("passkey-only recovery form does not offer the bound WebAuthn flow: %s", form)
	}
}

func TestAdminPasskeyOnlyRecoveryRegeneratesAfterBoundAssertion(t *testing.T) {
	server, _, service := newAdminRecoveryTestServer(t, true)
	identity := &adminRecoveryPasskeyTestIdentity{adminRecoveryTestIdentity: &adminRecoveryTestIdentity{Service: service}}
	server.auth = identity
	response := sendProfileAPIRequest(server, http.MethodPost, "/api/v1/server/administration/panel-user/profile/security/totp/recovery-keys", `{"current_password":"`+adminRecoveryTestPassword+`","challenge_id":"reauth-challenge","credential":{"id":"credential-id","response":{}}}`)
	if response.Code != http.StatusOK {
		t.Fatalf("passkey-only recovery-key regeneration = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var result struct {
		Data struct {
			RecoveryKeys []string `json:"recovery_keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode passkey-only recovery response: %v", err)
	}
	if len(result.Data.RecoveryKeys) == 0 || identity.completedChallenge != "reauth-challenge" || !identity.credentialPresent {
		t.Fatalf("passkey-only recovery result = %d keys, challenge %q, credential present %t", len(result.Data.RecoveryKeys), identity.completedChallenge, identity.credentialPresent)
	}
}

func adminRecoveryForm(t *testing.T, response *httptest.ResponseRecorder, action string) string {
	t.Helper()
	if response.Code != http.StatusOK {
		t.Fatalf("admin security page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	body := response.Body.String()
	marker := `action="` + action + `"`
	start := strings.Index(body, marker)
	if start < 0 {
		t.Fatalf("admin security page has no form for %s: %s", action, compactJSONBody(response.Body.Bytes()))
	}
	formStart := strings.LastIndex(body[:start], "<form")
	if formStart < 0 {
		t.Fatalf("admin security action %s is not inside a form", action)
	}
	formEnd := strings.Index(body[start:], "</form>")
	if formEnd < 0 {
		t.Fatalf("admin security form %s is not closed", action)
	}
	return body[formStart : start+formEnd+len("</form>")]
}
