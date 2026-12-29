package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestAdminProfileTokenWebActionsCreateAndAdoptOwnTokens(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.AdminPath = "administration"
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	passwordHash, err := auth.HashPassword("profile password 123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (id,username,password,email,role,is_primary,enabled) VALUES (7,'panel-user',?,'admin@example.test','admin',1,1)`, passwordHash); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	profileURL := "/server/administration/panel-user/profile"
	get := httptest.NewRequest(http.MethodGet, profileURL, nil)
	get.Header.Set("X-Test-Identity", "admin")
	get.Header.Set("Accept", "text/html")
	page := httptest.NewRecorder()
	s.router.ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `action="/server/administration/panel-user/profile/token"`) || !strings.Contains(page.Body.String(), `action="/server/administration/panel-user/profile/token/existing"`) || !strings.Contains(page.Body.String(), `data-challenge-url="/server/administration/panel-user/profile/security/reauthenticate/passkey/challenge"`) {
		t.Fatalf("profile page lacks token actions: %d %s", page.Code, page.Body.String())
	}

	if _, err := testUsersStore(t, db).Exec(`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope) VALUES('admin',7,'automation','preserved-token-hash','adm_pres','last','read')`); err != nil {
		t.Fatal(err)
	}
	create := url.Values{"csrf_token": {"csrf"}, "current_password": {"profile password 123"}}
	response := postProfileTokenForm(s, "/server/administration/panel-user/profile/token", create)
	if response.Code != http.StatusOK {
		t.Fatalf("create profile token = %d %s", response.Code, response.Body.String())
	}
	token := regexp.MustCompile(`adm_[A-Za-z0-9]{32}`).FindString(response.Body.String())
	if token == "" {
		t.Fatalf("one-time profile token was not displayed: %s", response.Body.String())
	}
	var automationCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM tokens WHERE name='automation' AND owner_type='admin' AND owner_id=7`).Scan(&automationCount); err != nil || automationCount != 1 {
		t.Fatalf("unrelated token count = %d, err=%v", automationCount, err)
	}

	adopted := "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	digest := sha256.Sum256([]byte(adopted))
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,expires_at) VALUES('admin',7,'automation-two',?,?,?,'read-write',4000000000)`, hex.EncodeToString(digest[:]), adopted[:8], adopted[len(adopted)-4:]); err != nil {
		t.Fatal(err)
	}
	bad := url.Values{"csrf_token": {"csrf"}, "current_password": {"profile password 123"}, "existing_token": {"adm_not-a-real-token"}}
	badResponse := postProfileTokenForm(s, "/server/administration/panel-user/profile/token/existing", bad)
	if badResponse.Code != http.StatusUnauthorized || strings.Contains(badResponse.Body.String(), bad.Get("existing_token")) {
		t.Fatalf("invalid token adoption leaked input or returned %d: %s", badResponse.Code, badResponse.Body.String())
	}
	form := url.Values{"csrf_token": {"csrf"}, "current_password": {"profile password 123"}, "existing_token": {adopted}}
	response = postProfileTokenForm(s, "/server/administration/panel-user/profile/token/existing", form)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("adopt existing token = %d %s", response.Code, response.Body.String())
	}
	var name, scope string
	var expires sql.NullInt64
	if err := testUsersStore(t, db).QueryRow(`SELECT name,scope,expires_at FROM tokens WHERE token_hash=?`, hex.EncodeToString(digest[:])).Scan(&name, &scope, &expires); err != nil || name != "profile" || scope != "read-write" || !expires.Valid || expires.Int64 != 4000000000 {
		t.Fatalf("adopted token metadata = (%q,%q,%v), err=%v", name, scope, expires, err)
	}
	if strings.Contains(response.Body.String(), adopted) {
		t.Fatal("adoption response exposed the existing token")
	}
}

func postProfileTokenForm(s *Server, path string, values url.Values) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	return response
}

type profileTokenChallengeAuth struct {
	panelTestAuth
	binding string
}

func (a *profileTokenChallengeAuth) BeginPasskeyReauthentication(_ context.Context, _ string, _ int64, _ string, _ []string, binding ...string) (auth.PasskeyCeremony, error) {
	if len(binding) == 1 {
		a.binding = binding[0]
	}
	return auth.PasskeyCeremony{ID: "one-time-challenge", Request: &protocol.CredentialAssertion{}}, nil
}

func (*profileTokenChallengeAuth) CompletePasskeyReauthentication(context.Context, string, int64, string, *http.Request, ...string) error {
	return nil
}

func TestAdminProfilePasskeyChallengeIsBoundToBearerToken(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.PublicOrigin = "https://mail.example.test"
	authenticator := &profileTokenChallengeAuth{}
	s := NewWithAuthenticator(cfg, nil, authenticator)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/panel-user/profile/security/reauthenticate/passkey/challenge", strings.NewReader("{}"))
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"challenge_id"`) || !strings.Contains(response.Body.String(), "one-time-challenge") || !strings.Contains(response.Body.String(), "public_key") || strings.Contains(response.Body.String(), `"ceremony_id"`) {
		t.Fatalf("profile passkey challenge = %d %s", response.Code, response.Body.String())
	}
	digest := sha256.Sum256([]byte("adm_test-token"))
	if authenticator.binding != hex.EncodeToString(digest[:]) {
		t.Fatalf("challenge binding = %q", authenticator.binding)
	}
}

type profileTOTPAuth struct{ panelTestAuth }

func (profileTOTPAuth) TOTPStatus(context.Context, int64) (bool, int, error) { return true, 0, nil }
func (profileTOTPAuth) VerifyTOTP(_ string, _ int64, code string) error {
	if code != "123456" {
		return errors.New("invalid TOTP")
	}
	return nil
}

func TestAdminProfileTokenRequiresTheEnrolledSecondFactor(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.AdminPath = "administration"
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	passwordHash, err := auth.HashPassword("profile password 123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (id,username,password,email,role,is_primary,enabled) VALUES (7,'panel-user',?,'admin@example.test','admin',1,1)`, passwordHash); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, profileTOTPAuth{})
	path := "/api/v1/server/administration/panel-user/profile/token"
	for _, body := range []string{`{"current_password":"profile password 123"}`, `{"current_password":"profile password 123","totp_code":"000000"}`} {
		response := sendProfileAPIRequest(s, http.MethodPost, path, body)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("profile token without a valid TOTP = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
		}
	}
	response := sendProfileAPIRequest(s, http.MethodPost, path, `{"current_password":"profile password 123","totp_code":"123456"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("profile token with valid TOTP = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO passkeys (id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state) VALUES ('passkey-row','credential-passkey-row','admin',7,'test key','cHVibGlj','mail.example.test','{}','active')`); err != nil {
		t.Fatal(err)
	}
	passkeyOnly := NewWithAuthenticator(cfg, db, panelTestAuth{})
	response = sendProfileAPIRequest(passkeyOnly, http.MethodPost, path, `{"current_password":"profile password 123"}`)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("passkey-only profile token without assertion = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}
