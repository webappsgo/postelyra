package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestPartialSessionBrowserChallengeConsumesOnce(t *testing.T) {
	service, db, adminID, recoveryCodes := newPartialMFATestService(t)
	login := partialMFALogin(t, service, "/server/auth/login")
	var challenge *MFARequiredError
	if !errors.As(login.err, &challenge) || !errors.Is(login.err, ErrMFARequired) {
		t.Fatalf("Login error = %v, want MFARequiredError", login.err)
	}
	if challenge.PartialToken() == "" || len(login.cookies) != 1 || login.cookies[0].Name != partialSessionCookie {
		t.Fatalf("partial challenge token/cookie = %q %#v", challenge.PartialToken(), login.cookies)
	}
	if _, err := base64.RawURLEncoding.DecodeString(challenge.PartialToken()); err != nil {
		t.Fatalf("partial token is not URL-safe base64: %v", err)
	}
	digest := sha256.Sum256([]byte(challenge.PartialToken()))
	var storedHash string
	if err := queryUsersForTest(db, `SELECT token_hash FROM partial_sessions`).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != hex.EncodeToString(digest[:]) || storedHash == challenge.PartialToken() {
		t.Fatalf("stored partial-token hash = %q", storedHash)
	}
	var sessions int
	if err := queryServerForTest(db, `SELECT COUNT(*) FROM admin_sessions WHERE admin_id=?`, adminID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("full sessions before factor = %d, error %v", sessions, err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", nil)
	request.AddCookie(login.cookies[0])
	response := httptest.NewRecorder()
	completion, err := service.CompletePartialSession(response, request, "", "", recoveryCodes[0])
	if err != nil || completion.Principal.ID != adminID || completion.Principal.Kind != "admin" || completion.RemainingKeys != 9 {
		t.Fatalf("CompletePartialSession = (%#v, %v)", completion, err)
	}
	cookies := response.Result().Cookies()
	var adminCookie *http.Cookie
	for _, cookie := range cookies {
		if cookie.Name == service.adminCookie {
			adminCookie = cookie
		}
	}
	if adminCookie == nil || !adminCookie.HttpOnly || adminCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("completed admin session cookie = %#v", cookies)
	}
	if _, ok := service.Authenticate(httptest.NewRequest(http.MethodGet, "/server/administration", nil)); ok {
		t.Fatal("authentication succeeded without the issued session cookie")
	}
	authenticated := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	authenticated.AddCookie(adminCookie)
	if principal, ok := service.Authenticate(authenticated); !ok || principal.ID != adminID || principal.Kind != "admin" {
		t.Fatalf("completed session Authenticate = (%#v, %v)", principal, ok)
	}
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM partial_sessions`).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("partial session rows after completion = %d, error %v", sessions, err)
	}
	replay := httptest.NewRecorder()
	if _, err := service.CompletePartialSession(replay, request, challenge.PartialToken(), "", recoveryCodes[1]); !errors.Is(err, ErrPartialSessionInvalid) {
		t.Fatalf("replayed partial session error = %v", err)
	}
}

func TestOperatorTokenAuthenticationMethodSurvivesMFAContinuation(t *testing.T) {
	service, db, adminID, recoveryCodes := newPartialMFATestService(t)
	token := "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	service.operatorTokenHash = sha256.Sum256([]byte(token))
	service.operatorTokenSet = true
	request := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader("server_token="+token))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.RemoteAddr = "192.0.2.18:1234"
	response := httptest.NewRecorder()
	err := service.Login(response, request)
	var challenge *MFARequiredError
	if !errors.As(err, &challenge) || challenge.PartialToken() == "" {
		t.Fatalf("operator login error = %v, want MFA challenge", err)
	}
	var partialMethod string
	if err := queryUsersForTest(db, `SELECT auth_method FROM partial_sessions`).Scan(&partialMethod); err != nil || partialMethod != "server_token" {
		t.Fatalf("partial authentication method = %q, err %v", partialMethod, err)
	}
	var partialCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == partialSessionCookie {
			partialCookie = cookie
		}
	}
	if partialCookie == nil {
		t.Fatal("operator login did not issue an MFA continuation cookie")
	}
	completionRequest := httptest.NewRequest(http.MethodPost, "/server/auth/2fa", nil)
	completionRequest.AddCookie(partialCookie)
	if _, err := service.CompletePartialSession(httptest.NewRecorder(), completionRequest, "", "", recoveryCodes[0]); err != nil {
		t.Fatalf("complete operator MFA challenge: %v", err)
	}
	var sessionMethod string
	if err := queryServerForTest(db, `SELECT auth_method FROM admin_sessions WHERE admin_id=?`, adminID).Scan(&sessionMethod); err != nil || sessionMethod != "server_token" {
		t.Fatalf("admin session authentication method = %q, err %v", sessionMethod, err)
	}
}

func TestPartialSessionAPITokenContractAndFailedFactor(t *testing.T) {
	service, db, adminID, recoveryCodes := newPartialMFATestService(t)
	loginRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", nil)
	loginRequest.RemoteAddr = "192.0.2.25:1234"
	_, partialToken, err := service.LoginAPI(loginRequest, "mfa-admin", "partial MFA admin password")
	if err != nil || partialToken == "" {
		t.Fatalf("API login = (partial %q, %v), want partial token", partialToken, err)
	}
	wrongRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/2fa", nil)
	wrong, err := service.CompletePartialSession(httptest.NewRecorder(), wrongRequest, partialToken, "not-a-code", "")
	if err == nil || wrong.Principal.ID != 0 {
		t.Fatalf("wrong API factor completion = (%#v, %v)", wrong, err)
	}
	var rows int
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM partial_sessions`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("partial session after bad factor = %d, error %v", rows, err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/2fa", nil)
	completion, err := service.CompletePartialSession(httptest.NewRecorder(), request, partialToken, "", recoveryCodes[0])
	if err != nil || completion.Principal.ID != adminID || completion.Principal.Kind != "admin" || completion.RemainingKeys != 9 {
		t.Fatalf("API factor completion = (%#v, %v)", completion, err)
	}
	if err := queryServerForTest(db, `SELECT COUNT(*) FROM admin_sessions WHERE admin_id=?`, adminID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("API factor completion created browser sessions = %d, error %v", rows, err)
	}
	token, err := service.CreatePartialLoginToken(context.Background(), completion.Principal)
	if err != nil || len(token) != 36 || !strings.HasPrefix(token, "adm_") {
		t.Fatalf("API completion token = %q, %v", token, err)
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+token)
	principal, ok := service.AuthenticateAPI(apiRequest)
	if !ok || principal.ID != adminID || principal.Kind != "admin" {
		t.Fatalf("issued API login token principal = %#v, authenticated %t", principal, ok)
	}
}

func TestPartialSessionExpires(t *testing.T) {
	service, db, _, recoveryCodes := newPartialMFATestService(t)
	login := partialMFALogin(t, service, "/api/v1/server/auth/login")
	var challenge *MFARequiredError
	if !errors.As(login.err, &challenge) {
		t.Fatalf("Login error = %v, want MFARequiredError", login.err)
	}
	digest := sha256.Sum256([]byte(challenge.PartialToken()))
	if _, err := execUsersForTest(db, `UPDATE partial_sessions SET expires_at=? WHERE token_hash=?`, time.Now().Add(-time.Second).Unix(), hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/2fa", nil)
	if _, err := service.CompletePartialSession(httptest.NewRecorder(), request, challenge.PartialToken(), "", recoveryCodes[0]); !errors.Is(err, ErrPartialSessionInvalid) {
		t.Fatalf("expired partial session error = %v", err)
	}
}

func TestRecordAccountFailureAppliesConfiguredSoftLock(t *testing.T) {
	service, db, adminID, _ := newPartialMFATestService(t)
	service.cfg.Server.Security.AccountLockout.SoftLockAttempts = 2
	service.cfg.Server.Security.AccountLockout.SoftLockWindow = "15m"
	service.cfg.Server.Security.AccountLockout.SoftLockDuration = "10m"
	request := httptest.NewRequest(http.MethodPost, "/server/auth/login", nil)
	request.RemoteAddr = "198.51.100.42:1234"
	for attempt := 0; attempt < 2; attempt++ {
		if err := service.RecordAccountFailure(request, "admin", adminID); err != nil {
			t.Fatalf("RecordAccountFailure attempt %d: %v", attempt+1, err)
		}
	}
	var failures int
	var lockedUntil sql.NullInt64
	if err := queryUsersForTest(db, `SELECT failed_attempts, locked_until FROM admins WHERE id=?`, adminID).Scan(&failures, &lockedUntil); err != nil {
		t.Fatal(err)
	}
	if failures != 2 || !lockedUntil.Valid || lockedUntil.Int64 <= time.Now().Unix() {
		t.Fatalf("admin lockout state = failures %d, locked_until %#v", failures, lockedUntil)
	}
	var recorded int
	if err := queryUsersForTest(db, `SELECT COUNT(*) FROM account_login_failures WHERE account_kind='admin' AND account_id=?`, adminID).Scan(&recorded); err != nil || recorded != 2 {
		t.Fatalf("recorded login failures = %d, err=%v", recorded, err)
	}
}

func TestAPILoginWithoutMFAIssuesShortLivedBearerToken(t *testing.T) {
	service, db, adminID, recoveryCodes := newPartialMFATestService(t)
	if err := service.DisableTOTP(context.Background(), adminID, "", recoveryCodes[0]); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", nil)
	request.RemoteAddr = "192.0.2.28:1234"
	token, partial, err := service.LoginAPI(request, "mfa-admin", "partial MFA admin password")
	if err != nil || partial != "" || len(token) != 36 || !strings.HasPrefix(token, "adm_") {
		t.Fatalf("API login = (token %q, partial %q, error %v)", token, partial, err)
	}
	var name, scope string
	var expiresAt int64
	if err := queryUsersForTest(db, `SELECT name,scope,expires_at FROM tokens WHERE token_prefix=?`, token[:8]).Scan(&name, &scope, &expiresAt); err != nil {
		t.Fatal(err)
	}
	if name != "login" || scope != "global" || time.Until(time.Unix(expiresAt, 0)) < 23*time.Hour {
		t.Fatalf("login token metadata = name %q scope %q expires %s", name, scope, time.Unix(expiresAt, 0))
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+token)
	principal, ok := service.AuthenticateAPI(apiRequest)
	if !ok || principal.ID != adminID || principal.Kind != "admin" {
		t.Fatalf("API token principal = %#v, authenticated %t", principal, ok)
	}
}

func TestLoginFailsClosedWhenMFAStateCannotBeRead(t *testing.T) {
	service, db, adminID, _ := newPartialMFATestService(t)
	if _, err := execUsersForTest(db, `DROP TABLE totp_secrets`); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/login", nil)
	request.RemoteAddr = "192.0.2.25:1234"
	request = request.WithContext(context.Background())
	response := httptest.NewRecorder()
	if err := service.Login(response, request); err == nil {
		t.Fatal("Login succeeded when MFA state could not be read")
	}
	if cookies := response.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("login issued cookies after MFA lookup failure: %#v", cookies)
	}
	var sessions int
	if err := queryServerForTest(db, `SELECT COUNT(*) FROM admin_sessions WHERE admin_id=?`, adminID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("full sessions after MFA lookup failure = %d, error %v", sessions, err)
	}
}

type partialMFALoginResult struct {
	err     error
	cookies []*http.Cookie
}

func partialMFALogin(t *testing.T, service *Service, path string) partialMFALoginResult {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(url.Values{"username": {"mfa-admin"}, "password": {"partial MFA admin password"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.RemoteAddr = "192.0.2.10:1234"
	response := httptest.NewRecorder()
	err := service.Login(response, request)
	return partialMFALoginResult{err: err, cookies: response.Result().Cookies()}
}

func newPartialMFATestService(t *testing.T) (*Service, *database.DB, int64, []string) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	passwordHash, err := HashPassword("partial MFA admin password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := execUsersForTest(db, `INSERT INTO admins (username,password,role,is_primary,enabled) VALUES ('mfa-admin',?,'admin',1,1)`, passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	service, err := New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	secret, _, err := service.BeginTOTPSetup(ctx, adminID, "partial MFA admin password")
	if err != nil {
		t.Fatal(err)
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	counter := time.Now().Unix() / int64(totpPeriod.Seconds())
	issuance, err := service.EnableTOTPWithAcknowledgment(ctx, adminID, totpAt(key, counter))
	recoveryCodes := issuance.Codes
	if err != nil {
		t.Fatal(err)
	}
	if err := service.AcknowledgeRecoveryKeys(ctx, "admin", adminID, issuance.AcknowledgmentID, true); err != nil {
		t.Fatal(err)
	}
	return service, db, adminID, recoveryCodes
}
