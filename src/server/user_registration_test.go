package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
)

func TestRegistrationAPICreatesActiveArgon2UserWithoutSMTP(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.cfg.Server.Users.Enabled = config.Boolean(true)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(`{"username":"new-user","email":"new@example.test","password":"registration password"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("registration API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var encoded string
	var enabled, verified int
	if err := testUsersStore(t, db).QueryRow(`SELECT password,enabled,verified FROM users WHERE username='new-user'`).Scan(&encoded, &enabled, &verified); err != nil {
		t.Fatal(err)
	}
	if valid, err := auth.VerifyPassword(encoded, "registration password"); err != nil || !valid || enabled != 1 || verified != 1 {
		t.Fatalf("new account state: valid_password=%t enabled=%d verified=%d err=%v", valid, enabled, verified, err)
	}
	var tokens int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM email_verifications`).Scan(&tokens); err != nil || tokens != 0 {
		t.Fatalf("verification rows without SMTP = %d, err=%v", tokens, err)
	}
}

func TestRegistrationAPIEnforcesSharedPasswordPolicy(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.cfg.Server.Users.Enabled = config.Boolean(true)
	s.cfg.Server.Security.Password = config.PasswordPolicy{MinLength: 12, RequireUppercase: true, RequireNumber: true, RequireSpecial: true}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(`{"username":"weak-user","email":"weak@example.test","password":"lowercase password"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("registration with noncompliant password = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var users int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM users WHERE username='weak-user'`).Scan(&users); err != nil || users != 0 {
		t.Fatalf("noncompliant registration created %d users, err=%v", users, err)
	}
}

func TestRegistrationPageAcceptsOpenModeAndHidesInPrivateMode(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.cfg.Server.Users.Enabled = config.Boolean(true)
	s.cfg.Server.Users.Registration.Mode = "open"

	get := httptest.NewRecorder()
	s.router.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/server/auth/register", nil))
	if get.Code != http.StatusOK || !strings.Contains(compactJSONBody(get.Body.Bytes()), `name="username"`) || get.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("open registration page = %d, cache=%q, body=%s", get.Code, get.Header().Get("Cache-Control"), compactJSONBody(get.Body.Bytes()))
	}

	form := url.Values{
		"csrf_token": {"csrf"},
		"username":   {"page-user"},
		"email":      {"page-user@example.test"},
		"password":   {"page registration password"},
	}
	post := httptest.NewRequest(http.MethodPost, "/server/auth/register", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, post)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Registration accepted") {
		t.Fatalf("open registration submission = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var enabled, verified int
	if err := testUsersStore(t, db).QueryRow(`SELECT enabled,verified FROM users WHERE username='page-user'`).Scan(&enabled, &verified); err != nil || enabled != 1 || verified != 1 {
		t.Fatalf("registered page account enabled=%d verified=%d err=%v", enabled, verified, err)
	}

	s.cfg.Server.Users.Registration.Mode = "private"
	private := httptest.NewRecorder()
	s.router.ServeHTTP(private, httptest.NewRequest(http.MethodGet, "/server/auth/register", nil))
	if private.Code != http.StatusNotFound {
		t.Fatalf("private registration page = %d, want %d", private.Code, http.StatusNotFound)
	}
}

func TestRegistrationAutoVerifiesWhenSMTPDeliveryFails(t *testing.T) {
	t.Setenv("DOMAIN", "mail.example.com")
	s, db := newRecoveryTestServer(t)
	s.cfg.Server.Users.Enabled = config.Boolean(true)
	s.cfg.Server.FQDN = "mail.example.com"
	s.cfg.Server.Notifications.Email.Enabled = config.Boolean(true)
	s.cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	s.cfg.Server.Notifications.Email.SMTP.Port = 1
	s.cfg.Server.Notifications.Email.SMTP.TLS = "none"
	request := httptest.NewRequest(http.MethodPost, "http://mail.example.com/api/v1/server/auth/register", strings.NewReader(`{"username":"smtp-user","email":"smtp@example.test","password":"registration password"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("registration API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var enabled, verified, tokens int
	if err := testUsersStore(t, db).QueryRow(`SELECT enabled,verified FROM users WHERE username='smtp-user'`).Scan(&enabled, &verified); err != nil || enabled != 1 || verified != 1 {
		t.Fatalf("account state after SMTP failure enabled=%d verified=%d err=%v", enabled, verified, err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM email_verifications`).Scan(&tokens); err != nil || tokens != 0 {
		t.Fatalf("email verification rows after SMTP failure = %d, err=%v", tokens, err)
	}
}

func TestEmailVerificationConsumesHashedTokenAndActivatesUser(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	passwordHash, err := auth.HashPassword("unverified account password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,enabled,verified) VALUES ('pending-user','pending@example.test',?,0,0)`, passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	token := "verification-token-with-enough-entropy-for-tests"
	digest := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(digest[:])
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO email_verifications (token_hash,user_type,user_id,email,created_at,expires_at) VALUES (?,'user',?,?,?,?)`, tokenHash, userID, "pending@example.test", time.Now().Unix(), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/verify/"+token, nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Confirm email address") || !strings.Contains(response.Body.String(), `name="csrf_token"`) {
		t.Fatalf("verification page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if response.Header().Get("Referrer-Policy") != "no-referrer" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("verification headers: Referrer-Policy=%q Cache-Control=%q", response.Header().Get("Referrer-Policy"), response.Header().Get("Cache-Control"))
	}
	var enabled, verified int
	if err := testUsersStore(t, db).QueryRow(`SELECT enabled,verified FROM users WHERE id=?`, userID).Scan(&enabled, &verified); err != nil || enabled != 0 || verified != 0 {
		t.Fatalf("GET consumed verification token: enabled=%d verified=%d err=%v", enabled, verified, err)
	}
	post := httptest.NewRequest(http.MethodPost, "/server/auth/verify/"+token, strings.NewReader("csrf_token=csrf"))
	post.Header.Set("Accept", "text/html")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postResponse := httptest.NewRecorder()
	s.router.ServeHTTP(postResponse, post)
	if postResponse.Code != http.StatusOK {
		t.Fatalf("verification confirmation POST = %d %s", postResponse.Code, compactJSONBody(postResponse.Body.Bytes()))
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT enabled,verified FROM users WHERE id=?`, userID).Scan(&enabled, &verified); err != nil || enabled != 1 || verified != 1 {
		t.Fatalf("verified account state enabled=%d verified=%d err=%v", enabled, verified, err)
	}
	if err := s.verifyUserEmail(post.Context(), post, token); err == nil {
		t.Fatal("verification token was accepted more than once")
	}
}

func TestEmailVerificationAPIConsumesTokenAndActivatesUser(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	passwordHash, err := auth.HashPassword("verification api account password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := testUsersStore(t, db).Exec(`INSERT INTO users (username,email,password,enabled,verified) VALUES ('api-pending','api-pending@example.test',?,0,0)`, passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	token := "verification-api-token-with-enough-entropy"
	digest := sha256.Sum256([]byte(token))
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO email_verifications (token_hash,user_type,user_id,email,created_at,expires_at) VALUES (?,'user',?,?,?,?)`, hex.EncodeToString(digest[:]), userID, "api-pending@example.test", time.Now().Unix(), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/verify", strings.NewReader(`{"token":"`+token+`"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("email verification API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var enabled, verified int
	if err := testUsersStore(t, db).QueryRow(`SELECT enabled,verified FROM users WHERE id=?`, userID).Scan(&enabled, &verified); err != nil || enabled != 1 || verified != 1 {
		t.Fatalf("verified API account enabled=%d verified=%d err=%v", enabled, verified, err)
	}
	var consumed sql.NullInt64
	if err := testUsersStore(t, db).QueryRow(`SELECT verified_at FROM email_verifications WHERE token_hash=?`, hex.EncodeToString(digest[:])).Scan(&consumed); err != nil || !consumed.Valid {
		t.Fatalf("verification token was not marked consumed: verified_at=%v err=%v", consumed, err)
	}
	if err := s.verifyUserEmail(request.Context(), request, token); err == nil {
		t.Fatal("verification service accepted a consumed token")
	}
	directReplay := httptest.NewRecorder()
	directReplayRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/verify", strings.NewReader(`{"token":"`+token+`"}`))
	directReplayRequest.Header.Set("Content-Type", "application/json")
	s.handleEmailVerificationAPI(directReplay, directReplayRequest)
	if directReplay.Code != http.StatusBadRequest {
		t.Fatalf("direct verification API replay = %d %s", directReplay.Code, compactJSONBody(directReplay.Body.Bytes()))
	}

	replay := httptest.NewRecorder()
	replayRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/verify", strings.NewReader(`{"token":"`+token+`"}`))
	replayRequest.Header.Set("Content-Type", "application/json")
	replayRequest.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(replay, replayRequest)
	if replay.Code != http.StatusBadRequest || !strings.Contains(replay.Body.String(), "INVALID_VERIFICATION_TOKEN") {
		t.Fatalf("verification API replay = %d %s", replay.Code, compactJSONBody(replay.Body.Bytes()))
	}
	malformed := httptest.NewRecorder()
	malformedRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/verify", strings.NewReader(`{`))
	malformedRequest.Header.Set("Content-Type", "application/json")
	malformedRequest.Header.Set("Accept", "application/json")
	s.router.ServeHTTP(malformed, malformedRequest)
	if malformed.Code != replay.Code || malformed.Body.String() != replay.Body.String() {
		t.Fatalf("malformed verification API response = %d %s, want generic invalid-token response %d %s", malformed.Code, compactJSONBody(malformed.Body.Bytes()), replay.Code, compactJSONBody(replay.Body.Bytes()))
	}
}

func TestAllowedRegistrationDomain(t *testing.T) {
	if !allowedRegistrationDomain("person@example.test", nil, nil) {
		t.Fatal("unrestricted registration rejected an email")
	}
	if !allowedRegistrationDomain("person@example.test", []string{"example.test"}, nil) {
		t.Fatal("allowed email domain was rejected")
	}
	if allowedRegistrationDomain("person@blocked.test", nil, []string{"blocked.test"}) {
		t.Fatal("blocked email domain was accepted")
	}
	if allowedRegistrationDomain("person@other.test", []string{"example.test"}, nil) {
		t.Fatal("email outside the allow-list was accepted")
	}
}

func TestUserAndOrganizationNamesShareOneNamespace(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	s.store = NewSQLPanelStore(db)
	s.cfg.Server.Users.Enabled = config.Boolean(true)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(`{"username":"shared-name","email":"shared@example.test","password":"registration password"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("registration API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var userID int64
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM users WHERE username='shared-name'`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := s.store.CreateOrganization(context.Background(), Principal{Kind: "user", ID: userID}, "Shared Name", "shared-name"); err != ErrResourceConflict {
		t.Fatalf("organization accepted an existing username: err=%v", err)
	}
	if err := s.store.CreateOrganization(context.Background(), Principal{Kind: "user", ID: userID}, "Other Org", "other-org"); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(`{"username":"other-org","email":"other@example.test","password":"registration password"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(compactJSONBody(response.Body.Bytes()), "already registered") {
		t.Fatalf("registration accepted an existing organization slug: %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestRegistrationEmailVerificationAndWelcomeDelivery(t *testing.T) {
	t.Setenv("DOMAIN", "mail.example.com")
	useEmailTemplateConfig(t)
	s, db := newRecoveryTestServer(t)
	port, messages := startRegistrationSMTP(t)
	s.cfg.Server.Users.Enabled = config.Boolean(true)
	s.cfg.Server.PublicOrigin = "https://mail.example.com"
	s.cfg.Server.FQDN = "mail.example.com"
	s.cfg.Server.Notifications.Email.Enabled = config.Boolean(true)
	s.cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	s.cfg.Server.Notifications.Email.SMTP.Port = port
	s.cfg.Server.Notifications.Email.SMTP.TLS = "none"
	s.cfg.Server.Notifications.Email.From.Name = "Postelyra"
	s.cfg.Server.Notifications.Email.From.Email = "no-reply@mail.example.com"
	probeValues := map[string]string{"recipient_username": "probe", "verify_link": "https://mail.example.com/server/auth/verify/" + strings.Repeat("a", 43), "expires": "48 hours", "ip": "192.0.2.1"}
	if err := s.sendTemplatedEmail(context.Background(), s.cfg.Server.Notifications.Email, "email_verify", "probe@example.test", probeValues, s.cfg.Server.FQDN); err != nil {
		t.Fatalf("SMTP verification fixture failed: %v", err)
	}
	_ = receiveSMTPMessage(t, messages)
	request := httptest.NewRequest(http.MethodPost, "http://mail.example.com/api/v1/server/auth/register", strings.NewReader(`{"username":"verify-user","email":"verify@example.test","password":"registration password"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("registration API = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var enabled, verified, tokenCount int
	if err := testUsersStore(t, db).QueryRow(`SELECT enabled,verified FROM users WHERE username='verify-user'`).Scan(&enabled, &verified); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM email_verifications`).Scan(&tokenCount); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 || verified != 0 || tokenCount != 1 {
		t.Fatalf("SMTP-backed registration state enabled=%d verified=%d verification_tokens=%d", enabled, verified, tokenCount)
	}
	verificationEmail := receiveSMTPMessage(t, messages)
	verificationEmail = strings.ReplaceAll(verificationEmail, "=\r\n", "")
	verificationURL := regexp.MustCompile(`https?://[^\s<>\"]+/server/auth/verify/[A-Za-z0-9_-]+`).FindString(verificationEmail)
	if verificationURL == "" {
		t.Fatalf("verification email has no one-time link: %s", verificationEmail)
	}
	parsed, err := url.Parse(verificationURL)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Host != "mail.example.com" {
		t.Fatalf("verification email used request Host instead of configured DOMAIN: %q", parsed.Host)
	}
	token := parsed.Path[strings.LastIndex(parsed.Path, "/")+1:]
	digest := sha256.Sum256([]byte(token))
	var storedHash string
	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash FROM email_verifications WHERE user_id=(SELECT id FROM users WHERE username='verify-user')`).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != hex.EncodeToString(digest[:]) || strings.Contains(storedHash, token) {
		t.Fatalf("verification token storage mismatch: stored=%q expected=%q token=%q email=%q", storedHash, hex.EncodeToString(digest[:]), token, verificationEmail)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT enabled FROM users WHERE username='verify-user'`).Scan(&enabled); err != nil || enabled != 0 {
		t.Fatalf("unverified account enabled=%d err=%v", enabled, err)
	}
	verifyRequest := httptest.NewRequest(http.MethodGet, verificationURL, nil)
	verifyResponse := httptest.NewRecorder()
	s.router.ServeHTTP(verifyResponse, verifyRequest)
	if verifyResponse.Code != http.StatusOK {
		t.Fatalf("verification page = %d %s", verifyResponse.Code, compactJSONBody(verifyResponse.Body.Bytes()))
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT enabled,verified FROM users WHERE username='verify-user'`).Scan(&enabled, &verified); err != nil || enabled != 0 || verified != 0 {
		t.Fatalf("GET consumed verification token: enabled=%d verified=%d err=%v", enabled, verified, err)
	}
	verifyPost := httptest.NewRequest(http.MethodPost, verificationURL, strings.NewReader("csrf_token=csrf"))
	verifyPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	verifyPost.AddCookie(&http.Cookie{Name: "csrf_token", Value: "csrf"})
	verifyPostResponse := httptest.NewRecorder()
	s.router.ServeHTTP(verifyPostResponse, verifyPost)
	if verifyPostResponse.Code != http.StatusOK {
		t.Fatalf("verification confirmation = %d %s", verifyPostResponse.Code, compactJSONBody(verifyPostResponse.Body.Bytes()))
	}
	welcomeEmail := receiveSMTPMessage(t, messages)
	if !strings.Contains(welcomeEmail, "Welcome to") || !strings.Contains(welcomeEmail, "/users/settings") {
		t.Fatalf("welcome email lacks the user profile link: %s", welcomeEmail)
	}
	if err := s.verifyUserEmail(verifyRequest.Context(), verifyRequest, token); err == nil {
		t.Fatal("verification token was accepted more than once")
	}
}

func TestRegistrationRequiresActivationOriginBeforeCreatingAccount(t *testing.T) {
	t.Setenv("DOMAIN", "")
	s, db := newRecoveryTestServer(t)
	s.cfg.Server.PublicOrigin = ""
	s.cfg.Server.Users.Enabled = config.Boolean(true)
	requireVerification := config.Boolean(true)
	s.cfg.Server.Users.Registration.RequireEmailVerification = &requireVerification
	s.cfg.Server.Notifications.Email.Enabled = config.Boolean(true)
	s.cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	s.cfg.Server.Notifications.Email.SMTP.Port = 2525
	request := httptest.NewRequest(http.MethodPost, "http://attacker.example.test/api/v1/server/auth/register", strings.NewReader(`{"username":"origin-user","email":"origin@example.test","password":"registration password"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(compactJSONBody(response.Body.Bytes()), "PUBLIC_ORIGIN_REQUIRED") {
		t.Fatalf("registration without fixed origin = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var users, tokens int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM users WHERE username='origin-user'`).Scan(&users); err != nil {
		t.Fatal(err)
	}
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM email_verifications`).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	if users != 0 || tokens != 0 {
		t.Fatalf("missing-origin registration created %d users and %d tokens", users, tokens)
	}
}

func startRegistrationSMTP(t *testing.T) (int, <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	messages := make(chan string, 4)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			serveRegistrationSMTP(connection, messages)
		}
	}()
	_, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return port, messages
}

func serveRegistrationSMTP(connection net.Conn, messages chan<- string) {
	defer func() { _ = connection.Close() }()
	reader := bufio.NewReader(connection)
	writer := bufio.NewWriter(connection)
	reply := func(value string) bool {
		if _, err := fmt.Fprint(writer, value+"\r\n"); err != nil {
			return false
		}
		return writer.Flush() == nil
	}
	if !reply("220 localhost ESMTP") {
		return
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(command, "EHLO ") || strings.HasPrefix(command, "HELO "):
			if !reply("250-localhost") || !reply("250 SIZE 10485760") {
				return
			}
		case strings.HasPrefix(command, "MAIL FROM:") || strings.HasPrefix(command, "RCPT TO:") || command == "RSET" || command == "NOOP":
			if !reply("250 OK") {
				return
			}
		case command == "DATA":
			if !reply("354 End data with <CR><LF>.<CR><LF>") {
				return
			}
			var body strings.Builder
			for {
				part, readErr := reader.ReadString('\n')
				if readErr != nil {
					return
				}
				if strings.TrimRight(part, "\r\n") == "." {
					break
				}
				body.WriteString(part)
			}
			messages <- body.String()
			if !reply("250 queued") {
				return
			}
		case command == "QUIT":
			_ = reply("221 bye")
			return
		default:
			if !reply("250 OK") {
				return
			}
		}
	}
}

func receiveSMTPMessage(t *testing.T, messages <-chan string) string {
	t.Helper()
	select {
	case message := <-messages:
		return message
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SMTP message")
		return ""
	}
}
