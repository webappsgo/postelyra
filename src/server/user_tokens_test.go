package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestUserTokensRequireMultiUserMode(t *testing.T) {
	s := NewWithAuthenticator(testServer().cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/tokens", nil)
	request.Header.Set("Authorization", "Bearer usr_read-token")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("token API status without multi-user mode=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	page := httptest.NewRequest(http.MethodGet, "/users/tokens", nil)
	page.Header.Set("X-Test-Identity", "user")
	page.Header.Set("Accept", "text/html")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, page)
	if response.Code != http.StatusNotFound {
		t.Fatalf("token page status without multi-user mode=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestUserTokenAPICreateListDetailsAndRevokeAreOwnerScoped(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.AdminPath = "administration"
	cfg.Server.Security.EncryptionKey = testServerEncryptionKey
	cfg.Server.Users.Tokens.MaxPerUser = 2
	cfg.Server.Users.Enabled = config.Boolean(true)
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users(id,username,password,email,role,enabled,verified) VALUES(7,'panel-user','hash','user@example.test','user',1,1),(8,'other-user','hash','other@example.test','user',1,1)`); err != nil {
		t.Fatal(err)
	}
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	page := httptest.NewRequest(http.MethodGet, "/users/tokens", nil)
	page.Header.Set("X-Test-Identity", "user")
	page.Header.Set("Accept", "text/html")
	page.Header.Set("Accept-Language", "fr")
	pageResponse := httptest.NewRecorder()
	s.router.ServeHTTP(pageResponse, page)
	pageBody := compactJSONBody(pageResponse.Body.Bytes())
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageBody, "Jetons API") || !strings.Contains(pageBody, "Créer un jeton") || !strings.Contains(pageBody, `name="expires_in"`) || !strings.Contains(pageBody, `name="expires_at"`) {
		t.Fatalf("user token page status=%d french_title=%t french_create=%t body=%s", pageResponse.Code, strings.Contains(pageBody, "Jetons API"), strings.Contains(pageBody, "Créer un jeton"), pageBody)
	}
	invalidExpiry := httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(`{"name":"too-long","scope":"read","expires_in":"custom","expires_at":"2099-01-01T00:00:00Z"}`))
	invalidExpiry.Header.Set("Authorization", "Bearer usr_rw-token")
	invalidExpiry.Header.Set("Content-Type", "application/json")
	invalidExpiry.Header.Set("Accept", "application/json")
	invalidExpiryResponse := httptest.NewRecorder()
	s.router.ServeHTTP(invalidExpiryResponse, invalidExpiry)
	if invalidExpiryResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(compactJSONBody(invalidExpiryResponse.Body.Bytes()), "VALIDATION_FAILED") {
		t.Fatalf("overlong token expiry status=%d body=%s", invalidExpiryResponse.Code, compactJSONBody(invalidExpiryResponse.Body.Bytes()))
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(`{"name":"automation","scope":"read-write","expires_in":"never"}`))
	request.Header.Set("Authorization", "Bearer usr_rw-token")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var createdNotifications int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id=7 AND title='API token created'`).Scan(&createdNotifications); err != nil || createdNotifications != 1 {
		t.Fatalf("API token creation notifications=%d err=%v", createdNotifications, err)
	}
	var payload struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode create response %q: %v", compactJSONBody(response.Body.Bytes()), err)
	}
	token := payload.Data.Token
	if !strings.HasPrefix(token, "usr_") || len(token) != 36 {
		t.Fatalf("created token format %q", token)
	}
	var digest, prefix, last4 string
	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash,token_prefix,token_last4 FROM tokens WHERE owner_type='user' AND owner_id=7`).Scan(&digest, &prefix, &last4); err != nil {
		t.Fatal(err)
	}
	if digest == token || len(digest) != 64 || prefix != token[:8] || last4 != token[len(token)-4:] {
		t.Fatalf("stored token hash/prefix/last4 invalid: %q %q %q", digest, prefix, last4)
	}
	if _, err := hex.DecodeString(digest); err != nil {
		t.Fatalf("stored hash is not SHA-256 hex: %v", err)
	}
	var id int64
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM tokens WHERE owner_type='user' AND owner_id=7`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRequest(http.MethodGet, "/api/v1/users/tokens", nil)
	get.Header.Set("Authorization", "Bearer usr_read-token")
	get.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, get)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "automation") {
		t.Fatalf("list status=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	other := httptest.NewRequest(http.MethodGet, "/api/v1/users/tokens/"+strconv.FormatInt(id, 10), nil)
	other.Header.Set("Authorization", "Bearer usr_read-token")
	other.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, other)
	if response.Code != http.StatusOK || strings.Contains(compactJSONBody(response.Body.Bytes()), token) {
		t.Fatalf("detail status=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE tokens SET owner_id=8 WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, other)
	if response.Code != http.StatusNotFound {
		t.Fatalf("cross-owner detail status=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	rotateOther := httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens/"+strconv.FormatInt(id, 10)+"/rotate", nil)
	rotateOther.Header.Set("Authorization", "Bearer usr_rw-token")
	rotateOther.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, rotateOther)
	if response.Code != http.StatusNotFound {
		t.Fatalf("cross-owner rotation status=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE tokens SET owner_id=7 WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	rotate := httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens/"+strconv.FormatInt(id, 10)+"/rotate", nil)
	rotate.Header.Set("Authorization", "Bearer usr_rw-token")
	rotate.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, rotate)
	var rotated struct {
		Data userTokenRotatedData `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &rotated) != nil || rotated.Data.ID != id || !strings.HasPrefix(rotated.Data.Token, "usr_") || rotated.Data.Token == token {
		t.Fatalf("rotate status=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var rotatedHash, rotatedName, rotatedScope string
	if err := testUsersStore(t, db).QueryRow(`SELECT token_hash,name,scope FROM tokens WHERE id=?`, id).Scan(&rotatedHash, &rotatedName, &rotatedScope); err != nil {
		t.Fatal(err)
	}
	rotatedDigest := sha256.Sum256([]byte(rotated.Data.Token))
	if rotatedHash != hex.EncodeToString(rotatedDigest[:]) || rotatedName != "automation" || rotatedScope != "read-write" {
		t.Fatalf("rotated token row changed unexpectedly: hash=%q name=%q scope=%q", rotatedHash, rotatedName, rotatedScope)
	}
	revoke := httptest.NewRequest(http.MethodDelete, "/api/v1/users/tokens/"+strconv.FormatInt(id, 10), nil)
	revoke.Header.Set("Authorization", "Bearer usr_rw-token")
	revoke.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, revoke)
	if response.Code != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	var revokedNotifications int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id=7 AND title='API token revoked'`).Scan(&revokedNotifications); err != nil || revokedNotifications != 1 {
		t.Fatalf("API token revocation notifications=%d err=%v", revokedNotifications, err)
	}
	var count int
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM tokens WHERE id=?`, id).Scan(&count); err != nil || count != 0 {
		t.Fatalf("revoked token count=%d err=%v", count, err)
	}
	createForm := httptest.NewRequest(http.MethodPost, "/users/tokens", strings.NewReader("csrf_token=csrf&name=browser&scope=read&expires_in=never"))
	createForm.Header.Set("X-Test-Identity", "user")
	createForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	createForm.Header.Set("Accept", "text/html")
	pageResponse = httptest.NewRecorder()
	s.router.ServeHTTP(pageResponse, createForm)
	if pageResponse.Code != http.StatusOK || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), "not be displayed again") || !strings.Contains(compactJSONBody(pageResponse.Body.Bytes()), "usr_") || !strings.Contains(pageResponse.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("user token delivery page status=%d body=%s", pageResponse.Code, compactJSONBody(pageResponse.Body.Bytes()))
	}
	jsonForm := httptest.NewRequest(http.MethodPost, "/users/tokens", strings.NewReader("csrf_token=csrf&name=browser-json&scope=read&expires_in=never"))
	jsonForm.Header.Set("X-Test-Identity", "user")
	jsonForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	jsonForm.Header.Set("Accept", "application/json")
	jsonResponse := httptest.NewRecorder()
	s.router.ServeHTTP(jsonResponse, jsonForm)
	var createdPage struct {
		Data struct {
			Token string `json:"one_time_token"`
		} `json:"data"`
	}
	if jsonResponse.Code != http.StatusOK || json.Unmarshal(jsonResponse.Body.Bytes(), &createdPage) != nil || !strings.HasPrefix(createdPage.Data.Token, "usr_") {
		t.Fatalf("JSON token page response = %d %s", jsonResponse.Code, compactJSONBody(jsonResponse.Body.Bytes()))
	}
	var browserID int64
	if err := testUsersStore(t, db).QueryRow(`SELECT id FROM tokens WHERE owner_type='user' AND owner_id=7 AND name='browser'`).Scan(&browserID); err != nil {
		t.Fatal(err)
	}
	rotateForm := httptest.NewRequest(http.MethodPost, "/users/tokens/"+strconv.FormatInt(browserID, 10)+"/rotate", strings.NewReader("csrf_token=csrf"))
	rotateForm.Header.Set("X-Test-Identity", "user")
	rotateForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rotateForm.Header.Set("Accept", "text/html")
	rotatePage := httptest.NewRecorder()
	s.router.ServeHTTP(rotatePage, rotateForm)
	if rotatePage.Code != http.StatusOK || !strings.Contains(compactJSONBody(rotatePage.Body.Bytes()), "not be displayed again") || !strings.Contains(compactJSONBody(rotatePage.Body.Bytes()), "usr_") || !strings.Contains(rotatePage.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("user token rotate page status=%d body=%s", rotatePage.Code, compactJSONBody(rotatePage.Body.Bytes()))
	}
	var group sync.WaitGroup
	for i := 0; i < 2; i++ {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			body := `{"name":"parallel-` + strconv.Itoa(index) + `","scope":"read","expires_in":"never"}`
			request := httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(body))
			request.Header.Set("Authorization", "Bearer usr_rw-token")
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Accept", "application/json")
			response := httptest.NewRecorder()
			s.router.ServeHTTP(response, request)
		}(i)
	}
	group.Wait()
	if err := testUsersStore(t, db).QueryRow(`SELECT COUNT(*) FROM tokens WHERE owner_type='user' AND owner_id=7 AND (expires_at IS NULL OR expires_at>strftime('%s','now'))`).Scan(&count); err != nil || count > 2 {
		t.Fatalf("active token count after concurrent create = %d, err=%v; max is 2", count, err)
	}
}
