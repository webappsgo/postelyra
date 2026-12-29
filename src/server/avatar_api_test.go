package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/paths"
)

func TestUserAvatarUploadPrivateServingAndReset(t *testing.T) {
	server, db := newRecoveryTestServer(t)
	dataDirectory := t.TempDir()
	server.SetApplicationPaths(&paths.Paths{Data: dataDirectory})
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (id,username,email,visibility) VALUES (7,'avatar-user',' Person@Example.test ','public')`); err != nil {
		t.Fatal(err)
	}

	request := func(method, target string, body *bytes.Buffer, contentType, authorization string) *httptest.ResponseRecorder {
		var reader io.Reader
		if body != nil {
			reader = body
		}
		req := httptest.NewRequest(method, target, reader)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		response := httptest.NewRecorder()
		server.router.ServeHTTP(response, req)
		return response
	}
	imageBytes := avatarTestPNG(t)
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "profile.png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(imageBytes); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	response := request(http.MethodPost, "/api/v1/users/avatar", &body, form.FormDataContentType(), "Bearer usr_rw-token")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"type": "upload"`) || !strings.Contains(response.Body.String(), "/uploads/avatars/user_7_256.png") {
		t.Fatalf("upload status=%d body=%s", response.Code, response.Body.String())
	}

	public := request(http.MethodGet, "/uploads/avatars/user_7_64.png", nil, "", "")
	if public.Code != http.StatusOK || public.Header().Get("X-Content-Type-Options") != "nosniff" || public.Header().Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("public variant status=%d headers=%v", public.Code, public.Header())
	}
	if _, err := testUsersStore(t, db).Exec(`UPDATE users SET visibility='private' WHERE id=7`); err != nil {
		t.Fatal(err)
	}
	private := request(http.MethodGet, "/uploads/avatars/user_7_64.png", nil, "", "")
	if private.Code != http.StatusNotFound {
		t.Fatalf("anonymous private variant status=%d, want 404", private.Code)
	}
	owner := request(http.MethodGet, "/uploads/avatars/user_7_64.png", nil, "", "Bearer usr_rw-token")
	if owner.Code != http.StatusOK || owner.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("owner private variant status=%d headers=%v", owner.Code, owner.Header())
	}
	webSessionRequest := httptest.NewRequest(http.MethodGet, "/uploads/avatars/user_7_64.png", nil)
	webSessionRequest.Header.Set("X-Test-Identity", "user")
	webSessionResponse := httptest.NewRecorder()
	server.router.ServeHTTP(webSessionResponse, webSessionRequest)
	if webSessionResponse.Code != http.StatusOK {
		t.Fatalf("owner web-session variant status=%d, want 200", webSessionResponse.Code)
	}

	gravatar := request(http.MethodDelete, "/api/v1/users/avatar", nil, "", "Bearer usr_rw-token")
	if gravatar.Code != http.StatusOK || !strings.Contains(gravatar.Body.String(), "www.gravatar.com/avatar/") {
		t.Fatalf("reset status=%d body=%s", gravatar.Code, gravatar.Body.String())
	}
	var avatarType string
	if err := testUsersStore(t, db).QueryRow(`SELECT avatar_type FROM users WHERE id=7`).Scan(&avatarType); err != nil {
		t.Fatal(err)
	}
	if avatarType != "gravatar" {
		t.Fatalf("avatar_type after reset = %q, want gravatar", avatarType)
	}
	files, err := filepath.Glob(filepath.Join(dataDirectory, "avatars", "user_7_*.png"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 {
		t.Fatalf("avatar files after reset = %v, want none", files)
	}
	missing := request(http.MethodGet, "/uploads/avatars/user_7_64.png", nil, "", "Bearer usr_rw-token")
	if missing.Code != http.StatusNotFound {
		t.Fatalf("deleted variant status=%d, want 404", missing.Code)
	}
}

func TestAvatarURLsHashEmailAndSuppressGravatarOnTor(t *testing.T) {
	email := " Person@Example.test "
	hash := sha256.Sum256([]byte("person@example.test"))
	urls := avatarURLs("", email, false)
	want := "https://www.gravatar.com/avatar/" + hex.EncodeToString(hash[:]) + "?s=64&d=identicon"
	if urls["64"] != want {
		t.Fatalf("Gravatar 64 URL = %q, want %q", urls["64"], want)
	}
	if torURLs := avatarURLs("", email, true); len(torURLs) != 0 {
		t.Fatalf("Tor avatar URLs = %#v, want the built-in default", torURLs)
	}
	if got := avatarURLs("/uploads/avatars/user_7_original.png", "", true)["32"]; got != "/uploads/avatars/user_7_32.png" {
		t.Fatalf("uploaded Tor avatar URL = %q", got)
	}
	if external := userAvatarURLs(7, "upload", "https://example.invalid/avatar.svg", email, false); len(external) != 0 {
		t.Fatalf("unsupported external avatar URL leaked: %#v", external)
	}
}

func TestPublicOrganizationAvatarReadDoesNotRequireAuthentication(t *testing.T) {
	server, db := newRecoveryTestServer(t)
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (id,username,email) VALUES (7,'avatar-owner','org@example.test')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO orgs (id,slug,name,owner_id,visibility) VALUES (4,'public-org','Public Org',7,'public')`); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/public-org/avatar", nil)
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("public org avatar status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data avatarResponse `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(envelope.Data.URLs["original"], "www.gravatar.com/avatar/") {
		t.Fatalf("public org Gravatar URL = %#v", envelope.Data.URLs)
	}
}

func TestPrivateOrganizationAvatarReadRequiresMember(t *testing.T) {
	server, db := newRecoveryTestServer(t)
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (id,username,email) VALUES (7,'avatar-member','member@example.test'),(8,'other-user','other@example.test')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO orgs (id,slug,name,owner_id,visibility) VALUES (4,'private-org','Private Org',7,'private')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO org_members (org_id,user_id,role) VALUES (4,7,'owner')`); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/orgs/private-org/avatar", nil)
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("anonymous private org avatar status=%d, want 404", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/orgs/private-org/avatar", nil)
	request.Header.Set("X-Test-Identity", "user")
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("member private org avatar status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/orgs/private-org/avatar", nil)
	request.Header.Set("Authorization", "Bearer adm_test-token")
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("server admin private org avatar status=%d, want 404", response.Code)
	}

	request = httptest.NewRequest(http.MethodPatch, "/api/v1/orgs/private-org/avatar", strings.NewReader(`{"type":"gravatar"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer adm_test-token")
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound && response.Code != http.StatusForbidden {
		t.Fatalf("server admin private org avatar update status=%d, want denial", response.Code)
	}
}

func TestServerAdminCannotReadPrivateOrganizationAvatar(t *testing.T) {
	server, db := newRecoveryTestServer(t)
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (id,username,email) VALUES (7,'avatar-owner','owner@example.test')`); err != nil {
		t.Fatal(err)
	}
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO orgs (id,slug,name,owner_id,visibility,avatar_type,avatar_url) VALUES (4,'private-org','Private Org',7,'private','upload','/uploads/avatars/org_4_original.png')`); err != nil {
		t.Fatal(err)
	}
	server.SetApplicationPaths(&paths.Paths{Data: t.TempDir()})
	if err := ensurePrivateAssetDirectory(server.avatarDirectory()); err != nil {
		t.Fatal(err)
	}
	for _, size := range []string{"original", "256", "128", "64", "32"} {
		path := filepath.Join(server.avatarDirectory(), "org_4_"+size+".png")
		if err := os.WriteFile(path, avatarTestPNG(t), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	request := httptest.NewRequest(http.MethodGet, "/uploads/avatars/org_4_64.png", nil)
	request.Header.Set("X-Test-Identity", "admin")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("server admin private org avatar status=%d, want 404", response.Code)
	}
}

func TestOrganizationAvatarWebActionsRequireCSRFAndOwnerRole(t *testing.T) {
	server, db := newRecoveryTestServer(t)
	server.store = NewSQLPanelStore(db)
	dataDirectory := t.TempDir()
	server.SetApplicationPaths(&paths.Paths{Data: dataDirectory})
	users := testUsersStore(t, db)
	if _, err := users.Exec(`INSERT INTO users(id,username,email) VALUES(7,'avatar-owner','owner@example.test'),(8,'avatar-member','member@example.test')`); err != nil {
		t.Fatal(err)
	}
	if _, err := users.Exec(`INSERT INTO orgs(id,slug,name,owner_id) VALUES(3,'avatar-org','Avatar Org',7)`); err != nil {
		t.Fatal(err)
	}
	if _, err := users.Exec(`INSERT INTO org_members(org_id,user_id,role) VALUES(3,7,'owner'),(3,8,'member')`); err != nil {
		t.Fatal(err)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/orgs/avatar-org/settings", nil)
	pageRequest.Header.Set("X-Test-Identity", "user")
	pageRequest.Header.Set("Accept", "text/html")
	pageResponse := httptest.NewRecorder()
	server.router.ServeHTTP(pageResponse, pageRequest)
	page := pageResponse.Body.String()
	if pageResponse.Code != http.StatusOK || !strings.Contains(page, `action="/orgs/avatar-org/avatar"`) || !strings.Contains(page, `action="/orgs/avatar-org/avatar/reset"`) || !strings.Contains(page, `enctype="multipart/form-data"`) {
		t.Fatalf("organization avatar controls are missing: status=%d upload=%t reset=%t multipart=%t body=%s", pageResponse.Code, strings.Contains(page, `action="/orgs/avatar-org/avatar"`), strings.Contains(page, `action="/orgs/avatar-org/avatar/reset"`), strings.Contains(page, `enctype="multipart/form-data"`), page)
	}
	chooseGravatar := httptest.NewRequest(http.MethodPost, "/orgs/avatar-org/avatar", strings.NewReader(url.Values{"csrf_token": {"csrf"}, "type": {"gravatar"}}.Encode()))
	chooseGravatar.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	chooseGravatar.Header.Set("X-Test-Identity", "user")
	chooseGravatarResponse := httptest.NewRecorder()
	server.router.ServeHTTP(chooseGravatarResponse, chooseGravatar)
	if chooseGravatarResponse.Code != http.StatusSeeOther {
		t.Fatalf("choose Gravatar action = %d body=%s", chooseGravatarResponse.Code, chooseGravatarResponse.Body.String())
	}
	imageBytes := avatarTestPNG(t)
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	_ = form.WriteField("csrf_token", "csrf")
	_ = form.WriteField("type", "upload")
	part, err := form.CreateFormFile("file", "organization.png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(imageBytes); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/orgs/avatar-org/avatar", &body)
	request.Header.Set("Content-Type", form.FormDataContentType())
	request.Header.Set("X-Test-Identity", "user")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/orgs/avatar-org/settings?avatar_updated=1" {
		t.Fatalf("organization avatar upload = %d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var kind, storedURL string
	if err := users.QueryRow(`SELECT avatar_type,avatar_url FROM orgs WHERE id=3`).Scan(&kind, &storedURL); err != nil || kind != "upload" || storedURL != "/uploads/avatars/org_3_original.png" {
		t.Fatalf("stored organization avatar = %q %q, error %v", kind, storedURL, err)
	}

	memberRequest := httptest.NewRequest(http.MethodPost, "/orgs/avatar-org/avatar/reset", strings.NewReader(url.Values{"csrf_token": {"csrf"}}.Encode()))
	memberRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	memberRequest.Header.Set("X-Test-Identity", "user")
	server.auth = organizationAvatarMemberAuth{}
	memberResponse := httptest.NewRecorder()
	server.router.ServeHTTP(memberResponse, memberRequest)
	if memberResponse.Code != http.StatusForbidden {
		t.Fatalf("organization member reset status=%d, want 403", memberResponse.Code)
	}
	server.auth = recoveryTestAuth{}

	resetRequest := httptest.NewRequest(http.MethodPost, "/orgs/avatar-org/avatar/reset", strings.NewReader(url.Values{"csrf_token": {"csrf"}}.Encode()))
	resetRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resetRequest.Header.Set("X-Test-Identity", "user")
	resetResponse := httptest.NewRecorder()
	server.router.ServeHTTP(resetResponse, resetRequest)
	if resetResponse.Code != http.StatusSeeOther {
		t.Fatalf("organization avatar reset = %d body=%s", resetResponse.Code, resetResponse.Body.String())
	}
	if err := users.QueryRow(`SELECT avatar_type,COALESCE(avatar_url,'') FROM orgs WHERE id=3`).Scan(&kind, &storedURL); err != nil || kind != "gravatar" || storedURL != "" {
		t.Fatalf("reset organization avatar = %q %q, error %v", kind, storedURL, err)
	}
	files, err := filepath.Glob(filepath.Join(dataDirectory, "avatars", "org_3_*.png"))
	if err != nil || len(files) != 0 {
		t.Fatalf("organization avatar variants after reset = %v, error %v", files, err)
	}
}

type organizationAvatarMemberAuth struct{ recoveryTestAuth }

func (organizationAvatarMemberAuth) Authenticate(r *http.Request) (Principal, bool) {
	return Principal{ID: 8, Username: "avatar-member", Kind: "user"}, r.Header.Get("X-Test-Identity") == "user"
}

func avatarTestPNG(t *testing.T) []byte {
	t.Helper()
	imageData := image.NewRGBA(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			imageData.Set(x, y, color.RGBA{R: uint8(x), G: uint8(y), A: 255})
		}
	}
	var output bytes.Buffer
	if err := png.Encode(&output, imageData); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}
