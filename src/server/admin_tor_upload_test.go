package server

import (
	"archive/zip"
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func torUploadRequest(t *testing.T, filename string, content []byte) (*httptest.ResponseRecorder, *http.Request) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	return httptest.NewRecorder(), request
}

func TestAdminTorPageAndAPIRenderAndHandleUnavailableRuntime(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.Tor = config.DefaultTorConfig()
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/network/tor", nil)
	request.Header.Set("X-Test-Identity", "admin")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Tor") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "virtual_port") {
		t.Fatalf("GET Tor page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	for _, required := range []string{`formaction="/server/administration/network/tor/validate"`, `action="/server/administration/network/tor/vanity"`, `action="/server/administration/network/tor/vanity/cancel"`, `action="/server/administration/network/tor/import"`, `action="/server/administration/network/tor/regenerate"`, `action="/server/administration/network/tor/restart"`, `pattern="REGENERATE"`} {
		if !strings.Contains(compactJSONBody(response.Body.Bytes()), required) {
			t.Errorf("Tor page is missing spec action %q", required)
		}
	}
	for _, test := range []struct {
		method, path, body string
		status             int
	}{
		{method: http.MethodGet, path: "/api/v1/server/administration/network/tor", status: http.StatusOK},
		{method: http.MethodPost, path: "/api/v1/server/administration/network/tor/validate", body: `{"virtual_port":0}`, status: http.StatusOK},
		{method: http.MethodPost, path: "/api/v1/server/administration/network/tor/vanity", status: http.StatusBadRequest},
		{method: http.MethodGet, path: "/api/v1/server/administration/network/tor/vanity", status: http.StatusOK},
		{method: http.MethodPost, path: "/api/v1/server/administration/network/tor/restart", status: http.StatusServiceUnavailable},
		{method: http.MethodPost, path: "/api/v1/server/administration/network/tor/regenerate", body: `{"confirm":"regenerate"}`, status: http.StatusServiceUnavailable},
	} {
		response := allowlistAPIRequest(server, test.method, test.path, test.body)
		if response.Code != test.status {
			t.Errorf("%s %s = %d %s, want %d", test.method, test.path, response.Code, compactJSONBody(response.Body.Bytes()), test.status)
		}
	}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/network/tor/regenerate", strings.NewReader("csrf_token=csrf&confirm=REGENERATE"))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Accept", "text/html")
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, post)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST Tor regenerate without runtime = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminTorHTMLValidationDoesNotSaveSettings(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Tor = config.DefaultTorConfig()
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	originalPort := cfg.Server.Tor.VirtualPort
	post := httptest.NewRequest(http.MethodPost, "/server/administration/network/tor/validate", strings.NewReader("csrf_token=csrf&virtual_port=65536"))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, post)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), `aria-invalid="true"`) {
		t.Fatalf("invalid Tor HTML validation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	if cfg.Server.Tor.VirtualPort != originalPort {
		t.Fatalf("validation changed configured Tor port to %d", cfg.Server.Tor.VirtualPort)
	}
}

func TestAdminTorUnknownOperationReturnsMethodNotAllowed(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	server := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/network/tor/unknown", nil)
	request = request.WithContext(context.WithValue(request.Context(), apiPrincipalContextKey{}, Principal{ID: 7, Username: "admin", Kind: "admin"}))
	response := httptest.NewRecorder()
	server.handleAdminTorAPI(response, request)
	if response.Code != http.StatusMethodNotAllowed || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"METHOD_NOT_ALLOWED"`) {
		t.Fatalf("unknown Tor operation = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func torIdentityZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for name, content := range files {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestReadTorIdentityUploadAcceptsRawKeyAndArchive(t *testing.T) {
	response, request := torUploadRequest(t, "hs_ed25519_secret_key", []byte("private"))
	files, err := readTorIdentityUpload(response, request)
	if err != nil || string(files["hs_ed25519_secret_key"]) != "private" {
		t.Fatalf("raw identity upload = %#v, %v", files, err)
	}

	archive := torIdentityZip(t, map[string]string{
		"identity/hs_ed25519_secret_key": "private",
		"identity/hs_ed25519_public_key": "public",
		"identity/hostname":              "example.onion",
	})
	response, request = torUploadRequest(t, "identity.zip", archive)
	files, err = readTorIdentityUpload(response, request)
	if err != nil || len(files) != 3 || string(files["hostname"]) != "example.onion" {
		t.Fatalf("archive identity upload = %#v, %v", files, err)
	}
}

func TestReadTorIdentityUploadRejectsInvalidInputs(t *testing.T) {
	tests := []struct {
		name     string
		filename string
		content  []byte
	}{
		{name: "unsupported raw filename", filename: "private.key", content: []byte("key")},
		{name: "malformed zip", filename: "identity.zip", content: []byte("not a zip")},
		{name: "unsupported archive file", filename: "identity.zip", content: torIdentityZip(t, map[string]string{"hs_ed25519_secret_key": "key", "other": "bad"})},
		{name: "missing private key", filename: "identity.zip", content: torIdentityZip(t, map[string]string{"hostname": "example.onion"})},
		{name: "oversized raw file", filename: "hs_ed25519_secret_key", content: bytes.Repeat([]byte("x"), (1<<20)+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response, request := torUploadRequest(t, test.filename, test.content)
			if _, err := readTorIdentityUpload(response, request); err == nil {
				t.Fatal("invalid Tor identity upload was accepted")
			}
		})
	}
}

func TestDecodeTorJSONRequiresOneKnownJSONValue(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
		ok   bool
	}{
		{name: "valid", body: `{"address":"example.onion"}`, ok: true},
		{name: "unknown field", body: `{"address":"example.onion","extra":true}`},
		{name: "malformed", body: `{`},
		{name: "multiple values", body: `{} {}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(test.body))
			response := httptest.NewRecorder()
			var target struct {
				Address string `json:"address"`
			}
			if got := decodeTorJSON(response, request, &target); got != test.ok {
				t.Fatalf("decodeTorJSON = %v, want %v", got, test.ok)
			}
			if !test.ok && response.Code != http.StatusBadRequest {
				t.Fatalf("invalid JSON status = %d", response.Code)
			}
		})
	}
}
