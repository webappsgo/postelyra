package server

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/paths"
)

func TestServeBrandingAssetValidatesNamesContentAndHeaders(t *testing.T) {
	previous := config.GetConfigPath()
	root := t.TempDir()
	config.SetConfigPath(filepath.Join(root, "server.yml"))
	t.Cleanup(func() { config.SetConfigPath(previous) })
	assets := filepath.Join(root, "data", "assets")
	if err := os.MkdirAll(assets, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "logo.svg"), []byte(`<svg xmlns="http://www.w3.org/2000/svg"><title>Logo</title></svg>`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "remote-map.gif"), []byte("GIF89a"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "remote-bad.gif"), []byte("not-gif"), 0600); err != nil {
		t.Fatal(err)
	}
	server := testServer()
	server.applicationPaths = &paths.Paths{Data: filepath.Join(root, "data")}
	request := httptest.NewRequest("GET", "/static/branding/logo.svg", nil)
	response := httptest.NewRecorder()
	if !server.serveBrandingAsset(response, request, "logo.svg") {
		t.Fatal("valid SVG asset was not served")
	}
	if response.Code != 200 || response.Header().Get("Content-Type") != "image/svg+xml" || response.Header().Get("X-Content-Type-Options") != "nosniff" || response.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" || response.Body.String() == "" {
		t.Fatalf("SVG response = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
	for _, name := range []string{"", "../logo.svg", `nested\\logo.svg`, "unsupported.txt", "missing.svg", "remote-bad.gif"} {
		response = httptest.NewRecorder()
		if server.serveBrandingAsset(response, request, name) {
			t.Errorf("invalid or missing asset %q was served", name)
		}
	}
	response = httptest.NewRecorder()
	if !server.serveBrandingAsset(response, request, "remote-map.gif") || response.Header().Get("Content-Type") != "image/gif" {
		t.Fatalf("valid remote GIF was not served with its media type: %d %v", response.Code, response.Header())
	}
}

func TestSaveBrandingUploadsPersistsPrivateFilesAndRejectsInvalidImages(t *testing.T) {
	previous := config.GetConfigPath()
	root := t.TempDir()
	config.SetConfigPath(filepath.Join(root, "server.yml"))
	t.Cleanup(func() { config.SetConfigPath(previous) })
	server := testServer()
	server.applicationPaths = &paths.Paths{Data: filepath.Join(root, "data")}
	requestWithoutFiles := httptest.NewRequest(http.MethodPost, "/", nil)
	if files, err := server.saveBrandingUploads(requestWithoutFiles); err != nil || len(files) != 0 {
		t.Fatalf("empty upload = %#v, %v", files, err)
	}
	makeUpload := func(filename string, data []byte) *http.Request {
		t.Helper()
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		file, err := writer.CreateFormFile("logo_upload", filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/", body)
		request.Header.Set("Content-Type", writer.FormDataContentType())
		if err := request.ParseMultipartForm(7 << 20); err != nil {
			t.Fatal(err)
		}
		return request
	}
	png := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}
	files, err := server.saveBrandingUploads(makeUpload("logo.png", png))
	if err != nil || len(files) != 1 {
		t.Fatalf("valid PNG upload = %#v, %v", files, err)
	}
	assetPath := filepath.Join(root, "data", "assets", files["logo_upload"])
	info, err := os.Stat(assetPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 || filepath.Ext(assetPath) != ".png" {
		t.Fatalf("stored asset mode or extension is unsafe: %s %s", info.Mode().Perm(), filepath.Ext(assetPath))
	}
	directoryInfo, err := os.Stat(filepath.Dir(assetPath))
	if err != nil || directoryInfo.Mode().Perm() != 0700 {
		t.Fatalf("asset directory mode = %v, %v", directoryInfo, err)
	}
	if _, err := server.saveBrandingUploads(makeUpload("bad.png", []byte("not an image"))); err == nil {
		t.Fatal("unsupported image content was accepted")
	}
	if _, _, err := validateBrandingImage("unsafe.svg", []byte(`<svg onload="alert(1)"></svg>`)); err == nil {
		t.Fatal("unsafe SVG was accepted")
	}
}
