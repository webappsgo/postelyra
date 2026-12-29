package server

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/paths"
)

const maxBrandingUpload = 256 << 10

func (s *Server) brandingAssetDirectory() string {
	if s.applicationPaths != nil && s.applicationPaths.Data != "" {
		return filepath.Join(s.applicationPaths.Data, "assets")
	}
	return filepath.Join(paths.GetDefaultPaths().Data, "assets")
}

func (s *Server) migrateBrandingAssets() {
	configPath := config.GetConfigPath()
	if configPath == "" {
		return
	}
	legacy := filepath.Join(filepath.Dir(configPath), "assets")
	info, err := os.Lstat(legacy)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		log.Printf("[WARN] legacy branding assets could not be migrated")
		return
	}
	current := s.brandingAssetDirectory()
	if err := ensurePrivateAssetDirectory(current); err != nil {
		log.Printf("[WARN] legacy branding assets could not be migrated")
		return
	}
	entries, err := os.ReadDir(legacy)
	if err != nil {
		log.Printf("[WARN] legacy branding assets could not be read")
		return
	}
	for _, entry := range entries {
		oldPath := filepath.Join(legacy, entry.Name())
		if !entry.Type().IsRegular() {
			log.Printf("[WARN] legacy branding asset %q was left in place", entry.Name())
			continue
		}
		newPath := filepath.Join(current, entry.Name())
		if _, err := os.Lstat(newPath); err == nil {
			log.Printf("[WARN] legacy branding asset %q was left in place because the new location already contains that name", entry.Name())
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			log.Printf("[WARN] legacy branding asset %q could not be migrated", entry.Name())
			continue
		}
		info, err := entry.Info()
		if err != nil {
			log.Printf("[WARN] legacy branding asset %q could not be inspected", entry.Name())
			continue
		}
		data, err := os.ReadFile(oldPath)
		if err != nil {
			log.Printf("[WARN] legacy branding asset %q could not be read", entry.Name())
			continue
		}
		mode := info.Mode().Perm()
		if err := os.WriteFile(newPath, data, mode); err != nil {
			log.Printf("[WARN] legacy branding asset %q could not be copied", entry.Name())
			continue
		}
		if err := os.Chmod(newPath, mode); err != nil {
			_ = os.Remove(newPath)
			log.Printf("[WARN] legacy branding asset %q could not retain its mode", entry.Name())
			continue
		}
		copied, readErr := os.ReadFile(newPath)
		if readErr != nil || !bytes.Equal(data, copied) {
			_ = os.Remove(newPath)
			log.Printf("[WARN] legacy branding asset %q failed verification", entry.Name())
			continue
		}
		if err := os.Remove(oldPath); err != nil {
			log.Printf("[WARN] migrated branding asset %q remains at the old location", entry.Name())
		}
	}
	if err := os.Remove(legacy); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("[WARN] legacy branding assets directory was not empty after migration")
	}
}

func parseBrandingForm(w http.ResponseWriter, r *http.Request) error {
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		return r.ParseMultipartForm(1 << 20)
	}
	return parseBoundedForm(w, r)
}

func (s *Server) saveBrandingUploads(r *http.Request) (map[string]string, error) {
	result := make(map[string]string)
	if r.MultipartForm == nil {
		return result, nil
	}
	defer func() { _ = r.MultipartForm.RemoveAll() }()
	directory := s.brandingAssetDirectory()
	type pendingAsset struct {
		field string
		name  string
		data  []byte
	}
	pending := make([]pendingAsset, 0, 3)
	for _, field := range []string{"logo_upload", "favicon_upload", "og_image_upload"} {
		file, header, err := r.FormFile(field)
		if errors.Is(err, http.ErrMissingFile) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("could not read uploaded image")
		}
		data, readErr := io.ReadAll(io.LimitReader(file, maxBrandingUpload+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil {
			return nil, fmt.Errorf("could not read uploaded image")
		}
		if len(data) == 0 || len(data) > maxBrandingUpload {
			return nil, fmt.Errorf("each uploaded image must be between 1 byte and 256 KiB")
		}
		extension, _, err := validateBrandingImage(header.Filename, data)
		if err != nil {
			return nil, err
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, fmt.Errorf("could not generate an asset name")
		}
		name := hex.EncodeToString(nonce[:]) + extension
		pending = append(pending, pendingAsset{field: field, name: name, data: data})
	}
	if len(pending) == 0 {
		return result, nil
	}
	if err := ensurePrivateAssetDirectory(directory); err != nil {
		return nil, fmt.Errorf("could not prepare the private assets directory")
	}
	created := make([]string, 0, len(pending))
	for _, asset := range pending {
		path := filepath.Join(directory, asset.name)
		out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			for _, createdPath := range created {
				_ = os.Remove(createdPath)
			}
			return nil, fmt.Errorf("could not store uploaded image")
		}
		if _, err = out.Write(asset.data); err == nil {
			err = out.Sync()
		}
		if closeErr := out.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(path)
			for _, createdPath := range created {
				_ = os.Remove(createdPath)
			}
			return nil, fmt.Errorf("could not store uploaded image")
		}
		created = append(created, path)
		result[asset.field] = asset.name
	}
	return result, nil
}

func ensurePrivateAssetDirectory(directory string) error {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("assets path must be a real directory")
	}
	return os.Chmod(directory, 0o700)
}

func validateBrandingImage(filename string, data []byte) (string, string, error) {
	extension := strings.ToLower(filepath.Ext(filename))
	switch extension {
	case ".png":
		if http.DetectContentType(data) == "image/png" {
			return extension, "image/png", nil
		}
	case ".jpg", ".jpeg":
		if http.DetectContentType(data) == "image/jpeg" {
			return ".jpg", "image/jpeg", nil
		}
	case ".webp":
		if len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP" {
			return extension, "image/webp", nil
		}
	case ".ico":
		if len(data) >= 6 && data[0] == 0 && data[1] == 0 && data[2] == 1 && data[3] == 0 {
			return extension, "image/x-icon", nil
		}
	case ".svg":
		if safeSVG(data) {
			return extension, "image/svg+xml", nil
		}
	}
	return "", "", fmt.Errorf("uploaded file %q is not a supported PNG, JPEG, WebP, ICO, or safe SVG image", filepath.Base(filename))
}

func safeSVG(data []byte) bool {
	text := strings.ToLower(strings.TrimSpace(string(data)))
	if !strings.Contains(text, "<svg") || !strings.Contains(text, ">") {
		return false
	}
	for _, forbidden := range []string{"<script", "<foreignobject", "javascript:", "data:text/html", "onload=", "onerror=", "<iframe", "<object", "<embed"} {
		if strings.Contains(text, forbidden) {
			return false
		}
	}
	return true
}

func (s *Server) handleBrandingAsset(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if !s.serveBrandingAsset(w, r, name) {
		http.NotFound(w, r)
	}
}

func (s *Server) serveBrandingAsset(w http.ResponseWriter, r *http.Request, name string) bool {
	if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
		return false
	}
	extension := strings.ToLower(filepath.Ext(name))
	remote := strings.HasPrefix(name, "remote-")
	if !map[string]bool{".svg": true, ".png": true, ".ico": true, ".webp": true, ".jpg": true, ".gif": remote}[extension] {
		return false
	}
	path := filepath.Join(s.brandingAssetDirectory(), name)
	info, err := os.Lstat(path)
	maxSize := int64(maxBrandingUpload)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxSize {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 || int64(len(data)) > maxSize {
		return false
	}
	contentType := ""
	if remote && extension == ".gif" {
		if len(data) < 6 || string(data[:3]) != "GIF" {
			return false
		}
		contentType = "image/gif"
	} else {
		_, contentType, err = validateBrandingImage(name, data)
		if err != nil {
			return false
		}
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "public, max-age=86400, immutable")
	http.ServeContent(w, r, name, info.ModTime(), bytes.NewReader(data))
	return true
}

func (s *Server) handleFavicon(w http.ResponseWriter, r *http.Request) {
	value := strings.TrimSpace(s.cfg.Server.Branding.Favicon)
	if strings.HasPrefix(value, "data:") {
		comma := strings.IndexByte(value, ',')
		if comma > 0 {
			header := value[5:comma]
			payload := value[comma+1:]
			var data []byte
			var err error
			if strings.HasSuffix(header, ";base64") {
				data, err = base64.StdEncoding.DecodeString(payload)
			} else {
				var decoded string
				decoded, err = url.PathUnescape(payload)
				data = []byte(decoded)
			}
			if err == nil && len(data) <= 256<<10 {
				contentType := strings.TrimSuffix(header, ";base64")
				w.Header().Set("Content-Type", contentType)
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.Header().Set("Cache-Control", "public, max-age=3600")
				writeResponse(w, data)
				return
			}
		}
	}
	name := value
	if strings.HasPrefix(value, "https://") {
		s.brandingAssetsMu.RLock()
		name = s.brandingAssets[value]
		s.brandingAssetsMu.RUnlock()
	}
	if name != "" && !strings.HasPrefix(name, "data:") {
		if s.serveBrandingAsset(w, r, name) {
			return
		}
	}
	data, err := webFiles.ReadFile("static/icon.svg")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	writeResponse(w, data)
}
