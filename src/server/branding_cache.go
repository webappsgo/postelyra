package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"mime"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/urlutil"
	"github.com/webappsgo/postelyra/src/config"
)

func (s *Server) startBrandingAssetCache() {
	if s.brandingCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.brandingCancel = cancel
	go func() {
		s.refreshBrandingAssets(ctx)
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.refreshBrandingAssets(ctx)
			}
		}
	}()
}

func (s *Server) refreshBrandingAssets(ctx context.Context) {
	if config.GetConfigPath() == "" {
		return
	}
	settings := s.currentAdminBranding()
	for role, remoteURL := range map[string]string{
		"logo":     settings.Branding.Logo,
		"favicon":  settings.Branding.Favicon,
		"og_image": settings.SEO.OGImage,
	} {
		if !strings.HasPrefix(remoteURL, "https://") {
			continue
		}
		if _, err := s.fetchBrandingAsset(ctx, remoteURL); err != nil {
			log.Printf("[WARN] remote branding image refresh failed for %s", role)
		}
	}
}

func (s *Server) fetchBrandingAsset(parent context.Context, remoteURL string) (string, error) {
	cfg := urlutil.DefaultFetchRemoteImageConfig()
	cfg.MaxSize = maxBrandingUpload
	ctx, cancel := context.WithTimeout(parent, cfg.Timeout)
	defer cancel()
	data, contentType, err := urlutil.FetchRemoteImage(ctx, remoteURL, cfg)
	if err != nil {
		return "", err
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return "", fmt.Errorf("remote image has invalid content type")
	}
	extensions := map[string]string{"image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif", "image/webp": ".webp", "image/x-icon": ".ico"}
	extension, ok := extensions[mediaType]
	if !ok {
		return "", fmt.Errorf("remote image type is unsupported")
	}
	if extension == ".gif" && (len(data) < 6 || string(data[:3]) != "GIF") {
		return "", fmt.Errorf("remote image content is invalid")
	}
	if extension != ".gif" {
		if _, _, err := validateBrandingImage("remote"+extension, data); err != nil {
			return "", err
		}
	}
	directory := s.brandingAssetDirectory()
	if err := ensurePrivateAssetDirectory(directory); err != nil {
		return "", err
	}
	hash := sha256.Sum256([]byte(remoteURL))
	name := "remote-" + hex.EncodeToString(hash[:12]) + extension
	temporary, err := os.CreateTemp(directory, ".branding-*")
	if err != nil {
		return "", err
	}
	tempName := temporary.Name()
	defer func() { _ = os.Remove(tempName) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return "", err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return "", err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return "", err
	}
	if err := temporary.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tempName, filepath.Join(directory, name)); err != nil {
		return "", err
	}
	s.brandingAssetsMu.Lock()
	if s.brandingAssets == nil {
		s.brandingAssets = make(map[string]string)
	}
	s.brandingAssets[remoteURL] = name
	s.brandingAssetsMu.Unlock()
	return name, nil
}

func (s *Server) brandingImageURL(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "https://") {
		s.brandingAssetsMu.RLock()
		name := s.brandingAssets[value]
		s.brandingAssetsMu.RUnlock()
		if name == "" {
			return ""
		}
		return "/assets/" + url.PathEscape(name)
	}
	return publicImageURL(value)
}
