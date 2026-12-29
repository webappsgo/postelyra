package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/config"
	"gopkg.in/yaml.v3"
)

type rateLimitClassSettings struct {
	Requests int `json:"requests"`
	Window   int `json:"window"`
}

type adminRateLimitSettings struct {
	Read         rateLimitClassSettings `json:"read"`
	Write        rateLimitClassSettings `json:"write"`
	Health       rateLimitClassSettings `json:"health"`
	Strict       rateLimitClassSettings `json:"strict"`
	AuthFailures struct {
		Requests       int `json:"requests"`
		Window         int `json:"window"`
		PrefixRequests int `json:"prefix_requests"`
		GlobalRequests int `json:"global_requests"`
	} `json:"auth_failures"`
	FileUpload  rateLimitClassSettings `json:"file_upload"`
	GlobalBurst int                    `json:"global_burst"`
}

type adminRateLimitClassPatch struct {
	Requests *int `json:"requests"`
	Window   *int `json:"window"`
}

type adminAuthFailureLimitPatch struct {
	Requests       *int `json:"requests"`
	Window         *int `json:"window"`
	PrefixRequests *int `json:"prefix_requests"`
	GlobalRequests *int `json:"global_requests"`
}

type adminRateLimitFieldsPatch struct {
	Read         *adminRateLimitClassPatch   `json:"read"`
	Write        *adminRateLimitClassPatch   `json:"write"`
	Health       *adminRateLimitClassPatch   `json:"health"`
	Strict       *adminRateLimitClassPatch   `json:"strict"`
	AuthFailures *adminAuthFailureLimitPatch `json:"auth_failures"`
	FileUpload   *adminRateLimitClassPatch   `json:"file_upload"`
	GlobalBurst  *int                        `json:"global_burst"`
}

type adminRateLimitPatch struct {
	Limit *adminRateLimitFieldsPatch `json:"limit"`
}

type adminRateLimitResponse struct {
	Limit adminRateLimitSettings `json:"limit"`
}

var rateLimitConfigWriteMu sync.Mutex

func (s *Server) currentAdminRateLimits() adminRateLimitSettings {
	var settings adminRateLimitSettings
	if s == nil || s.cfg == nil {
		return settings
	}
	rates := s.cfg.Server.RateLimit
	settings.Read = rateLimitClassSettings{Requests: rates.Read.Requests, Window: rates.Read.Window}
	settings.Write = rateLimitClassSettings{Requests: rates.Write.Requests, Window: rates.Write.Window}
	settings.Health = rateLimitClassSettings{Requests: rates.Health.Requests, Window: rates.Health.Window}
	settings.Strict = rateLimitClassSettings{Requests: rates.Strict.Requests, Window: rates.Strict.Window}
	settings.AuthFailures.Requests, settings.AuthFailures.Window = rates.AuthFailures.Requests, rates.AuthFailures.Window
	settings.AuthFailures.PrefixRequests, settings.AuthFailures.GlobalRequests = rates.AuthFailures.PrefixRequests, rates.AuthFailures.GlobalRequests
	settings.FileUpload = rateLimitClassSettings{Requests: rates.FileUpload.Requests, Window: rates.FileUpload.Window}
	settings.GlobalBurst = rates.GlobalBurst
	return settings
}

func (s *Server) handleAdminRateLimitPage(w http.ResponseWriter, r *http.Request) {
	settings := s.currentAdminRateLimits()
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		updated, err := adminRateLimitSettingsFromForm(r, settings)
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.saveAdminRateLimits(updated); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Rate-limit settings could not be saved.")
			return
		}
		actor := "admin"
		if s.auth != nil {
			if principal, ok := s.auth.Authenticate(r); ok {
				actor = principal.Username
			}
		}
		s.auditRequest(r, "server.rate_limits_updated", actor, map[string]any{"source": "admin_page"})
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := validateAdminRateLimits(settings); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Rate-limit configuration is invalid. Check the server configuration.")
		return
	}
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = "Rate-limit settings were saved. Rate limiting remains enabled."
	}
	fields := []adminFormField{
		{Name: "limit.read.requests", Label: "Read requests per window", Type: "number", Value: strconv.Itoa(settings.Read.Requests), Required: true},
		{Name: "limit.read.window", Label: "Read window (seconds)", Type: "number", Value: strconv.Itoa(settings.Read.Window), Required: true},
		{Name: "limit.write.requests", Label: "Write requests per window", Type: "number", Value: strconv.Itoa(settings.Write.Requests), Required: true},
		{Name: "limit.write.window", Label: "Write window (seconds)", Type: "number", Value: strconv.Itoa(settings.Write.Window), Required: true},
		{Name: "limit.health.requests", Label: "Health requests per window", Type: "number", Value: strconv.Itoa(settings.Health.Requests), Required: true},
		{Name: "limit.health.window", Label: "Health window (seconds)", Type: "number", Value: strconv.Itoa(settings.Health.Window), Required: true},
		{Name: "limit.strict.requests", Label: "Strict actions per window", Type: "number", Value: strconv.Itoa(settings.Strict.Requests), Required: true},
		{Name: "limit.strict.window", Label: "Strict-action window (seconds)", Type: "number", Value: strconv.Itoa(settings.Strict.Window), Required: true},
		{Name: "limit.auth_failures.requests", Label: "Failed authentications per window", Type: "number", Value: strconv.Itoa(settings.AuthFailures.Requests), Required: true},
		{Name: "limit.auth_failures.window", Label: "Failed-authentication window (seconds)", Type: "number", Value: strconv.Itoa(settings.AuthFailures.Window), Required: true},
		{Name: "limit.auth_failures.prefix_requests", Label: "Failed comparisons per token prefix", Type: "number", Value: strconv.Itoa(settings.AuthFailures.PrefixRequests), Required: true},
		{Name: "limit.auth_failures.global_requests", Label: "Failed comparisons server-wide", Type: "number", Value: strconv.Itoa(settings.AuthFailures.GlobalRequests), Required: true},
		{Name: "limit.file_upload.requests", Label: "File uploads per window", Type: "number", Value: strconv.Itoa(settings.FileUpload.Requests), Required: true},
		{Name: "limit.file_upload.window", Label: "File-upload window (seconds)", Type: "number", Value: strconv.Itoa(settings.FileUpload.Window), Required: true},
		{Name: "limit.global_burst", Label: "Global requests per window", Type: "number", Value: strconv.Itoa(settings.GlobalBurst), Required: true},
	}
	s.renderAdminPage(w, r, adminPageData{
		Title: "Rate limiting", Lead: "Adjust abuse-protection thresholds. Rate limiting is always enabled and cannot be disabled.",
		SectionTitle: "Request limits", Message: message,
		Paragraphs: []string{"Read and write thresholds apply per client IP or authenticated Bearer token. Health/status requests have their own threshold, while the global burst is an absolute ceiling across endpoint classes. Failed authentication remains counted by client IP."},
		Form:       &adminForm{Action: r.URL.Path, Submit: "Save rate limits", Fields: fields},
	})
}

func adminRateLimitSettingsFromForm(r *http.Request, current adminRateLimitSettings) (adminRateLimitSettings, error) {
	settings := current
	values := map[string]*int{
		"limit.read.requests":                 &settings.Read.Requests,
		"limit.read.window":                   &settings.Read.Window,
		"limit.write.requests":                &settings.Write.Requests,
		"limit.write.window":                  &settings.Write.Window,
		"limit.health.requests":               &settings.Health.Requests,
		"limit.health.window":                 &settings.Health.Window,
		"limit.strict.requests":               &settings.Strict.Requests,
		"limit.strict.window":                 &settings.Strict.Window,
		"limit.auth_failures.requests":        &settings.AuthFailures.Requests,
		"limit.auth_failures.window":          &settings.AuthFailures.Window,
		"limit.auth_failures.prefix_requests": &settings.AuthFailures.PrefixRequests,
		"limit.auth_failures.global_requests": &settings.AuthFailures.GlobalRequests,
		"limit.file_upload.requests":          &settings.FileUpload.Requests,
		"limit.file_upload.window":            &settings.FileUpload.Window,
		"limit.global_burst":                  &settings.GlobalBurst,
	}
	for name, target := range values {
		value, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name)))
		if err != nil {
			return settings, fmt.Errorf("enter a positive integer for %s", strings.ReplaceAll(name, "_", " "))
		}
		*target = value
	}
	return settings, validateAdminRateLimits(settings)
}

func (s *Server) handleAdminRateLimitAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A Server Admin token is required.", "Bearer realm=\"postelyra\"")
		return
	}
	if principal.Kind != "admin" {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A Server Admin token is required.", `Bearer error="insufficient_scope"`)
		return
	}
	if r.Method == http.MethodGet {
		if err := validateAdminRateLimits(s.currentAdminRateLimits()); err != nil {
			writeRateLimitAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Rate-limit configuration is invalid.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": adminRateLimitResponse{Limit: s.currentAdminRateLimits()}}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeRateLimitAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	var patch adminRateLimitPatch
	if !decodeRateLimitJSON(w, r, &patch) || patch.Limit == nil || emptyAdminRateLimitPatch(*patch.Limit) {
		writeRateLimitAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "The rate-limit settings request is invalid.")
		return
	}
	settings := s.currentAdminRateLimits()
	applyAdminRateLimitPatch(&settings, *patch.Limit)
	if err := validateAdminRateLimits(settings); err != nil {
		writeRateLimitAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	if err := s.saveAdminRateLimits(settings); err != nil {
		writeRateLimitAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Rate-limit settings could not be saved.")
		return
	}
	s.auditRequest(r, "server.rate_limits_updated", principal.Username, map[string]any{"source": "api"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": adminRateLimitResponse{Limit: s.currentAdminRateLimits()}}})
}

func decodeRateLimitJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(destination) != nil {
		return false
	}
	var trailing any
	return decoder.Decode(&trailing) == io.EOF
}

func writeRateLimitAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": code, "message": message})
}

func emptyAdminRateLimitPatch(patch adminRateLimitFieldsPatch) bool {
	return !adminRateLimitClassPatchSet(patch.Read) && !adminRateLimitClassPatchSet(patch.Write) && !adminRateLimitClassPatchSet(patch.Health) && !adminRateLimitClassPatchSet(patch.Strict) && !adminAuthFailurePatchSet(patch.AuthFailures) && !adminRateLimitClassPatchSet(patch.FileUpload) && patch.GlobalBurst == nil
}

func adminRateLimitClassPatchSet(patch *adminRateLimitClassPatch) bool {
	return patch != nil && (patch.Requests != nil || patch.Window != nil)
}

func adminAuthFailurePatchSet(patch *adminAuthFailureLimitPatch) bool {
	return patch != nil && (patch.Requests != nil || patch.Window != nil || patch.PrefixRequests != nil || patch.GlobalRequests != nil)
}

func applyAdminRateLimitPatch(settings *adminRateLimitSettings, patch adminRateLimitFieldsPatch) {
	apply := func(target *rateLimitClassSettings, patch *adminRateLimitClassPatch) {
		if patch == nil {
			return
		}
		if patch.Requests != nil {
			target.Requests = *patch.Requests
		}
		if patch.Window != nil {
			target.Window = *patch.Window
		}
	}
	apply(&settings.Read, patch.Read)
	apply(&settings.Write, patch.Write)
	apply(&settings.Health, patch.Health)
	apply(&settings.Strict, patch.Strict)
	if patch.AuthFailures != nil {
		if patch.AuthFailures.Requests != nil {
			settings.AuthFailures.Requests = *patch.AuthFailures.Requests
		}
		if patch.AuthFailures.Window != nil {
			settings.AuthFailures.Window = *patch.AuthFailures.Window
		}
		if patch.AuthFailures.PrefixRequests != nil {
			settings.AuthFailures.PrefixRequests = *patch.AuthFailures.PrefixRequests
		}
		if patch.AuthFailures.GlobalRequests != nil {
			settings.AuthFailures.GlobalRequests = *patch.AuthFailures.GlobalRequests
		}
	}
	apply(&settings.FileUpload, patch.FileUpload)
	if patch.GlobalBurst != nil {
		settings.GlobalBurst = *patch.GlobalBurst
	}
}

func validateAdminRateLimits(settings adminRateLimitSettings) error {
	classes := []struct {
		name string
		item rateLimitClassSettings
	}{
		{"read", settings.Read}, {"write", settings.Write}, {"health", settings.Health},
		{"strict", settings.Strict}, {"auth_failures", rateLimitClassSettings{Requests: settings.AuthFailures.Requests, Window: settings.AuthFailures.Window}},
		{"file_upload", settings.FileUpload},
	}
	for _, class := range classes {
		if class.item.Requests < 1 || class.item.Requests > 1_000_000 || class.item.Window < 1 || class.item.Window > 86_400 {
			return fmt.Errorf("%s requests must be 1 to 1,000,000 and the window must be 1 to 86,400 seconds", strings.ReplaceAll(class.name, "_", " "))
		}
	}
	if settings.AuthFailures.PrefixRequests < 1 || settings.AuthFailures.PrefixRequests > 1_000_000 || settings.AuthFailures.GlobalRequests < 1 || settings.AuthFailures.GlobalRequests > 1_000_000 {
		return errors.New("auth-failure prefix and global limits must be 1 to 1,000,000")
	}
	if settings.GlobalBurst < 1 || settings.GlobalBurst > 1_000_000 {
		return errors.New("global burst must be a positive value")
	}
	return nil
}

func (s *Server) saveAdminRateLimits(settings adminRateLimitSettings) error {
	if err := validateAdminRateLimits(settings); err != nil {
		return err
	}
	if s.clusterConfigMode() {
		candidate, err := cloneConfig(s.cfg)
		if err != nil {
			return err
		}
		applyAdminRateLimitsToConfig(candidate, settings)
		if err := s.persistClusterConfigSnapshot(context.Background(), candidate, "admin"); err != nil {
			return err
		}
	} else if err := writeAdminRateLimitConfig(settings); err != nil {
		return err
	}
	applyAdminRateLimitsToConfig(s.cfg, settings)
	return nil
}

func applyAdminRateLimitsToConfig(cfg *config.Config, settings adminRateLimitSettings) {
	if cfg == nil {
		return
	}
	current := &cfg.Server.RateLimit
	current.Read.Requests, current.Read.Window = settings.Read.Requests, settings.Read.Window
	current.Write.Requests, current.Write.Window = settings.Write.Requests, settings.Write.Window
	current.Health.Requests, current.Health.Window = settings.Health.Requests, settings.Health.Window
	current.Strict.Requests, current.Strict.Window = settings.Strict.Requests, settings.Strict.Window
	current.AuthFailures.Requests, current.AuthFailures.Window = settings.AuthFailures.Requests, settings.AuthFailures.Window
	current.AuthFailures.PrefixRequests, current.AuthFailures.GlobalRequests = settings.AuthFailures.PrefixRequests, settings.AuthFailures.GlobalRequests
	current.FileUpload.Requests, current.FileUpload.Window = settings.FileUpload.Requests, settings.FileUpload.Window
	current.GlobalBurst = settings.GlobalBurst
}

func writeAdminRateLimitConfig(settings adminRateLimitSettings) error {
	rateLimitConfigWriteMu.Lock()
	defer rateLimitConfigWriteMu.Unlock()
	configPath := config.GetConfigPath()
	if configPath == "" {
		return errors.New("configuration path is not initialized")
	}
	directory := filepath.Join(filepath.Dir(configPath), "server.d")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create security configuration directory: %w", err)
	}
	directoryInfo, err := os.Lstat(directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("security configuration directory must be a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure security configuration directory: %w", err)
	}
	path := filepath.Join(directory, "security.yml")
	var document yaml.Node
	fileInfo, err := os.Lstat(path)
	if err == nil {
		if !fileInfo.Mode().IsRegular() || fileInfo.Mode()&os.ModeSymlink != 0 || fileInfo.Size() > 2<<20 {
			return errors.New("security configuration file is not a supported regular file")
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return fmt.Errorf("read security configuration: %w", readErr)
		}
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse security configuration: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect security configuration: %w", err)
	}
	if len(document.Content) == 0 {
		document = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if document.Content[0].Kind != yaml.MappingNode {
		return errors.New("security configuration root must be a YAML mapping")
	}
	limitsNode := yamlMappingValue(document.Content[0], "limit")
	if limitsNode == nil {
		limitsNode = yamlMappingSet(document.Content[0], "limit", &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
	}
	if limitsNode.Kind != yaml.MappingNode {
		return errors.New("limit configuration must be a YAML mapping")
	}
	writeClass := func(parent *yaml.Node, name string, item rateLimitClassSettings) {
		class := yamlMappingValue(parent, name)
		if class == nil {
			class = yamlMappingSet(parent, name, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
		}
		if class == nil || class.Kind != yaml.MappingNode {
			return
		}
		yamlMappingSet(class, "requests", yamlInt(item.Requests))
		yamlMappingSet(class, "window", yamlInt(item.Window))
	}
	writeClass(limitsNode, "read", settings.Read)
	writeClass(limitsNode, "write", settings.Write)
	writeClass(limitsNode, "health", settings.Health)
	writeClass(limitsNode, "strict", settings.Strict)
	writeClass(limitsNode, "auth_failures", rateLimitClassSettings{Requests: settings.AuthFailures.Requests, Window: settings.AuthFailures.Window})
	writeClass(limitsNode, "file_upload", settings.FileUpload)
	authFailuresNode := yamlMappingValue(limitsNode, "auth_failures")
	yamlMappingSet(authFailuresNode, "prefix_requests", yamlInt(settings.AuthFailures.PrefixRequests))
	yamlMappingSet(authFailuresNode, "global_requests", yamlInt(settings.AuthFailures.GlobalRequests))
	yamlMappingSet(limitsNode, "global_burst", yamlInt(settings.GlobalBurst))
	for _, name := range []string{"read", "write", "health", "strict", "auth_failures", "file_upload"} {
		if node := yamlMappingValue(limitsNode, name); node != nil && node.Kind != yaml.MappingNode {
			return fmt.Errorf("limit %s configuration must be a YAML mapping", name)
		}
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode security configuration: %w", err)
	}
	return writePrivateRateLimitConfig(path, encoded)
}

func yamlMappingValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1]
		}
	}
	return nil
}

func yamlMappingSet(mapping *yaml.Node, key string, value *yaml.Node) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			mapping.Content[index+1] = value
			return value
		}
	}
	mapping.Content = append(mapping.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
	return value
}

func yamlInt(value int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(value)}
}

func writePrivateRateLimitConfig(path string, data []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".security-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary security configuration: %w", err)
	}
	temporaryPath := temporary.Name()
	defer common.RemoveOnReturn(temporaryPath, "remove temporary security configuration")
	if err := temporary.Chmod(0600); err != nil {
		common.CloseOnReturn(temporary, "close temporary security configuration")
		return fmt.Errorf("secure temporary security configuration: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		common.CloseOnReturn(temporary, "close temporary security configuration")
		return fmt.Errorf("write security configuration: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		common.CloseOnReturn(temporary, "close temporary security configuration")
		return fmt.Errorf("sync security configuration: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close security configuration: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace security configuration: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("secure security configuration: %w", err)
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open security configuration directory: %w", err)
	}
	defer common.CloseOnReturn(directory, "close security configuration directory")
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync security configuration directory: %w", err)
	}
	return nil
}
