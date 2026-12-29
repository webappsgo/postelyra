package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func (s *Server) saveSecurityControls(settings config.SecurityControls, actor string) (config.SecurityControls, error) {
	if s.clusterConfigMode() {
		if err := settings.Validate(); err != nil {
			return config.SecurityControls{}, err
		}
		candidate, err := cloneConfig(s.cfg)
		if err != nil {
			return config.SecurityControls{}, err
		}
		applySecurityControls(candidate, settings)
		if err := s.persistClusterConfigSnapshot(context.Background(), candidate, actor); err != nil {
			return config.SecurityControls{}, err
		}
		return settings, nil
	}
	return config.UpdateSecurityControls(settings)
}

func (s *Server) handleAdminSecuritySettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		settings := config.SecurityControlsFromConfig(s.cfg)
		message := ""
		if r.URL.Query().Get("saved") == "1" {
			message = "Security settings were saved."
		}
		s.renderAdminPage(w, r, adminPageData{
			Title: "Security settings", Lead: "Manage request limits, account lockout thresholds, IP blocking, and report retention.", SectionTitle: "Security controls",
			Message: message, Form: &adminForm{Action: r.URL.Path, Submit: "Save security settings", Fields: securitySettingsFormFields(settings, s.currentAdminRateLimits(), s.currentWebSettings())},
			Cards: []pageCard{
				{ID: "rate-limits", Title: "Rate limits", Body: []string{"Request and authentication rate limits are always enabled."}, URL: "/server/" + s.cfg.Server.AdminPath + "/security/ratelimit"},
				{ID: "authentication", Title: "Authentication", Body: []string{"Password composition, expiry, history, MFA, and external identity settings."}, URL: "/server/" + s.cfg.Server.AdminPath + "/security/auth"},
				{ID: "locked-accounts", Title: "Locked accounts", Body: []string{"Review and unlock accounts after verifying the request."}, URL: "/server/" + s.cfg.Server.AdminPath + "/security/locked-accounts"},
			},
		})
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		for full, old := range map[string]string{
			"security.ip_block.enabled": "ip_block_enabled", "security.ip_block.escalation": "ip_block_escalation",
			"security.ip_block.first_duration": "ip_block_first_duration", "security.ip_block.max_duration": "ip_block_max_duration",
			"security.account_lockout.soft_lock_attempts": "soft_lock_attempts", "security.account_lockout.soft_lock_window": "soft_lock_window", "security.account_lockout.soft_lock_duration": "soft_lock_duration",
			"security.account_lockout.hard_lock_attempts": "hard_lock_attempts", "security.account_lockout.hard_lock_window": "hard_lock_window", "security.account_lockout.hard_lock_duration": "hard_lock_duration",
			"security.account_lockout.permanent_lock_attempts": "permanent_lock_attempts", "security.account_lockout.permanent_lock_window": "permanent_lock_window",
		} {
			if values, ok := r.Form[full]; ok && len(values) > 0 {
				r.Form.Set(old, values[0])
			}
		}
		settings, err := securityControlsFromForm(r)
		if err == nil {
			settings.ReportsRetentionDays = config.SecurityControlsFromConfig(s.cfg).ReportsRetentionDays
		}
		var limits adminRateLimitSettings
		if err == nil {
			limits, err = adminRateLimitSettingsFromForm(r, s.currentAdminRateLimits())
		}
		if err == nil {
			settings, err = s.saveSecurityControls(settings, securitySettingsActor(s, r))
		}
		if err == nil {
			err = s.saveAdminRateLimits(limits)
		}
		webSettings := s.currentWebSettings()
		if err == nil {
			webSettings.AdminPath = strings.TrimSpace(r.FormValue("server.admin_path"))
			webSettings.CORS = strings.TrimSpace(r.FormValue("web.cors"))
			if webSettings.CSPEnabled, err = config.ParseBool(r.FormValue("web.csp.enabled"), false); err == nil {
				if webSettings.HSTSEnabled, err = config.ParseBool(r.FormValue("web.hsts.enabled"), false); err == nil {
					webSettings.HSTSMaxAgeSeconds, err = strconv.Atoi(strings.TrimSpace(r.FormValue("web.hsts.max_age_seconds")))
				}
			}
			if err == nil {
				err = s.saveWebSettings(webSettings)
			}
			if err == nil {
				s.applyWebSettings(webSettings)
			}
		}
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "Enter valid security settings.")
			return
		}
		applySecurityControls(s.cfg, settings)
		s.auditRequest(r, "server.security_settings_updated", securitySettingsActor(s, r), map[string]any{"source": "admin_page"})
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/security/settings?saved=1", http.StatusSeeOther)
		return
	}
	w.Header().Set("Allow", "GET, POST")
	s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
}

func (s *Server) handleAdminSecuritySettingsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		settings := config.SecurityControlsFromConfig(s.cfg)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
			"settings": securitySettingsResponse{Server: securityServerResponse{AdminPath: s.cfg.Server.AdminPath}, Security: securityControlsResponseFrom(settings), Limit: s.currentAdminRateLimits(), Web: securityWebResponseFrom(s.currentWebSettings())},
		}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	var patch securitySettingsPatch
	if !decodeSecuritySettingsJSON(w, r, &patch) || patch.Limit == nil && patch.Security == nil && patch.Server == nil && patch.Web == nil {
		writeProfileAPIError(w, http.StatusBadRequest, "The security settings request is invalid.")
		return
	}
	if (patch.Limit != nil && emptyAdminRateLimitPatch(*patch.Limit)) || (patch.Security != nil && emptySecurityControlsPatch(*patch.Security)) || (patch.Server != nil && patch.Server.AdminPath == nil) || (patch.Web != nil && emptySecurityWebPatch(*patch.Web)) {
		writeProfileAPIError(w, http.StatusBadRequest, "The security settings request is invalid.")
		return
	}
	limits := s.currentAdminRateLimits()
	if patch.Limit != nil {
		applyAdminRateLimitPatch(&limits, *patch.Limit)
		if err := validateAdminRateLimits(limits); err != nil {
			writeProfileAPIError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	var input config.SecurityControls
	if patch.Security != nil {
		input = mergeSecurityControls(config.SecurityControlsFromConfig(s.cfg), *patch.Security)
		if err := input.Validate(); err != nil {
			writeProfileAPIError(w, http.StatusUnprocessableEntity, "The security settings are invalid.")
			return
		}
	}
	webSettings := s.currentWebSettings()
	if patch.Server != nil {
		webSettings.AdminPath = *patch.Server.AdminPath
	}
	if patch.Web != nil {
		mergeSecurityWebSettings(&webSettings, *patch.Web)
	}
	if (patch.Server != nil || patch.Web != nil) && (config.ValidateAdminPath(webSettings.AdminPath) != nil || config.ValidateCORS(webSettings.CORS) != nil || webSettings.HSTSMaxAgeSeconds < 0) {
		writeProfileAPIError(w, http.StatusUnprocessableEntity, "The web security settings are invalid.")
		return
	}
	actor := securitySettingsActor(s, r)
	if patch.Security != nil {
		updated, err := s.saveSecurityControls(input, actor)
		if err != nil {
			writeProfileAPIError(w, http.StatusUnprocessableEntity, "The security settings are invalid or could not be saved.")
			return
		}
		applySecurityControls(s.cfg, updated)
	}
	if patch.Limit != nil {
		if err := s.saveAdminRateLimits(limits); err != nil {
			writeProfileAPIError(w, http.StatusInternalServerError, "Rate-limit settings could not be saved.")
			return
		}
	}
	if patch.Server != nil || patch.Web != nil {
		if err := s.saveWebSettings(webSettings); err != nil {
			writeProfileAPIError(w, http.StatusInternalServerError, "The web security settings could not be saved.")
			return
		}
		s.applyWebSettings(webSettings)
	}
	s.auditRequest(r, "server.security_settings_updated", actor, map[string]any{"source": "api"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": securitySettingsResponse{Server: securityServerResponse{AdminPath: s.cfg.Server.AdminPath}, Security: securityControlsResponseFrom(config.SecurityControlsFromConfig(s.cfg)), Limit: s.currentAdminRateLimits(), Web: securityWebResponseFrom(s.currentWebSettings())}}})
}

func emptySecurityControlsPatch(patch securityControlsPatch) bool {
	if patch.IPBlock != nil && (patch.IPBlock.Enabled != nil || patch.IPBlock.Escalation != nil || patch.IPBlock.FirstDuration != nil || patch.IPBlock.MaxDuration != nil) {
		return false
	}
	if patch.AccountLockout != nil && (patch.AccountLockout.SoftAttempts != nil || patch.AccountLockout.SoftWindow != nil || patch.AccountLockout.SoftDuration != nil || patch.AccountLockout.HardAttempts != nil || patch.AccountLockout.HardWindow != nil || patch.AccountLockout.HardDuration != nil || patch.AccountLockout.PermanentAttempts != nil || patch.AccountLockout.PermanentWindow != nil) {
		return false
	}
	return true
}

type securitySettingsResponse struct {
	Server   securityServerResponse   `json:"server"`
	Security securityControlsResponse `json:"security"`
	Limit    adminRateLimitSettings   `json:"limit"`
	Web      securityWebResponse      `json:"web"`
}

type securityServerResponse struct {
	AdminPath string `json:"admin_path"`
}
type securityWebResponse struct {
	CORS string `json:"cors"`
	CSP  struct {
		Enabled bool `json:"enabled"`
	} `json:"csp"`
	HSTS struct {
		Enabled       bool `json:"enabled"`
		MaxAgeSeconds int  `json:"max_age_seconds"`
	} `json:"hsts"`
}

func securityWebResponseFrom(settings config.WebSettings) securityWebResponse {
	var response securityWebResponse
	response.CORS, response.CSP.Enabled = settings.CORS, settings.CSPEnabled
	response.HSTS.Enabled, response.HSTS.MaxAgeSeconds = settings.HSTSEnabled, settings.HSTSMaxAgeSeconds
	return response
}

type securityControlsResponse struct {
	IPBlock struct {
		Enabled       bool `json:"enabled"`
		Escalation    bool `json:"escalation"`
		FirstDuration int  `json:"first_duration"`
		MaxDuration   int  `json:"max_duration"`
	} `json:"ip_block"`
	AccountLockout struct {
		SoftAttempts      int `json:"soft_lock_attempts"`
		SoftWindow        int `json:"soft_lock_window"`
		SoftDuration      int `json:"soft_lock_duration"`
		HardAttempts      int `json:"hard_lock_attempts"`
		HardWindow        int `json:"hard_lock_window"`
		HardDuration      int `json:"hard_lock_duration"`
		PermanentAttempts int `json:"permanent_lock_attempts"`
		PermanentWindow   int `json:"permanent_lock_window"`
	} `json:"account_lockout"`
}

func securityControlsResponseFrom(settings config.SecurityControls) securityControlsResponse {
	var response securityControlsResponse
	response.IPBlock.Enabled, response.IPBlock.Escalation = settings.IPBlockEnabled, settings.IPEscalation
	response.IPBlock.FirstDuration, _ = strconv.Atoi(durationSeconds(settings.IPBlockFirstDuration))
	response.IPBlock.MaxDuration, _ = strconv.Atoi(durationSeconds(settings.IPBlockMaxDuration))
	response.AccountLockout.SoftAttempts, response.AccountLockout.SoftWindow, response.AccountLockout.SoftDuration = settings.SoftLockAttempts, mustDurationSeconds(settings.SoftLockWindow), mustDurationSeconds(settings.SoftLockDuration)
	response.AccountLockout.HardAttempts, response.AccountLockout.HardWindow, response.AccountLockout.HardDuration = settings.HardLockAttempts, mustDurationSeconds(settings.HardLockWindow), mustDurationSeconds(settings.HardLockDuration)
	response.AccountLockout.PermanentAttempts, response.AccountLockout.PermanentWindow = settings.PermanentLockAttempts, mustDurationSeconds(settings.PermanentLockWindow)
	return response
}

type securitySettingsPatch struct {
	Server *struct {
		AdminPath *string `json:"admin_path"`
	} `json:"server"`
	Security *securityControlsPatch     `json:"security"`
	Limit    *adminRateLimitFieldsPatch `json:"limit"`
	Web      *securityWebPatch          `json:"web"`
}

type securityWebPatch struct {
	CORS *string `json:"cors"`
	CSP  *struct {
		Enabled *bool `json:"enabled"`
	} `json:"csp"`
	HSTS *struct {
		Enabled       *bool `json:"enabled"`
		MaxAgeSeconds *int  `json:"max_age_seconds"`
	} `json:"hsts"`
}

func emptySecurityWebPatch(patch securityWebPatch) bool {
	return patch.CORS == nil && (patch.CSP == nil || patch.CSP.Enabled == nil) && (patch.HSTS == nil || patch.HSTS.Enabled == nil && patch.HSTS.MaxAgeSeconds == nil)
}

func mergeSecurityWebSettings(settings *config.WebSettings, patch securityWebPatch) {
	if patch.CORS != nil {
		settings.CORS = *patch.CORS
	}
	if patch.CSP != nil && patch.CSP.Enabled != nil {
		settings.CSPEnabled = *patch.CSP.Enabled
	}
	if patch.HSTS != nil {
		if patch.HSTS.Enabled != nil {
			settings.HSTSEnabled = *patch.HSTS.Enabled
		}
		if patch.HSTS.MaxAgeSeconds != nil {
			settings.HSTSMaxAgeSeconds = *patch.HSTS.MaxAgeSeconds
		}
	}
}

type securityControlsPatch struct {
	IPBlock *struct {
		Enabled       *bool `json:"enabled"`
		Escalation    *bool `json:"escalation"`
		FirstDuration *int  `json:"first_duration"`
		MaxDuration   *int  `json:"max_duration"`
	} `json:"ip_block"`
	AccountLockout *struct {
		SoftAttempts      *int `json:"soft_lock_attempts"`
		SoftWindow        *int `json:"soft_lock_window"`
		SoftDuration      *int `json:"soft_lock_duration"`
		HardAttempts      *int `json:"hard_lock_attempts"`
		HardWindow        *int `json:"hard_lock_window"`
		HardDuration      *int `json:"hard_lock_duration"`
		PermanentAttempts *int `json:"permanent_lock_attempts"`
		PermanentWindow   *int `json:"permanent_lock_window"`
	} `json:"account_lockout"`
}

func decodeSecuritySettingsJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(destination) != nil {
		return false
	}
	var trailing any
	return decoder.Decode(&trailing) == io.EOF
}

func mergeSecurityControls(current config.SecurityControls, patch securityControlsPatch) config.SecurityControls {
	if value := patch.IPBlock; value != nil {
		if value.Enabled != nil {
			current.IPBlockEnabled = *value.Enabled
		}
		if value.Escalation != nil {
			current.IPEscalation = *value.Escalation
		}
		if value.FirstDuration != nil {
			current.IPBlockFirstDuration = secondsDuration(*value.FirstDuration)
		}
		if value.MaxDuration != nil {
			current.IPBlockMaxDuration = secondsDuration(*value.MaxDuration)
		}
	}
	if value := patch.AccountLockout; value != nil {
		if value.SoftAttempts != nil {
			current.SoftLockAttempts = *value.SoftAttempts
		}
		if value.SoftWindow != nil {
			current.SoftLockWindow = secondsDuration(*value.SoftWindow)
		}
		if value.SoftDuration != nil {
			current.SoftLockDuration = secondsDuration(*value.SoftDuration)
		}
		if value.HardAttempts != nil {
			current.HardLockAttempts = *value.HardAttempts
		}
		if value.HardWindow != nil {
			current.HardLockWindow = secondsDuration(*value.HardWindow)
		}
		if value.HardDuration != nil {
			current.HardLockDuration = secondsDuration(*value.HardDuration)
		}
		if value.PermanentAttempts != nil {
			current.PermanentLockAttempts = *value.PermanentAttempts
		}
		if value.PermanentWindow != nil {
			current.PermanentLockWindow = secondsDuration(*value.PermanentWindow)
		}
	}
	return current
}

func securitySettingsFormFields(settings config.SecurityControls, limits adminRateLimitSettings, web config.WebSettings) []adminFormField {
	fields := securityControlsFormFields(settings)
	filtered := fields[:0]
	for index := range fields {
		if fields[index].Name == "reports_retention_days" {
			continue
		}
		switch fields[index].Name {
		case "ip_block_enabled":
			fields[index].Name = "security.ip_block.enabled"
		case "ip_block_escalation":
			fields[index].Name = "security.ip_block.escalation"
		case "ip_block_first_duration":
			fields[index].Name = "security.ip_block.first_duration"
			fields[index].Type = "number"
			fields[index].Value = durationSeconds(settings.IPBlockFirstDuration)
			fields[index].Label = "Initial IP block duration (seconds; default 1 hour)"
		case "ip_block_max_duration":
			fields[index].Name = "security.ip_block.max_duration"
			fields[index].Type = "number"
			fields[index].Value = durationSeconds(settings.IPBlockMaxDuration)
			fields[index].Label = "Maximum IP block duration (seconds; default 7 days)"
		case "soft_lock_attempts":
			fields[index].Name = "security.account_lockout.soft_lock_attempts"
		case "soft_lock_window":
			fields[index].Name = "security.account_lockout.soft_lock_window"
			fields[index].Type = "number"
			fields[index].Value = durationSeconds(settings.SoftLockWindow)
			fields[index].Label = "Soft lock window (seconds; default 15 minutes)"
		case "soft_lock_duration":
			fields[index].Name = "security.account_lockout.soft_lock_duration"
			fields[index].Type = "number"
			fields[index].Value = durationSeconds(settings.SoftLockDuration)
			fields[index].Label = "Soft lock duration (seconds; default 15 minutes)"
		case "hard_lock_attempts":
			fields[index].Name = "security.account_lockout.hard_lock_attempts"
		case "hard_lock_window":
			fields[index].Name = "security.account_lockout.hard_lock_window"
			fields[index].Type = "number"
			fields[index].Value = durationSeconds(settings.HardLockWindow)
			fields[index].Label = "Hard lock window (seconds; default 1 hour)"
		case "hard_lock_duration":
			fields[index].Name = "security.account_lockout.hard_lock_duration"
			fields[index].Type = "number"
			fields[index].Value = durationSeconds(settings.HardLockDuration)
			fields[index].Label = "Hard lock duration (seconds; default 1 hour)"
		case "permanent_lock_attempts":
			fields[index].Name = "security.account_lockout.permanent_lock_attempts"
		case "permanent_lock_window":
			fields[index].Name = "security.account_lockout.permanent_lock_window"
			fields[index].Type = "number"
			fields[index].Value = durationSeconds(settings.PermanentLockWindow)
			fields[index].Label = "Permanent lock window (seconds; default 24 hours)"
		}
		if strings.Contains(fields[index].Name, "duration") || strings.Contains(fields[index].Name, "window") {
			fields[index].Min, fields[index].Max = "1", "31536000"
			fields[index].Label += " (seconds)"
		}
		filtered = append(filtered, fields[index])
	}
	fields = filtered
	fields = append(fields,
		adminFormField{Name: "server.admin_path", Label: "Custom admin panel path", Type: "text", Value: web.AdminPath, Required: true},
		adminFormField{Name: "web.cors", Label: "CORS origins", Type: "text", Value: web.CORS},
		adminFormField{Name: "web.csp.enabled", Label: "Content Security Policy", Options: securityToggleOptions(web.CSPEnabled)},
		adminFormField{Name: "web.hsts.enabled", Label: "HTTP Strict Transport Security", Options: securityToggleOptions(web.HSTSEnabled)},
		adminFormField{Name: "web.hsts.max_age_seconds", Label: "HSTS max age (seconds; default 2 years; 0 disables HSTS)", Type: "number", Value: strconv.Itoa(web.HSTSMaxAgeSeconds), Min: "0", Required: true},
	)
	fields = append(fields, []adminFormField{
		{Name: "limit.read.requests", Label: "Read requests per window", Type: "number", Value: strconv.Itoa(limits.Read.Requests), Required: true},
		{Name: "limit.read.window", Label: "Read window (seconds)", Type: "number", Value: strconv.Itoa(limits.Read.Window), Required: true},
		{Name: "limit.write.requests", Label: "Write requests per window", Type: "number", Value: strconv.Itoa(limits.Write.Requests), Required: true},
		{Name: "limit.write.window", Label: "Write window (seconds)", Type: "number", Value: strconv.Itoa(limits.Write.Window), Required: true},
		{Name: "limit.health.requests", Label: "Health requests per window", Type: "number", Value: strconv.Itoa(limits.Health.Requests), Required: true},
		{Name: "limit.health.window", Label: "Health window (seconds)", Type: "number", Value: strconv.Itoa(limits.Health.Window), Required: true},
		{Name: "limit.strict.requests", Label: "Strict actions per window", Type: "number", Value: strconv.Itoa(limits.Strict.Requests), Required: true},
		{Name: "limit.strict.window", Label: "Strict window (seconds)", Type: "number", Value: strconv.Itoa(limits.Strict.Window), Required: true},
		{Name: "limit.auth_failures.requests", Label: "Failed authentications per window", Type: "number", Value: strconv.Itoa(limits.AuthFailures.Requests), Required: true},
		{Name: "limit.auth_failures.window", Label: "Authentication failure window (seconds)", Type: "number", Value: strconv.Itoa(limits.AuthFailures.Window), Required: true},
		{Name: "limit.auth_failures.prefix_requests", Label: "Failed comparisons per token prefix", Type: "number", Value: strconv.Itoa(limits.AuthFailures.PrefixRequests), Required: true},
		{Name: "limit.auth_failures.global_requests", Label: "Failed comparisons server-wide", Type: "number", Value: strconv.Itoa(limits.AuthFailures.GlobalRequests), Required: true},
		{Name: "limit.file_upload.requests", Label: "File uploads per window", Type: "number", Value: strconv.Itoa(limits.FileUpload.Requests), Required: true},
		{Name: "limit.file_upload.window", Label: "File-upload window (seconds)", Type: "number", Value: strconv.Itoa(limits.FileUpload.Window), Required: true},
		{Name: "limit.global_burst", Label: "Global requests per window", Type: "number", Value: strconv.Itoa(limits.GlobalBurst), Required: true},
	}...)
	for index := range fields {
		name := fields[index].Name
		if !strings.HasPrefix(name, "limit.") {
			continue
		}
		if strings.HasSuffix(name, ".window") {
			fields[index].Min, fields[index].Max = "1", "86400"
			defaultWindow := "60 seconds (1 minute)"
			if strings.HasPrefix(name, "limit.strict.") || strings.HasPrefix(name, "limit.auth_failures.") {
				defaultWindow = "900 seconds (15 minutes)"
			}
			if strings.HasPrefix(name, "limit.file_upload.") {
				defaultWindow = "3600 seconds (1 hour)"
			}
			fields[index].Label += " (default " + defaultWindow + ")"
		} else {
			fields[index].Min, fields[index].Max = "1", "1000000"
		}
	}
	return fields
}

func securityToggleOptions(value bool) []formOption {
	return []formOption{{Value: "true", Label: "Enabled", Selected: value}, {Value: "false", Label: "Disabled", Selected: !value}}
}

func securityControlsFormFields(settings config.SecurityControls) []adminFormField {
	options := func(value bool) []formOption {
		return []formOption{{Value: "true", Label: "Enabled", Selected: value}, {Value: "false", Label: "Disabled", Selected: !value}}
	}
	return []adminFormField{
		{Name: "ip_block_enabled", Label: "Automatic IP blocking", Options: options(settings.IPBlockEnabled)},
		{Name: "ip_block_escalation", Label: "Escalate repeated IP blocks", Options: options(settings.IPEscalation)},
		{Name: "ip_block_first_duration", Label: "Initial IP block duration", Type: "text", Value: settings.IPBlockFirstDuration, Required: true},
		{Name: "ip_block_max_duration", Label: "Maximum IP block duration", Type: "text", Value: settings.IPBlockMaxDuration, Required: true},
		{Name: "soft_lock_attempts", Label: "Soft lock attempts", Type: "number", Value: strconv.Itoa(settings.SoftLockAttempts), Min: "1", Max: "1000", Required: true},
		{Name: "soft_lock_window", Label: "Soft lock window", Type: "text", Value: settings.SoftLockWindow, Required: true},
		{Name: "soft_lock_duration", Label: "Soft lock duration", Type: "text", Value: settings.SoftLockDuration, Required: true},
		{Name: "hard_lock_attempts", Label: "Hard lock attempts", Type: "number", Value: strconv.Itoa(settings.HardLockAttempts), Min: "2", Max: "1000", Required: true},
		{Name: "hard_lock_window", Label: "Hard lock window", Type: "text", Value: settings.HardLockWindow, Required: true},
		{Name: "hard_lock_duration", Label: "Hard lock duration", Type: "text", Value: settings.HardLockDuration, Required: true},
		{Name: "permanent_lock_attempts", Label: "Permanent lock attempts", Type: "number", Value: strconv.Itoa(settings.PermanentLockAttempts), Min: "3", Max: "1000", Required: true},
		{Name: "permanent_lock_window", Label: "Permanent lock window", Type: "text", Value: settings.PermanentLockWindow, Required: true},
	}
}

func securityControlsFromForm(r *http.Request) (config.SecurityControls, error) {
	integer := func(name string, minimum, maximum int) (int, error) {
		value, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name)))
		if err != nil || value < minimum || value > maximum {
			return 0, strconv.ErrSyntax
		}
		return value, nil
	}
	boolean := func(name string) (bool, error) { return config.ParseBool(r.FormValue(name), false) }
	duration := func(name string) (string, error) {
		seconds, err := integer(name, 1, 31_536_000)
		if err != nil {
			return "", err
		}
		return (time.Duration(seconds) * time.Second).String(), nil
	}
	var value config.SecurityControls
	var err error
	if value.IPBlockEnabled, err = boolean("ip_block_enabled"); err != nil {
		return value, err
	}
	if value.IPEscalation, err = boolean("ip_block_escalation"); err != nil {
		return value, err
	}
	if value.IPBlockFirstDuration, err = duration("ip_block_first_duration"); err != nil {
		return value, err
	}
	if value.IPBlockMaxDuration, err = duration("ip_block_max_duration"); err != nil {
		return value, err
	}
	if value.SoftLockAttempts, err = integer("soft_lock_attempts", 1, 1000); err != nil {
		return value, err
	}
	if value.SoftLockWindow, err = duration("soft_lock_window"); err != nil {
		return value, err
	}
	if value.SoftLockDuration, err = duration("soft_lock_duration"); err != nil {
		return value, err
	}
	if value.HardLockAttempts, err = integer("hard_lock_attempts", 2, 1000); err != nil {
		return value, err
	}
	if value.HardLockWindow, err = duration("hard_lock_window"); err != nil {
		return value, err
	}
	if value.HardLockDuration, err = duration("hard_lock_duration"); err != nil {
		return value, err
	}
	if value.PermanentLockAttempts, err = integer("permanent_lock_attempts", 3, 1000); err != nil {
		return value, err
	}
	if value.PermanentLockWindow, err = duration("permanent_lock_window"); err != nil {
		return value, err
	}
	if reportRetention := strings.TrimSpace(r.FormValue("reports_retention_days")); reportRetention != "" {
		if value.ReportsRetentionDays, err = integer("reports_retention_days", 1, 3650); err != nil {
			return value, err
		}
	} else {
		value.ReportsRetentionDays = 365
	}
	return value, value.Validate()
}

func durationSeconds(value string) string {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return "1"
	}
	return strconv.FormatInt(int64(duration/time.Second), 10)
}

func mustDurationSeconds(value string) int {
	seconds, _ := strconv.Atoi(durationSeconds(value))
	return seconds
}

func secondsDuration(value int) string { return (time.Duration(value) * time.Second).String() }

func applySecurityControls(cfg *config.Config, settings config.SecurityControls) {
	if cfg == nil {
		return
	}
	enabled, escalation := config.Boolean(settings.IPBlockEnabled), config.Boolean(settings.IPEscalation)
	cfg.Server.Security.IPBlock.Enabled, cfg.Server.Security.IPBlock.Escalation = &enabled, &escalation
	cfg.Server.Security.IPBlock.FirstDuration, cfg.Server.Security.IPBlock.MaxDuration = settings.IPBlockFirstDuration, settings.IPBlockMaxDuration
	cfg.Server.Security.AccountLockout.SoftLockAttempts, cfg.Server.Security.AccountLockout.SoftLockWindow, cfg.Server.Security.AccountLockout.SoftLockDuration = settings.SoftLockAttempts, settings.SoftLockWindow, settings.SoftLockDuration
	cfg.Server.Security.AccountLockout.HardLockAttempts, cfg.Server.Security.AccountLockout.HardLockWindow, cfg.Server.Security.AccountLockout.HardLockDuration = settings.HardLockAttempts, settings.HardLockWindow, settings.HardLockDuration
	cfg.Server.Security.AccountLockout.PermanentLockAttempts, cfg.Server.Security.AccountLockout.PermanentLockWindow = settings.PermanentLockAttempts, settings.PermanentLockWindow
	cfg.Server.Security.Reports.RetentionDays = settings.ReportsRetentionDays
	cfg.Security = cfg.Server.Security
}

func securitySettingsActor(s *Server, r *http.Request) string {
	if s != nil && s.auth != nil {
		if principal, ok := s.auth.Authenticate(r); ok && principal.Username != "" {
			return principal.Username
		}
	}
	return "admin"
}
