package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/postelyra/src/config"
)

func (s *Server) savePasswordPolicy(policy config.PasswordPolicy, actor string) (config.PasswordPolicy, error) {
	policy = config.NormalizePasswordPolicy(policy, s.cfg.Server.Compliance)
	if policy.MinLength < 8 || policy.MinLength > 1024 || policy.MaxAgeDays < 0 || policy.MaxAgeDays > 3650 || policy.HistoryCount < 0 || policy.HistoryCount > 100 {
		return config.PasswordPolicy{}, errors.New("password policy values are outside their supported ranges")
	}
	if s.clusterConfigMode() {
		candidate, err := cloneConfig(s.cfg)
		if err != nil {
			return config.PasswordPolicy{}, err
		}
		candidate.Server.Security.Password = policy
		if err := s.persistClusterConfigSnapshot(context.Background(), candidate, actor); err != nil {
			return config.PasswordPolicy{}, err
		}
		return policy, nil
	}
	return config.UpdatePasswordPolicy(policy)
}

func (s *Server) saveProviderFamilyEnabled(kind string, enabled bool, actor string) error {
	if !s.clusterConfigMode() {
		return config.UpdateAuthProviderFamilyEnabled(kind, enabled)
	}
	candidate, err := cloneConfig(s.cfg)
	if err != nil {
		return err
	}
	switch kind {
	case "oidc":
		candidate.Server.Auth.OIDC.Enabled = config.Boolean(enabled)
	case "ldap":
		candidate.Server.Auth.LDAP.Enabled = config.Boolean(enabled)
	case "saml":
		candidate.Server.Auth.SAML.Enabled = config.Boolean(enabled)
	default:
		return errors.New("unknown authentication provider family")
	}
	return s.persistClusterConfigSnapshot(context.Background(), candidate, actor)
}

func (s *Server) handleAdminAuthOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		policy, err := passwordPolicyFromForm(r, s.cfg.Server.Security.Password)
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "Enter valid password policy values.")
			return
		}
		policy = config.NormalizePasswordPolicy(policy, s.cfg.Server.Compliance)
		policy, err = s.savePasswordPolicy(policy, securitySettingsActor(s, r))
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Password policy could not be saved.")
			return
		}
		s.cfg.Server.Security.Password = policy
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	policy := config.NormalizePasswordPolicy(s.cfg.Server.Security.Password, s.cfg.Server.Compliance)
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = "Password and authentication settings were saved. Active compliance standards apply their minimum requirements."
	}
	root := "/server/" + s.cfg.Server.AdminPath + "/security/auth"
	s.renderAdminPage(w, r, adminPageData{
		Title: "Authentication", Lead: "Manage the shared password policy for Server Admin and regular-user accounts. Compliance standards raise the minimum policy automatically.", SectionTitle: "Password policy", Message: message,
		Paragraphs: []string{"Named OIDC, LDAP, and SAML providers can be configured below. Enabled providers support browser sign-in and mapped identity resolution; SAML also supports signed single logout."},
		Form:       &adminForm{Action: r.URL.Path, Submit: "Save password policy", Fields: passwordPolicyFormFields(policy)},
		Cards: []pageCard{
			{ID: "oidc", Title: "OIDC providers", Body: []string{strconv.Itoa(len(s.cfg.Server.Auth.OIDC.Providers)) + " configured"}, URL: root + "/oidc"},
			{ID: "ldap", Title: "LDAP providers", Body: []string{strconv.Itoa(len(s.cfg.Server.Auth.LDAP.Providers)) + " configured"}, URL: root + "/ldap"},
			{ID: "saml", Title: "SAML providers", Body: []string{strconv.Itoa(len(s.cfg.Server.Auth.SAML.Providers)) + " configured"}, URL: root + "/saml"},
		},
	})
}

func passwordPolicyFormFields(policy config.PasswordPolicy) []adminFormField {
	booleanOptions := func(value bool) []formOption {
		return []formOption{{Value: "true", Label: "Enabled", Selected: value}, {Value: "false", Label: "Disabled", Selected: !value}}
	}
	return []adminFormField{
		{Name: "min_length", Label: "Minimum length", Type: "number", Value: strconv.Itoa(policy.MinLength), Min: "8", Max: "1024", Required: true},
		{Name: "require_uppercase", Label: "Require uppercase", Options: booleanOptions(policy.RequireUppercase)},
		{Name: "require_lowercase", Label: "Require lowercase", Options: booleanOptions(policy.RequireLowercase)},
		{Name: "require_number", Label: "Require a number", Options: booleanOptions(policy.RequireNumber)},
		{Name: "require_special", Label: "Require a special character", Options: booleanOptions(policy.RequireSpecial)},
		{Name: "max_age_days", Label: "Password expiry in days (0 disables expiry)", Type: "number", Value: strconv.Itoa(policy.MaxAgeDays), Min: "0", Max: "3650", Required: true},
		{Name: "history_count", Label: "Password history count (0 disables history)", Type: "number", Value: strconv.Itoa(policy.HistoryCount), Min: "0", Max: "100", Required: true},
	}
}

func passwordPolicyFromForm(r *http.Request, current config.PasswordPolicy) (config.PasswordPolicy, error) {
	parseInteger := func(name string, minimum, maximum int) (int, error) {
		value, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name)))
		if err != nil || value < minimum || value > maximum {
			return 0, strconv.ErrSyntax
		}
		return value, nil
	}
	parseBoolean := func(name string, fallback bool) (bool, error) {
		return config.ParseBool(r.FormValue(name), fallback)
	}
	var err error
	if current.MinLength, err = parseInteger("min_length", 8, 1024); err != nil {
		return config.PasswordPolicy{}, err
	}
	if current.MaxAgeDays, err = parseInteger("max_age_days", 0, 3650); err != nil {
		return config.PasswordPolicy{}, err
	}
	if current.HistoryCount, err = parseInteger("history_count", 0, 100); err != nil {
		return config.PasswordPolicy{}, err
	}
	if current.RequireUppercase, err = parseBoolean("require_uppercase", current.RequireUppercase); err != nil {
		return config.PasswordPolicy{}, err
	}
	if current.RequireLowercase, err = parseBoolean("require_lowercase", current.RequireLowercase); err != nil {
		return config.PasswordPolicy{}, err
	}
	if current.RequireNumber, err = parseBoolean("require_number", current.RequireNumber); err != nil {
		return config.PasswordPolicy{}, err
	}
	if current.RequireSpecial, err = parseBoolean("require_special", current.RequireSpecial); err != nil {
		return config.PasswordPolicy{}, err
	}
	return current, nil
}

func (s *Server) handleAdminAuthSettingsAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		policy := config.NormalizePasswordPolicy(s.cfg.Server.Security.Password, s.cfg.Server.Compliance)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
			"password": policy,
			"providers": map[string]any{
				"oidc": map[string]any{"enabled": bool(s.cfg.Server.Auth.OIDC.Enabled), "configured": len(s.cfg.Server.Auth.OIDC.Providers)},
				"ldap": map[string]any{"enabled": bool(s.cfg.Server.Auth.LDAP.Enabled), "configured": len(s.cfg.Server.Auth.LDAP.Providers)},
				"saml": map[string]any{"enabled": bool(s.cfg.Server.Auth.SAML.Enabled), "configured": len(s.cfg.Server.Auth.SAML.Providers)},
			},
		}})
	case http.MethodPatch:
		var input map[string]json.RawMessage
		if !decodeProfileJSON(w, r, &input) {
			writeProfileAPIError(w, http.StatusBadRequest, "The authentication settings request is invalid.")
			return
		}
		var policy config.PasswordPolicy
		policyChanged := false
		if raw, ok := input["password"]; ok {
			if err := json.Unmarshal(raw, &policy); err != nil {
				writeProfileAPIError(w, http.StatusBadRequest, "The password policy request is invalid.")
				return
			}
			policyChanged = true
		} else {
			for _, key := range []string{"min_length", "require_uppercase", "require_lowercase", "require_number", "require_special", "max_age_days", "history_count"} {
				if _, ok := input[key]; ok {
					policyChanged = true
					break
				}
			}
			if policyChanged {
				encoded, _ := json.Marshal(input)
				if err := json.Unmarshal(encoded, &policy); err != nil {
					writeProfileAPIError(w, http.StatusBadRequest, "The password policy request is invalid.")
					return
				}
			}
		}
		var updated config.PasswordPolicy
		if policyChanged {
			policy = config.NormalizePasswordPolicy(policy, s.cfg.Server.Compliance)
			var err error
			updated, err = s.savePasswordPolicy(policy, securitySettingsActor(s, r))
			if err != nil {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, "The password policy values are invalid or could not be saved.")
				return
			}
			s.cfg.Server.Security.Password = updated
		}
		var providerSettings map[string]struct {
			Enabled *bool `json:"enabled"`
		}
		if raw, ok := input["providers"]; ok {
			if err := json.Unmarshal(raw, &providerSettings); err != nil {
				writeProfileAPIError(w, http.StatusBadRequest, "The provider settings request is invalid.")
				return
			}
		}
		for kind, settings := range providerSettings {
			if settings.Enabled == nil {
				continue
			}
			if err := s.saveProviderFamilyEnabled(kind, *settings.Enabled, securitySettingsActor(s, r)); err != nil {
				writeProfileAPIError(w, http.StatusUnprocessableEntity, "The provider family setting could not be saved.")
				return
			}
			applyProviderFamilyEnabled(s, kind, *settings.Enabled)
			s.auditRequest(r, "server.auth_provider_family_updated", securitySettingsActor(s, r), map[string]any{"kind": kind, "enabled": *settings.Enabled, "source": "api"})
		}
		response := map[string]any{"providers": map[string]any{
			"oidc": map[string]any{"enabled": bool(s.cfg.Server.Auth.OIDC.Enabled), "configured": len(s.cfg.Server.Auth.OIDC.Providers)},
			"ldap": map[string]any{"enabled": bool(s.cfg.Server.Auth.LDAP.Enabled), "configured": len(s.cfg.Server.Auth.LDAP.Providers)},
			"saml": map[string]any{"enabled": bool(s.cfg.Server.Auth.SAML.Enabled), "configured": len(s.cfg.Server.Auth.SAML.Providers)},
		}}
		if policyChanged {
			response["password"] = updated
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": response})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
	}
}
