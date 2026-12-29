package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/postelyra/src/config"
)

const securityPolicyConfigKey = "web.security.policy"

func (s *Server) defaultSecurityPolicy() string {
	hosts := configuredDomains()
	uniqueHosts := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		if _, ok := seen[strings.ToLower(host)]; ok {
			continue
		}
		seen[strings.ToLower(host)] = struct{}{}
		uniqueHosts = append(uniqueHosts, host)
	}
	hostScope := strings.Join(uniqueHosts, ", ")
	if hostScope == "" {
		hostScope = "this application host"
	}
	return fmt.Sprintf("# Coordinated Vulnerability Disclosure Policy\n\n## Scope\n\nThe application served at %s (and its Tor .onion and I2P .b32.i2p addresses when published), including its API.\n\n## Out of scope\n\nDenial of service and volumetric testing, social engineering, physical attacks, findings in third-party services without an exploitable path here, automated scanner output without demonstrated impact, and missing best-practice headers on non-sensitive pages.\n\n## Coordinated disclosure\n\nPlease report privately through [/server/security](/server/security) and allow 90 days from the report to publish. The window ends early once a fix is released and may be extended by agreement.\n\n## Safe harbor\n\nGood-faith research that follows this policy, avoids privacy violations and service disruption, accesses only what is needed to show the issue, and stops when it has done so is authorized. No legal action will be taken for such research.\n\n## Reporting\n\nReport a vulnerability through [/server/security](/server/security).", hostScope)
}

func (s *Server) securityPolicy(_ context.Context) (string, error) {
	if s == nil || s.cfg == nil {
		return "", errors.New("server configuration is unavailable")
	}
	policy := s.cfg.Web.Security.Policy
	if strings.TrimSpace(policy) == "" {
		return s.defaultSecurityPolicy(), nil
	}
	return policy, nil
}

func (s *Server) saveSecurityPolicy(ctx context.Context, policy, actor string) error {
	if !utf8.ValidString(policy) || len([]byte(policy)) > 65536 {
		return errors.New("policy must be valid UTF-8 and no larger than 65536 bytes")
	}
	if s.clusterConfigMode() {
		candidate, err := cloneConfig(s.cfg)
		if err != nil {
			return err
		}
		candidate.Web.Security.Policy = policy
		return s.persistClusterConfigSnapshot(ctx, candidate, actor)
	}
	if err := config.UpdateDisclosurePolicy(policy); err != nil {
		return err
	}
	s.cfg.Web.Security.Policy = policy
	return nil
}

func (s *Server) resetSecurityPolicy(ctx context.Context, actor string) error {
	return s.saveSecurityPolicy(ctx, "", actor)
}

func (s *Server) handleAdminSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusBadRequest, "The form is invalid or expired.")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/reset") {
			if err := s.resetSecurityPolicy(r.Context(), "admin"); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "The policy could not be reset.")
				return
			}
			s.auditRequest(r, "config.updated", "admin", map[string]interface{}{"key": securityPolicyConfigKey, "bytes": 0})
			http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/security/policy?reset=1", http.StatusSeeOther)
			return
		}
		policy := strings.TrimSpace(r.FormValue("policy"))
		if policy == "" || !utf8.ValidString(policy) || len([]byte(policy)) > 65536 {
			s.writeFailure(w, r, http.StatusBadRequest, "The policy must contain 1 to 65536 bytes.")
			return
		}
		actor := "admin"
		if s.auth != nil {
			if principal, ok := s.auth.Authenticate(r); ok {
				actor = principal.Username
			}
		}
		if err := s.saveSecurityPolicy(r.Context(), policy, actor); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "The policy could not be saved.")
			return
		}
		s.auditRequest(r, "config.updated", actor, map[string]interface{}{"key": securityPolicyConfigKey, "bytes": len([]byte(policy))})
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/security/policy?saved=1", http.StatusSeeOther)
		return
	}
	policy, err := s.securityPolicy(r.Context())
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The policy could not be loaded.")
		return
	}
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = "The disclosure policy was saved."
	} else if r.URL.Query().Get("reset") == "1" {
		message = "The disclosure policy was reset to its built-in default."
	}
	s.renderAdminPage(w, r, adminPageData{
		Title: "Security disclosure policy", Lead: "Edit the public coordinated-disclosure policy. Markdown is sanitized before it is displayed.", SectionTitle: "Policy", Message: message,
		Form:          &adminForm{Action: r.URL.Path, Submit: "Save policy", Fields: []adminFormField{{Name: "policy", Label: "Policy markdown", Type: "textarea", Value: policy, Required: true}}},
		SecondaryForm: &adminForm{Action: "/server/" + s.cfg.Server.AdminPath + "/security/policy/reset", Submit: "Reset to default"},
		Cards: []pageCard{
			{ID: "security-thanks", Title: "Security acknowledgments", Body: []string{"Manage the public acknowledgments displayed to researchers."}, URL: "/server/" + s.cfg.Server.AdminPath + "/security/thanks"},
			{ID: "security-reports", Title: "Security reports", Body: []string{"Review and manage submitted vulnerability reports."}, URL: "/server/" + s.cfg.Server.AdminPath + "/security/reports"},
		},
	})
}

func (s *Server) handleAdminSecurityPolicyAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A Server Admin token is required.", "Bearer realm=\"postelyra\"")
		return
	}
	if r.Method == http.MethodPut {
		var payload struct {
			Policy string `json:"policy"`
		}
		if !decodeProfileJSON(w, r, &payload, 65536) {
			return
		}
		if payload.Policy == "" || !utf8.ValidString(payload.Policy) || len([]byte(payload.Policy)) > 65536 {
			writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_POLICY", "The policy must contain 1 to 65536 bytes.", "")
			return
		}
		if err := s.saveSecurityPolicy(r.Context(), payload.Policy, principal.Username); err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The policy could not be saved.", "")
			return
		}
		s.auditRequest(r, "config.updated", principal.Username, map[string]interface{}{"key": securityPolicyConfigKey, "bytes": len([]byte(payload.Policy))})
	} else if r.Method == http.MethodDelete {
		if err := s.resetSecurityPolicy(r.Context(), principal.Username); err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The policy could not be reset.", "")
			return
		}
		s.auditRequest(r, "config.updated", principal.Username, map[string]interface{}{"key": securityPolicyConfigKey, "bytes": 0})
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, PUT, DELETE")
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
		return
	}
	policy, err := s.securityPolicy(r.Context())
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The policy could not be loaded.", "")
		return
	}
	isDefault := strings.TrimSpace(s.cfg.Web.Security.Policy) == ""
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"policy": policy, "is_default": isDefault}})
}
