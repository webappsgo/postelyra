package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

type operatorTokenRotationAuth interface {
	CurrentAdminSessionAuthMethod(*http.Request) (string, bool)
	VerifyAdminPassword(context.Context, int64, string) error
	VerifyOperatorToken(string) bool
	TOTPStatus(context.Context, int64) (bool, int, error)
	VerifyTOTP(string, int64, string) error
	SetOperatorToken(string)
}

func (s *Server) handleAdminOperatorTokenRegenerate(w http.ResponseWriter, r *http.Request) {
	r.Header.Set("Accept", "text/html")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Operator-token reauthentication is unavailable.")
		return
	}
	principal, authenticated := s.auth.Authenticate(r)
	rotationAuth, supported := s.auth.(operatorTokenRotationAuth)
	if !authenticated || principal.Kind != "admin" || principal.ID < 1 || !supported {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Operator-token reauthentication is unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	method, ok := rotationAuth.CurrentAdminSessionAuthMethod(r)
	if !ok {
		s.renderOperatorTokenActionResult(w, r, principal, http.StatusUnauthorized, "The current session could not be verified.", "")
		return
	}
	freshAuthentication := false
	switch method {
	case "password":
		freshAuthentication = r.FormValue("server_token") == "" && r.FormValue("current_password") != "" && rotationAuth.VerifyAdminPassword(ctx, principal.ID, r.FormValue("current_password")) == nil
	case "server_token":
		freshAuthentication = r.FormValue("current_password") == "" && rotationAuth.VerifyOperatorToken(r.FormValue("server_token"))
	}
	if !freshAuthentication {
		s.recordAdminProfileTokenFailure(r, principal)
		s.auditRequest(r, "security.operator_token_regeneration_refused", principal.Username, map[string]any{"reason": "reauthentication", "ip": profileClientIP(r)})
		s.renderOperatorTokenActionResult(w, r, principal, http.StatusUnauthorized, "The operator-token action could not be verified.", "")
		return
	}
	totpEnabled, _, err := rotationAuth.TOTPStatus(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The administrator's second-factor state is unavailable.")
		return
	}
	var passkeyCount int
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM passkeys WHERE user_type='admin' AND user_id=? AND state='active'`), principal.ID).Scan(&passkeyCount); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The administrator's second-factor state is unavailable.")
		return
	}
	totpCode := strings.TrimSpace(r.FormValue("totp_code"))
	challengeID := strings.TrimSpace(r.FormValue("challenge_id"))
	proof := strings.TrimSpace(r.FormValue("second_factor_proof"))
	factorType := strings.TrimSpace(r.FormValue("second_factor_type"))
	secondFactorValid := false
	if totpCode != "" && challengeID == "" && proof == "" && factorType == "" && totpEnabled {
		secondFactorValid = rotationAuth.VerifyTOTP("admin", principal.ID, totpCode) == nil
	} else if totpCode == "" && factorType == "passkey" && challengeID != "" && proof != "" && passkeyCount > 0 {
		manager, ok := s.auth.(passkeyReauthenticationManager)
		request, parseErr := requestWithCredential(r, []byte(proof))
		secondFactorValid = ok && parseErr == nil && manager.CompletePasskeyReauthentication(ctx, "admin", principal.ID, challengeID, request) == nil
	} else if !totpEnabled && passkeyCount == 0 && totpCode == "" && challengeID == "" && proof == "" && factorType == "" {
		secondFactorValid = true
	}
	if !secondFactorValid {
		s.recordAdminProfileTokenFailure(r, principal)
		s.auditRequest(r, "security.operator_token_regeneration_refused", principal.Username, map[string]any{"reason": "second_factor", "ip": profileClientIP(r)})
		s.renderOperatorTokenActionResult(w, r, principal, http.StatusUnauthorized, "The operator-token action could not be verified.", "")
		return
	}
	if s.db == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin session storage is unavailable.")
		return
	}
	if err := s.revokeOperatorTokenSessions(ctx); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Operator-token sessions could not be revoked.")
		return
	}
	token, err := config.GenerateOperatorToken()
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "A replacement operator token could not be generated.")
		return
	}
	if err := s.persistRotatedOperatorToken(ctx, token, rotationAuth); err != nil {
		logger.Error("operator-token rotation could not be persisted")
		s.auditRequest(r, "security.operator_token_regeneration_refused", principal.Username, map[string]any{"reason": "persistence", "ip": profileClientIP(r)})
		s.renderOperatorTokenActionResult(w, r, principal, http.StatusServiceUnavailable, "The replacement operator token could not be saved. Operator-token sessions were signed out; sign in again and retry.", "")
		return
	}
	s.auditRequest(r, "security.operator_token_regenerated", principal.Username, map[string]any{"ip": profileClientIP(r)})
	pagePath := "/server/" + s.cfg.Server.AdminPath + "/security"
	if !s.storeDeliveryView(w, r, "admin", principal.ID, pagePath, token) {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The replacement token was saved but could not be delivered. Regenerate it again after signing in.")
		return
	}
	http.Redirect(w, r, pagePath, http.StatusSeeOther)
}

func (s *Server) revokeOperatorTokenSessions(ctx context.Context) error {
	if s.db == nil {
		return errors.New("admin session storage is unavailable")
	}
	if _, err := s.db.WriteServerExec(ctx, `DELETE FROM admin_sessions WHERE auth_method='server_token'`); err != nil {
		return err
	}
	return nil
}

func (s *Server) persistRotatedOperatorToken(ctx context.Context, token string, rotationAuth operatorTokenRotationAuth) error {
	configPath := config.GetConfigPath()
	if strings.TrimSpace(configPath) == "" {
		return errors.New("configuration path is unavailable")
	}
	if s.clusterConfigMode() {
		if s.db == nil || !s.db.ClusterConfigEnabled() {
			return errors.New("cluster secret storage is unavailable")
		}
		encoded, err := json.Marshal(token)
		if err != nil {
			return err
		}
		nodeID := strings.TrimSpace(s.cfg.Server.Cluster.ID)
		if nodeID == "" {
			nodeID = defaultNodeID()
		}
		if _, err := s.db.PutClusterSecret(ctx, "server.token", string(encoded), s.cfg.Server.Security.EncryptionKey, nodeID); err != nil {
			return err
		}
		return s.syncClusterSecrets(ctx, true)
	}
	if err := config.WriteOperatorToken(configPath, token); err != nil {
		return err
	}
	next, err := config.LoadFiles(configPath)
	if err != nil {
		return err
	}
	s.handleConfigReload(config.ConfigReload{Snapshot: next})
	*s.cfg = *next
	rotationAuth.SetOperatorToken(token)
	return nil
}

func (s *Server) renderOperatorTokenActionResult(w http.ResponseWriter, r *http.Request, principal Principal, status int, message, token string) {
	root := "/server/" + s.cfg.Server.AdminPath
	pageRequest := r.Clone(context.WithValue(r.Context(), adminPagePrincipalOverrideKey{}, principal))
	pageURL := *r.URL
	pageURL.Path = filepath.ToSlash(root + "/security")
	pageRequest.URL = &pageURL
	page := s.adminSecurityOverviewData(pageRequest, principal, message, token, status)
	s.renderAdminPage(w, pageRequest, page)
}
