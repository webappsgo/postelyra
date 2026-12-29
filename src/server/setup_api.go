package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/auth"
)

type setupWorkflowAuthenticator interface {
	SetupRequired() (bool, error)
	VerifySetupToken(string) error
	CreateSetupAccount(context.Context, string, string, string, string) (int64, error)
	GenerateSetupAPIToken(context.Context, string) (string, error)
	SetupWorkflowStep(string) (int, error)
	SaveSetupConfiguration(context.Context, string, string, string, string, string) error
	SaveSetupSecurity(context.Context, string, string, bool) error
	SaveSetupServices(context.Context, string, string, bool) error
	CompleteSetupWorkflow(http.ResponseWriter, *http.Request, string) error
	BeginSetupTOTPSetup(context.Context, string) (string, string, error)
	EnableSetupTOTP(context.Context, string, string) (auth.RecoveryKeyIssuance, error)
	AcknowledgeSetupTOTP(context.Context, string, string, bool) error
}

type setupRecoveryAuthenticator interface {
	VerifySetupToken(string) error
	SetupTokenScope(string) (string, error)
	RecoverPrimaryAdminCredentials(context.Context, *http.Request, string, string) (string, error)
}

func (s *Server) multiUserEnabled() bool {
	return s != nil && s.cfg != nil && bool(s.cfg.Server.Users.Enabled)
}

type setupAccountAPIInput struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

type setupConfigurationAPIInput struct {
	AppName  string `json:"app_name"`
	FQDN     string `json:"fqdn"`
	Mode     string `json:"mode"`
	Timezone string `json:"timezone"`
}

type setupSecurityAPIInput struct {
	BackupEncryptionPassword string `json:"backup_encryption_password"`
	EnableTOTP               bool   `json:"enable_totp"`
}

type setupServicesAPIInput struct {
	HTTPSMode       string `json:"https_mode"`
	EnableMultiUser bool   `json:"enable_multi_user"`
}

type setupTOTPVerifyAPIInput struct {
	Code string `json:"code"`
}

type setupTOTPRecoveryAckAPIInput struct {
	AcknowledgmentID string `json:"acknowledgement_id"`
	Acknowledged     *bool  `json:"acknowledged"`
}

type setupRecoveryAPIInput struct {
	Password string `json:"password"`
}

// registerSetupAPIRoutes mounts the token-authorized first-run setup API.
func registerSetupAPIRoutes(registry *api.Registry, s *Server) {
	setupHeader := map[string]any{"Authorization": "Bearer <setup-token>; required on every setup request"}
	addAPIRoute(registry, api.Route{Method: http.MethodGet, Path: "/api/{api_version}/server/{admin_path}/setup", OperationID: "getSetupStatus", Summary: "Get first-run setup status", Auth: "token", Listed: true, Request: setupHeader, Response: map[string]any{"setup_required": true}, Handler: s.handleSetupAPIStatus})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/setup/verify", OperationID: "verifySetupToken", Summary: "Verify the first-run setup token", Auth: "token", Listed: true, Request: setupHeader, Response: map[string]any{"valid": true}, Handler: s.handleSetupVerify})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/setup/recovery", OperationID: "recoverPrimaryAdminCredentials", Summary: "Recover the primary administrator password and profile token", Auth: "token", Listed: true, Request: map[string]any{"headers": setupHeader, "password": "new primary administrator password"}, Response: map[string]any{"ok": true, "data": map[string]any{"token": "one-time profile token"}}, Handler: s.handleSetupAPIRecovery})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/setup/account", OperationID: "createSetupAccount", Summary: "Create the primary administrator account", Auth: "token", Listed: true, Request: map[string]any{"headers": setupHeader, "username": "administrator username", "email": "optional administrator email", "password": "administrator password"}, Response: map[string]any{"admin_id": "primary administrator ID"}, Handler: s.handleSetupAPIAccount})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/setup/token", OperationID: "generateSetupAPIToken", Summary: "Issue the primary administrator API token once", Auth: "token", Listed: true, Request: setupHeader, Response: map[string]any{"token": "one-time API token"}, Handler: s.handleSetupAPIToken})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/setup/config", OperationID: "saveSetupConfiguration", Summary: "Save initial server configuration", Auth: "token", Listed: true, Request: map[string]any{"headers": setupHeader, "app_name": "application display name", "fqdn": "primary domain or empty", "mode": "production or development", "timezone": "IANA timezone"}, Response: map[string]any{}, Handler: s.handleSetupAPIConfig})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/setup/security", OperationID: "saveSetupSecurity", Summary: "Save initial security settings", Auth: "token", Listed: true, Request: map[string]any{"headers": setupHeader, "backup_encryption_password": "optional password", "enable_totp": "whether TOTP enrollment is required before completion"}, Response: map[string]any{}, Handler: s.handleSetupAPISecurity})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/setup/services", OperationID: "saveSetupServices", Summary: "Save optional service settings", Auth: "token", Listed: true, Request: map[string]any{"headers": setupHeader, "https_mode": "auto, required, or disabled", "enable_multi_user": "enable regular user accounts"}, Response: map[string]any{}, Handler: s.handleSetupAPIServices})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/setup/complete", OperationID: "completeSetup", Summary: "Complete first-run setup and consume the setup token", Auth: "token", Listed: true, Request: setupHeader, Response: map[string]any{"completed": true}, Handler: s.handleSetupAPIComplete})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/setup/totp/setup", OperationID: "beginSetupTOTP", Summary: "Begin setup-scoped TOTP enrollment", Auth: "token", Listed: true, Request: setupHeader, Response: map[string]any{"secret": "manual authenticator key", "otpauth_url": "QR payload"}, Handler: s.handleSetupAPITOTPSetup})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/setup/totp/verify", OperationID: "verifySetupTOTP", Summary: "Verify setup-scoped TOTP and disclose recovery keys once", Auth: "token", Listed: true, Request: map[string]any{"headers": setupHeader, "code": "six-digit authenticator code"}, Response: map[string]any{"recovery_keys": []string{}, "acknowledgement_id": "one-time acknowledgment token"}, Handler: s.handleSetupAPITOTPVerify})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/{admin_path}/setup/totp/recovery-keys/ack", OperationID: "ackSetupTOTPRecoveryKeys", Summary: "Acknowledge saving setup TOTP recovery keys", Auth: "token", Listed: true, Request: map[string]any{"headers": setupHeader, "acknowledgement_id": "one-time acknowledgment token", "acknowledged": true}, Response: map[string]any{"enabled": true}, Handler: s.handleSetupAPITOTPAck})
}

func (s *Server) setupAPIService(w http.ResponseWriter, r *http.Request) (setupWorkflowAuthenticator, string, bool) {
	token := setupBearerToken(r)
	service, ok := s.auth.(setupWorkflowAuthenticator)
	if !ok || token == "" || service.VerifySetupToken(token) != nil {
		writeBearerError(w, http.StatusUnauthorized, "INVALID_SETUP_TOKEN", setupMessage(r, "api_token_required"), "")
		return nil, "", false
	}
	if scoped, ok := s.auth.(interface{ SetupTokenScope(string) (string, error) }); ok {
		scope, err := scoped.SetupTokenScope(token)
		if err != nil || scope != "setup" {
			writeBearerError(w, http.StatusConflict, "SETUP_STEP_ORDER", setupMessage(r, "api_setup_order"), "")
			return nil, "", false
		}
	}
	return service, token, true
}

func setupBearerToken(r *http.Request) string {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return parts[1]
}

func (s *Server) handleSetupAPIStatus(w http.ResponseWriter, r *http.Request) {
	service, _, ok := s.setupAPIService(w, r)
	if !ok {
		return
	}
	required, err := service.SetupRequired()
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", setupMessage(r, "api_setup_status_unavailable"), "")
		return
	}
	step, err := service.SetupWorkflowStep(setupBearerToken(r))
	if err != nil {
		writeBearerError(w, http.StatusUnauthorized, "INVALID_SETUP_TOKEN", setupMessage(r, "api_token_required"), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"setup_required": required, "next_step": step}})
}

func (s *Server) handleSetupAPIAccount(w http.ResponseWriter, r *http.Request) {
	service, token, ok := s.setupAPIService(w, r)
	if !ok {
		return
	}
	var input setupAccountAPIInput
	if !decodeProfileJSON(w, r, &input) || strings.TrimSpace(input.Username) == "" || strings.TrimSpace(input.Password) == "" {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", setupMessage(r, "api_setup_account_bad"), "")
		return
	}
	id, err := service.CreateSetupAccount(r.Context(), token, input.Username, input.Email, input.Password)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "SETUP_ACCOUNT_INVALID", setupMessage(r, "api_setup_account_bad"), "")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"success": true, "data": map[string]any{"admin_id": id}})
}

func (s *Server) handleSetupAPIToken(w http.ResponseWriter, r *http.Request) {
	service, token, ok := s.setupAPIService(w, r)
	if !ok {
		return
	}
	value, err := service.GenerateSetupAPIToken(r.Context(), token)
	if err != nil {
		writeBearerError(w, http.StatusConflict, "SETUP_TOKEN_UNAVAILABLE", setupMessage(r, "api_setup_token_bad"), "")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"success": true, "data": map[string]any{"token": value}})
}

func (s *Server) handleSetupAPIConfig(w http.ResponseWriter, r *http.Request) {
	service, token, ok := s.setupAPIService(w, r)
	if !ok {
		return
	}
	var input setupConfigurationAPIInput
	if !decodeProfileJSON(w, r, &input) {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", setupMessage(r, "api_setup_config_bad"), "")
		return
	}
	if err := service.SaveSetupConfiguration(r.Context(), token, input.AppName, input.FQDN, input.Mode, input.Timezone); err != nil {
		writeBearerError(w, http.StatusBadRequest, "SETUP_CONFIGURATION_INVALID", setupMessage(r, "api_setup_config_bad"), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{}})
}

func (s *Server) handleSetupAPISecurity(w http.ResponseWriter, r *http.Request) {
	service, token, ok := s.setupAPIService(w, r)
	if !ok {
		return
	}
	var input setupSecurityAPIInput
	if !decodeProfileJSON(w, r, &input) {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", setupMessage(r, "api_setup_security_bad"), "")
		return
	}
	if err := service.SaveSetupSecurity(r.Context(), token, input.BackupEncryptionPassword, input.EnableTOTP); err != nil {
		writeBearerError(w, http.StatusBadRequest, "SETUP_SECURITY_INVALID", setupMessage(r, "api_setup_security_bad"), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{}})
}

func (s *Server) handleSetupAPIServices(w http.ResponseWriter, r *http.Request) {
	service, token, ok := s.setupAPIService(w, r)
	if !ok {
		return
	}
	var input setupServicesAPIInput
	if !decodeProfileJSON(w, r, &input) {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", setupMessage(r, "api_setup_services_bad"), "")
		return
	}
	if err := service.SaveSetupServices(r.Context(), token, input.HTTPSMode, input.EnableMultiUser); err != nil {
		writeBearerError(w, http.StatusBadRequest, "SETUP_SERVICES_INVALID", setupMessage(r, "api_setup_services_bad"), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{}})
}

func (s *Server) handleSetupAPIComplete(w http.ResponseWriter, r *http.Request) {
	service, token, ok := s.setupAPIService(w, r)
	if !ok {
		return
	}
	usersEnabled := s.multiUserEnabled()
	if err := service.CompleteSetupWorkflow(w, r, token); err != nil {
		writeBearerError(w, http.StatusConflict, "SETUP_INCOMPLETE", setupMessage(r, "api_setup_complete_bad"), "")
		return
	}
	if usersEnabled != s.multiUserEnabled() {
		s.refreshRoutes()
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"completed": true}})
}

func (s *Server) handleSetupAPITOTPSetup(w http.ResponseWriter, r *http.Request) {
	service, token, ok := s.setupAPIService(w, r)
	if !ok {
		return
	}
	secret, payload, err := service.BeginSetupTOTPSetup(r.Context(), token)
	if err != nil {
		writeBearerError(w, http.StatusConflict, "SETUP_TOTP_UNAVAILABLE", setupMessage(r, "api_setup_totp_unavailable"), "")
		return
	}
	qrCode, err := qrCodeBase64(payload)
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "QR_CODE_FAILED", setupMessage(r, "api_setup_totp_unavailable"), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"secret": secret, "otpauth_url": payload, "qr_code": qrCode}})
}

func (s *Server) handleSetupAPITOTPVerify(w http.ResponseWriter, r *http.Request) {
	service, token, ok := s.setupAPIService(w, r)
	if !ok {
		return
	}
	var input setupTOTPVerifyAPIInput
	if !decodeProfileJSON(w, r, &input) || strings.TrimSpace(input.Code) == "" {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", setupMessage(r, "api_setup_totp_code_required"), "")
		return
	}
	issuance, err := service.EnableSetupTOTP(r.Context(), token, input.Code)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "SETUP_TOTP_INVALID", setupMessage(r, "api_setup_totp_invalid"), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"recovery_keys": issuance.Codes, "acknowledgement_id": issuance.AcknowledgmentID, "status": "pending_ack"}})
}

func (s *Server) handleSetupAPITOTPAck(w http.ResponseWriter, r *http.Request) {
	service, token, ok := s.setupAPIService(w, r)
	if !ok {
		return
	}
	var input setupTOTPRecoveryAckAPIInput
	if !decodeProfileJSON(w, r, &input) || input.Acknowledged == nil || strings.TrimSpace(input.AcknowledgmentID) == "" {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", setupMessage(r, "api_setup_totp_ack_required"), "")
		return
	}
	if err := service.AcknowledgeSetupTOTP(r.Context(), token, input.AcknowledgmentID, *input.Acknowledged); err != nil {
		writeBearerError(w, http.StatusConflict, "SETUP_TOTP_ACK_INVALID", setupMessage(r, "api_setup_totp_ack_invalid"), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"enabled": true}})
}

func (s *Server) handleSetupAPIRecovery(w http.ResponseWriter, r *http.Request) {
	token := setupBearerToken(r)
	service, ok := s.auth.(setupRecoveryAuthenticator)
	if !ok || token == "" || service.VerifySetupToken(token) != nil {
		writeBearerError(w, http.StatusUnauthorized, "INVALID_SETUP_TOKEN", setupMessage(r, "api_token_required"), "")
		return
	}
	scope, err := service.SetupTokenScope(token)
	if err != nil || scope != "credentials" {
		writeBearerError(w, http.StatusConflict, "SETUP_STEP_ORDER", setupMessage(r, "api_setup_order"), "")
		return
	}
	var input setupRecoveryAPIInput
	if !decodeProfileJSON(w, r, &input) || input.Password == "" {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", setupMessage(r, "api_setup_account_bad"), "")
		return
	}
	apiToken, err := service.RecoverPrimaryAdminCredentials(r.Context(), r, token, input.Password)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "SETUP_CREDENTIALS_INVALID", setupMessage(r, "api_setup_account_bad"), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"token": apiToken}})
}
