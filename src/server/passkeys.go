package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
)

type passkeyManager interface {
	BeginPasskeyRegistration(context.Context, string, int64, string, string, []string, ...string) (auth.PasskeyCeremony, error)
	FinishPasskeyRegistrationWithAcknowledgment(context.Context, string, string, *http.Request) (auth.RecoveryKeyIssuance, error)
	BeginPasskeyLogin(context.Context, string, int64, string, []string, ...string) (auth.PasskeyCeremony, error)
	BeginPasskeyPartialLogin(context.Context, string, string, []string) (auth.PasskeyCeremony, error)
	BeginPasskeyPartialLoginCookie(context.Context, *http.Request, string, []string) (auth.PasskeyCeremony, error)
	CompletePasskeyLogin(http.ResponseWriter, *http.Request, string) (auth.PasskeyLoginResult, error)
	CompletePasskeyPartialSession(http.ResponseWriter, *http.Request, string, string) (auth.PasskeyLoginResult, error)
	Passkeys(context.Context, string, int64) ([]auth.PasskeyInfo, error)
	RenamePasskey(context.Context, string, int64, string, string) error
	RevokePasskey(context.Context, string, int64, string) error
}

type passkeyReauthenticationManager interface {
	BeginPasskeyReauthentication(context.Context, string, int64, string, []string, ...string) (auth.PasskeyCeremony, error)
	CompletePasskeyReauthentication(context.Context, string, int64, string, *http.Request, ...string) error
}

type passkeyRP struct {
	ID      string
	Origins []string
}

func (s *Server) passkeyRelyingParty(r *http.Request) (passkeyRP, error) {
	if s.cfg == nil {
		return passkeyRP{}, errors.New("passkey configuration is unavailable")
	}
	base := s.BuildURL(r, "/")
	parsed, err := url.Parse(base)
	if err != nil || parsed.Hostname() == "" || parsed.Scheme != "https" && (parsed.Scheme != "http" || parsed.Hostname() != "localhost" && parsed.Hostname() != "127.0.0.1" && parsed.Hostname() != "::1") {
		return passkeyRP{}, errors.New("passkeys require a valid secure site origin")
	}
	origin := parsed.Scheme + "://" + parsed.Host
	return passkeyRP{ID: parsed.Hostname(), Origins: []string{origin}}, nil
}

func (s *Server) passkeyRequestBinding(r *http.Request, userType string) (string, error) {
	if r == nil || (userType != "admin" && userType != "user") {
		return "", errors.New("passkey session binding is unavailable")
	}
	if parts := strings.Fields(r.Header.Get("Authorization")); len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && parts[1] != "" {
		digest := sha256.Sum256([]byte(parts[1]))
		return hex.EncodeToString(digest[:]), nil
	}
	cookieName := "user_session"
	if s.cfg != nil {
		cookieName = s.cfg.Server.Session.User.CookieName
		if userType == "admin" {
			cookieName = s.cfg.Server.Session.Admin.CookieName
		}
	}
	if strings.TrimSpace(cookieName) == "" {
		if userType == "admin" {
			cookieName = "admin_session"
		} else {
			cookieName = "user_session"
		}
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil || cookie.Value == "" {
		return "", errors.New("passkey session binding is unavailable")
	}
	digest := sha256.Sum256([]byte(cookie.Value))
	return hex.EncodeToString(digest[:]), nil
}

func (s *Server) handleAdminPasskeySetup(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" || chi.URLParam(r, "admin_username") != principal.Username {
		s.writeFailure(w, r, http.StatusNotFound, "This page is unavailable.")
		return
	}
	if s.handlePasskeySetupFormFallback(w, r) {
		return
	}
	if r.Method != http.MethodPost || !s.validCSRF(r, r.Header.Get("X-CSRF-Token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	var input struct {
		Password        string `json:"password"`
		CurrentPassword string `json:"current_password"`
		CSRF            string `json:"csrf_token"`
	}
	if !decodeProfileJSON(w, r, &input) {
		s.writeFailure(w, r, http.StatusBadRequest, "Invalid passkey setup request.")
		return
	}
	manager, ok := s.auth.(passkeyManager)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Passkey setup is unavailable.")
		return
	}
	rp, err := s.passkeyRelyingParty(r)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Passkey setup is unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	password := input.CurrentPassword
	if password == "" {
		password = input.Password
	}
	binding, err := s.passkeyRequestBinding(r, principal.Kind)
	if err != nil {
		s.writeFailure(w, r, http.StatusForbidden, "A current account session is required.")
		return
	}
	ceremony, err := manager.BeginPasskeyRegistration(ctx, "admin", principal.ID, password, rp.ID, rp.Origins, binding)
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "Passkey setup could not be started. Verify your password and try again.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": ceremony})
}

func (s *Server) handleUserEmailPasskeyChallenge(w http.ResponseWriter, r *http.Request) {
	s.handleEmailPasskeyChallenge(w, r, "user")
}

func (s *Server) handleAdminEmailPasskeyChallenge(w http.ResponseWriter, r *http.Request) {
	s.handleEmailPasskeyChallenge(w, r, "admin")
}

func (s *Server) handleEmailPasskeyChallenge(w http.ResponseWriter, r *http.Request, userType string) {
	if r.Method != http.MethodPost || (!isAPIPath(r) && !s.validCSRF(r, r.Header.Get("X-CSRF-Token"))) {
		writeBearerError(w, http.StatusForbidden, "CSRF", "The form expired.", "")
		return
	}
	var principal Principal
	var ok bool
	if isAPIPath(r) {
		principal, ok = s.apiPrincipalForRequest(r)
	} else {
		principal, ok = s.auth.Authenticate(r)
	}
	if !ok || principal.Kind != userType || (userType == "admin" && chi.URLParam(r, "admin_username") != principal.Username) {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Not found.", "")
		return
	}
	manager, ok := s.auth.(passkeyReauthenticationManager)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkey reauthentication is unavailable.", "")
		return
	}
	rp, err := s.passkeyRelyingParty(r)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkey reauthentication is unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	binding, err := s.passkeyRequestBinding(r, userType)
	if err != nil {
		writeBearerError(w, http.StatusForbidden, "UNAUTHENTICATED", "A current account session is required.", "")
		return
	}
	ceremony, err := manager.BeginPasskeyReauthentication(ctx, userType, principal.ID, rp.ID, rp.Origins, binding)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Passkey reauthentication could not be started.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": ceremony.ID, "public_key": ceremony.Request}})
}

func (s *Server) handleAdminPasskeyRegister(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" || chi.URLParam(r, "admin_username") != principal.Username {
		s.writeFailure(w, r, http.StatusNotFound, "This page is unavailable.")
		return
	}
	var input passkeyAttestationInput
	if !decodeLargeJSON(w, r, &input) || !s.validCSRF(r, input.CSRF) || len(input.Credential) == 0 {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	manager, ok := s.auth.(passkeyManager)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Passkey setup is unavailable.")
		return
	}
	request, err := requestWithCredential(r, input.Credential)
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "The passkey response is invalid.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	challengeID := input.ChallengeID
	if challengeID == "" {
		challengeID = input.CeremonyID
	}
	issuance, err := manager.FinishPasskeyRegistrationWithAcknowledgment(ctx, challengeID, input.Name, request)
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "Passkey registration failed or expired.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": issuance.Codes, "acknowledgement_id": issuance.AcknowledgmentID, "pending_acknowledgment": issuance.PendingAcknowledgment, "status": "pending_ack"}})
}

func normalizedPasskeyName(value string) (string, bool) {
	name := strings.TrimSpace(value)
	if length := utf8.RuneCountInString(name); length < 1 || length > 64 {
		return "", false
	}
	for _, character := range name {
		if unicode.IsControl(character) {
			return "", false
		}
	}
	return name, true
}

func passkeyName(keys []auth.PasskeyInfo, id string) (string, bool) {
	for _, key := range keys {
		if key.ID == id {
			return key.Name, true
		}
	}
	return "", false
}

func (s *Server) handleAdminPasskeyManage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" || chi.URLParam(r, "admin_username") != principal.Username {
		s.writeFailure(w, r, http.StatusNotFound, "This page is unavailable.")
		return
	}
	if r.Method != http.MethodPost || parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
		return
	}
	manager, ok := s.auth.(passkeyManager)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Passkey management is unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	id := chi.URLParam(r, "passkey_id")
	operation := r.FormValue("operation")
	if operation == "" {
		switch {
		case strings.HasSuffix(r.URL.Path, "/rename"):
			operation = "rename"
		case strings.HasSuffix(r.URL.Path, "/delete"):
			operation = "revoke"
		}
	}
	switch operation {
	case "rename":
		name, valid := normalizedPasskeyName(r.FormValue("name"))
		if !valid {
			s.writeFailure(w, r, http.StatusUnprocessableEntity, "Passkey names must be 1 to 64 characters and contain no control characters.")
			return
		}
		keys, err := manager.Passkeys(ctx, "admin", principal.ID)
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Passkey management is unavailable.")
			return
		}
		oldName, exists := passkeyName(keys, id)
		if !exists {
			s.writeFailure(w, r, http.StatusNotFound, "Passkey was not found.")
			return
		}
		if err := manager.RenamePasskey(ctx, "admin", principal.ID, id, name); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "Passkey could not be renamed.")
			return
		}
		s.auditRequest(r, "admin.passkey_renamed", principal.Username, map[string]any{"passkey_id": id, "old_name": oldName, "new_name": name})
	case "revoke":
		if s.verifyAdminPasswordForPrincipal(ctx, principal, r.FormValue("current_password")) != nil {
			s.writeFailure(w, r, http.StatusUnauthorized, "Reauthentication is required.")
			return
		}
		if err := manager.RevokePasskey(ctx, "admin", principal.ID, id); err != nil {
			s.writeFailure(w, r, http.StatusNotFound, "Passkey was not found.")
			return
		}
		s.auditRequest(r, "admin.passkey_deleted", principal.Username, map[string]any{"passkey_id": id})
	default:
		s.writeFailure(w, r, http.StatusBadRequest, "The requested passkey operation is invalid.")
		return
	}
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/"+url.PathEscape(principal.Username)+"/profile/security", http.StatusSeeOther)
}

func (s *Server) handleUserPasskeysPage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, "Passkey settings are unavailable.")
		return
	}
	manager, ok := s.auth.(passkeyManager)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Passkey settings are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	lang := i18n.LangFromRequest(r)
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
			return
		}
		switch r.FormValue("operation") {
		case "rename":
			if err := manager.RenamePasskey(ctx, "user", principal.ID, r.FormValue("passkey_id"), r.FormValue("name")); err != nil {
				message = i18n.Translate(lang, "passkeys.rename_error")
			} else {
				message = i18n.Translate(lang, "passkeys.renamed")
			}
		case "revoke":
			if err := manager.RevokePasskey(ctx, "user", principal.ID, r.FormValue("passkey_id")); err != nil {
				message = i18n.Translate(lang, "passkeys.remove_error")
			} else {
				message = i18n.Translate(lang, "passkeys.removed")
			}
		default:
			s.writeFailure(w, r, http.StatusBadRequest, "The requested passkey operation is invalid.")
			return
		}
	}
	storedPasskeys, err := manager.Passkeys(ctx, "user", principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Passkey settings are unavailable.")
		return
	}
	passkeys := make([]passkeyPageCredential, 0, len(storedPasskeys))
	for _, credential := range storedPasskeys {
		item := passkeyPageCredential{ID: credential.ID, Name: credential.Name, CreatedAt: s.formatPageTime(r, time.Unix(credential.CreatedAt, 0), false)}
		if credential.LastUsed != nil {
			item.LastUsed = s.formatPageTime(r, time.Unix(*credential.LastUsed, 0), false)
		}
		passkeys = append(passkeys, item)
	}
	data := passkeyPageData{Title: i18n.Translate(lang, "passkeys.title"), Lead: i18n.Translate(lang, "passkeys.page_lead"), Message: message, Principal: principal, Passkeys: passkeys, CSRF: s.csrfToken(w, r), SetupPath: "/users/security/passkeys/registration/start", RegisterPath: "/users/security/passkeys/registration/complete", AckPath: "/users/security/recovery-keys/ack"}
	s.renderPasskeyPage(w, r, data)
}

func (s *Server) handleUserPasskeySetup(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, "Passkey setup is unavailable.")
		return
	}
	if s.handlePasskeySetupFormFallback(w, r) {
		return
	}
	if r.Method != http.MethodPost || !s.validCSRF(r, r.Header.Get("X-CSRF-Token")) {
		s.writeFailure(w, r, http.StatusForbidden, "Passkey setup is unavailable.")
		return
	}
	var input struct {
		Password        string `json:"password"`
		CurrentPassword string `json:"current_password"`
		CSRF            string `json:"csrf_token"`
	}
	if !decodeProfileJSON(w, r, &input) {
		s.writeFailure(w, r, http.StatusBadRequest, "Invalid passkey setup request.")
		return
	}
	manager, ok := s.auth.(passkeyManager)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Passkey setup is unavailable.")
		return
	}
	rp, err := s.passkeyRelyingParty(r)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Passkey setup is unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	password := input.CurrentPassword
	if password == "" {
		password = input.Password
	}
	binding, err := s.passkeyRequestBinding(r, principal.Kind)
	if err != nil {
		s.writeFailure(w, r, http.StatusForbidden, "A current account session is required.")
		return
	}
	ceremony, err := manager.BeginPasskeyRegistration(ctx, "user", principal.ID, password, rp.ID, rp.Origins, binding)
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "Passkey setup could not be started. Verify your password and try again.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": ceremony.ID, "ceremony_id": ceremony.ID, "options": ceremony.Options}})
}

func (s *Server) handlePasskeySetupFormFallback(w http.ResponseWriter, r *http.Request) bool {
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || !strings.HasPrefix(contentType, "application/x-www-form-urlencoded") && !strings.HasPrefix(contentType, "multipart/form-data") {
		return false
	}
	if err := parseBoundedForm(w, r); err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "Invalid passkey setup request.")
		return true
	}
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return true
	}
	message := i18n.Translate(i18n.LangFromRequest(r), "passkeys.javascript_required")
	s.writeFailure(w, r, http.StatusBadRequest, message)
	return true
}

func (s *Server) handleUserPasskeyRegister(w http.ResponseWriter, r *http.Request) {
	_, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, "Passkey registration is unavailable.")
		return
	}
	var input passkeyAttestationInput
	if !decodeLargeJSON(w, r, &input) || !s.validCSRF(r, input.CSRF) || len(input.Credential) == 0 {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	manager, ok := s.auth.(passkeyManager)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Passkey registration is unavailable.")
		return
	}
	request, err := requestWithCredential(r, input.Credential)
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "The passkey response is invalid.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	challengeID := input.ChallengeID
	if challengeID == "" {
		challengeID = input.CeremonyID
	}
	issuance, err := manager.FinishPasskeyRegistrationWithAcknowledgment(ctx, challengeID, input.Name, request)
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "Passkey registration failed or expired.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": issuance.Codes, "acknowledgement_id": issuance.AcknowledgmentID, "pending_acknowledgment": issuance.PendingAcknowledgment, "status": "pending_ack"}})
}

type passkeyAttestationInput struct {
	CeremonyID      string          `json:"ceremony_id"`
	ChallengeID     string          `json:"challenge_id"`
	Name            string          `json:"name"`
	Password        string          `json:"password"`
	CurrentPassword string          `json:"current_password"`
	CSRF            string          `json:"csrf_token"`
	Credential      json.RawMessage `json:"credential"`
}

func requestWithCredential(original *http.Request, credential json.RawMessage) (*http.Request, error) {
	if !json.Valid(credential) {
		return nil, errors.New("invalid WebAuthn credential response")
	}
	request := original.Clone(original.Context())
	request.Body = io.NopCloser(bytes.NewReader(credential))
	request.ContentLength = int64(len(credential))
	request.Header = original.Header.Clone()
	request.Header.Set("Content-Type", "application/json")
	return request, nil
}

func decodeLargeJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(destination) != nil {
		return false
	}
	var trailing any
	return decoder.Decode(&trailing) == io.EOF
}

func (s *Server) renderPasskeyPage(w http.ResponseWriter, r *http.Request, data passkeyPageData) {
	s.renderPage(w, r, "user-passkeys", pageData{
		Title: data.Title, Lead: data.Lead, Message: data.Message,
		ContentTemplate: "user-passkeys-content", Passkeys: data.Passkeys,
		SetupPath: data.SetupPath, RegisterPath: data.RegisterPath, AckPath: data.AckPath,
	})
}

type passkeyPageData struct {
	SharedShellData
	Lang          string
	Direction     string
	Theme         string
	Accent        string
	AccentCSSURL  string
	RuntimeCSSURL string
	BuildStamp    string
	BrandTitle    string
	Favicon       string
	Title         string
	Lead          string
	Message       string
	Principal     Principal
	Passkeys      []passkeyPageCredential
	CSRF          string
	SetupPath     string
	RegisterPath  string
	AckPath       string
}

type passkeyPageCredential struct {
	ID        string
	Name      string
	CreatedAt string
	LastUsed  string
}

func (s *Server) handlePasskeyChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "POST is required.", "")
		return
	}
	if !isAPIPath(r) && !s.validCSRF(r, r.Header.Get("X-CSRF-Token")) {
		writeBearerError(w, http.StatusForbidden, "CSRF", "The form expired.", "")
		return
	}
	var input struct {
		Identifier   string `json:"identifier"`
		PartialToken string `json:"partial_token"`
		CSRF         string `json:"csrf_token"`
	}
	if !decodeProfileJSON(w, r, &input) {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey challenge request.", "")
		return
	}
	manager, ok := s.auth.(passkeyManager)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkey authentication is unavailable.", "")
		return
	}
	rp, err := s.passkeyRelyingParty(r)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkey authentication is unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var ceremony auth.PasskeyCeremony
	if isAPIPath(r) && input.PartialToken != "" {
		ceremony, err = manager.BeginPasskeyPartialLogin(ctx, input.PartialToken, rp.ID, rp.Origins)
	} else if !isAPIPath(r) {
		if _, cookieErr := r.Cookie("partial_session"); cookieErr == nil {
			ceremony, err = manager.BeginPasskeyPartialLoginCookie(ctx, r, rp.ID, rp.Origins)
		} else {
			var kind string
			var userID int64
			kind, userID, err = s.resolvePasskeyAccount(ctx, input.Identifier)
			if err == nil {
				ceremony, err = manager.BeginPasskeyLogin(ctx, kind, userID, rp.ID, rp.Origins)
			}
		}
	} else {
		var kind string
		var userID int64
		kind, userID, err = s.resolvePasskeyAccount(ctx, input.Identifier)
		if err == nil {
			ceremony, err = manager.BeginPasskeyLogin(ctx, kind, userID, rp.ID, rp.Origins)
		}
	}
	if err != nil {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "No passkey could be used for this sign-in.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": ceremony})
}

func (s *Server) resolvePasskeyAccount(ctx context.Context, identifier string) (string, int64, error) {
	identifier = strings.ToLower(strings.TrimSpace(identifier))
	if identifier == "" || s.db == nil || !s.db.HasUsersStore() {
		return "", 0, errors.New("invalid passkey account")
	}
	query := "SELECT id,kind FROM (SELECT id,'admin' AS kind FROM admins WHERE enabled=1 AND (lower(username)=? OR lower(email)=?) UNION ALL SELECT id,'user' AS kind FROM users WHERE enabled=1 AND (lower(username)=? OR lower(email)=?)) AS identities"
	if s.db.Driver() == "pgx" {
		query = "SELECT id,kind FROM (SELECT id,'admin' AS kind FROM admins WHERE enabled=1 AND (lower(username)=$1 OR lower(email)=$2) UNION ALL SELECT id,'user' AS kind FROM users WHERE enabled=1 AND (lower(username)=$3 OR lower(email)=$4)) AS identities"
	}
	var id int64
	var kind string
	matches := 0
	err := usersRows(ctx, s.db, query, []any{identifier, identifier, identifier, identifier}, func(rows *sql.Rows) error {
		for rows.Next() {
			if err := rows.Scan(&id, &kind); err != nil {
				return err
			}
			matches++
		}
		return rows.Err()
	})
	if err != nil || matches != 1 {
		return "", 0, errors.New("invalid passkey account")
	}
	return kind, id, nil
}

func (s *Server) handlePasskeyVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "POST is required.", "")
		return
	}
	var input struct {
		CeremonyID   string          `json:"ceremony_id"`
		PartialToken string          `json:"partial_token"`
		CSRF         string          `json:"csrf_token"`
		Redirect     string          `json:"redirect"`
		Credential   json.RawMessage `json:"credential"`
	}
	if !decodeLargeJSON(w, r, &input) || !json.Valid(input.Credential) || (!isAPIPath(r) && !s.validCSRF(r, input.CSRF)) {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey verification request.", "")
		return
	}
	manager, ok := s.auth.(passkeyManager)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkey authentication is unavailable.", "")
		return
	}
	request, err := requestWithCredential(r, input.Credential)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey response.", "")
		return
	}
	var result auth.PasskeyLoginResult
	if isAPIPath(r) {
		if input.PartialToken != "" {
			result, err = manager.CompletePasskeyPartialSession(w, request, input.CeremonyID, input.PartialToken)
		} else {
			result, err = manager.CompletePasskeyLogin(w, request, input.CeremonyID)
		}
	} else if _, cookieErr := r.Cookie("partial_session"); cookieErr == nil {
		result, err = manager.CompletePasskeyPartialSession(w, request, input.CeremonyID, "")
	} else {
		result, err = manager.CompletePasskeyLogin(w, request, input.CeremonyID)
	}
	if err != nil {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Passkey authentication failed or expired.", `Bearer error="invalid_token"`)
		return
	}
	if isAPIPath(r) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": result.Token, "remaining_keys": result.RemainingKeys}})
		return
	}
	location := "/server/" + s.cfg.Server.AdminPath
	if result.Principal.Kind == "user" {
		location = "/users"
	}
	if result.Principal.Kind == "user" && strings.TrimSpace(input.Redirect) != "" {
		redirectRequest := r.Clone(r.Context())
		redirectURL := *r.URL
		query := redirectURL.Query()
		query.Set("redirect", input.Redirect)
		redirectURL.RawQuery = query.Encode()
		redirectRequest.URL = &redirectURL
		location = safeUserLoginRedirect(redirectRequest)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"redirect": location}})
}

func isAPIPath(r *http.Request) bool { return r != nil && strings.HasPrefix(r.URL.Path, "/api/") }

func (s *Server) handleAdminPasskeyAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok {
		s.rejectInvalidBearer(w, r)
		return
	}
	if principal.Kind != "admin" || chi.URLParam(r, "admin_username") != principal.Username {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Not found.", "")
		return
	}
	if r.Method != http.MethodGet && principal.Scope != "global" && principal.Scope != "read-write" {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A write-capable token is required.", `Bearer error="insufficient_scope"`)
		return
	}
	manager, ok := s.auth.(passkeyManager)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkey management is unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		keys, err := manager.Passkeys(ctx, "admin", principal.ID)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkeys are unavailable.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"passkeys": keys}})
		return
	}
	if r.Method == http.MethodPatch || r.Method == http.MethodDelete {
		id := chi.URLParam(r, "passkey_id")
		if r.Method == http.MethodDelete {
			if err := manager.RevokePasskey(ctx, "admin", principal.ID, id); err != nil {
				writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Passkey not found.", "")
				return
			}
			s.auditRequest(r, "admin.passkey_deleted", principal.Username, map[string]any{"passkey_id": id})
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"revoked": true}})
			return
		}
		var input struct {
			Name string `json:"name"`
		}
		if !decodeProfileJSON(w, r, &input) {
			writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey rename request.", "")
			return
		}
		name, valid := normalizedPasskeyName(input.Name)
		if !valid {
			writeBearerError(w, http.StatusUnprocessableEntity, "INVALID_NAME", "Passkey names must be 1 to 64 characters and contain no control characters.", "")
			return
		}
		keys, err := manager.Passkeys(ctx, "admin", principal.ID)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkeys are unavailable.", "")
			return
		}
		oldName, exists := passkeyName(keys, id)
		if !exists {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Passkey not found.", "")
			return
		}
		if err := manager.RenamePasskey(ctx, "admin", principal.ID, id, name); err != nil {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Passkey not found.", "")
			return
		}
		var renamed auth.PasskeyInfo
		for _, key := range keys {
			if key.ID == id {
				renamed = key
				renamed.Name = name
				break
			}
		}
		s.auditRequest(r, "admin.passkey_renamed", principal.Username, map[string]any{"passkey_id": id, "old_name": oldName, "new_name": name})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": renamed.ID, "name": renamed.Name, "created_at": renamed.CreatedAt, "last_used_at": renamed.LastUsed}})
		return
	}
	if strings.HasSuffix(r.URL.Path, "/passkey/setup") {
		var input struct {
			Password        string `json:"password"`
			CurrentPassword string `json:"current_password"`
		}
		if !decodeProfileJSON(w, r, &input) {
			writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey setup request.", "")
			return
		}
		rp, err := s.passkeyRelyingParty(r)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkey setup is unavailable.", "")
			return
		}
		password := input.CurrentPassword
		if password == "" {
			password = input.Password
		}
		binding, bindingErr := s.passkeyRequestBinding(r, principal.Kind)
		if bindingErr != nil {
			writeBearerError(w, http.StatusForbidden, "UNAUTHENTICATED", "A current account session is required.", "")
			return
		}
		ceremony, err := manager.BeginPasskeyRegistration(ctx, "admin", principal.ID, password, rp.ID, rp.Origins, binding)
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Passkey setup could not be started.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": ceremony})
		return
	}
	var input passkeyAttestationInput
	if !decodeLargeJSON(w, r, &input) {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey request.", "")
		return
	}
	request, err := requestWithCredential(r, input.Credential)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey response.", "")
		return
	}
	challengeID := input.ChallengeID
	if challengeID == "" {
		challengeID = input.CeremonyID
	}
	issuance, err := manager.FinishPasskeyRegistrationWithAcknowledgment(ctx, challengeID, input.Name, request)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Passkey registration failed or expired.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": issuance.Codes, "acknowledgement_id": issuance.AcknowledgmentID, "pending_acknowledgment": issuance.PendingAcknowledgment, "status": "pending_ack"}})
}

func (s *Server) handleUserPasskeysAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "user" {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A regular-user token is required.", "")
		return
	}
	manager, ok := s.auth.(passkeyManager)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkey management is unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		keys, err := manager.Passkeys(ctx, "user", principal.ID)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkeys are unavailable.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"passkeys": keys}})
		return
	}
	if r.Method == http.MethodPatch || r.Method == http.MethodDelete {
		id := chi.URLParam(r, "passkey_id")
		if r.Method == http.MethodDelete {
			if err := manager.RevokePasskey(ctx, "user", principal.ID, id); err != nil {
				writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Passkey not found.", "")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"revoked": true}})
			return
		}
		var input struct {
			Name string `json:"name"`
		}
		if !decodeProfileJSON(w, r, &input) {
			writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey rename request.", "")
			return
		}
		if err := manager.RenamePasskey(ctx, "user", principal.ID, id, input.Name); err != nil {
			writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Passkey could not be renamed.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"renamed": true}})
		return
	}
	var input passkeyAttestationInput
	if !decodeLargeJSON(w, r, &input) {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey request.", "")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/registration/start") {
		rp, err := s.passkeyRelyingParty(r)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkey setup is unavailable.", "")
			return
		}
		binding, bindingErr := s.passkeyRequestBinding(r, principal.Kind)
		if bindingErr != nil {
			writeBearerError(w, http.StatusForbidden, "UNAUTHENTICATED", "A current account session is required.", "")
			return
		}
		ceremony, err := manager.BeginPasskeyRegistration(ctx, "user", principal.ID, input.Password, rp.ID, rp.Origins, binding)
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Passkey setup could not be started.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": ceremony.ID, "options": ceremony.Options}})
		return
	}
	challengeID := input.ChallengeID
	if challengeID == "" {
		challengeID = input.CeremonyID
	}
	if challengeID == "" {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "A challenge ID is required.", "")
		return
	}
	request, err := requestWithCredential(r, input.Credential)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey response.", "")
		return
	}
	issuance, err := manager.FinishPasskeyRegistrationWithAcknowledgment(ctx, challengeID, input.Name, request)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Passkey registration failed or expired.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": issuance.Codes, "acknowledgement_id": issuance.AcknowledgmentID, "pending_acknowledgment": issuance.PendingAcknowledgment, "status": "pending_ack"}})
}

func registerPasskeyAPIRoutes(registry *api.Registry, s *Server) {
	for _, route := range []struct {
		method, path, operation, summary string
		handler                          http.HandlerFunc
	}{
		{http.MethodPost, "/api/{api_version}/server/auth/passkey/challenge", "passkeyChallenge", "Begin passkey login or MFA", s.handlePasskeyChallenge},
		{http.MethodPost, "/api/{api_version}/server/auth/passkey/verify", "passkeyVerify", "Verify passkey login or MFA", s.handlePasskeyVerify},
		{http.MethodGet, "/api/{api_version}/users/security/passkeys", "listUserPasskeys", "List own passkeys", guardedAPIHandler(s.requireUserAPI, s.handleUserPasskeysAPI)},
		{http.MethodPost, "/api/{api_version}/users/security/passkeys/registration/start", "startUserPasskeyRegistration", "Start passkey registration", guardedAPIHandler(s.requireUserAPI, s.handleUserPasskeysAPI)},
		{http.MethodPost, "/api/{api_version}/users/security/passkeys/registration/complete", "completeUserPasskeyRegistration", "Complete passkey registration", guardedAPIHandler(s.requireUserAPI, s.handleUserPasskeysAPI)},
		{http.MethodPatch, "/api/{api_version}/users/security/passkeys/{passkey_id}", "renameUserPasskey", "Rename an own passkey", guardedAPIHandler(s.requireUserAPI, s.handleUserPasskeysAPI)},
		{http.MethodDelete, "/api/{api_version}/users/security/passkeys/{passkey_id}", "revokeUserPasskey", "Revoke an own passkey", guardedAPIHandler(s.requireUserAPI, s.handleUserPasskeysAPI)},
		{http.MethodGet, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkeys", "listAdminPasskeys", "List own passkeys", s.handleAdminPasskeyAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/setup", "setupAdminPasskey", "Start passkey registration", s.handleAdminPasskeyAPI},
		{http.MethodPost, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/register", "registerAdminPasskey", "Complete passkey registration", s.handleAdminPasskeyAPI},
		{http.MethodPatch, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/{passkey_id}", "renameAdminPasskey", "Rename a passkey", s.handleAdminPasskeyAPI},
		{http.MethodDelete, "/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/{passkey_id}", "revokeAdminPasskey", "Revoke a passkey", s.handleAdminPasskeyAPI},
	} {
		authMode := "token"
		if route.operation == "passkeyChallenge" || route.operation == "passkeyVerify" {
			authMode = "none"
		}
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.operation, Summary: route.summary, Auth: authMode, Listed: true, Request: map[string]any{}, Response: map[string]any{}, Handler: route.handler})
	}
}
