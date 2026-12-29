package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/logger"
	"github.com/webappsgo/postelyra/src/paths"
)

const (
	privacyProofLifetime   = 15 * time.Minute
	privacyDeleteCooling   = 24 * time.Hour
	privacyExportLifetime  = 7 * 24 * time.Hour
	privacyRequestLifetime = 30 * 24 * time.Hour
	privacyWorkerLostAfter = 15 * time.Minute
)

type userPrivacyReauthInput struct {
	Password     string                   `json:"password"`
	SecondFactor *userPrivacySecondFactor `json:"second_factor,omitempty"`
}

type userPrivacySecondFactor struct {
	Type        string          `json:"type"`
	Proof       json.RawMessage `json:"proof"`
	ChallengeID *string         `json:"challenge_id,omitempty"`
}

type userPrivacyRequestInput struct {
	Confirm bool `json:"confirm,omitempty"`
}

type userPrivacyConsentPatch struct {
	Consents map[string]json.RawMessage `json:"consents"`
}

type cookieConsentImport struct {
	Essential   bool  `json:"essential"`
	Preferences bool  `json:"preferences"`
	Analytics   bool  `json:"analytics"`
	Timestamp   int64 `json:"timestamp"`
}

type userPrivacyExport struct {
	Format      int                         `json:"format"`
	GeneratedAt string                      `json:"generated_at"`
	Profile     map[string]any              `json:"profile"`
	Consents    []database.UserConsent      `json:"consent_history"`
	Preferences map[string]any              `json:"preferences"`
	Assets      []map[string]any            `json:"uploaded_profile_assets"`
	Owned       map[string][]map[string]any `json:"owned_resources"`
}

type userPrivacyProofManager interface {
	UserTOTPStatus(context.Context, int64) (bool, int, error)
	VerifyTOTP(string, int64, string) error
	UseRecoveryCode(string, int64, string) error
	Passkeys(context.Context, string, int64) ([]auth.PasskeyInfo, error)
	BeginPasskeyReauthentication(context.Context, string, int64, string, []string, ...string) (auth.PasskeyCeremony, error)
	CompletePasskeyReauthentication(context.Context, string, int64, string, *http.Request, ...string) error
}

func (s *Server) registerUserPrivacyRoutes(registry *api.Registry) {
	s.router.Group(func(r chi.Router) {
		r.Use(s.requireMultiUserFeature)
		r.Use(s.requireIdentity)
		r.Use(s.requireUserFamily)
		r.Get("/users/data/export", s.handleUserPrivacyExportPage)
		r.Post("/users/data/export", s.handleUserPrivacyExportPage)
		r.Post("/users/data/reauthenticate/passkey/challenge", s.handleUserPrivacyPasskeyChallengePage)
		r.Get("/users/data/export/{id}", s.handleUserPrivacyExportDownload)
		r.Get("/users/data/requests/{request_id}", s.handleUserPrivacyRequestPage)
		r.Post("/users/data/delete", s.handleUserPrivacyExportPage)
		r.Post("/users/data/delete/{request_id}/cancel", s.handleUserPrivacyCancelPage)
		r.Get("/users/consents", s.handleUserConsentsPage)
		r.Post("/users/consents", s.handleUserConsentsPage)
	})
	s.router.Method(http.MethodGet, "/users/data/requests/{request_id}/status", s.requireMultiUserFeature(http.HandlerFunc(s.handleUserPrivacyCapabilityPage)))
	s.router.Method(http.MethodPost, "/users/data/requests/{request_id}/status", s.requireMultiUserFeature(http.HandlerFunc(s.handleUserPrivacyCapabilityPage)))

	apiRoutes := []api.Route{
		{Method: http.MethodPost, Path: "/api/{api_version}/users/data/export", OperationID: "requestUserDataExport", Summary: "Request export of the authenticated user's personal data", Auth: "token", Listed: true, Request: map[string]any{}, Response: map[string]any{"request_id": "UUID", "status_url": "path"}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserPrivacyAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/users/data/export/{export_id}", OperationID: "downloadUserDataExport", Summary: "Download an export owned by the authenticated user", Auth: "token", Listed: true, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserPrivacyAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/users/data/requests/{request_id}", OperationID: "getUserDataRequest", Summary: "Read a data request owned by the authenticated user", Auth: "token", Listed: true, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserPrivacyAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/users/data/delete", OperationID: "requestUserAccountDeletion", Summary: "Request deletion of the authenticated user's account", Auth: "token", Listed: true, Request: map[string]any{"confirm": true}, Response: map[string]any{"request_id": "UUID", "status_capability": "returned once"}, SuccessStatus: http.StatusAccepted, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserPrivacyAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/users/data/delete/{request_id}/cancel", OperationID: "cancelUserAccountDeletion", Summary: "Cancel a queued deletion request owned by the authenticated user", Auth: "token", Listed: true, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserPrivacyAPI)},
		{Method: http.MethodGet, Path: "/api/{api_version}/users/consents", OperationID: "getUserConsents", Summary: "Read the authenticated user's consent history", Auth: "token", Listed: true, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserPrivacyAPI)},
		{Method: http.MethodPatch, Path: "/api/{api_version}/users/consents", OperationID: "updateUserConsents", Summary: "Append the authenticated user's consent preferences", Auth: "token", Listed: true, Request: map[string]any{"consents": map[string]bool{"preferences": true, "analytics": false}}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserPrivacyAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/users/consents/import", OperationID: "importUserCookieConsent", Summary: "Append the authenticated user's current cookie consent snapshot", Auth: "token", Listed: true, Request: map[string]any{"cookie_consent": "percent-encoded compact JSON"}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserPrivacyAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/users/reauthenticate", OperationID: "reauthenticateUser", Summary: "Create a fresh, single-use proof for the authenticated user", Auth: "token", Listed: true, Request: map[string]any{"password": "current password", "second_factor": "optional TOTP, recovery key, or passkey assertion"}, Response: map[string]any{"verified": true, "expires_at": "RFC3339 UTC"}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserPrivacyAPI)},
		{Method: http.MethodPost, Path: "/api/{api_version}/users/reauthenticate/passkey/challenge", OperationID: "beginUserPrivacyPasskeyReauthentication", Summary: "Issue a session-bound passkey reauthentication challenge", Auth: "token", Listed: true, Response: map[string]any{"challenge_id": "opaque handle", "public_key": "WebAuthn request options"}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserPrivacyAPI)},
	}
	for _, route := range apiRoutes {
		route.MountedWhen = "PART 34 Multi-User enabled"
		addAPIRoute(registry, route)
	}
}

func (s *Server) handleUserPrivacyAPI(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "user" || principal.ID < 1 {
		writePrivacyAPIError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A regular-user token is required.")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writePrivacyAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Privacy request storage is unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reauthenticate/passkey/challenge"):
		s.beginUserPrivacyPasskeyChallenge(w, r, ctx, principal)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reauthenticate"):
		var input userPrivacyReauthInput
		if decodeStrictJSON(r, &input) != nil || strings.TrimSpace(input.Password) == "" {
			writePrivacyAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "The reauthentication request is invalid.")
			return
		}
		if err := s.verifyUserPrivacyIdentity(ctx, r, principal, input); err != nil {
			writePrivacyAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "Fresh account verification is required.")
			return
		}
		expires := time.Now().UTC().Add(privacyProofLifetime)
		fingerprint, err := privacyPrincipalFingerprint(r, s.cfg)
		if err != nil {
			writePrivacyAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The reauthentication proof could not be stored.")
			return
		}
		if err := s.db.IssueReauthProof(ctx, principal.ID, fingerprint, expires.Unix()); err != nil {
			writePrivacyAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The reauthentication proof could not be stored.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"verified": true, "expires_at": expires.Format(time.RFC3339)}})
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/users/consents"):
		items, err := s.db.ListUserConsents(ctx, principal.ID)
		if err != nil {
			writePrivacyAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Consent history is unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": consentHistoryResponse(items)})
	case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/users/consents"):
		var input userPrivacyConsentPatch
		if decodeStrictJSON(r, &input) != nil {
			writePrivacyAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "The consent update is invalid.")
			return
		}
		values, err := parseConsentPatch(input)
		if err != nil {
			writePrivacyAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "The consent update is invalid.")
			return
		}
		if err := s.db.AppendUserConsents(ctx, principal.ID, s.cfg.Server.Privacy.Consent.Policy.Version, values); err != nil {
			writePrivacyAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Consent history could not be saved.")
			return
		}
		s.auditRequest(r, "compliance.consent_updated", "user", map[string]any{"actor.id": principal.ID, "actor.type": "user", "consents": values, "policy_version": s.cfg.Server.Privacy.Consent.Policy.Version})
		items, err := s.db.ListUserConsents(ctx, principal.ID)
		if err != nil {
			writePrivacyAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Consent history could not be read.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": consentHistoryResponse(items)})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/users/consents/import"):
		var input struct {
			CookieConsent string `json:"cookie_consent"`
		}
		if decodeStrictJSON(r, &input) != nil {
			writePrivacyAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "The consent import is invalid.")
			return
		}
		consent, err := decodeCookieConsentImport(input.CookieConsent)
		if err != nil {
			writePrivacyAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "The consent import is invalid.")
			return
		}
		values := map[string]bool{"essential": consent.Essential, "preferences": consent.Preferences, "analytics": consent.Analytics}
		if err := s.db.AppendImportedUserConsents(ctx, principal.ID, s.cfg.Server.Privacy.Consent.Policy.Version, values, consent.Timestamp); err != nil {
			writePrivacyAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Consent history could not be imported.")
			return
		}
		s.auditRequest(r, "compliance.consent_updated", "user", map[string]any{"actor.id": principal.ID, "actor.type": "user", "consents": values, "policy_version": s.cfg.Server.Privacy.Consent.Policy.Version, "source": "user_import"})
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"imported": true}})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/users/data/export"):
		if err := s.consumeUserPrivacyProof(ctx, r, principal); err != nil {
			writePrivacyAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "Fresh account verification is required.")
			return
		}
		request, err := s.createUserPrivacyRequest(ctx, principal, "export")
		if err != nil {
			writePrivacyRequestError(w, err)
			return
		}
		s.auditRequest(r, "compliance.data_export_requested", "user", map[string]any{"subject_id": request.SubjectID, "request_id": request.ID, "state": request.State})
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"request_id": request.ID, "status": request.State, "status_url": "/api/" + s.apiVersion() + "/users/data/requests/" + request.ID}})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/users/data/delete"):
		var input userPrivacyRequestInput
		if decodeStrictJSON(r, &input) != nil || !input.Confirm {
			writePrivacyAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "Explicit deletion confirmation is required.")
			return
		}
		if err := s.consumeUserPrivacyProof(ctx, r, principal); err != nil {
			writePrivacyAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "Fresh account verification is required.")
			return
		}
		orgs, err := s.userOwnedOrganizations(ctx, principal.ID)
		if err != nil {
			writePrivacyAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization ownership could not be checked.")
			return
		}
		if len(orgs) > 0 {
			writePrivacyAPIError(w, http.StatusConflict, "ORG_OWNERSHIP_TRANSFER_REQUIRED", "Transfer organization ownership before requesting account deletion.")
			return
		}
		capability, request, err := s.createUserDeletionRequest(ctx, principal)
		if err != nil {
			writePrivacyRequestError(w, err)
			return
		}
		s.auditRequest(r, "compliance.data_deletion_requested", "user", map[string]any{"subject_id": request.SubjectID, "request_id": request.ID, "state": request.State})
		data := map[string]any{"request_id": request.ID, "status": request.State, "available_at": time.Unix(request.AvailableAt, 0).UTC().Format(time.RFC3339)}
		if capability != "" {
			data["status_capability"] = capability
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": data})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/cancel"):
		if err := s.consumeUserPrivacyProof(ctx, r, principal); err != nil {
			writePrivacyAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "Fresh account verification is required.")
			return
		}
		id := chi.URLParam(r, "request_id")
		if err := s.db.CancelPrivacyRequest(ctx, id, principal.ID, time.Now().UTC().Unix()); err != nil {
			writePrivacyRequestError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"request_id": id, "status": "cancelled"}})
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/export/"+chi.URLParam(r, "export_id")):
		s.downloadUserPrivacyExportAPI(w, r, ctx, principal)
	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/data/requests/"):
		request, err := s.db.GetPrivacyRequestForUser(ctx, chi.URLParam(r, "request_id"), principal.ID)
		if err != nil {
			writePrivacyAPIError(w, http.StatusNotFound, "NOT_FOUND", "Data request not found.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": privacyRequestResponse(request)})
	default:
		writePrivacyAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This privacy operation is unavailable.")
	}
}

func (s *Server) beginUserPrivacyPasskeyChallenge(w http.ResponseWriter, r *http.Request, ctx context.Context, principal Principal) {
	manager, ok := s.auth.(userPrivacyProofManager)
	if !ok {
		writePrivacyAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkey reauthentication is unavailable.")
		return
	}
	fingerprint, err := privacyPrincipalFingerprint(r, s.cfg)
	rp, rpErr := s.passkeyRelyingParty(r)
	if err != nil || rpErr != nil {
		writePrivacyAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Passkey reauthentication is unavailable.")
		return
	}
	ceremony, err := manager.BeginPasskeyReauthentication(ctx, "user", principal.ID, rp.ID, rp.Origins, fingerprint)
	if err != nil || ceremony.Request == nil || len(ceremony.Request.Response.Challenge) == 0 {
		writePrivacyAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "A passkey challenge could not be started.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": ceremony.ID, "public_key": ceremony.Request}})
}

func (s *Server) verifyUserPrivacyIdentity(ctx context.Context, r *http.Request, principal Principal, input userPrivacyReauthInput) error {
	if principal.Kind != "user" || principal.ID < 1 || strings.TrimSpace(input.Password) == "" || s.db == nil || s.auth == nil {
		return database.ErrPrivacyReauthInvalid
	}
	var storedPassword string
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT password FROM users WHERE id=? AND enabled=1 AND account_status='active'`), principal.ID).Scan(&storedPassword); err != nil {
		return database.ErrPrivacyReauthInvalid
	}
	valid, err := auth.VerifyPassword(storedPassword, input.Password)
	if err != nil || !valid {
		return database.ErrPrivacyReauthInvalid
	}
	manager, ok := s.auth.(userPrivacyProofManager)
	if !ok {
		return errors.New("multi-factor verification is unavailable")
	}
	totpEnabled, _, err := manager.UserTOTPStatus(ctx, principal.ID)
	if err != nil {
		return err
	}
	passkeys, err := manager.Passkeys(ctx, "user", principal.ID)
	if err != nil {
		return err
	}
	mfaEnrolled := totpEnabled || len(passkeys) > 0
	if input.SecondFactor == nil {
		if mfaEnrolled {
			return database.ErrPrivacyReauthInvalid
		}
		return nil
	}
	if !mfaEnrolled || len(input.SecondFactor.Proof) == 0 {
		return database.ErrPrivacyReauthInvalid
	}
	fingerprint, err := privacyPrincipalFingerprint(r, s.cfg)
	if err != nil {
		return err
	}
	switch input.SecondFactor.Type {
	case "totp":
		if input.SecondFactor.ChallengeID != nil || !jsonRawString(input.SecondFactor.Proof) {
			return database.ErrPrivacyReauthInvalid
		}
		var code string
		if json.Unmarshal(input.SecondFactor.Proof, &code) != nil || strings.TrimSpace(code) == "" {
			return database.ErrPrivacyReauthInvalid
		}
		return manager.VerifyTOTP("user", principal.ID, strings.TrimSpace(code))
	case "recovery_key":
		if input.SecondFactor.ChallengeID != nil || !jsonRawString(input.SecondFactor.Proof) {
			return database.ErrPrivacyReauthInvalid
		}
		var code string
		if json.Unmarshal(input.SecondFactor.Proof, &code) != nil || strings.TrimSpace(code) == "" {
			return database.ErrPrivacyReauthInvalid
		}
		return manager.UseRecoveryCode("user", principal.ID, strings.TrimSpace(code))
	case "passkey":
		if input.SecondFactor.ChallengeID == nil || strings.TrimSpace(*input.SecondFactor.ChallengeID) == "" || !jsonRawObject(input.SecondFactor.Proof) {
			return database.ErrPrivacyReauthInvalid
		}
		rp, err := s.passkeyRelyingParty(r)
		if err != nil || len(rp.Origins) == 0 {
			return database.ErrPrivacyReauthInvalid
		}
		passkeyRequest, err := requestWithCredential(r, input.SecondFactor.Proof)
		if err != nil {
			return database.ErrPrivacyReauthInvalid
		}
		if err := manager.CompletePasskeyReauthentication(ctx, "user", principal.ID, *input.SecondFactor.ChallengeID, passkeyRequest, fingerprint); err != nil {
			return database.ErrPrivacyReauthInvalid
		}
		return nil
	default:
		return database.ErrPrivacyReauthInvalid
	}
}

func (s *Server) consumeUserPrivacyProof(ctx context.Context, r *http.Request, principal Principal) error {
	fingerprint, err := privacyPrincipalFingerprint(r, s.cfg)
	if err != nil {
		return database.ErrPrivacyReauthInvalid
	}
	return s.db.ConsumeReauthProof(ctx, principal.ID, fingerprint, time.Now().UTC().Unix())
}

func privacyPrincipalFingerprint(r *http.Request, cfg *config.Config) (string, error) {
	if fields := strings.Fields(r.Header.Get("Authorization")); len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") {
		sum := sha256.Sum256([]byte(fields[1]))
		return hex.EncodeToString(sum[:]), nil
	}
	name := "user_session"
	if cfg != nil && cfg.Server.Session.User.CookieName != "" {
		name = cfg.Server.Session.User.CookieName
	}
	cookie, err := r.Cookie(name)
	if err != nil || cookie.Value == "" {
		return "", database.ErrPrivacyReauthInvalid
	}
	sum := sha256.Sum256([]byte(cookie.Value))
	return hex.EncodeToString(sum[:]), nil
}

func jsonRawString(raw json.RawMessage) bool {
	return len(bytes.TrimSpace(raw)) > 0 && bytes.TrimSpace(raw)[0] == '"'
}
func jsonRawObject(raw json.RawMessage) bool {
	return len(bytes.TrimSpace(raw)) > 1 && bytes.TrimSpace(raw)[0] == '{'
}

func parseConsentPatch(input userPrivacyConsentPatch) (map[string]bool, error) {
	if len(input.Consents) == 0 {
		return nil, errors.New("consents are required")
	}
	values := make(map[string]bool, len(input.Consents))
	for category, raw := range input.Consents {
		if category != "preferences" && category != "analytics" {
			return nil, errors.New("invalid consent category")
		}
		var value bool
		rawValue := strings.TrimSpace(string(raw))
		if (rawValue != "true" && rawValue != "false") || json.Unmarshal(raw, &value) != nil {
			return nil, errors.New("consent values must be booleans")
		}
		values[category] = value
	}
	return values, nil
}

func decodeCookieConsentImport(encoded string) (cookieConsentImport, error) {
	if encoded == "" || len(encoded) > 2048 {
		return cookieConsentImport{}, errors.New("cookie consent is empty or too large")
	}
	decoded, err := url.QueryUnescape(encoded)
	if err != nil || url.QueryEscape(decoded) != encoded {
		return cookieConsentImport{}, errors.New("cookie consent encoding is invalid")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(decoded)); err != nil || compact.String() != decoded {
		return cookieConsentImport{}, errors.New("cookie consent JSON is not compact")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(decoded), &fields); err != nil || len(fields) != 4 || fields["essential"] == nil || fields["preferences"] == nil || fields["analytics"] == nil || fields["timestamp"] == nil {
		return cookieConsentImport{}, errors.New("cookie consent schema is incomplete")
	}
	for _, key := range []string{"essential", "preferences", "analytics"} {
		value := strings.TrimSpace(string(fields[key]))
		if value != "true" && value != "false" {
			return cookieConsentImport{}, errors.New("cookie consent booleans are invalid")
		}
	}
	var consent cookieConsentImport
	decoder := json.NewDecoder(strings.NewReader(decoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&consent); err != nil || consent.Timestamp <= 0 || !consent.Essential {
		return cookieConsentImport{}, errors.New("cookie consent schema is invalid")
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return cookieConsentImport{}, errors.New("cookie consent has trailing data")
	}
	return consent, nil
}

func consentHistoryResponse(items []database.UserConsent) map[string]any {
	latest := map[string]bool{"essential": true}
	for _, item := range items {
		latest[item.Category] = item.Consented
	}
	return map[string]any{"current": latest, "history": items}
}

func privacyPageText(r *http.Request, key string) string {
	return i18n.Translate(i18n.LangFromRequest(r), "user_privacy."+key)
}

func privacyReauthInputFromForm(r *http.Request) userPrivacyReauthInput {
	input := userPrivacyReauthInput{Password: r.FormValue("password")}
	factorType := strings.TrimSpace(r.FormValue("second_factor_type"))
	if factorType == "" {
		return input
	}
	proofText := r.FormValue("second_factor_proof")
	var proof json.RawMessage
	if factorType == "passkey" {
		if json.Valid([]byte(proofText)) {
			proof = json.RawMessage(proofText)
		}
	} else {
		proof, _ = json.Marshal(proofText)
	}
	secondFactor := &userPrivacySecondFactor{Type: factorType, Proof: proof}
	if challengeID := r.FormValue("challenge_id"); challengeID != "" {
		secondFactor.ChallengeID = &challengeID
	}
	input.SecondFactor = secondFactor
	return input
}

func (s *Server) userPrivacyPasskeyForm(r *http.Request, action, submit string, fields []adminFormField) *adminForm {
	return &adminForm{
		Action:              action,
		Submit:              submit,
		PasskeyChallengeURL: "/users/data/reauthenticate/passkey/challenge",
		Fields:              fields,
	}
}

func (s *Server) handleUserPrivacyPasskeyChallengePage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok || principal.Kind != "user" {
		writePrivacyAPIError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A signed-in regular user is required.")
		return
	}
	if !s.validCSRF(r, r.Header.Get("X-CSRF-Token")) {
		writePrivacyAPIError(w, http.StatusForbidden, "CSRF_FAILED", "The account verification request is invalid.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	s.beginUserPrivacyPasskeyChallenge(w, r, ctx, principal)
}

func (s *Server) handleUserPrivacyExportPage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, privacyPageText(r, "account_unavailable"))
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, privacyPageText(r, "privacy_unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, privacyPageText(r, "form_expired"))
			return
		}
		input := privacyReauthInputFromForm(r)
		if err := s.verifyUserPrivacyIdentity(ctx, r, principal, input); err != nil {
			s.writeFailure(w, r, http.StatusUnauthorized, privacyPageText(r, "reauth_required"))
			return
		}
		fingerprint, err := privacyPrincipalFingerprint(r, s.cfg)
		if err != nil {
			s.writeFailure(w, r, http.StatusUnauthorized, privacyPageText(r, "reauth_required"))
			return
		}
		if err := s.db.IssueReauthProof(ctx, principal.ID, fingerprint, time.Now().UTC().Add(privacyProofLifetime).Unix()); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, privacyPageText(r, "proof_store_failed"))
			return
		}
		if err := s.consumeUserPrivacyProof(ctx, r, principal); err != nil {
			s.writeFailure(w, r, http.StatusUnauthorized, privacyPageText(r, "reauth_required"))
			return
		}
		operation := r.FormValue("operation")
		if operation == "delete" {
			if r.FormValue("confirm") != "DELETE" {
				s.writeFailure(w, r, http.StatusBadRequest, privacyPageText(r, "confirm_delete_error"))
				return
			}
			orgs, err := s.userOwnedOrganizations(ctx, principal.ID)
			if err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, privacyPageText(r, "organization_check_failed"))
				return
			}
			if len(orgs) > 0 {
				s.writeFailure(w, r, http.StatusConflict, privacyPageText(r, "transfer_owner_error"))
				return
			}
			capability, request, err := s.createUserDeletionRequest(ctx, principal)
			if err != nil {
				s.writeFailure(w, r, http.StatusConflict, privacyPageText(r, "deletion_create_failed"))
				return
			}
			s.auditRequest(r, "compliance.data_deletion_requested", "user", map[string]any{"subject_id": request.SubjectID, "request_id": request.ID, "state": request.State})
			w.Header().Set("Cache-Control", "no-store")
			s.renderPage(w, r, "preferences", pageData{Title: privacyPageText(r, "deletion_requested"), Lead: privacyPageText(r, "deletion_cooldown"), Path: r.URL.Path, SectionTitle: privacyPageText(r, "one_time_capability"), Paragraphs: []string{privacyPageText(r, "save_capability")}, Fields: []pageField{{Label: privacyPageText(r, "request_id"), Value: request.ID}, {Label: privacyPageText(r, "status"), Value: request.State}, {Label: privacyPageText(r, "status_page"), Value: "/users/data/requests/" + request.ID + "/status"}, {Label: privacyPageText(r, "status_capability"), Value: capability}}})
			return
		}
		request, err := s.createUserPrivacyRequest(ctx, principal, "export")
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, privacyPageText(r, "export_create_failed"))
			return
		}
		s.auditRequest(r, "compliance.data_export_requested", "user", map[string]any{"subject_id": request.SubjectID, "request_id": request.ID, "state": request.State})
		http.Redirect(w, r, "/users/data/requests/"+url.PathEscape(request.ID), http.StatusSeeOther)
		return
	}
	request, err := s.db.GetActivePrivacyRequest(ctx, principal.ID, "export")
	if err != nil && !errors.Is(err, database.ErrPrivacyRequestNotFound) {
		s.writeFailure(w, r, http.StatusServiceUnavailable, privacyPageText(r, "request_status_unavailable"))
		return
	}
	fields := []adminFormField{{Name: "operation", Type: "hidden", Value: "export"}, {Name: "password", Label: privacyPageText(r, "current_password"), Type: "password", Required: true}, {Name: "second_factor_type", Label: privacyPageText(r, "second_factor"), Options: []formOption{{Value: "", Label: privacyPageText(r, "no_second_factor")}, {Value: "totp", Label: privacyPageText(r, "authenticator_code")}, {Value: "recovery_key", Label: privacyPageText(r, "recovery_key")}, {Value: "passkey", Label: privacyPageText(r, "passkey")}}}, {Name: "second_factor_proof", Label: privacyPageText(r, "second_factor_proof"), Type: "password"}, {Name: "challenge_id", Type: "hidden"}}
	page := pageData{Title: privacyPageText(r, "title_data"), Description: privacyPageText(r, "description_data"), Lead: privacyPageText(r, "lead_data"), Parent: "/users/settings", ParentLabel: privacyPageText(r, "account_settings"), SectionTitle: privacyPageText(r, "export_section"), Fields: []pageField{{Label: privacyPageText(r, "included_label"), Value: privacyPageText(r, "data_included")}}, Form: s.userPrivacyPasskeyForm(r, "/users/data/export", privacyPageText(r, "request_export"), fields)}
	if r.URL.Query().Get("cancelled") == "1" {
		page.Message = privacyPageText(r, "cancelled")
	}
	if err == nil {
		page.Fields = append(page.Fields, pageField{Label: privacyPageText(r, "request_status"), Value: request.State + " · " + request.ID})
	}
	page.Cards = []pageCard{{ID: "consents", Title: privacyPageText(r, "consent_history"), Body: []string{privacyPageText(r, "review_consent")}, URL: "/users/consents"}}
	page.SecondaryForm = s.userPrivacyPasskeyForm(r, "/users/data/delete", privacyPageText(r, "request_deletion"), []adminFormField{{Name: "operation", Type: "hidden", Value: "delete"}, {Name: "password", Label: privacyPageText(r, "current_password"), Type: "password", Required: true}, {Name: "second_factor_type", Label: privacyPageText(r, "second_factor"), Options: []formOption{{Value: "", Label: privacyPageText(r, "no_second_factor")}, {Value: "totp", Label: privacyPageText(r, "authenticator_code")}, {Value: "recovery_key", Label: privacyPageText(r, "recovery_key")}, {Value: "passkey", Label: privacyPageText(r, "passkey")}}}, {Name: "second_factor_proof", Label: privacyPageText(r, "second_factor_proof"), Type: "password"}, {Name: "challenge_id", Type: "hidden"}, {Name: "confirm", Label: privacyPageText(r, "confirm_delete"), Required: true}})
	s.renderPage(w, r, "preferences", page)
}

func (s *Server) handleUserPrivacyRequestPage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok || s.db == nil {
		s.writeFailure(w, r, http.StatusForbidden, privacyPageText(r, "account_unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	request, err := s.db.GetPrivacyRequestForUser(ctx, chi.URLParam(r, "request_id"), principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, privacyPageText(r, "request_not_found"))
		return
	}
	page := pageData{Title: privacyPageText(r, "request_title"), Lead: privacyPageText(r, "request_lead"), Parent: "/users/data/export", ParentLabel: privacyPageText(r, "title_data"), SectionTitle: privacyPageText(r, "request_status"), Fields: []pageField{{Label: privacyPageText(r, "request_id"), Value: request.ID}, {Label: privacyPageText(r, "request_type"), Value: request.Kind}, {Label: privacyPageText(r, "status"), Value: request.State}, {Label: privacyPageText(r, "created"), Value: s.formatPageTime(r, time.Unix(request.CreatedAt, 0), false)}}}
	if request.State == "ready" {
		page.Cards = append(page.Cards, pageCard{ID: "download", Title: privacyPageText(r, "download_export"), Body: []string{privacyPageText(r, "export_ready")}, URL: "/users/data/export/" + url.PathEscape(request.ID)})
	}
	if request.Kind == "delete" && request.State == "queued" {
		page.SecondaryForm = s.userPrivacyPasskeyForm(r, "/users/data/delete/"+url.PathEscape(request.ID)+"/cancel", privacyPageText(r, "cancel_deletion"), []adminFormField{{Name: "password", Label: privacyPageText(r, "current_password"), Type: "password", Required: true}, {Name: "second_factor_type", Label: privacyPageText(r, "second_factor"), Options: []formOption{{Value: "", Label: privacyPageText(r, "no_second_factor")}, {Value: "totp", Label: privacyPageText(r, "authenticator_code")}, {Value: "recovery_key", Label: privacyPageText(r, "recovery_key")}, {Value: "passkey", Label: privacyPageText(r, "passkey")}}}, {Name: "second_factor_proof", Label: privacyPageText(r, "second_factor_proof"), Type: "password"}, {Name: "challenge_id", Type: "hidden"}})
	}
	s.renderPage(w, r, "preferences", page)
}

func (s *Server) handleUserPrivacyCancelPage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, privacyPageText(r, "account_unavailable"))
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, privacyPageText(r, "form_expired"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	input := privacyReauthInputFromForm(r)
	if err := s.verifyUserPrivacyIdentity(ctx, r, principal, input); err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, privacyPageText(r, "reauth_required"))
		return
	}
	fingerprint, err := privacyPrincipalFingerprint(r, s.cfg)
	if err != nil || s.db.IssueReauthProof(ctx, principal.ID, fingerprint, time.Now().UTC().Add(privacyProofLifetime).Unix()) != nil || s.consumeUserPrivacyProof(ctx, r, principal) != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, privacyPageText(r, "reauth_required"))
		return
	}
	if err := s.db.CancelPrivacyRequest(ctx, chi.URLParam(r, "request_id"), principal.ID, time.Now().UTC().Unix()); err != nil {
		s.writeFailure(w, r, http.StatusConflict, privacyPageText(r, "cancel_failed"))
		return
	}
	http.Redirect(w, r, "/users/data/export?cancelled=1", http.StatusSeeOther)
}

func (s *Server) handleUserConsentsPage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok || s.db == nil {
		s.writeFailure(w, r, http.StatusForbidden, privacyPageText(r, "account_unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, privacyPageText(r, "form_expired"))
			return
		}
		previousItems, err := s.db.ListUserConsents(ctx, principal.ID)
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, privacyPageText(r, "consent_history_unavailable"))
			return
		}
		previous := map[string]bool{}
		for _, item := range previousItems {
			previous[item.Category] = item.Consented
		}
		preferences, err := config.ParseBool(r.FormValue("preferences"), false)
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, privacyPageText(r, "consent_invalid"))
			return
		}
		analytics, err := config.ParseBool(r.FormValue("analytics"), false)
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, privacyPageText(r, "consent_invalid"))
			return
		}
		if err := s.db.AppendUserConsents(ctx, principal.ID, s.cfg.Server.Privacy.Consent.Policy.Version, map[string]bool{"preferences": preferences, "analytics": analytics}); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, privacyPageText(r, "consent_save_failed"))
			return
		}
		s.auditRequest(r, "compliance.consent_updated", "user", map[string]any{"actor.id": principal.ID, "actor.type": "user", "consents": map[string]bool{"preferences": preferences, "analytics": analytics}, "policy_version": s.cfg.Server.Privacy.Consent.Policy.Version})
		withdrewConsent := previous["preferences"] && !preferences || previous["analytics"] && !analytics
		if withdrewConsent && s.shouldClearSiteDataOnConsentWithdrawal() {
			setClearSiteDataHeader(w)
		}
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	items, err := s.db.ListUserConsents(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, privacyPageText(r, "consent_history_unavailable"))
		return
	}
	latest := map[string]bool{}
	for _, item := range items {
		latest[item.Category] = item.Consented
	}
	if r.URL.Query().Get("saved") == "1" {
		message = privacyPageText(r, "consent_saved")
	}
	page := pageData{Title: privacyPageText(r, "consent_title"), Lead: privacyPageText(r, "consent_lead"), Parent: "/users/data/export", ParentLabel: privacyPageText(r, "title_data"), SectionTitle: privacyPageText(r, "current_choices"), Message: message, Fields: []pageField{{Label: privacyPageText(r, "history_records"), Value: fmt.Sprint(len(items))}}, Form: &adminForm{Action: r.URL.Path, Submit: privacyPageText(r, "save_consent"), Fields: []adminFormField{{Name: "preferences", Label: privacyPageText(r, "preferences"), Type: "checkbox", Checked: latest["preferences"]}, {Name: "analytics", Label: privacyPageText(r, "analytics"), Type: "checkbox", Checked: latest["analytics"]}}}}
	for _, item := range items {
		page.Rows = append(page.Rows, []string{item.Category, fmt.Sprint(item.Consented), item.PolicyVersion, item.Source, s.formatPageTime(r, time.Unix(item.CreatedAt, 0), false)})
	}
	page.Headers = []string{privacyPageText(r, "category"), privacyPageText(r, "granted"), privacyPageText(r, "policy_version"), privacyPageText(r, "source"), privacyPageText(r, "recorded")}
	page.Cards = []pageCard{{ID: "essential", Title: privacyPageText(r, "essential"), Body: []string{privacyPageText(r, "essential_note")}}}
	s.renderPage(w, r, "preferences", page)
}

func (s *Server) handleUserPrivacyCapabilityPage(w http.ResponseWriter, r *http.Request) {
	requestID := chi.URLParam(r, "request_id")
	if s.db == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, privacyPageText(r, "status_unavailable"))
		return
	}
	if r.Method == http.MethodGet {
		if s.db == nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, privacyPageText(r, "status_unavailable"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		request, err := s.db.GetPrivacyRequestByID(ctx, requestID)
		if err != nil || request.Kind != "delete" || request.CapabilityExpiresAt <= time.Now().UTC().Unix() {
			s.writeFailure(w, r, http.StatusNotFound, privacyPageText(r, "status_unavailable"))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		s.renderPage(w, r, "preferences", pageData{Title: privacyPageText(r, "status"), Lead: privacyPageText(r, "enter_capability"), SectionTitle: privacyPageText(r, "check_status"), Form: &adminForm{Action: r.URL.Path, Submit: privacyPageText(r, "check_status"), Fields: []adminFormField{{Name: "capability", Label: privacyPageText(r, "status_capability"), Required: true}}}})
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, privacyPageText(r, "form_expired"))
		return
	}
	capability := r.FormValue("capability")
	if len(capability) < 40 || len(capability) > 100 {
		s.writeFailure(w, r, http.StatusUnauthorized, privacyPageText(r, "capability_invalid"))
		return
	}
	sum := sha256.Sum256([]byte(capability))
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	request, err := s.db.ConsumeDeletionStatusCapability(ctx, requestID, hex.EncodeToString(sum[:]), time.Now().UTC().Unix())
	if err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, privacyPageText(r, "capability_invalid"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if request.State == "completed" && s.shouldClearSiteDataOnAccountDelete() {
		setClearSiteDataHeader(w)
	}
	s.renderPage(w, r, "preferences", pageData{Title: privacyPageText(r, "request_title"), Lead: privacyPageText(r, "capability_consumed"), SectionTitle: privacyPageText(r, "final_status"), Fields: []pageField{{Label: privacyPageText(r, "request_id"), Value: request.ID}, {Label: privacyPageText(r, "status"), Value: request.State}, {Label: privacyPageText(r, "completed"), Value: s.formatPageTime(r, time.Unix(request.TerminalAt, 0), false)}}})
}

func (s *Server) createUserPrivacyRequest(ctx context.Context, principal Principal, kind string) (database.PrivacyRequest, error) {
	requestID, err := privacyUUID()
	if err != nil {
		return database.PrivacyRequest{}, err
	}
	subjectID, err := randomOpaqueID(32)
	if err != nil {
		return database.PrivacyRequest{}, err
	}
	now := time.Now().UTC()
	request, _, err := s.db.CreatePrivacyRequest(ctx, database.PrivacyRequestInput{ID: requestID, UserID: principal.ID, SubjectID: subjectID, Kind: kind, CreatedAt: now.Unix(), AvailableAt: now.Unix()})
	return request, err
}

func (s *Server) createUserDeletionRequest(ctx context.Context, principal Principal) (string, database.PrivacyRequest, error) {
	requestID, err := privacyUUID()
	if err != nil {
		return "", database.PrivacyRequest{}, err
	}
	subjectID, err := randomOpaqueID(32)
	if err != nil {
		return "", database.PrivacyRequest{}, err
	}
	capabilityBytes := make([]byte, 32)
	if _, err := rand.Read(capabilityBytes); err != nil {
		return "", database.PrivacyRequest{}, err
	}
	capability := hex.EncodeToString(capabilityBytes)
	hash := sha256.Sum256([]byte(capability))
	now := time.Now().UTC()
	request, existing, err := s.db.CreatePrivacyRequest(ctx, database.PrivacyRequestInput{ID: requestID, UserID: principal.ID, SubjectID: subjectID, Kind: "delete", CreatedAt: now.Unix(), AvailableAt: now.Add(privacyDeleteCooling).Unix(), StatusCapabilityHash: hex.EncodeToString(hash[:])})
	if err != nil {
		return "", database.PrivacyRequest{}, err
	}
	if existing {
		return "", request, nil
	}
	return capability, request, nil
}

func privacyUUID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	encoded := hex.EncodeToString(value[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

func (s *Server) userOwnedOrganizations(ctx context.Context, userID int64) ([]string, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return nil, errors.New("organization database is unavailable")
	}
	var slugs []string
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT slug FROM orgs WHERE owner_id=? ORDER BY slug`), []any{userID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var slug string
			if err := rows.Scan(&slug); err != nil {
				return err
			}
			slugs = append(slugs, slug)
		}
		return rows.Err()
	})
	return slugs, err
}

func (s *Server) downloadUserPrivacyExportAPI(w http.ResponseWriter, r *http.Request, ctx context.Context, principal Principal) {
	request, err := s.db.GetPrivacyRequestForUser(ctx, chi.URLParam(r, "export_id"), principal.ID)
	if err != nil || request.Kind != "export" || request.State != "ready" {
		writePrivacyAPIError(w, http.StatusNotFound, "NOT_FOUND", "Data export not found.")
		return
	}
	s.writePrivacyExport(w, r, request)
}

func (s *Server) handleUserPrivacyExportDownload(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok || s.db == nil {
		s.writeFailure(w, r, http.StatusNotFound, privacyPageText(r, "request_not_found"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	request, err := s.db.GetPrivacyRequestForUser(ctx, chi.URLParam(r, "id"), principal.ID)
	if err != nil || request.Kind != "export" || request.State != "ready" {
		s.writeFailure(w, r, http.StatusNotFound, privacyPageText(r, "request_not_found"))
		return
	}
	s.writePrivacyExport(w, r, request)
}

func (s *Server) writePrivacyExport(w http.ResponseWriter, r *http.Request, request database.PrivacyRequest) {
	w.Header().Set("Cache-Control", "no-store")
	path, err := s.privacyExportPath(request.ID)
	if err != nil || path != request.ExportPath {
		http.Error(w, privacyPageText(r, "export_unavailable"), http.StatusNotFound)
		return
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		http.Error(w, privacyPageText(r, "export_unavailable"), http.StatusNotFound)
		return
	}
	file, err := os.Open(path)
	if err != nil {
		http.Error(w, privacyPageText(r, "export_unavailable"), http.StatusNotFound)
		return
	}
	contents, readErr := io.ReadAll(io.LimitReader(file, 128<<20))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		http.Error(w, privacyPageText(r, "export_unavailable"), http.StatusInternalServerError)
		return
	}
	plain, err := s.decryptStoredSecret(r.Context(), string(contents), "privacy_exports", request.ID, func(_ context.Context, expected, replacement string) error {
		currentInfo, err := os.Lstat(path)
		if err != nil || !currentInfo.Mode().IsRegular() || currentInfo.Mode()&os.ModeSymlink != 0 || currentInfo.Size() != int64(len(expected)) || currentInfo.Size() > 128<<20 {
			return errors.New("privacy export changed during key migration")
		}
		currentContents, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(currentContents, []byte(expected)) {
			return errors.New("privacy export changed during key migration")
		}
		return atomicSecurityFile(path, []byte(replacement))
	})
	if err != nil {
		http.Error(w, privacyPageText(r, "export_unavailable"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="postelyra-data-export.json"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.WriteString(w, plain)
}

func (s *Server) privacyExportPath(id string) (string, error) {
	if len(id) != 36 || strings.ContainsAny(id, `/\\`) {
		return "", errors.New("invalid privacy request ID")
	}
	dataDir := paths.GetDefaultPaths().Data
	if s.applicationPaths != nil && s.applicationPaths.Data != "" {
		dataDir = s.applicationPaths.Data
	}
	root, err := filepath.Abs(filepath.Join(dataDir, "privacy-exports"))
	if err != nil {
		return "", err
	}
	path, err := filepath.Abs(filepath.Join(root, id+".json.enc"))
	if err != nil || filepath.Dir(path) != root {
		return "", errors.New("invalid privacy export path")
	}
	return path, nil
}

func privacyRequestResponse(request database.PrivacyRequest) map[string]any {
	return map[string]any{"request_id": request.ID, "kind": request.Kind, "status": request.State, "created_at": time.Unix(request.CreatedAt, 0).UTC().Format(time.RFC3339), "available_at": time.Unix(request.AvailableAt, 0).UTC().Format(time.RFC3339), "ready_at": unixTimeString(request.ReadyAt), "terminal_at": unixTimeString(request.TerminalAt), "file_size": request.FileSize, "error_code": request.ErrorCode}
}

func unixTimeString(value int64) string {
	if value <= 0 {
		return ""
	}
	return time.Unix(value, 0).UTC().Format(time.RFC3339)
}

func writePrivacyRequestError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, database.ErrPrivacyRequestNotFound):
		writePrivacyAPIError(w, http.StatusNotFound, "NOT_FOUND", "Data request not found.")
	case errors.Is(err, database.ErrPrivacyRequestConflict):
		writePrivacyAPIError(w, http.StatusConflict, "REQUEST_CONFLICT", "The data request is no longer in a cancellable state.")
	default:
		writePrivacyAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The privacy request could not be completed.")
	}
}

func writePrivacyAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": code, "message": message})
}

func (s *Server) runPrivacyRequestWorker(ctx context.Context) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return errors.New("privacy request database is unavailable")
	}
	now := time.Now().UTC()
	if _, err := s.db.RecoverStalePrivacyRequests(ctx, now.Unix(), now.Add(-privacyWorkerLostAfter).Unix(), 3); err != nil {
		return fmt.Errorf("recover abandoned privacy requests: %w", err)
	}
	workerID, err := randomOpaqueID(16)
	if err != nil {
		return err
	}
	requests, err := s.db.ClaimPrivacyRequests(ctx, workerID, now.Unix(), 10)
	if err != nil {
		return fmt.Errorf("claim privacy requests: %w", err)
	}
	var failures []string
	for _, request := range requests {
		if err := s.processPrivacyRequest(ctx, workerID, request); err != nil {
			code := "processing_failed"
			if errors.Is(err, errPrivacyOwnerConflict) {
				code = "organization_ownership_required"
			}
			if markErr := s.db.MarkPrivacyRequestFailed(ctx, request.ID, workerID, code, time.Now().UTC().Unix()); markErr != nil {
				failures = append(failures, markErr.Error())
			}
		}
	}
	if err := s.runPrivacyCleanupOutbox(ctx); err != nil {
		failures = append(failures, err.Error())
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

var errPrivacyOwnerConflict = errors.New("privacy subject owns an organization")

func (s *Server) processPrivacyRequest(ctx context.Context, workerID string, request database.PrivacyRequest) error {
	if request.UserID == nil {
		return errors.New("privacy request owner is unavailable")
	}
	if request.Kind == "export" {
		payload, err := s.buildUserPrivacyExport(ctx, *request.UserID)
		if err != nil {
			return err
		}
		plain, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		encrypted, err := config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, string(plain))
		if err != nil {
			return errors.New("privacy export encryption is unavailable")
		}
		path, err := s.privacyExportPath(request.ID)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
			return err
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, writeErr := io.WriteString(file, encrypted)
		closeErr := file.Close()
		if writeErr != nil {
			_ = os.Remove(path)
			return writeErr
		}
		if closeErr != nil {
			_ = os.Remove(path)
			return closeErr
		}
		if err := os.Chmod(path, 0600); err != nil {
			_ = os.Remove(path)
			return err
		}
		if err := s.db.MarkPrivacyRequestReady(ctx, request.ID, workerID, path, int64(len(encrypted)), time.Now().UTC().Unix()); err != nil {
			_ = os.Remove(path)
			return err
		}
		logger.Audit("compliance.data_export_completed", "system", map[string]any{"source": "scheduler", "subject_id": request.SubjectID, "request_id": request.ID, "state": "ready", "file_size": len(encrypted), "completed_at": time.Now().UTC().Format(time.RFC3339)})
		return nil
	}
	if request.Kind != "delete" {
		return errors.New("unsupported privacy request kind")
	}
	owned, err := s.userOwnedOrganizations(ctx, *request.UserID)
	if err != nil {
		return fmt.Errorf("check organization ownership: %w", err)
	}
	if len(owned) > 0 {
		return errPrivacyOwnerConflict
	}
	err = s.db.CompletePrivacyDeletion(ctx, request.ID, workerID, time.Now().UTC().Unix(), func(tx *sql.Tx, userID int64) error {
		var ownedOrganizations int
		if err := tx.QueryRowContext(ctx, s.db.Bind(`SELECT COUNT(*) FROM orgs WHERE owner_id=?`), userID).Scan(&ownedOrganizations); err != nil {
			return fmt.Errorf("recheck organization ownership in deletion transaction: %w", err)
		}
		if ownedOrganizations > 0 {
			return errPrivacyOwnerConflict
		}
		rows, err := tx.QueryContext(ctx, s.db.Bind(`SELECT id,export_path FROM privacy_requests WHERE user_id=? AND kind='export' AND state='ready' AND export_path<>''`), userID)
		if err != nil {
			return fmt.Errorf("list ready exports for deletion: %w", err)
		}
		type exportReference struct{ id, path string }
		references := make([]exportReference, 0)
		for rows.Next() {
			var reference exportReference
			if err := rows.Scan(&reference.id, &reference.path); err != nil {
				_ = rows.Close()
				return err
			}
			references = append(references, reference)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, reference := range references {
			path, err := s.privacyExportPath(reference.id)
			if err != nil || path != reference.path {
				return errors.New("stored privacy export path failed validation")
			}
			encrypted, err := config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, path)
			if err != nil {
				return errors.New("privacy cleanup reference encryption is unavailable")
			}
			outboxID, err := randomOpaqueID(16)
			if err != nil {
				return err
			}
			now := time.Now().UTC().Unix()
			if _, err := tx.ExecContext(ctx, s.db.Bind(`INSERT INTO privacy_cleanup_outbox (id,request_id,subject_ref,target_kind,target,action,reference_enc,next_attempt_at,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)`), outboxID, request.ID, request.SubjectID, "file", "users.privacy_requests.export_path", "remove_file", encrypted, now, now, now); err != nil {
				return fmt.Errorf("enqueue privacy export cleanup: %w", err)
			}
		}
		return s.deletePrivacySubjectRows(ctx, tx, request.ID, request.SubjectID, userID)
	})
	if err != nil {
		return err
	}
	var remaining int
	if err := s.db.ReadUsersRow(ctx, `SELECT COUNT(*) FROM privacy_cleanup_outbox WHERE request_id=?`, []any{request.ID}, &remaining); err != nil {
		return err
	}
	if remaining == 0 {
		logger.Audit("compliance.data_deletion_completed", "system", map[string]any{"source": "scheduler", "subject_id": request.SubjectID, "request_id": request.ID, "state": "completed", "completed_at": time.Now().UTC().Format(time.RFC3339)})
	}
	return nil
}

func (s *Server) runPrivacyCleanupOutbox(ctx context.Context) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return errors.New("privacy cleanup database is unavailable")
	}
	now := time.Now().UTC()
	items, err := s.db.ListDuePrivacyCleanup(ctx, now.Unix(), 50)
	if err != nil {
		return err
	}
	var failures []string
	for _, item := range items {
		validTarget := item.TargetKind == "file" && ((item.Action == "remove_file" && (item.Target == "users.privacy_requests.export_path" || item.Target == "users.mail_archived_messages.storage_path")) || (item.Action == "remove_avatar_variants" && item.Target == "users.users.avatar_url"))
		if !validTarget {
			attempts, retryErr := s.db.RetryPrivacyCleanup(ctx, item.ID, "unsupported_target", now.Unix(), now.Add(time.Duration(item.Attempts+1)*time.Minute).Unix())
			if retryErr != nil {
				failures = append(failures, retryErr.Error())
			} else if attempts == 3 {
				logger.Error("privacy cleanup failed after 3 attempts for registered target")
			}
			continue
		}
		path, err := s.decryptPrivacyCleanupReference(ctx, item)
		if err == nil {
			if item.Action == "remove_avatar_variants" {
				err = s.removePrivacyUserAvatarVariants(path)
			} else {
				validated := ""
				if item.Target == "users.privacy_requests.export_path" {
					requestID := strings.TrimSuffix(filepath.Base(path), ".json.enc")
					var pathErr error
					validated, pathErr = s.privacyExportPath(requestID)
					if pathErr != nil || validated != path {
						pathErr = errors.New("privacy cleanup file path failed validation")
					}
					err = pathErr
				} else {
					validated, err = s.validatedPrivacyArchivePath(path)
				}
				if err == nil {
					if removeErr := os.Remove(validated); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
						err = removeErr
					}
				}
			}
		}
		if err != nil {
			attempts, retryErr := s.db.RetryPrivacyCleanup(ctx, item.ID, "cleanup_failed", now.Unix(), now.Add(time.Duration(item.Attempts+1)*time.Minute).Unix())
			if retryErr != nil {
				failures = append(failures, retryErr.Error())
			} else if attempts == 3 {
				logger.Error("privacy cleanup failed for registered file target")
			}
			continue
		}
		if err := s.db.CompletePrivacyCleanup(ctx, item.ID, now.Unix()); err != nil {
			failures = append(failures, err.Error())
			continue
		}
		request, err := s.db.GetPrivacyRequestByID(ctx, item.RequestID)
		if err == nil && request.State == "completed" {
			logger.Audit("compliance.data_deletion_completed", "system", map[string]any{"source": "scheduler", "subject_id": item.SubjectRef, "request_id": item.RequestID, "state": "completed", "completed_at": now.Format(time.RFC3339)})
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

func (s *Server) removePrivacyUserAvatarVariants(reference string) error {
	const prefix = "/uploads/avatars/user_"
	const suffix = "_original.png"
	if !strings.HasPrefix(reference, prefix) || !strings.HasSuffix(reference, suffix) {
		return errors.New("privacy avatar reference failed validation")
	}
	ownerIDText := strings.TrimSuffix(strings.TrimPrefix(reference, prefix), suffix)
	ownerID, err := strconv.ParseInt(ownerIDText, 10, 64)
	if err != nil || ownerID < 1 || strconv.FormatInt(ownerID, 10) != ownerIDText {
		return errors.New("privacy avatar reference failed validation")
	}
	dataDirectory := paths.GetDefaultPaths().Data
	if s.applicationPaths != nil && strings.TrimSpace(s.applicationPaths.Data) != "" {
		dataDirectory = s.applicationPaths.Data
	}
	root, err := filepath.Abs(dataDirectory)
	if err != nil {
		return errors.New("privacy avatar data directory is invalid")
	}
	root, err = filepath.EvalSymlinks(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("privacy avatar data directory is unavailable")
	}
	directory := filepath.Join(root, "avatars")
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("privacy avatar directory is not a regular directory")
	}
	resolvedDirectory, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return errors.New("privacy avatar directory is unavailable")
	}
	relative, err := filepath.Rel(root, resolvedDirectory)
	if err != nil || relative != "avatars" {
		return errors.New("privacy avatar directory is outside the application data directory")
	}
	for _, size := range []string{"original", "256", "128", "64", "32"} {
		filename := filepath.Join(resolvedDirectory, fmt.Sprintf("user_%d_%s.png", ownerID, size))
		if err := os.Remove(filename); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s *Server) validatedPrivacyArchivePath(reference string) (string, error) {
	if s.applicationPaths == nil || s.applicationPaths.Data == "" || strings.TrimSpace(reference) == "" {
		return "", errors.New("privacy archive path is unavailable")
	}
	root, err := filepath.Abs(s.applicationPaths.Data)
	if err != nil {
		return "", errors.New("privacy archive root is invalid")
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", errors.New("privacy archive root is unavailable")
	}
	path := reference
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return "", errors.New("privacy archive path is invalid")
	}
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return "", errors.New("privacy archive path is outside the data directory")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return path, nil
	}
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", errors.New("privacy archive reference points to a directory")
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", errors.New("privacy archive parent is unavailable")
	}
	resolvedRelative, err := filepath.Rel(root, parent)
	if err != nil || resolvedRelative == ".." || strings.HasPrefix(resolvedRelative, ".."+string(filepath.Separator)) || filepath.IsAbs(resolvedRelative) {
		return "", errors.New("privacy archive parent is outside the data directory")
	}
	return path, nil
}

func (s *Server) enqueueRegisteredPrivacyReferences(ctx context.Context, tx *sql.Tx, requestID, subjectRef string, userID int64) error {
	for _, entry := range database.UserPrivacyOwnership {
		if entry.ReferenceColumn == "" {
			continue
		}
		if entry.ReferenceKind == "" || entry.ReferenceAction == "" {
			return fmt.Errorf("privacy ownership entry %s has incomplete reference cleanup metadata", entry.Table)
		}
		statement := `SELECT DISTINCT ` + entry.ReferenceColumn + ` FROM ` + entry.Table + ` WHERE ` + entry.OwnerPredicate + ` AND ` + entry.ReferenceColumn + ` IS NOT NULL AND ` + entry.ReferenceColumn + `<>''`
		arguments := make([]any, strings.Count(entry.OwnerPredicate, "?"))
		for index := range arguments {
			arguments[index] = userID
		}
		rows, err := tx.QueryContext(ctx, s.db.Bind(statement), arguments...)
		if err != nil {
			return fmt.Errorf("read %s cleanup references: %w", entry.Table, err)
		}
		references := make([]string, 0)
		for rows.Next() {
			var reference string
			if err := rows.Scan(&reference); err != nil {
				_ = rows.Close()
				return err
			}
			references = append(references, reference)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, reference := range references {
			encrypted, err := config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, reference)
			if err != nil {
				return errors.New("privacy cleanup reference encryption is unavailable")
			}
			outboxID, err := randomOpaqueID(16)
			if err != nil {
				return err
			}
			now := time.Now().UTC().Unix()
			target := "users." + entry.Table + "." + entry.ReferenceColumn
			if _, err := tx.ExecContext(ctx, s.db.Bind(`INSERT INTO privacy_cleanup_outbox (id,request_id,subject_ref,target_kind,target,action,reference_enc,next_attempt_at,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)`), outboxID, requestID, subjectRef, entry.ReferenceKind, target, entry.ReferenceAction, encrypted, now, now, now); err != nil {
				return fmt.Errorf("enqueue %s cleanup: %w", target, err)
			}
		}
	}
	return nil
}

func (s *Server) deletePrivacySubjectRows(ctx context.Context, tx *sql.Tx, requestID, subjectRef string, userID int64) error {
	var username string
	if err := tx.QueryRowContext(ctx, s.db.Bind(`SELECT username FROM users WHERE id=?`), userID).Scan(&username); err != nil {
		return fmt.Errorf("read account identity for cleanup: %w", err)
	}
	if err := s.enqueueRegisteredPrivacyReferences(ctx, tx, requestID, subjectRef, userID); err != nil {
		return err
	}
	for _, entry := range database.UserPrivacyOwnership {
		for _, statement := range entry.DeleteStatements {
			arguments := make([]any, strings.Count(statement, "?"))
			for index := range arguments {
				arguments[index] = userID
			}
			if entry.Table == "agents" {
				for index := range arguments {
					arguments[index] = strconv.FormatInt(userID, 10)
				}
			}
			if _, err := tx.ExecContext(ctx, s.db.Bind(statement), arguments...); err != nil {
				return fmt.Errorf("remove account-owned %s data: %w", entry.Table, err)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, s.db.Bind(`DELETE FROM invites WHERE lower(username)=lower(?)`), username); err != nil {
		return fmt.Errorf("remove account invitations: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.db.Bind(`DELETE FROM user_org_names WHERE lower(name)=lower(?) AND identity_type='user'`), username); err != nil {
		return fmt.Errorf("remove account name mapping: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.db.Bind(`DELETE FROM users WHERE id=?`), userID); err != nil {
		return fmt.Errorf("remove user account: %w", err)
	}
	return nil
}

func (s *Server) decryptPrivacyCleanupReference(ctx context.Context, item database.PrivacyCleanup) (string, error) {
	plaintext, err := config.DecryptSecret(s.cfg.Server.Security.EncryptionKey, item.ReferenceEnc)
	if err == nil {
		return plaintext, nil
	}
	previousKey, available, previousErr := s.db.LoadPreviousEncryptionKey(ctx, s.cfg.Server.Security.EncryptionKey, time.Now().UTC())
	if previousErr != nil || !available {
		return "", errors.New("privacy cleanup reference could not be decrypted")
	}
	plaintext, err = config.DecryptSecret(previousKey, item.ReferenceEnc)
	if err != nil {
		return "", errors.New("privacy cleanup reference could not be decrypted")
	}
	replacement, err := config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, plaintext)
	if err != nil {
		return "", err
	}
	result, err := s.db.WriteUsersExec(ctx, `UPDATE privacy_cleanup_outbox SET reference_enc=?,updated_at=? WHERE id=? AND reference_enc=?`, replacement, time.Now().UTC().Unix(), item.ID, item.ReferenceEnc)
	if err != nil {
		return "", err
	}
	updated, err := result.RowsAffected()
	if err != nil || updated != 1 {
		return "", errors.New("privacy cleanup reference changed during key migration")
	}
	return plaintext, nil
}

func (s *Server) cleanupPrivacyRequests(ctx context.Context) error {
	if s.db == nil || !s.db.HasUsersStore() {
		return errors.New("privacy request database is unavailable")
	}
	now := time.Now().UTC()
	exports, err := s.db.ListExpiredPrivacyExports(ctx, now.Add(-privacyExportLifetime).Unix(), 100)
	if err != nil {
		return err
	}
	for _, request := range exports {
		path, pathErr := s.privacyExportPath(request.ID)
		if pathErr != nil || (request.ExportPath != "" && path != request.ExportPath) {
			return errors.New("privacy export path failed validation")
		}
		if _, statErr := os.Lstat(path); statErr == nil {
			if err := os.Remove(path); err != nil {
				return fmt.Errorf("remove expired privacy export: %w", err)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
		if err := s.db.MarkPrivacyExportExpired(ctx, request.ID, now.Unix()); err != nil {
			return err
		}
	}
	_, err = s.db.PruneTerminalPrivacyRequests(ctx, now.Add(-privacyRequestLifetime).Unix(), 500)
	return err
}

func (s *Server) buildUserPrivacyExport(ctx context.Context, userID int64) (userPrivacyExport, error) {
	if userID < 1 || s.db == nil || !s.db.HasUsersStore() {
		return userPrivacyExport{}, errors.New("privacy export account is unavailable")
	}
	var profile map[string]any
	assets := make([]map[string]any, 0)
	err := s.db.ReadUsers(ctx, func(query database.ReadQuerier) error {
		var username, displayName, bio, location, website, avatarType, avatarURL, visibility, timezone string
		var verified bool
		var createdAt int64
		err := query.QueryRowContext(ctx, s.db.Bind(`SELECT username,COALESCE(display_name,''),COALESCE(bio,''),COALESCE(location,''),COALESCE(website,''),avatar_type,COALESCE(avatar_url,''),visibility,COALESCE(timezone,''),verified,created_at FROM users WHERE id=? AND enabled=1`), userID).Scan(&username, &displayName, &bio, &location, &website, &avatarType, &avatarURL, &visibility, &timezone, &verified, &createdAt)
		if err != nil {
			return err
		}
		profile = map[string]any{"username": username, "display_name": displayName, "bio": bio, "location": location, "website": website, "avatar_type": avatarType, "avatar_url": avatarURL, "visibility": visibility, "timezone": timezone, "verified": verified, "created_at": time.Unix(createdAt, 0).UTC().Format(time.RFC3339)}
		if avatarType == "upload" && avatarURL != "" {
			assets = append(assets, map[string]any{"kind": "profile_avatar", "url": avatarURL})
		}
		return nil
	})
	if err != nil {
		return userPrivacyExport{}, err
	}
	consents, err := s.db.ListUserConsents(ctx, userID)
	if err != nil {
		return userPrivacyExport{}, err
	}
	preferences := map[string]any{}
	err = s.db.ReadUsers(ctx, func(query database.ReadQuerier) error {
		var showEmail, showActivity, showOrgs, searchable bool
		var emailSecurity, emailMentions, emailUpdates, pushEnabled, pushMentions, reduceMotion bool
		var emailDigest, notifications, theme, fontSize, dateFormat, timeFormat string
		var createdAt, updatedAt int64
		statement := `SELECT show_email,show_activity,show_orgs,searchable,email_security,email_mentions,email_updates,email_digest,push_enabled,push_mentions,notifications,theme,font_size,reduce_motion,date_format,time_format,created_at,updated_at FROM user_preferences WHERE user_id=?`
		err := query.QueryRowContext(ctx, s.db.Bind(statement), userID).Scan(&showEmail, &showActivity, &showOrgs, &searchable, &emailSecurity, &emailMentions, &emailUpdates, &emailDigest, &pushEnabled, &pushMentions, &notifications, &theme, &fontSize, &reduceMotion, &dateFormat, &timeFormat, &createdAt, &updatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			preferences = map[string]any{}
			return nil
		}
		if err != nil {
			return err
		}
		preferences = map[string]any{"show_email": showEmail, "show_activity": showActivity, "show_orgs": showOrgs, "searchable": searchable, "email_security": emailSecurity, "email_mentions": emailMentions, "email_updates": emailUpdates, "email_digest": emailDigest, "push_enabled": pushEnabled, "push_mentions": pushMentions, "notifications": json.RawMessage(notifications), "theme": theme, "font_size": fontSize, "reduce_motion": reduceMotion, "date_format": dateFormat, "time_format": timeFormat, "created_at": time.Unix(createdAt, 0).UTC().Format(time.RFC3339), "updated_at": time.Unix(updatedAt, 0).UTC().Format(time.RFC3339)}
		return nil
	})
	if err != nil {
		return userPrivacyExport{}, err
	}
	owned, err := s.userPrivacyOwnedResources(ctx, userID)
	if err != nil {
		return userPrivacyExport{}, err
	}
	return userPrivacyExport{Format: 1, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Profile: profile, Consents: consents, Preferences: preferences, Assets: assets, Owned: owned}, nil
}

func (s *Server) userPrivacyOwnedResources(ctx context.Context, userID int64) (map[string][]map[string]any, error) {
	result := make(map[string][]map[string]any)
	for _, item := range database.UserPrivacyOwnership {
		if !item.Export || item.ExportQuery == "" {
			continue
		}
		var ownerID any = userID
		if item.Table == "agents" {
			ownerID = strconv.FormatInt(userID, 10)
		}
		argumentCount := item.ExportArgCount
		if argumentCount == 0 {
			argumentCount = 1
		}
		arguments := make([]any, argumentCount)
		for index := range arguments {
			arguments[index] = ownerID
		}
		rowsData := make([]map[string]any, 0)
		err := s.db.ReadUsers(ctx, func(query database.ReadQuerier) error {
			rows, err := query.QueryContext(ctx, s.db.Bind(item.ExportQuery), arguments...)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				values := make([]any, len(item.ExportFields))
				destinations := make([]any, len(item.ExportFields))
				for index := range values {
					destinations[index] = &values[index]
				}
				if err := rows.Scan(destinations...); err != nil {
					return err
				}
				entry := make(map[string]any, len(item.ExportFields))
				for index, field := range item.ExportFields {
					entry[field] = values[index]
				}
				rowsData = append(rowsData, entry)
			}
			return rows.Err()
		})
		if err != nil {
			return nil, fmt.Errorf("export user-owned %s: %w", item.Table, err)
		}
		result[item.Table] = rowsData
	}
	return result, nil
}
