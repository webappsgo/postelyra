package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/auth"
)

type externalAPIExchangeRequest struct {
	RequestID string `json:"request_id"`
	Code      string `json:"code"`
}

func (s *Server) revokeExternalAdminProviderAccess(ctx context.Context, source string, accountID int64) error {
	if s.db == nil || !s.db.HasUsersStore() || !s.db.HasServerStore() || source == "" || accountID < 1 {
		return errors.New("external administrator credential storage is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := usersExec(ctx, s.db, s.externalAuthQuery(`DELETE FROM tokens WHERE owner_type='admin' AND owner_id=? AND source=?`), accountID, source); err != nil {
		return err
	}
	if _, err := serverExec(ctx, s.db, s.externalAuthQuery(`DELETE FROM admin_sessions WHERE admin_id=? AND source=?`), accountID, source); err != nil {
		return err
	}
	return nil
}

func (s *Server) beginExternalAPIExchange(ctxRequest *http.Request, provider, requestID string, expiresAt time.Time) error {
	if s.db == nil || !s.db.HasUsersStore() || requestID == "" {
		return errors.New("external API exchange storage is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctxRequest.Context(), 5*time.Second)
	defer cancel()
	now := time.Now().UTC()
	if _, err := usersExec(ctx, s.db, s.externalAuthQuery(`DELETE FROM external_auth_api_exchanges WHERE expires_at<=?`), now.Add(-24*time.Hour).Unix()); err != nil {
		return err
	}
	_, err := usersExec(ctx, s.db, s.externalAuthQuery(`INSERT INTO external_auth_api_exchanges(request_id_hash,provider,status,expires_at,created_at) VALUES(?,?,'pending',?,?)`), externalValueHash(requestID), provider, expiresAt.UTC().Unix(), now.Unix())
	return err
}

func (s *Server) completeExternalAPIExchange(ctxRequest *http.Request, requestIDHash, provider, accountKind string, accountID int64, samlMetadata ...auth.ExternalSessionMetadata) error {
	if requestIDHash == "" {
		return nil
	}
	if s.db == nil || !s.db.HasUsersStore() || accountID < 1 || (accountKind != "admin" && accountKind != "user") {
		return errors.New("external API exchange identity is invalid")
	}
	ctx, cancel := context.WithTimeout(ctxRequest.Context(), 5*time.Second)
	defer cancel()
	code, err := randomExternalValue(32)
	if err != nil {
		return err
	}
	metadata := auth.ExternalSessionMetadata{}
	if len(samlMetadata) > 0 {
		metadata = samlMetadata[0]
	}
	result, err := usersExec(ctx, s.db, s.externalAuthQuery(`UPDATE external_auth_api_exchanges SET status='complete',code_hash=?,account_kind=?,account_id=?,saml_name_id=?,saml_session_index=? WHERE request_id_hash=? AND provider=? AND status='pending' AND expires_at>?`), externalValueHash(code), accountKind, accountID, metadata.SAMLNameID, metadata.SAMLSessionIndex, requestIDHash, provider, time.Now().UTC().Unix())
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("external API exchange expired or was already completed")
	}
	return nil
}

func (s *Server) failExternalAPIExchange(ctxRequest *http.Request, requestIDHash, provider string) error {
	if requestIDHash == "" {
		return nil
	}
	if s.db == nil || !s.db.HasUsersStore() {
		return errors.New("external API exchange storage is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctxRequest.Context(), 5*time.Second)
	defer cancel()
	_, err := usersExec(ctx, s.db, s.externalAuthQuery(`UPDATE external_auth_api_exchanges SET status='failed' WHERE request_id_hash=? AND provider=? AND status='pending'`), requestIDHash, provider)
	return err
}

func (s *Server) renderExternalAPICompletion(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.renderPage(w, r, "about", pageData{Title: "Sign-in complete", Description: "Authentication is complete.", Lead: "Return to your app to finish signing in."})
}

func (s *Server) exchangeExternalOIDCAPI(w http.ResponseWriter, r *http.Request) {
	s.exchangeExternalLoginAPI(w, r, "oidc")
}

func (s *Server) exchangeExternalSAMLAPI(w http.ResponseWriter, r *http.Request) {
	s.exchangeExternalLoginAPI(w, r, "saml")
}

func (s *Server) exchangeExternalLoginAPI(w http.ResponseWriter, r *http.Request, family string) {
	w.Header().Set("Cache-Control", "no-store")
	name := chi.URLParam(r, "provider")
	provider := family + ":" + name
	providerEnabled := false
	switch family {
	case "oidc":
		_, providerEnabled = s.enabledOIDCProvider(name)
	case "saml":
		_, providerEnabled = s.enabledSAMLProvider(name)
	}
	if !configProviderName(name) {
		writeProfileAPIError(w, http.StatusBadRequest, "External sign-in request is invalid.")
		return
	}
	if !providerEnabled {
		writeProfileAPIError(w, http.StatusNotFound, "The identity provider is unavailable.")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input externalAPIExchangeRequest
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || len(input.RequestID) > 128 || len(input.Code) > 128 || input.RequestID == "" {
		writeProfileAPIError(w, http.StatusBadRequest, "External sign-in request is invalid.")
		return
	}
	hash := externalValueHash(input.RequestID)
	var storedProvider, status, codeHash, kind, samlNameID, samlSessionIndex string
	var accountID, expiresAt int64
	query := s.externalAuthQuery(`SELECT provider,status,code_hash,account_kind,account_id,expires_at,saml_name_id,saml_session_index FROM external_auth_api_exchanges WHERE request_id_hash=?`)
	err := usersRow(r.Context(), s.db, query, hash).Scan(&storedProvider, &status, &codeHash, &kind, &accountID, &expiresAt, &samlNameID, &samlSessionIndex)
	if errors.Is(err, sql.ErrNoRows) {
		writeProfileAPIError(w, http.StatusBadRequest, "External sign-in request is invalid.")
		return
	}
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
		return
	}
	if expiresAt <= time.Now().UTC().Unix() {
		_, _ = usersExec(r.Context(), s.db, s.externalAuthQuery(`DELETE FROM external_auth_api_exchanges WHERE request_id_hash=?`), hash)
		writeProfileAPIError(w, http.StatusGone, "External sign-in request expired. Start again.")
		return
	}
	if storedProvider != provider || status == "consuming" || status == "failed" || (input.Code != "" && (codeHash == "" || externalValueHash(input.Code) != codeHash)) {
		_, _ = usersExec(r.Context(), s.db, s.externalAuthQuery(`DELETE FROM external_auth_api_exchanges WHERE request_id_hash=?`), hash)
		writeProfileAPIError(w, http.StatusBadRequest, "External sign-in request is invalid.")
		return
	}
	if status == "pending" {
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"status": "pending"}})
		return
	}
	if status != "complete" || accountID < 1 || (kind != "admin" && kind != "user") {
		writeProfileAPIError(w, http.StatusBadRequest, "External sign-in request is invalid.")
		return
	}
	result, err := usersExec(r.Context(), s.db, s.externalAuthQuery(`UPDATE external_auth_api_exchanges SET status='consuming' WHERE request_id_hash=? AND provider=? AND status='complete' AND expires_at>?`), hash, provider, time.Now().UTC().Unix())
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
		return
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		writeProfileAPIError(w, http.StatusBadRequest, "External sign-in request is invalid.")
		return
	}
	issuer, ok := s.auth.(externalSessionIssuer)
	if !ok {
		_, _ = usersExec(r.Context(), s.db, s.externalAuthQuery(`DELETE FROM external_auth_api_exchanges WHERE request_id_hash=?`), hash)
		writeProfileAPIError(w, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
		return
	}
	apiRequest := r.Clone(r.Context())
	apiRequest.URL.Path = s.apiBasePath() + "/server/auth/login"
	if samlNameID != "" || samlSessionIndex != "" {
		apiRequest = apiRequest.WithContext(auth.WithExternalSessionMetadata(apiRequest.Context(), auth.ExternalSessionMetadata{SAMLNameID: samlNameID, SAMLSessionIndex: samlSessionIndex}))
	}
	login, err := issuer.CompleteExternalLogin(w, apiRequest, kind, accountID, provider)
	_, deleteErr := usersExec(r.Context(), s.db, s.externalAuthQuery(`DELETE FROM external_auth_api_exchanges WHERE request_id_hash=? AND status='consuming'`), hash)
	if err != nil || deleteErr != nil {
		writeProfileAPIError(w, http.StatusUnauthorized, "External sign-in could not be completed.")
		return
	}
	if strings.HasPrefix(provider, "saml:") {
		s.auditRequestAsAccount(r, "saml.login", kind, accountID, map[string]any{"user_id": accountID, "provider": strings.TrimPrefix(provider, "saml:")})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": login.Token, "requires_2fa": login.Requires2FA, "partial_token": login.PartialToken}})
}

func externalAPIRequestID(r *http.Request) (string, error) {
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		return "", nil
	}
	return randomExternalValue(32)
}
