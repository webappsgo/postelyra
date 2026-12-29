package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/config"
	"golang.org/x/oauth2"
)

type externalOIDCCacheEntry struct {
	provider  *oidc.Provider
	expiresAt time.Time
}

type externalLoginProvider struct {
	Name        string `json:"id"`
	DisplayName string `json:"display_name"`
}

func (s *Server) externalOIDCLoginProviders() []externalLoginProvider {
	if s.cfg == nil || !bool(s.cfg.Server.Auth.OIDC.Enabled) {
		return nil
	}
	providers := make([]externalLoginProvider, 0, len(s.cfg.Server.Auth.OIDC.Providers))
	for _, provider := range s.cfg.Server.Auth.OIDC.Providers {
		if provider.Enabled == nil || !bool(*provider.Enabled) || !configProviderName(provider.Name) {
			continue
		}
		displayName := strings.TrimSpace(provider.DisplayName)
		if displayName == "" {
			displayName = provider.Name
		}
		providers = append(providers, externalLoginProvider{Name: provider.Name, DisplayName: displayName})
	}
	return providers
}

type externalSessionIssuer interface {
	CompleteExternalLogin(http.ResponseWriter, *http.Request, string, int64, string) (auth.ExternalLoginResult, error)
}

var externalOIDCProviderCache = struct {
	sync.Mutex
	items map[string]externalOIDCCacheEntry
}{items: make(map[string]externalOIDCCacheEntry)}

func (s *Server) startExternalOIDCLogin(w http.ResponseWriter, r *http.Request) {
	apiRequestID, err := externalAPIRequestID(r)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
		return
	}
	name := chi.URLParam(r, "provider")
	provider, ok := s.enabledOIDCProvider(name)
	if !ok {
		s.writeFailure(w, r, http.StatusNotFound, "The identity provider is unavailable.")
		return
	}
	state, err := randomExternalValue(32)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
		return
	}
	nonce, err := randomExternalValue(32)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
		return
	}
	verifier, err := randomExternalValue(32)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
		return
	}
	callbackURL := s.BuildURL(r, "/server/auth/oidc/"+name+"/callback")
	if callbackURL == "" {
		s.writeFailure(w, r, http.StatusBadRequest, "The identity provider callback URL is unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	idp, err := externalOIDCProvider(ctx, provider)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The identity provider could not be reached.")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
		return
	}
	expiresAt := time.Now().UTC().Add(5 * time.Minute).Unix()
	stateHash := externalValueHash(state)
	apiRequestHash := ""
	if apiRequestID != "" {
		apiRequestHash = externalValueHash(apiRequestID)
		if err := s.beginExternalAPIExchange(r, "oidc:"+name, apiRequestID, time.Unix(expiresAt, 0)); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
			return
		}
	}
	if _, err := usersExec(ctx, s.db, s.externalAuthQuery(`INSERT INTO external_auth_transactions(state_hash,provider,nonce,code_verifier,api_request_hash,expires_at,created_at) VALUES(?,?,?,?,?,?,?)`), stateHash, "oidc:"+name, nonce, verifier, apiRequestHash, expiresAt, time.Now().UTC().Unix()); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
		return
	}
	if _, err := usersExec(ctx, s.db, s.externalAuthQuery(`DELETE FROM external_auth_transactions WHERE expires_at<=?`), time.Now().UTC().Unix()); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
		return
	}
	scopes := append([]string(nil), provider.Scopes...)
	oauthConfig := oauth2.Config{ClientID: provider.ClientID, ClientSecret: provider.ClientSecret, Endpoint: idp.Endpoint(), RedirectURL: callbackURL, Scopes: scopes}
	options := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)}
	redirectURL := oauthConfig.AuthCodeURL(state, options...)
	if apiRequestID != "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"redirect_url": redirectURL, "request_id": apiRequestID}})
		return
	}
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

func (s *Server) completeExternalOIDCLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	name := chi.URLParam(r, "provider")
	provider, ok := s.enabledOIDCProvider(name)
	if !ok {
		s.writeFailure(w, r, http.StatusNotFound, "The identity provider is unavailable.")
		return
	}
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	providerError := r.URL.Query().Get("error")
	if state == "" || len(state) > 256 || len(code) > 4096 || len(providerError) > 256 {
		s.writeFailure(w, r, http.StatusBadRequest, "External sign-in could not be completed.")
		return
	}
	transaction, err := s.consumeExternalOIDCTransaction(r.Context(), state, name)
	if err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "External sign-in could not be completed.")
		return
	}
	apiExchangeHandled := false
	defer func() {
		if !apiExchangeHandled {
			_ = s.failExternalAPIExchange(r, transaction.APIRequestHash, "oidc:"+name)
		}
	}()
	if providerError != "" {
		s.writeFailure(w, r, http.StatusUnauthorized, "External sign-in was not approved.")
		return
	}
	if code == "" {
		s.writeFailure(w, r, http.StatusBadRequest, "External sign-in could not be completed.")
		return
	}
	callbackURL := s.BuildURL(r, "/server/auth/oidc/"+name+"/callback")
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	idp, err := externalOIDCProvider(ctx, provider)
	if err != nil || callbackURL == "" {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The identity provider could not be reached.")
		return
	}
	oauthConfig := oauth2.Config{ClientID: provider.ClientID, ClientSecret: provider.ClientSecret, Endpoint: idp.Endpoint(), RedirectURL: callbackURL, Scopes: append([]string(nil), provider.Scopes...)}
	token, err := oauthConfig.Exchange(oidc.ClientContext(ctx, externalProviderHTTPClient(issuerAllowsLoopback(provider.Issuer))), code, oauth2.VerifierOption(transaction.CodeVerifier))
	if err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "External sign-in could not be completed.")
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		s.writeFailure(w, r, http.StatusUnauthorized, "External sign-in could not be completed.")
		return
	}
	skew, err := time.ParseDuration(provider.ClockSkew)
	if err != nil {
		skew = 2 * time.Minute
	}
	verifier := idp.VerifierContext(oidc.ClientContext(ctx, externalProviderHTTPClient(issuerAllowsLoopback(provider.Issuer))), &oidc.Config{ClientID: provider.ClientID, Now: func() time.Time { return time.Now().UTC().Add(-skew) }})
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(transaction.Nonce)) != 1 || idToken.Subject == "" || len(idToken.Subject) > 255 || strings.ContainsRune(idToken.Subject, '\x00') {
		s.writeFailure(w, r, http.StatusUnauthorized, "External sign-in could not be completed.")
		return
	}
	now := time.Now().UTC()
	if idToken.Expiry.Before(now.Add(-skew)) || idToken.IssuedAt.After(now.Add(skew)) {
		s.writeFailure(w, r, http.StatusUnauthorized, "External sign-in could not be completed.")
		return
	}
	claims := make(map[string]any)
	if err := idToken.Claims(&claims); err != nil || !validOIDCNumericDate(claims["nbf"], now.Add(skew)) {
		s.writeFailure(w, r, http.StatusUnauthorized, "External sign-in could not be completed.")
		return
	}
	groups := mappedOIDCGroups(claims, provider.ClaimsMapping["groups"])
	source := "oidc:" + name
	accountKind, accountID, err := s.resolveExternalOIDCAccount(r.Context(), r, provider, source, idToken.Subject, groups)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) && bool(provider.AutoRegister) {
			adminMatch, _ := evaluateProviderGroups(provider, groups)
			kind := "user"
			if adminMatch {
				kind = "admin"
			} else if !bool(s.cfg.Server.Users.Enabled) {
				s.writeFailure(w, r, http.StatusUnauthorized, "This external identity is not linked to an enabled account.")
				return
			}
			usernameClaim := provider.ClaimsMapping["username"]
			emailClaim := provider.ClaimsMapping["email"]
			displayClaim := provider.ClaimsMapping["name"]
			candidate := externalOIDCString(claims[usernameClaim])
			email := externalOIDCString(claims[emailClaim])
			if !validEmail(email) {
				email = ""
			}
			displayName := externalOIDCString(claims[displayClaim])
			role := "user"
			if kind == "user" {
				_, role = evaluateProviderGroups(provider, groups)
			}
			if err := s.beginExternalOIDCUsernameSelection(w, r, name, source, idToken.Subject, kind, candidate, email, displayName, groups, role, transaction.APIRequestHash); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
			} else if transaction.APIRequestHash != "" {
				apiExchangeHandled = true
			}
			return
		}
		s.writeFailure(w, r, http.StatusUnauthorized, "This external identity is not linked to an enabled account.")
		return
	}
	if transaction.APIRequestHash != "" {
		if err := s.completeExternalAPIExchange(r, transaction.APIRequestHash, source, accountKind, accountID); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
			return
		}
		apiExchangeHandled = true
		s.renderExternalAPICompletion(w, r)
		return
	}
	issuer, ok := s.auth.(externalSessionIssuer)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
		return
	}
	result, err := issuer.CompleteExternalLogin(w, r, accountKind, accountID, source)
	if err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "External sign-in could not be completed.")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": result.Token, "requires_2fa": result.Requires2FA, "partial_token": result.PartialToken}})
		return
	}
	if result.Requires2FA {
		http.Redirect(w, r, "/server/auth/2fa", http.StatusSeeOther)
		return
	}
	if result.Principal.Kind == "user" {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath, http.StatusSeeOther)
}

type externalOIDCPreSession struct {
	TokenHash        string
	Provider         string
	ExternalID       string
	AccountKind      string
	Username         string
	Email            string
	DisplayName      string
	Groups           string
	Role             string
	APIRequestHash   string
	SAMLNameID       string
	SAMLSessionIndex string
	ExpiresAt        int64
}

func externalOIDCString(value any) string {
	text, _ := value.(string)
	return strings.TrimSpace(text)
}

func externalOIDCNullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func normalizeExternalUsername(candidate, fallback string) string {
	candidate = strings.TrimSpace(strings.TrimPrefix(candidate, "@"))
	if candidate == "" {
		candidate = strings.TrimSpace(strings.TrimPrefix(fallback, "@"))
	}
	if at := strings.IndexByte(candidate, '@'); at >= 0 {
		candidate = candidate[:at]
	}
	candidate = strings.TrimSpace(candidate)
	return candidate
}

func (s *Server) beginExternalOIDCUsernameSelection(w http.ResponseWriter, r *http.Request, provider, source, externalID, kind, candidate, email, displayName string, groups []string, role, apiRequestHash string) error {
	if s.db == nil || !s.db.HasUsersStore() || (kind != "admin" && kind != "user") || externalID == "" {
		return errors.New("external identity storage unavailable")
	}
	fallback := "user"
	if kind == "admin" {
		fallback = "admin"
	}
	candidate = normalizeExternalUsername(candidate, email)
	if candidate == "" {
		candidate = fallback
	}
	groupJSON, err := json.Marshal(groups)
	if err != nil {
		return err
	}
	if len(groupJSON) > 16384 || len(email) > 254 || len(displayName) > 512 || len(candidate) > 256 {
		return errors.New("external identity claims exceed limits")
	}
	suggestion, err := s.availableExternalUsername(r.Context(), candidate, kind)
	if err != nil {
		return err
	}
	secret, err := randomExternalValue(32)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	metadata := auth.ExternalSessionMetadataFromContext(r.Context())
	if _, err := usersExec(r.Context(), s.db, s.externalAuthQuery(`DELETE FROM external_auth_pre_sessions WHERE expires_at<=?`), now.Unix()); err != nil {
		return err
	}
	_, err = usersExec(r.Context(), s.db, s.externalAuthQuery(`INSERT INTO external_auth_pre_sessions(token_hash,provider,external_id,account_kind,username_candidate,email,display_name,groups,role,api_request_hash,saml_name_id,saml_session_index,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`), externalValueHash(secret), source, externalID, kind, suggestion, email, displayName, string(groupJSON), role, apiRequestHash, metadata.SAMLNameID, metadata.SAMLSessionIndex, now.Add(10*time.Minute).Unix(), now.Unix())
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: "postelyra_external_pre", Value: secret, Path: "/server/auth/external/username", MaxAge: 600, HttpOnly: true, Secure: s.secureRequest(r), SameSite: http.SameSiteLaxMode})
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.renderExternalOIDCUsernamePage(w, r, suggestion, "", http.StatusOK)
	return nil
}

func (s *Server) availableExternalUsername(ctx context.Context, candidate, kind string) (string, error) {
	base := normalizeExternalUsername(candidate, "user")
	valid := validUsername(base)
	if kind == "admin" {
		valid = validAdminUsername(base) && !validAdminRootPaths[strings.ToLower(base)]
	}
	if valid && s.externalUsernameAvailable(ctx, base, kind) {
		return base, nil
	}
	if !validUsername(base) {
		base = "user"
		if kind == "admin" {
			base = "admin"
		}
		if len(base) < 3 {
			base += "_account"
		}
	}
	for attempt := 0; attempt < 20; attempt++ {
		random, err := rand.Int(rand.Reader, big.NewInt(10000))
		if err != nil {
			return "", err
		}
		digits := fmt.Sprintf("%04d", random.Int64())
		suffix := digits
		if len(base)+len(suffix) > 32 {
			base = base[:32-len(suffix)]
		}
		candidate := base + suffix
		if (kind != "admin" || (validAdminUsername(candidate) && !validAdminRootPaths[strings.ToLower(candidate)])) && s.externalUsernameAvailable(ctx, candidate, kind) {
			return candidate, nil
		}
	}
	return "", errors.New("could not find an available external username")
}

func (s *Server) externalUsernameAvailable(ctx context.Context, username, kind string) bool {
	if kind == "admin" {
		var count int
		return usersRow(ctx, s.db, s.externalAuthQuery(`SELECT COUNT(*) FROM admins WHERE lower(username)=lower(?)`), username).Scan(&count) == nil && count == 0
	}
	var count int
	if err := usersRow(ctx, s.db, s.externalAuthQuery(`SELECT COUNT(*) FROM user_org_names WHERE name=?`), strings.ToLower(username)).Scan(&count); err != nil || count != 0 {
		return false
	}
	return usersRow(ctx, s.db, s.externalAuthQuery(`SELECT COUNT(*) FROM users WHERE lower(username)=lower(?)`), username).Scan(&count) == nil && count == 0 && !config.IsReservedIdentityName(username)
}

func (s *Server) renderExternalOIDCUsernamePage(w http.ResponseWriter, r *http.Request, username, message string, status int) {
	s.renderPageStatus(w, r, "about", pageData{Title: "Choose your username", Description: "Choose the username for your new external account.", Lead: "Your identity provider has authenticated you. Confirm a username to finish creating your account.", SectionTitle: "Username", Message: message, Form: &adminForm{Action: r.URL.Path, Submit: "Create account", Fields: []adminFormField{{Name: "username", Label: "Username", Value: username, Type: "text", Required: true, Min: "3", Max: "32", Pattern: "[A-Za-z0-9_.-]{3,32}"}}}}, status)
}

func (s *Server) getExternalOIDCUsername(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	pre, err := s.loadExternalOIDCPreSession(r)
	if err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "The external sign-in session expired. Start again.")
		return
	}
	s.renderExternalOIDCUsernamePage(w, r, pre.Username, "", http.StatusOK)
}

func (s *Server) postExternalOIDCUsername(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.renderExternalOIDCUsernamePage(w, r, strings.TrimSpace(r.FormValue("username")), "The form expired. Reload and try again.", http.StatusForbidden)
		return
	}
	pre, err := s.loadExternalOIDCPreSession(r)
	if err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "The external sign-in session expired. Start again.")
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	valid := validUsername(username)
	if pre.AccountKind == "admin" {
		valid = validAdminUsername(username) && !validAdminRootPaths[strings.ToLower(username)]
	}
	if !valid || !s.externalUsernameAvailable(r.Context(), username, pre.AccountKind) {
		s.renderExternalOIDCUsernamePage(w, r, username, "That username is invalid or already in use. Choose another.", http.StatusBadRequest)
		return
	}
	accountKind, accountID, err := s.createExternalOIDCAccount(r.Context(), pre, username)
	if err != nil {
		s.renderExternalOIDCUsernamePage(w, r, username, "That username is invalid or already in use. Choose another.", http.StatusBadRequest)
		return
	}
	auditExternalIdentityProvisioned(s, r, pre.Provider, accountKind, accountID, pre.Groups)
	if pre.APIRequestHash != "" {
		if err := s.completeExternalAPIExchange(r, pre.APIRequestHash, pre.Provider, accountKind, accountID, auth.ExternalSessionMetadata{SAMLNameID: pre.SAMLNameID, SAMLSessionIndex: pre.SAMLSessionIndex}); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "postelyra_external_pre", Value: "", Path: "/server/auth/external/username", MaxAge: -1, HttpOnly: true, Secure: s.secureRequest(r), SameSite: http.SameSiteLaxMode})
		s.renderExternalAPICompletion(w, r)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "postelyra_external_pre", Value: "", Path: "/server/auth/external/username", MaxAge: -1, HttpOnly: true, Secure: s.secureRequest(r), SameSite: http.SameSiteLaxMode})
	issuer, ok := s.auth.(externalSessionIssuer)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "External sign-in is temporarily unavailable.")
		return
	}
	r = r.WithContext(auth.WithExternalSessionMetadata(r.Context(), auth.ExternalSessionMetadata{SAMLNameID: pre.SAMLNameID, SAMLSessionIndex: pre.SAMLSessionIndex}))
	result, err := issuer.CompleteExternalLogin(w, r, accountKind, accountID, pre.Provider)
	if err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "External sign-in could not be completed.")
		return
	}
	if strings.HasPrefix(pre.Provider, "saml:") {
		s.auditRequestAsAccount(r, "saml.login", accountKind, accountID, map[string]any{"user_id": accountID, "provider": strings.TrimPrefix(pre.Provider, "saml:")})
	}
	if result.Requires2FA {
		http.Redirect(w, r, "/server/auth/2fa", http.StatusSeeOther)
	} else if accountKind == "user" {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
	} else {
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath, http.StatusSeeOther)
	}
}

func auditExternalIdentityProvisioned(s *Server, request *http.Request, source, accountKind string, accountID int64, groupsJSON string) {
	providerKind, providerName, ok := strings.Cut(source, ":")
	if !ok || accountID < 1 || (providerKind != "oidc" && providerKind != "ldap" && providerKind != "saml") {
		return
	}
	event := providerKind + ".user_created"
	fields := map[string]any{"user_id": accountID, "provider": providerName}
	if accountKind == "admin" {
		event = providerKind + ".admin_granted"
		var groups []string
		if json.Unmarshal([]byte(groupsJSON), &groups) == nil {
			for _, group := range groups {
				if s.externalProviderAdminGroupMatches(providerKind, providerName, group) {
					fields["group"] = group
					break
				}
			}
		}
	}
	s.auditRequestAsAccount(request, event, accountKind, accountID, fields)
}

func (s *Server) externalProviderAdminGroupMatches(kind, name, group string) bool {
	var adminGroups []string
	if s.cfg == nil {
		return false
	}
	switch kind {
	case "oidc":
		for _, provider := range s.cfg.Server.Auth.OIDC.Providers {
			if provider.Name == name {
				adminGroups = provider.AdminGroups
				break
			}
		}
	case "ldap":
		for _, provider := range s.cfg.Server.Auth.LDAP.Providers {
			if provider.Name == name {
				adminGroups = provider.AdminGroups
				break
			}
		}
	case "saml":
		for _, provider := range s.cfg.Server.Auth.SAML.Providers {
			if provider.Name == name {
				adminGroups = provider.AdminGroups
				break
			}
		}
	}
	for _, candidate := range adminGroups {
		if candidate == group {
			return true
		}
	}
	return false
}

func (s *Server) loadExternalOIDCPreSession(r *http.Request) (externalOIDCPreSession, error) {
	cookie, err := r.Cookie("postelyra_external_pre")
	if err != nil || cookie.Value == "" || len(cookie.Value) > 128 || s.db == nil || !s.db.HasUsersStore() {
		return externalOIDCPreSession{}, errors.New("external pre-auth session missing")
	}
	var pre externalOIDCPreSession
	pre.TokenHash = externalValueHash(cookie.Value)
	err = usersRow(r.Context(), s.db, s.externalAuthQuery(`SELECT provider,external_id,account_kind,username_candidate,email,display_name,groups,role,api_request_hash,saml_name_id,saml_session_index,expires_at FROM external_auth_pre_sessions WHERE token_hash=?`), pre.TokenHash).Scan(&pre.Provider, &pre.ExternalID, &pre.AccountKind, &pre.Username, &pre.Email, &pre.DisplayName, &pre.Groups, &pre.Role, &pre.APIRequestHash, &pre.SAMLNameID, &pre.SAMLSessionIndex, &pre.ExpiresAt)
	if err != nil || pre.ExpiresAt <= time.Now().UTC().Unix() {
		return externalOIDCPreSession{}, errors.New("external pre-auth session expired")
	}
	return pre, nil
}

func (s *Server) createExternalOIDCAccount(ctx context.Context, pre externalOIDCPreSession, username string) (string, int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var accountKind string
	var accountID int64
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, s.externalAuthQuery(`DELETE FROM external_auth_pre_sessions WHERE token_hash=? AND expires_at>?`), pre.TokenHash, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return errors.New("external pre-auth session was already consumed")
		}
		if pre.AccountKind == "user" {
			if err := reserveUserOrgName(ctx, tx, s.externalAuthQuery, username, "user"); err != nil {
				return err
			}
		}
		accountKind, accountID, err = s.insertExternalOIDCAccount(ctx, tx, pre, username)
		return err
	})
	if err != nil {
		return "", 0, err
	}
	return accountKind, accountID, nil
}

func (s *Server) insertExternalOIDCAccount(ctx context.Context, tx *sql.Tx, pre externalOIDCPreSession, username string) (string, int64, error) {
	password, err := randomExternalValue(48)
	if err != nil {
		return "", 0, err
	}
	passwordHash, err := auth.HashPassword(password)
	if err != nil {
		return "", 0, err
	}
	now := time.Now().UTC().Unix()
	var id int64
	if pre.AccountKind == "admin" {
		statement := s.externalAuthQuery(`INSERT INTO admins(username,password,email,role,enabled,source,external_id,groups,last_sync,created_at,updated_at) VALUES(?,?,?,?,1,?,?,?,?,?,?)`)
		if s.db.Driver() == "pgx" {
			err = tx.QueryRowContext(ctx, statement+` RETURNING id`, username, passwordHash, externalOIDCNullableString(pre.Email), "admin", pre.Provider, pre.ExternalID, pre.Groups, now, now, now).Scan(&id)
		} else {
			var inserted sql.Result
			inserted, err = tx.ExecContext(ctx, statement, username, passwordHash, externalOIDCNullableString(pre.Email), "admin", pre.Provider, pre.ExternalID, pre.Groups, now, now, now)
			if err == nil {
				id, err = inserted.LastInsertId()
			}
		}
		if err != nil {
			return "", 0, err
		}
	} else {
		var roleID int64
		if err := tx.QueryRowContext(ctx, s.externalAuthQuery(`SELECT id FROM server_roles WHERE name=?`), pre.Role).Scan(&roleID); err != nil {
			return "", 0, fmt.Errorf("external role is unavailable: %w", err)
		}
		statement := s.externalAuthQuery(`INSERT INTO users(username,email,password,display_name,role_id,enabled,source,external_id,groups,last_sync,verified,created_at,updated_at) VALUES(?,?,?,?,?,1,?,?,?,?,1,?,?)`)
		if s.db.Driver() == "pgx" {
			err = tx.QueryRowContext(ctx, statement+` RETURNING id`, username, externalOIDCNullableString(pre.Email), passwordHash, externalOIDCNullableString(pre.DisplayName), roleID, pre.Provider, pre.ExternalID, pre.Groups, now, now, now).Scan(&id)
		} else {
			var inserted sql.Result
			inserted, err = tx.ExecContext(ctx, statement, username, externalOIDCNullableString(pre.Email), passwordHash, externalOIDCNullableString(pre.DisplayName), roleID, pre.Provider, pre.ExternalID, pre.Groups, now, now, now)
			if err == nil {
				id, err = inserted.LastInsertId()
			}
		}
		if err != nil {
			return "", 0, err
		}
	}
	return pre.AccountKind, id, nil
}

type externalOIDCTransaction struct {
	Nonce          string
	CodeVerifier   string
	APIRequestHash string
}

func (s *Server) consumeExternalOIDCTransaction(ctx context.Context, state, name string) (externalOIDCTransaction, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return externalOIDCTransaction{}, errors.New("external auth storage unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var result externalOIDCTransaction
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var source string
		var expiresAt int64
		if err := tx.QueryRowContext(ctx, s.externalAuthQuery(`SELECT provider,nonce,code_verifier,api_request_hash,expires_at FROM external_auth_transactions WHERE state_hash=?`), externalValueHash(state)).Scan(&source, &result.Nonce, &result.CodeVerifier, &result.APIRequestHash, &expiresAt); err != nil {
			return err
		}
		if source != "oidc:"+name || expiresAt <= time.Now().UTC().Unix() {
			return errors.New("external auth transaction is invalid or expired")
		}
		deleted, err := tx.ExecContext(ctx, s.externalAuthQuery(`DELETE FROM external_auth_transactions WHERE state_hash=? AND expires_at>?`), externalValueHash(state), time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		count, err := deleted.RowsAffected()
		if err != nil || count != 1 {
			return errors.New("external auth transaction was already consumed")
		}
		return nil
	})
	if err != nil {
		return externalOIDCTransaction{}, err
	}
	return result, nil
}

func (s *Server) resolveExternalOIDCAccount(ctx context.Context, request *http.Request, provider config.OIDCProviderConfig, source, subject string, groups []string) (string, int64, error) {
	if s.db == nil || !s.db.HasUsersStore() {
		return "", 0, errors.New("external auth database unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	groupJSON, err := json.Marshal(groups)
	if err != nil {
		return "", 0, err
	}
	var adminID int64
	var enabled bool
	err = usersRow(ctx, s.db, s.externalAuthQuery(`SELECT id,enabled FROM admins WHERE source=? AND external_id=?`), source, subject).Scan(&adminID, &enabled)
	if err == nil {
		isAdmin, _ := evaluateProviderGroups(provider, groups)
		if !enabled {
			return "", 0, errors.New("external identity lacks server administrator mapping")
		}
		if !isAdmin {
			if err := s.revokeExternalAdminProviderAccess(ctx, source, adminID); err != nil {
				return "", 0, err
			}
			s.auditRequest(request, "oidc.admin_revoked", "", map[string]any{"admin_id": adminID, "provider": provider.Name, "groups": groups})
			return "", 0, errors.New("external identity lacks server administrator mapping")
		}
		if _, err := usersExec(ctx, s.db, s.externalAuthQuery(`UPDATE admins SET groups=?,last_sync=?,last_login=? WHERE id=? AND source=? AND external_id=?`), string(groupJSON), time.Now().UTC().Unix(), time.Now().UTC().Unix(), adminID, source, subject); err != nil {
			return "", 0, err
		}
		return "admin", adminID, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", 0, err
	}
	if !bool(s.cfg.Server.Users.Enabled) {
		return "", 0, sql.ErrNoRows
	}
	var userID int64
	err = usersRow(ctx, s.db, s.externalAuthQuery(`SELECT id,enabled FROM users WHERE source=? AND external_id=?`), source, subject).Scan(&userID, &enabled)
	if err != nil {
		return "", 0, err
	}
	if !enabled {
		return "", 0, errors.New("external user account is disabled")
	}
	_, role := evaluateProviderGroups(provider, groups)
	var roleID int64
	if err := usersRow(ctx, s.db, s.externalAuthQuery(`SELECT id FROM server_roles WHERE name=?`), role).Scan(&roleID); err != nil {
		return "", 0, fmt.Errorf("external role is unavailable: %w", err)
	}
	if _, err := usersExec(ctx, s.db, s.externalAuthQuery(`UPDATE users SET role_id=?,groups=?,last_sync=?,last_login=? WHERE id=? AND source=? AND external_id=?`), roleID, string(groupJSON), time.Now().UTC().Unix(), time.Now().UTC().Unix(), userID, source, subject); err != nil {
		return "", 0, err
	}
	return "user", userID, nil
}

func (s *Server) enabledOIDCProvider(name string) (config.OIDCProviderConfig, bool) {
	if !bool(s.cfg.Server.Auth.OIDC.Enabled) || !configProviderName(name) {
		return config.OIDCProviderConfig{}, false
	}
	for _, provider := range s.cfg.Server.Auth.OIDC.Providers {
		if provider.Name == name && provider.Enabled != nil && bool(*provider.Enabled) {
			return provider, true
		}
	}
	return config.OIDCProviderConfig{}, false
}

func externalOIDCProvider(ctx context.Context, provider config.OIDCProviderConfig) (*oidc.Provider, error) {
	ttl, err := time.ParseDuration(provider.DiscoveryCacheTTL)
	if err != nil || ttl <= 0 || ttl > 24*time.Hour {
		ttl = time.Hour
	}
	key := provider.Name + "\x00" + provider.Issuer
	externalOIDCProviderCache.Lock()
	if cached, ok := externalOIDCProviderCache.items[key]; ok && time.Now().UTC().Before(cached.expiresAt) {
		externalOIDCProviderCache.Unlock()
		return cached.provider, nil
	}
	externalOIDCProviderCache.Unlock()
	client := externalProviderHTTPClient(issuerAllowsLoopback(provider.Issuer))
	providerCtx := oidc.ClientContext(ctx, client)
	idp, err := oidc.NewProvider(providerCtx, provider.Issuer)
	if err != nil {
		return nil, err
	}
	externalOIDCProviderCache.Lock()
	externalOIDCProviderCache.items[key] = externalOIDCCacheEntry{provider: idp, expiresAt: time.Now().UTC().Add(ttl)}
	externalOIDCProviderCache.Unlock()
	return idp, nil
}

func externalProviderHTTPClient(allowLoopback bool) *http.Client {
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("provider host did not resolve")
		}
		var target net.IP
		for _, item := range ips {
			ip := item.IP
			if ip.IsLoopback() && allowLoopback {
				target = ip
				break
			}
			if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				return nil, errors.New("provider host resolved to a non-public address")
			}
			if target == nil {
				target = ip
			}
		}
		if target == nil {
			return nil, errors.New("provider host did not resolve to a public address")
		}
		return (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, net.JoinHostPort(target.String(), port))
	}}
	return &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func issuerAllowsLoopback(issuer string) bool {
	parsed, err := url.Parse(issuer)
	if err != nil {
		return false
	}
	if strings.EqualFold(parsed.Hostname(), "localhost") {
		return true
	}
	ip := net.ParseIP(parsed.Hostname())
	return ip != nil && ip.IsLoopback()
}

func mappedOIDCGroups(claims map[string]any, claimName string) []string {
	if claimName == "" {
		claimName = "groups"
	}
	var groups []string
	switch value := claims[claimName].(type) {
	case []any:
		for _, item := range value {
			if group, ok := item.(string); ok && strings.TrimSpace(group) != "" {
				groups = append(groups, strings.TrimSpace(group))
			}
		}
	case []string:
		for _, item := range value {
			if strings.TrimSpace(item) != "" {
				groups = append(groups, strings.TrimSpace(item))
			}
		}
	case string:
		if strings.TrimSpace(value) != "" {
			groups = append(groups, strings.TrimSpace(value))
		}
	}
	return groups
}

func validOIDCNumericDate(value any, latest time.Time) bool {
	if value == nil {
		return true
	}
	var timestamp float64
	switch number := value.(type) {
	case float64:
		timestamp = number
	case json.Number:
		parsed, err := number.Float64()
		if err != nil {
			return false
		}
		timestamp = parsed
	case string:
		parsed, err := strconv.ParseFloat(number, 64)
		if err != nil {
			return false
		}
		timestamp = parsed
	default:
		return false
	}
	if timestamp < 0 || timestamp > float64(latest.Unix()) {
		return false
	}
	return true
}

func randomExternalValue(size int) (string, error) {
	if size < 32 || size > 128 {
		return "", errors.New("invalid external auth value size")
	}
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func externalValueHash(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func (s *Server) externalAuthQuery(query string) string {
	if s.db == nil || s.db.Driver() != "pgx" {
		return query
	}
	for index := 1; strings.Contains(query, "?"); index++ {
		query = strings.Replace(query, "?", fmt.Sprintf("$%d", index), 1)
	}
	return query
}

func configProviderName(value string) bool {
	if len(value) == 0 || len(value) > 63 || value == "new" {
		return false
	}
	for index, char := range value {
		if index == 0 && (char < 'a' || char > 'z') && (char < '0' || char > '9') {
			return false
		}
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' && char != '-' {
			return false
		}
	}
	return true
}
