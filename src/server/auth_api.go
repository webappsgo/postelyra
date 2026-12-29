package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/logger"
)

type apiLoginAuthenticator interface {
	LoginAPI(*http.Request, string, string) (string, string, error)
	CompletePartialSession(http.ResponseWriter, *http.Request, string, string, string) (auth.PartialSessionResult, error)
	CreatePartialLoginToken(context.Context, auth.Principal) (string, error)
}

type apiLoginInput struct {
	Identifier string `json:"identifier"`
	Username   string `json:"username"`
	Password   string `json:"password"`
}

func (s *Server) handleAuthLoginAPI(w http.ResponseWriter, r *http.Request) {
	var input apiLoginInput
	if !decodeProfileJSON(w, r, &input) || input.Password == "" || (input.Identifier == "") == (input.Username == "") {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide one username or email identifier and a password.", "")
		return
	}
	identifier := input.Identifier
	if identifier == "" {
		identifier = input.Username
	}
	authenticator, ok := s.auth.(apiLoginAuthenticator)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Authentication is unavailable.", "")
		return
	}
	token, partial, err := authenticator.LoginAPI(r, identifier, input.Password)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			s.recordAuthMetric("password", "blocked")
		} else {
			s.recordAuthMetric("password", "failed")
		}
		if activityErr := s.recordUserActivity(r.Context(), identifier, "failed"); activityErr != nil {
			logger.Warn("failed to record regular-user API login activity")
		}
		if errors.Is(err, auth.ErrRateLimited) {
			w.Header().Set("Retry-After", "900")
			writeBearerError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many sign-in attempts. Try again later.", "")
			return
		}
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Sign-in failed. Check your credentials and try again.", `Bearer error="invalid_token"`)
		return
	}
	s.recordAuthMetric("password", "success")
	if partial == "" {
		if activityErr := s.recordUserActivity(r.Context(), identifier, "success"); activityErr != nil {
			logger.Warn("failed to record regular-user API login activity")
		}
	}
	if partial != "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"requires_2fa": true, "partial_token": partial}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": token}})
}

func (s *Server) handleAuthFactorAPI(w http.ResponseWriter, r *http.Request) {
	var input struct {
		PartialToken string `json:"partial_token"`
		Code         string `json:"code"`
		RecoveryKey  string `json:"recovery_key"`
	}
	if !decodeProfileJSON(w, r, &input) || strings.TrimSpace(input.PartialToken) == "" || (input.Code == "") == (input.RecoveryKey == "") {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide the partial token and exactly one verification or recovery code.", "")
		return
	}
	authenticator, ok := s.auth.(apiLoginAuthenticator)
	if !ok {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Authentication is unavailable.", "")
		return
	}
	result, err := authenticator.CompletePartialSession(w, r, input.PartialToken, strings.TrimSpace(input.Code), strings.TrimSpace(input.RecoveryKey))
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			w.Header().Set("Retry-After", "900")
			writeBearerError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many sign-in attempts. Try again later.", "")
			return
		}
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "The verification code is invalid or expired.", `Bearer error="invalid_token"`)
		return
	}
	token, err := authenticator.CreatePartialLoginToken(r.Context(), result.Principal)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The sign-in token could not be created.", "")
		return
	}
	if input.RecoveryKey != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		remaining := strconv.Itoa(result.RemainingKeys)
		switch result.Principal.Kind {
		case "user":
			used := fmt.Sprintf("A recovery key was used to sign in. %d recovery keys remain.", result.RemainingKeys)
			if err := s.createUserNotification(ctx, result.Principal.ID, "recovery_key_used", "security", "Recovery key used", used, "/users/security/2fa", r); err != nil {
				logger.Warn("user recovery-key notification could not be stored")
			}
			if result.RemainingKeys <= 3 {
				low := fmt.Sprintf("Only %d recovery keys remain. Generate a replacement set.", result.RemainingKeys)
				if err := s.createUserNotification(ctx, result.Principal.ID, "recovery_keys_low", "security", "Recovery keys running low", low, "/users/security/2fa", r); err != nil {
					logger.Warn("user low recovery-key notification could not be stored")
				}
			}
		case "admin":
			linkPath := "/server/" + s.cfg.Server.AdminPath + "/" + url.PathEscape(result.Principal.Username) + "/profile/security"
			link := s.BuildURL(r, linkPath)
			used := fmt.Sprintf("A recovery key was used to sign in. %d recovery keys remain.", result.RemainingKeys)
			_ = s.createAdminNotification(ctx, result.Principal.ID, "recovery_key_used", "security", "Recovery key used", used, linkPath)
			values := map[string]string{"recipient_username": result.Principal.Username, "keys_remaining": remaining, "ip": profileClientIP(r), "regeneration_link": link}
			if s.emailTransportAvailable() {
				_ = s.notifyAdminEmailTo(ctx, result.Principal.ID, "recovery_key_used", values)
			}
			if result.RemainingKeys <= 3 {
				low := fmt.Sprintf("Only %d recovery keys remain. Generate a replacement set.", result.RemainingKeys)
				_ = s.createAdminNotification(ctx, result.Principal.ID, "recovery_keys_low", "security", "Recovery keys running low", low, linkPath)
				if s.emailTransportAvailable() {
					_ = s.notifyAdminEmailTo(ctx, result.Principal.ID, "recovery_keys_low", values)
				}
			}
		}
		cancel()
	}
	if result.Principal.Kind == "user" {
		if err := s.recordUserActivity(r.Context(), result.Principal.Username, "success"); err != nil {
			logger.Warn("failed to record regular-user MFA API login activity")
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": token, "remaining_keys": result.RemainingKeys}})
}

func registerAuthAPIRoutes(registry *api.Registry, s *Server) {
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/auth/login", OperationID: "login", Summary: "Sign in and return a bearer token or MFA continuation", Auth: "none", Listed: true, Request: map[string]any{"identifier": "username or email", "password": "password"}, Response: map[string]any{"token": "bearer token", "requires_2fa": "boolean", "partial_token": "one-time MFA continuation"}, Handler: s.handleAuthLoginAPI})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/auth/2fa", OperationID: "completeLoginMFA", Summary: "Complete a partial-session MFA challenge", Auth: "none", Listed: true, Request: map[string]any{"partial_token": "one-time continuation", "code": "authenticator code"}, Response: map[string]any{"token": "bearer token"}, Handler: s.handleAuthFactorAPI})
	addAPIRoute(registry, api.Route{Method: http.MethodPost, Path: "/api/{api_version}/server/auth/recovery/use", OperationID: "completeLoginRecovery", Summary: "Use a recovery key to complete sign-in", Auth: "none", Listed: true, Request: map[string]any{"partial_token": "one-time continuation", "recovery_key": "one-time recovery key"}, Response: map[string]any{"token": "bearer token", "remaining_keys": "remaining recovery key count"}, Handler: s.handleAuthFactorAPI})
}
