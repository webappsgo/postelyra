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

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/logger"
)

type partialSessionAuthenticator interface {
	CompletePartialSession(http.ResponseWriter, *http.Request, string, string, string) (auth.PartialSessionResult, error)
}

func (s *Server) handleLoginChallenge(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie("partial_session"); err != nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		factor, ok := s.auth.(partialSessionAuthenticator)
		if !ok {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "The sign-in challenge is unavailable.")
			return
		}
		result, err := factor.CompletePartialSession(w, r, "", strings.TrimSpace(r.FormValue("totp_code")), "")
		if err != nil {
			if errors.Is(err, auth.ErrRateLimited) {
				w.Header().Set("Retry-After", "900")
				s.writeFailure(w, r, http.StatusTooManyRequests, "Too many sign-in attempts. Try again later.")
				return
			}
			s.renderLoginChallenge(w, r, "The verification code is invalid or expired. Try again.", "")
			return
		}
		s.finishPartialLogin(w, r, result, false)
		return
	}
	s.renderLoginChallenge(w, r, "", "")
}

func (s *Server) handleLoginRecovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	factor, ok := s.auth.(partialSessionAuthenticator)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The sign-in challenge is unavailable.")
		return
	}
	result, err := factor.CompletePartialSession(w, r, "", "", strings.TrimSpace(r.FormValue("recovery_code")))
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			w.Header().Set("Retry-After", "900")
			s.writeFailure(w, r, http.StatusTooManyRequests, "Too many sign-in attempts. Try again later.")
			return
		}
		s.renderLoginChallenge(w, r, "The verification code is invalid or expired. Try again.", "")
		return
	}
	s.finishPartialLogin(w, r, result, true)
}

func (s *Server) finishPartialLogin(w http.ResponseWriter, r *http.Request, result auth.PartialSessionResult, recoveryUsed bool) {
	if result.Principal.Kind == "user" {
		if err := s.recordUserActivity(r.Context(), result.Principal.Username, "success"); err != nil {
			logger.Warn("failed to record regular-user MFA login activity")
		}
	}
	alertCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	switch result.Principal.Kind {
	case "admin":
		adminID, newLogin, err := s.prepareAdminLoginAlert(alertCtx, result.Principal.Username, profileClientIP(r), r.UserAgent())
		if err != nil {
			logger.Warn("could not check whether admin MFA login came from a new device")
		} else if newLogin {
			if err := s.notifyAdminEmailTo(r.Context(), adminID, "login_alert", map[string]string{"recipient_username": result.Principal.Username, "ip": profileClientIP(r), "location": "Unknown", "device": r.UserAgent(), "time": time.Now().UTC().Format(time.RFC3339)}); err != nil {
				logger.Warn("failed to send new admin MFA login notification")
			}
		}
	case "user":
		userID, newLogin, err := s.prepareUserLoginAlert(alertCtx, result.Principal.Username, profileClientIP(r), r.UserAgent())
		if err != nil {
			logger.Warn("could not check whether user MFA login came from a new device")
		} else if newLogin {
			if err := s.createUserNotification(r.Context(), userID, "login_alert", "security", "New sign-in detected", "Your account was accessed from a new IP address or device.", "/users/security"); err != nil {
				logger.Warn("failed to store new user MFA login notification")
			}
		}
	}
	cancel()
	if recoveryUsed {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		switch result.Principal.Kind {
		case "user":
			message := fmt.Sprintf("A recovery key was used to sign in. %d recovery keys remain. Review your two-factor settings.", result.RemainingKeys)
			if err := s.createUserNotification(ctx, result.Principal.ID, "recovery_key_used", "security", "Recovery key used", message, "/users/security/2fa", r); err != nil {
				logger.Warn("user recovery-key notification could not be stored")
			}
			if result.RemainingKeys <= 3 {
				lowMessage := fmt.Sprintf("Only %d recovery keys remain. Generate a replacement set.", result.RemainingKeys)
				if err := s.createUserNotification(ctx, result.Principal.ID, "recovery_keys_low", "security", "Recovery keys running low", lowMessage, "/users/security/2fa", r); err != nil {
					logger.Warn("user low recovery-key notification could not be stored")
				}
			}
		case "admin":
			linkPath := "/server/" + s.cfg.Server.AdminPath + "/" + url.PathEscape(result.Principal.Username) + "/profile/security"
			link := s.BuildURL(r, linkPath)
			message := fmt.Sprintf("A recovery key was used to sign in. %d recovery keys remain.", result.RemainingKeys)
			if err := s.createAdminNotification(ctx, result.Principal.ID, "recovery_key_used", "security", "Recovery key used", message, linkPath); err != nil {
				logger.Warn("admin recovery-key notification could not be stored")
			}
			values := map[string]string{"recipient_username": result.Principal.Username, "keys_remaining": strconv.Itoa(result.RemainingKeys), "ip": profileClientIP(r), "regeneration_link": link}
			if s.emailTransportAvailable() {
				if err := s.notifyAdminEmailTo(ctx, result.Principal.ID, "recovery_key_used", values); err != nil {
					logger.Warn("admin recovery-key email could not be sent")
				}
			}
			if result.RemainingKeys <= 3 {
				lowMessage := fmt.Sprintf("Only %d recovery keys remain. Generate a replacement set.", result.RemainingKeys)
				if err := s.createAdminNotification(ctx, result.Principal.ID, "recovery_keys_low", "security", "Recovery keys running low", lowMessage, linkPath); err != nil {
					logger.Warn("admin low recovery-key notification could not be stored")
				}
				values["keys_remaining"] = strconv.Itoa(result.RemainingKeys)
				if s.emailTransportAvailable() {
					if err := s.notifyAdminEmailTo(ctx, result.Principal.ID, "recovery_keys_low", values); err != nil {
						logger.Warn("admin low recovery-key email could not be sent")
					}
				}
			}
		}
		cancel()
	}
	location := "/server/" + s.cfg.Server.AdminPath
	if result.Principal.Kind == "admin" {
		location = "/server/" + s.cfg.Server.AdminPath + "/" + url.PathEscape(result.Principal.Username) + "/profile/security"
	}
	if result.Principal.Kind == "user" {
		location = safeUserLoginRedirect(r)
		if recoveryUsed {
			location = "/users/security/2fa?recovery=used&remaining=" + url.QueryEscape(formatInt(int64(result.RemainingKeys)))
		}
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
}
