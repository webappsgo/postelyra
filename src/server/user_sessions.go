package server

import (
	"context"
	"database/sql"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/logger"
)

type userSessionRecord struct {
	SessionID  string    `json:"session_id"`
	IPAddress  string    `json:"ip_address"`
	UserAgent  string    `json:"user_agent"`
	CreatedAt  time.Time `json:"created_at"`
	LastActive time.Time `json:"last_active"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func (s *Server) requireUserAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !bool(s.cfg.Server.Users.Enabled) {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource could not be found.", "")
			return
		}
		if s.auth == nil {
			writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
			return
		}
		principal, ok := s.apiPrincipalForRequest(r)
		if !ok {
			s.rejectInvalidBearer(w, r)
			return
		}
		if principal.Kind != "user" || principal.ID < 1 {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A regular-user token is required.", `Bearer error="insufficient_scope"`)
			return
		}
		if domain, hasDomain := CustomDomainFromContext(r.Context()); hasDomain && domain.OwnerType == "user" && domain.OwnerID != principal.ID {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The requested tenant resource could not be found.", "")
			return
		}
		if principal.Scope != "global" && principal.Scope != "read-write" && principal.Scope != "read" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token does not allow session management.", `Bearer error="insufficient_scope"`)
			return
		}
		if principal.Scope == "read" && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token allows read-only session access.", `Bearer error="insufficient_scope"`)
			return
		}
		ctx := context.WithValue(r.Context(), apiPrincipalContextKey{}, principal)
		next.ServeHTTP(w, r.WithContext(ctx))
		if err := s.recordUserAPIRequest(ctx, principal.ID, time.Now().UTC()); err != nil {
			logger.Warn("failed to record regular-user API activity")
		}
	})
}

func (s *Server) handleUserSessions(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	tr := func(key string) string { return i18n.Translate(lang, "user_security."+key) }
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		s.writeFailure(w, r, http.StatusForbidden, tr("sessions_unavailable"))
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, tr("session_storage_unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, tr("csrf"))
			return
		}
		sessionID := chi.URLParam(r, "session_id")
		if sessionID == "" {
			sessionID = r.FormValue("session_id")
		}
		if !validUserSessionID(sessionID) {
			s.writeFailure(w, r, http.StatusBadRequest, tr("choose_session"))
			return
		}
		currentSession := false
		if reader, ok := s.auth.(externalSessionReader); ok {
			if current, authenticated := reader.CurrentExternalSession(r); authenticated {
				currentSession = current.Principal.Kind == "user" && current.Principal.ID == principal.ID && current.SessionID == sessionID
			}
		}
		deleted, err := s.revokeUserSession(ctx, principal.ID, sessionID)
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, tr("revoke_failed"))
			return
		}
		if !deleted {
			s.writeFailure(w, r, http.StatusNotFound, tr("session_not_found"))
			return
		}
		w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
		s.auditRequest(r, "user.session_revoked", principal.Username, map[string]interface{}{"session_id": sessionID})
		if currentSession {
			if err := s.auth.Logout(w, r); err != nil {
				s.writeFailure(w, r, http.StatusInternalServerError, tr("revoke_failed"))
				return
			}
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		returnPath := strings.TrimSuffix(r.URL.Path, "/"+sessionID+"/revoke")
		http.Redirect(w, r, returnPath+"?revoked=1", http.StatusSeeOther)
		return
	}
	if r.URL.Query().Get("revoked") == "1" {
		message = tr("session_revoked")
	}
	sessions, err := s.listUserSessions(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, tr("sessions_unavailable"))
		return
	}
	rows := make([][]string, 0, len(sessions))
	pageRows := make([]userSessionPageRow, 0, len(sessions))
	for _, session := range sessions {
		lastActive := s.formatPageTime(r, session.LastActive, false)
		rows = append(rows, []string{session.IPAddress, session.UserAgent, lastActive, s.formatPageTime(r, session.ExpiresAt, false)})
		pageRows = append(pageRows, userSessionPageRow{
			IPAddress:  session.IPAddress,
			UserAgent:  session.UserAgent,
			LastActive: lastActive,
			Expires:    s.formatPageTime(r, session.ExpiresAt, false),
			RevokeURL:  "/users/security/sessions/" + session.SessionID + "/revoke",
		})
	}
	page := pageData{
		Title: tr("sessions"), Lead: tr("sessions_lead"),
		Parent: "/users/security", ParentLabel: tr("title"), SectionTitle: tr("session_records"), Headers: []string{tr("ip_address"), tr("device"), tr("last_active"), tr("expires")},
		Rows: rows, UserSessionRows: pageRows, ListEmpty: tr("no_sessions"), Message: message,
	}
	s.renderPage(w, r, "preferences", page)
}

func (s *Server) handleUserSessionsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "user" || principal.ID < 1 {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A regular-user token is required.", `Bearer error="insufficient_scope"`)
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Session storage is not available.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		sessions, err := s.listUserSessions(ctx, principal.ID)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Active sessions are not available.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"sessions": sessions}})
		return
	}
	id := chi.URLParam(r, "session_id")
	if !validUserSessionID(id) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_SESSION", "The session ID is invalid.", "")
		return
	}
	deleted, err := s.revokeUserSession(ctx, principal.ID, id)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The session could not be revoked.", "")
		return
	}
	if !deleted {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The session was not found.", "")
		return
	}
	w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	if reader, ok := s.auth.(externalSessionReader); ok {
		if current, authenticated := reader.CurrentExternalSession(r); authenticated && current.Principal.Kind == "user" && current.Principal.ID == principal.ID && current.SessionID == id {
			if err := s.auth.Logout(w, r); err != nil {
				writeBearerError(w, http.StatusInternalServerError, "UNAVAILABLE", "The session could not be revoked.", "")
				return
			}
		}
	}
	s.auditRequest(r, "user.session_revoked", principal.Username, map[string]interface{}{"session_id": id, "source": "api"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"revoked": true}})
}

func (s *Server) listUserSessions(ctx context.Context, userID int64) ([]userSessionRecord, error) {
	sessions := make([]userSessionRecord, 0)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,ip_address,user_agent,created_at,last_active,expires_at FROM user_sessions WHERE user_id=? AND expires_at>? ORDER BY last_active DESC,id`), []any{userID, time.Now().UTC().Unix()}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item userSessionRecord
			var createdAt, lastActive, expiresAt int64
			if err := rows.Scan(&item.SessionID, &item.IPAddress, &item.UserAgent, &createdAt, &lastActive, &expiresAt); err != nil {
				return err
			}
			item.CreatedAt = time.Unix(createdAt, 0).UTC()
			item.LastActive = time.Unix(lastActive, 0).UTC()
			item.ExpiresAt = time.Unix(expiresAt, 0).UTC()
			sessions = append(sessions, item)
		}
		return rows.Err()
	})
	return sessions, err
}

func (s *Server) revokeUserSession(ctx context.Context, userID int64, sessionID string) (bool, error) {
	result, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM user_sessions WHERE id=? AND user_id=?`), sessionID, userID)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func validUserSessionID(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}
