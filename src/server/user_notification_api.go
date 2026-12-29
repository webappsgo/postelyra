package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

func (s *Server) registerUserNotificationAPIRoutes(registry *api.Registry) {
	base := "/api/{api_version}/users/notifications"
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: base, OperationID: "listUserNotifications", Summary: "List the authenticated user's notifications", Auth: "token", Listed: true, Response: []userNotificationRecord{}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserNotificationsAPI)},
		{Method: http.MethodDelete, Path: base, OperationID: "clearUserNotifications", Summary: "Clear the authenticated user's notification center", Auth: "token", Listed: true, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserNotificationsAPI)},
		{Method: http.MethodPost, Path: base + "/{notification_id}/read", OperationID: "markUserNotificationRead", Summary: "Mark one user notification as read", Auth: "token", Listed: true, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserNotificationsAPI)},
		{Method: http.MethodPost, Path: base + "/read-all", OperationID: "markAllUserNotificationsRead", Summary: "Mark all user notifications as read", Auth: "token", Listed: true, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserNotificationsAPI)},
		{Method: http.MethodGet, Path: base + "/preferences", OperationID: "getUserNotificationPreferences", Summary: "Get the authenticated user's notification preferences", Auth: "token", Listed: true, Response: userNotificationPreferenceDocument{}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserNotificationPreferencesAPI)},
		{Method: http.MethodPatch, Path: base + "/preferences", OperationID: "updateUserNotificationPreferences", Summary: "Update the authenticated user's notification preferences", Auth: "token", Listed: true, Request: userNotificationPreferenceAPIRequest{}, Response: userNotificationPreferenceDocument{}, Handler: guardedAPIHandler(s.requireUserAPI, s.handleUserNotificationPreferencesAPI)},
	} {
		addAPIRoute(registry, route)
	}
}

func (s *Server) handleUserNotificationsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "user" || principal.ID < 1 {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", i18n.Translate(i18n.LangFromRequest(r), "user_tokens.api_user_required"), `Bearer error="insufficient_scope"`)
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeUserNotificationAPIError(w, r, http.StatusServiceUnavailable, "unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	switch r.Method {
	case http.MethodGet:
		unread := false
		if raw := r.URL.Query().Get("unread"); raw != "" {
			var err error
			unread, err = config.ParseBool(raw, false)
			if err != nil {
				writeUserNotificationAPIError(w, r, http.StatusBadRequest, "invalid_preferences")
				return
			}
		}
		page, limit, valid := userNotificationPage(r)
		if !valid {
			writeUserNotificationAPIError(w, r, http.StatusBadRequest, "invalid_pagination")
			return
		}
		items, total, err := s.listUserNotificationAPIPage(ctx, principal.ID, page, limit, unread)
		if err != nil {
			writeUserNotificationAPIError(w, r, http.StatusServiceUnavailable, "unavailable")
			return
		}
		pages := 0
		if total > 0 {
			pages = (total + limit - 1) / limit
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": items, "pagination": map[string]int{"page": page, "limit": limit, "total": total, "pages": pages}})
	case http.MethodDelete:
		if _, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM user_notifications WHERE user_id=?`), principal.ID); err != nil {
			writeUserNotificationAPIError(w, r, http.StatusServiceUnavailable, "clear")
			return
		}
		if s.notificationHub != nil {
			s.notificationHub.publish("user:" + strconv.FormatInt(principal.ID, 10))
		}
		s.auditRequest(r, "user.notifications_cleared", principal.Username, map[string]any{"user_id": principal.ID})
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]bool{"cleared": true}})
	case http.MethodPost:
		if strings.HasSuffix(r.URL.Path, "/read-all") {
			if _, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE user_notifications SET is_read=TRUE WHERE user_id=?`), principal.ID); err != nil {
				writeUserNotificationAPIError(w, r, http.StatusServiceUnavailable, "update")
				return
			}
			if s.notificationHub != nil {
				s.notificationHub.publish("user:" + strconv.FormatInt(principal.ID, 10))
			}
			s.auditRequest(r, "user.notifications_marked_read", principal.Username, map[string]any{"user_id": principal.ID})
			writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]bool{"read": true}})
			return
		}
		id := chi.URLParam(r, "notification_id")
		if !strings.HasPrefix(id, "notif_") || len(id) != len("notif_")+32 {
			writeUserNotificationAPIError(w, r, http.StatusNotFound, "not_found")
			return
		}
		result, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE user_notifications SET is_read=TRUE WHERE id=? AND user_id=?`), id, principal.ID)
		if err != nil {
			writeUserNotificationAPIError(w, r, http.StatusServiceUnavailable, "update_one")
			return
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			writeUserNotificationAPIError(w, r, http.StatusNotFound, "not_found")
			return
		}
		if s.notificationHub != nil {
			s.notificationHub.publish("user:" + strconv.FormatInt(principal.ID, 10))
		}
		s.auditRequest(r, "user.notification_read", principal.Username, map[string]any{"notification_id": id})
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]bool{"read": true}})
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		writeProfileAPIError(w, http.StatusMethodNotAllowed, i18n.Translate(i18n.LangFromRequest(r), "user_tokens.method_not_allowed"))
	}
}

func userNotificationPage(r *http.Request) (page, limit int, valid bool) {
	page, limit = 1, 250
	query := r.URL.Query()
	if query.Has("offset") {
		return 0, 0, false
	}
	if raw := query.Get("page"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 1_000_000 {
			return 0, 0, false
		}
		page = parsed
	}
	if raw := query.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 250 {
			return 0, 0, false
		}
		limit = parsed
	}
	return page, limit, true
}

func (s *Server) handleUserNotificationPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "user" || principal.ID < 1 {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", i18n.Translate(i18n.LangFromRequest(r), "user_tokens.api_user_required"), `Bearer error="insufficient_scope"`)
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeUserNotificationAPIError(w, r, http.StatusServiceUnavailable, "preferences_unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.ensureUserPreferences(ctx, principal.ID); err != nil {
		writeUserNotificationAPIError(w, r, http.StatusServiceUnavailable, "preferences_unavailable")
		return
	}
	preferences, err := s.loadUserNotificationPreferences(ctx, principal.ID)
	if err != nil {
		writeUserNotificationAPIError(w, r, http.StatusServiceUnavailable, "preferences_unavailable")
		return
	}
	if r.Method == http.MethodPatch {
		var patch userNotificationPreferenceAPIRequest
		if !decodeProfileJSON(w, r, &patch) || patch.Notifications == nil || patch.Notifications.WebUI == nil && patch.Notifications.Email == nil || len(patch.Notifications.WebUI)+len(patch.Notifications.Email) == 0 {
			writeUserNotificationAPIError(w, r, http.StatusBadRequest, "invalid_preferences")
			return
		}
		defaults := s.defaultUserNotificationPreferences()
		for event, enabled := range patch.Notifications.WebUI {
			if _, exists := defaults.WebUI[event]; !exists {
				writeUserNotificationPreferenceValidationError(w, r, "notifications.webui."+event)
				return
			}
			if requiredUserNotificationEvent(event) && !enabled {
				writeUserNotificationPreferenceValidationError(w, r, "notifications.webui."+event)
				return
			}
			preferences.WebUI[event] = enabled
		}
		for event, enabled := range patch.Notifications.Email {
			if _, exists := defaults.Email[event]; !exists {
				writeUserNotificationPreferenceValidationError(w, r, "notifications.email."+event)
				return
			}
			if requiredUserNotificationEvent(event) && !enabled {
				writeUserNotificationPreferenceValidationError(w, r, "notifications.email."+event)
				return
			}
			preferences.Email[event] = enabled
		}
		if err := s.saveUserNotificationPreferences(ctx, principal.ID, preferences); err != nil {
			writeUserNotificationAPIError(w, r, http.StatusServiceUnavailable, "preferences_update")
			return
		}
		s.auditRequest(r, "user.notification_preferences_updated", principal.Username, map[string]any{"user_id": principal.ID})
		preferences, err = s.loadUserNotificationPreferences(ctx, principal.ID)
		if err != nil {
			writeUserNotificationAPIError(w, r, http.StatusServiceUnavailable, "preferences_unavailable")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": buildUserNotificationPreferenceDocument(preferences)})
}

func buildUserNotificationPreferenceDocument(preferences userNotificationPreferences) userNotificationPreferenceDocument {
	required := make([]string, 0)
	for _, row := range userNotificationPreferenceRows {
		if row.Locked {
			required = append(required, row.Event)
		}
	}
	return userNotificationPreferenceDocument{Notifications: preferences, Required: required}
}

func writeUserNotificationPreferenceValidationError(w http.ResponseWriter, r *http.Request, key string) {
	writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": map[string]string{"code": "VALIDATION_FAILED", "message": i18n.Translate(i18n.LangFromRequest(r), "user_notifications.errors.invalid_preferences"), "key": key}})
}

func writeUserNotificationAPIError(w http.ResponseWriter, r *http.Request, status int, key string) {
	writeProfileAPIError(w, status, i18n.Translate(i18n.LangFromRequest(r), "user_notifications.errors."+key))
}

func requiredUserNotificationEvent(event string) bool {
	for _, row := range userNotificationPreferenceRows {
		if row.Event == event {
			return row.Locked
		}
	}
	return false
}
