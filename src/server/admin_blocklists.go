package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/blocklist"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

const blocklistAPIBase = "/api/{api_version}/server/{admin_path}/network/blocklists"

type adminBlocklistPageRow struct {
	ID, URL, Type, Format, Enabled, RuleCount, LastUpdated, Status, StatusIcon string
	ToggleValue, ToggleLabel, UpdateLabel, RemoveLabel, ConfirmLabel           string
	UpdatePath, RemovePath                                                     string
	SourcePath                                                                 string
	EnabledValue                                                               bool
	Builtin                                                                    bool
}

func registerBlocklistAPIRoutes(registry *api.Registry, server *Server) {
	for _, route := range []struct {
		method  string
		path    string
		name    string
		summary string
	}{
		{http.MethodGet, blocklistAPIBase, "getAdminBlocklists", "Get blocklist settings, sources, and statistics"},
		{http.MethodPatch, blocklistAPIBase, "updateAdminBlocklists", "Update blocklist settings"},
		{http.MethodPost, blocklistAPIBase + "/sources", "addAdminBlocklistSource", "Add a blocklist source without downloading it"},
		{http.MethodPatch, blocklistAPIBase + "/sources/{id}", "updateAdminBlocklistSource", "Update a blocklist source"},
		{http.MethodDelete, blocklistAPIBase + "/sources/{id}", "deleteAdminBlocklistSource", "Remove a blocklist source"},
		{http.MethodPost, blocklistAPIBase + "/update", "updateAllAdminBlocklists", "Synchronously update enabled blocklist sources"},
		{http.MethodPost, blocklistAPIBase + "/update/{id}", "updateOneAdminBlocklist", "Synchronously update one blocklist source"},
		{http.MethodGet, blocklistAPIBase + "/stats", "getAdminBlocklistStats", "Get aggregate blocklist statistics"},
		{http.MethodGet, blocklistAPIBase + "/check/{ip}", "checkAdminBlocklistIP", "Check an IP address against blocklists"},
	} {
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.name, Summary: route.summary, Auth: "operator", Listed: false, Request: map[string]any{}, Response: map[string]any{}, Handler: guardedAPIHandler(server.requireAdminAPI, server.handleAdminBlocklistsAPI)})
	}
}

func (s *Server) handleAdminBlocklistsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		blocklistAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A Server Admin token is required.", nil)
		return
	}
	if r.Method != http.MethodGet && !blocklistAPICSRFAllowed(s, r) {
		blocklistAPIError(w, http.StatusForbidden, "FORBIDDEN", "A valid CSRF token is required for cookie-authenticated requests.", nil)
		return
	}
	if s.blocklists == nil {
		blocklistAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Blocklist management is unavailable.", nil)
		return
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	root := s.apiBasePath() + "/server/" + s.cfg.Server.AdminPath + "/network/blocklists"
	switch {
	case r.Method == http.MethodGet && path == root:
		settings := s.blocklists.Config()
		stats := s.blocklists.Stats()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"enabled": settings.Enabled, "auto_update": settings.AutoUpdate, "action": settings.Action, "reject_message": settings.RejectMessage, "log_blocked": settings.LogBlocked, "total_rules": stats.TotalRules, "blocked_today": stats.BlockedToday, "sources": stats.Sources}})
	case r.Method == http.MethodGet && path == root+"/stats":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.blocklists.Stats()})
	case r.Method == http.MethodGet && strings.HasPrefix(path, root+"/check/"):
		result, err := s.blocklists.CheckIP(chi.URLParam(r, "ip"))
		if err != nil {
			blocklistAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The IP address is invalid.", map[string]any{"ip": "Enter a valid IP address."})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
	case r.Method == http.MethodPatch && path == root:
		var patch map[string]json.RawMessage
		if !decodeBlocklistJSON(w, r, &patch) {
			return
		}
		if patch == nil {
			blocklistAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The request body must be a JSON object.", nil)
			return
		}
		settings := s.blocklists.Config()
		if err := decodeBlocklistSettingsPatch(patch, &settings); err != nil {
			blocklistAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Blocklist settings contain an invalid or unknown field.", map[string]any{"settings": err.Error()})
			return
		}
		if err := s.saveBlocklistConfig(settings); err != nil {
			blocklistAPIError(w, http.StatusInternalServerError, "SAVE_FAILED", "Blocklist settings could not be saved.", nil)
			return
		}
		s.auditRequest(r, "blocklist.enabled", principal.Username, map[string]any{"enabled": settings.Enabled})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
	case r.Method == http.MethodPost && path == root+"/sources":
		var input struct {
			ID      string `json:"id"`
			Type    string `json:"type"`
			URL     string `json:"url"`
			Format  string `json:"format"`
			Enabled *bool  `json:"enabled"`
		}
		if !decodeBlocklistJSON(w, r, &input) {
			return
		}
		if input.Format == "" {
			input.Format = "auto"
		}
		enabled := true
		if input.Enabled != nil {
			enabled = *input.Enabled
		}
		settings := s.blocklists.Config()
		for _, source := range settings.ExtraSources {
			if source.ID == input.ID {
				blocklistAPIError(w, http.StatusConflict, "CONFLICT", "A source with this name already exists.", nil)
				return
			}
		}
		source := config.BlocklistSourceConfig{ID: input.ID, Type: input.Type, URL: input.URL, Format: input.Format, Enabled: enabled}
		settings.ExtraSources = append(settings.ExtraSources, source)
		if err := config.ValidateBlocklistConfig(settings); err != nil {
			blocklistAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The blocklist source is invalid.", map[string]any{"source": err.Error()})
			return
		}
		if err := s.blocklists.ValidateSourceURL(r.Context(), source.URL); err != nil {
			blocklistAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The source URL does not resolve to an allowed public destination.", map[string]any{"url": "Use a public HTTPS source URL."})
			return
		}
		if err := s.saveBlocklistConfig(settings); err != nil {
			blocklistAPIError(w, http.StatusInternalServerError, "SAVE_FAILED", "The source could not be saved.", nil)
			return
		}
		s.auditRequest(r, "blocklist.source_added", principal.Username, map[string]any{"id": source.ID, "url": source.URL})
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": blocklist.Source{ID: source.ID, Type: source.Type, URL: source.URL, Format: source.Format, Enabled: source.Enabled, Status: "degraded"}})
	case r.Method == http.MethodPatch && strings.HasPrefix(path, root+"/sources/"):
		name := chi.URLParam(r, "id")
		if name == blocklist.BuiltinID {
			blocklistAPIError(w, http.StatusForbidden, "FORBIDDEN", "The built-in source cannot be changed.", nil)
			return
		}
		var patch map[string]json.RawMessage
		if !decodeBlocklistJSON(w, r, &patch) {
			return
		}
		if patch == nil {
			blocklistAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The request body must be a JSON object.", nil)
			return
		}
		if _, immutable := patch["id"]; immutable {
			blocklistAPIError(w, http.StatusUnprocessableEntity, "UNPROCESSABLE_ENTITY", "A source id is immutable.", map[string]any{"id": "Remove and recreate the source to use another id."})
			return
		}
		settings := s.blocklists.Config()
		found := false
		for index := range settings.ExtraSources {
			source := &settings.ExtraSources[index]
			if source.ID != name {
				continue
			}
			found = true
			if err := decodeBlocklistSourcePatch(patch, source); err != nil {
				blocklistAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The blocklist source contains an invalid or unknown field.", map[string]any{"source": err.Error()})
				return
			}
			break
		}
		if !found {
			blocklistAPIError(w, http.StatusNotFound, "NOT_FOUND", "The blocklist source was not found.", nil)
			return
		}
		for _, source := range settings.ExtraSources {
			if source.ID == name {
				if err := s.blocklists.ValidateSourceURL(r.Context(), source.URL); err != nil {
					blocklistAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The source URL does not resolve to an allowed public destination.", map[string]any{"url": "Use a public HTTPS source URL."})
					return
				}
				break
			}
		}
		if err := s.blocklists.ValidateConfig(settings); err != nil {
			blocklistAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The source's cached entries are incompatible with the requested format.", nil)
			return
		}
		if err := s.saveBlocklistConfig(settings); err != nil {
			blocklistAPIError(w, http.StatusInternalServerError, "SAVE_FAILED", "The source could not be saved.", nil)
			return
		}
		for _, source := range settings.ExtraSources {
			if source.ID == name {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": blocklist.Source{ID: source.ID, Type: source.Type, URL: source.URL, Format: source.Format, Enabled: source.Enabled}})
				return
			}
		}
	case r.Method == http.MethodDelete && strings.HasPrefix(path, root+"/sources/"):
		name := chi.URLParam(r, "id")
		if name == blocklist.BuiltinID {
			blocklistAPIError(w, http.StatusForbidden, "FORBIDDEN", "The built-in source cannot be removed.", nil)
			return
		}
		settings := s.blocklists.Config()
		filtered := settings.ExtraSources[:0]
		found := false
		for _, source := range settings.ExtraSources {
			if source.ID == name {
				found = true
				continue
			}
			filtered = append(filtered, source)
		}
		if !found {
			blocklistAPIError(w, http.StatusNotFound, "NOT_FOUND", "The blocklist source was not found.", nil)
			return
		}
		settings.ExtraSources = filtered
		if err := s.saveBlocklistConfig(settings); err != nil {
			blocklistAPIError(w, http.StatusInternalServerError, "SAVE_FAILED", "The source could not be removed.", nil)
			return
		}
		s.auditRequest(r, "blocklist.source_removed", principal.Username, map[string]any{"id": name})
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && (path == root+"/update" || strings.HasPrefix(path, root+"/update/")):
		name := ""
		if strings.HasPrefix(path, root+"/update/") {
			name = chi.URLParam(r, "id")
		}
		force := false
		if r.ContentLength != 0 {
			var input struct {
				Force *bool `json:"force"`
			}
			if !decodeBlocklistJSON(w, r, &input) {
				return
			}
			if input.Force != nil {
				force = *input.Force
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		results, err := s.runBlocklistUpdate(ctx, r, name, force)
		if err != nil {
			blocklistAPIError(w, http.StatusInternalServerError, "UPDATE_FAILED", "The blocklist update could not be completed.", nil)
			return
		}
		if name != "" && len(results) == 1 && results[0].ErrorCode == "not_found" {
			blocklistAPIError(w, http.StatusNotFound, "NOT_FOUND", results[0].Message, nil)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"started": true, "results": results}})
	default:
		blocklistAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "The method is not allowed.", nil)
	}
}

func (s *Server) saveBlocklistConfig(settings config.BlocklistConfig) error {
	if err := config.ValidateBlocklistConfig(settings); err != nil {
		return err
	}
	if s.blocklists != nil {
		if err := s.blocklists.ValidateConfig(settings); err != nil {
			return err
		}
	}
	if s.clusterConfigMode() {
		candidate, err := cloneConfig(s.cfg)
		if err != nil {
			return err
		}
		candidate.Server.Security.Blocklists = settings
		if err := s.persistClusterConfigSnapshot(context.Background(), candidate, "admin"); err != nil {
			return err
		}
	} else if err := config.UpdateBlocklistConfig(settings); err != nil {
		return err
	}
	if s.blocklists != nil {
		if err := s.blocklists.UpdateConfig(settings, s.cfg.Server.TrustedProxies); err != nil {
			return err
		}
	}
	s.cfg.Server.Security.Blocklists = settings
	s.syncBlocklistTask()
	return nil
}

func decodeBlocklistJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		var maxBytes *http.MaxBytesError
		if errors.As(err, &maxBytes) {
			blocklistAPIError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "The request body is too large.", nil)
		} else {
			blocklistAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The request body is invalid.", nil)
		}
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		blocklistAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The request body must contain one JSON object.", nil)
		return false
	}
	return true
}

func decodeBlocklistSettingsPatch(patch map[string]json.RawMessage, settings *config.BlocklistConfig) error {
	for key, raw := range patch {
		switch key {
		case "enabled":
			if err := json.Unmarshal(raw, &settings.Enabled); err != nil {
				return err
			}
		case "auto_update":
			if err := json.Unmarshal(raw, &settings.AutoUpdate); err != nil {
				return err
			}
		case "action":
			if err := json.Unmarshal(raw, &settings.Action); err != nil {
				return err
			}
		case "reject_message":
			if err := json.Unmarshal(raw, &settings.RejectMessage); err != nil {
				return err
			}
		case "log_blocked":
			if err := json.Unmarshal(raw, &settings.LogBlocked); err != nil {
				return err
			}
		default:
			return errors.New("unknown field: " + key)
		}
	}
	return config.ValidateBlocklistConfig(*settings)
}

func decodeBlocklistSourcePatch(patch map[string]json.RawMessage, source *config.BlocklistSourceConfig) error {
	for key, raw := range patch {
		switch key {
		case "enabled":
			if err := json.Unmarshal(raw, &source.Enabled); err != nil {
				return err
			}
		case "type":
			if err := json.Unmarshal(raw, &source.Type); err != nil {
				return err
			}
		case "url":
			if err := json.Unmarshal(raw, &source.URL); err != nil {
				return err
			}
		case "format":
			if err := json.Unmarshal(raw, &source.Format); err != nil {
				return err
			}
		default:
			return errors.New("unknown field: " + key)
		}
	}
	return config.ValidateBlocklistSource(*source)
}

func blocklistAPIError(w http.ResponseWriter, status int, code, message string, details any) {
	errorBody := map[string]any{"code": code, "message": message}
	if details != nil {
		errorBody["details"] = details
	}
	writeJSON(w, status, map[string]any{"ok": false, "error": errorBody})
}

func blocklistAPICSRFAllowed(s *Server, r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		return true
	}
	return s.validCSRF(r, r.Header.Get("X-CSRF-Token"))
}

func (s *Server) handleAdminBlocklistsPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	t := func(key string) string { return i18n.Translate(lang, "server_admin.blocklists."+key) }
	if s.blocklists == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, t("unavailable"))
		return
	}
	settings := s.blocklists.Config()
	message := ""
	validationFailure := false
	submittedSource := map[string]string{}
	sourceErrors := map[string]string{}
	if r.Method == http.MethodGet && r.URL.Query().Get("ip") != "" {
		result, err := s.blocklists.CheckIP(r.URL.Query().Get("ip"))
		if err != nil {
			message = t("invalid_ip")
		} else if result.Blocked {
			message = t("blocked") + ": " + strings.Join(result.MatchedLists, ", ") + " " + result.MatchedRange
		} else {
			message = t("not_blocked")
		}
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "errors.forbidden"))
			return
		}
		action := r.FormValue("operation")
		if strings.HasSuffix(r.URL.Path, "/network/blocklists") {
			action = "settings"
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/network/blocklists/update") || strings.Contains(r.URL.Path, "/network/blocklists/update/"):
			action = "update"
		case strings.HasSuffix(r.URL.Path, "/network/blocklists/sources"):
			action = "add"
		case strings.Contains(r.URL.Path, "/network/blocklists/sources/") && strings.HasSuffix(r.URL.Path, "/remove"):
			action = "remove"
		case strings.Contains(r.URL.Path, "/network/blocklists/sources/"):
			action = "source"
		}
		switch action {
		case "settings":
			settings.Enabled = formBool(r, "enabled")
			settings.AutoUpdate = formBool(r, "auto_update")
			settings.Action = r.FormValue("action")
			settings.RejectMessage = r.FormValue("reject_message")
			settings.LogBlocked = formBool(r, "log_blocked")
			if err := s.saveBlocklistConfig(settings); err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, t("invalid_settings"))
				return
			}
			message = t("saved")
		case "add":
			source := config.BlocklistSourceConfig{ID: r.FormValue("id"), Type: r.FormValue("type"), URL: r.FormValue("url"), Format: r.FormValue("format"), Enabled: formBool(r, "enabled")}
			submittedSource = map[string]string{"id": source.ID, "type": source.Type, "url": source.URL, "format": source.Format}
			if source.Format == "" {
				source.Format = "auto"
			}
			for _, existing := range settings.ExtraSources {
				if existing.ID == source.ID {
					sourceErrors["id"] = t("duplicate")
					message = t("invalid_source")
					validationFailure = true
					break
				}
			}
			if validationFailure {
				settings = s.blocklists.Config()
				break
			}
			settings.ExtraSources = append(settings.ExtraSources, source)
			if err := config.ValidateBlocklistConfig(settings); err != nil {
				sourceErrors["id"], sourceErrors["type"], sourceErrors["url"], sourceErrors["format"] = t("invalid_source"), t("invalid_source"), t("invalid_source"), t("invalid_source")
				message, validationFailure, settings = t("invalid_source"), true, s.blocklists.Config()
				break
			}
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			urlErr := s.blocklists.ValidateSourceURL(ctx, source.URL)
			cancel()
			if urlErr != nil {
				sourceErrors["url"] = t("invalid_url")
				message, validationFailure, settings = t("invalid_source"), true, s.blocklists.Config()
				break
			}
			if err := s.saveBlocklistConfig(settings); err != nil {
				sourceErrors["id"], sourceErrors["type"], sourceErrors["url"], sourceErrors["format"] = t("invalid_source"), t("invalid_source"), t("invalid_source"), t("invalid_source")
				message, validationFailure, settings = t("invalid_source"), true, s.blocklists.Config()
				break
			}
			s.auditRequest(r, "blocklist.source_added", "admin", map[string]any{"id": source.ID, "url": source.URL})
			message = t("source_added")
		case "update":
			name := chi.URLParam(r, "id")
			force := formBool(r, "force")
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
			results, _ := s.runBlocklistUpdate(ctx, r, name, force)
			cancel()
			if len(results) == 0 {
				s.writeFailure(w, r, http.StatusNotFound, t("update_failed"))
				return
			}
			message = results[0].Message
		case "source":
			name := chi.URLParam(r, "id")
			if name == blocklist.BuiltinID {
				s.writeFailure(w, r, http.StatusForbidden, t("builtin_immutable"))
				return
			}
			found := false
			for index := range settings.ExtraSources {
				if settings.ExtraSources[index].ID == name {
					source := &settings.ExtraSources[index]
					source.URL = strings.TrimSpace(r.FormValue("url"))
					source.Type = strings.TrimSpace(r.FormValue("type"))
					source.Format = strings.TrimSpace(r.FormValue("format"))
					source.Enabled = formBool(r, "enabled")
					if source.Format == "" {
						source.Format = "auto"
					}
					if err := config.ValidateBlocklistSource(*source); err != nil {
						s.writeFailure(w, r, http.StatusUnprocessableEntity, t("invalid_source"))
						return
					}
					ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
					err := s.blocklists.ValidateSourceURL(ctx, source.URL)
					cancel()
					if err != nil {
						s.writeFailure(w, r, http.StatusUnprocessableEntity, t("invalid_url"))
						return
					}
					found = true
					break
				}
			}
			if !found {
				s.writeFailure(w, r, http.StatusNotFound, t("not_found"))
				return
			}
			if err := s.saveBlocklistConfig(settings); err != nil {
				s.writeFailure(w, r, http.StatusInternalServerError, t("save_failed"))
				return
			}
			s.auditRequest(r, "blocklist.source_updated", "admin", map[string]any{"id": name, "url": r.FormValue("url")})
			message = t("saved")
		case "remove":
			name := chi.URLParam(r, "id")
			if r.FormValue("confirm") != name {
				s.writeFailure(w, r, http.StatusBadRequest, t("confirm_remove_required"))
				return
			}
			filtered := settings.ExtraSources[:0]
			found := false
			for _, source := range settings.ExtraSources {
				if source.ID == name {
					found = true
					continue
				}
				filtered = append(filtered, source)
			}
			if !found {
				s.writeFailure(w, r, http.StatusNotFound, t("not_found"))
				return
			}
			settings.ExtraSources = filtered
			if err := s.saveBlocklistConfig(settings); err != nil {
				s.writeFailure(w, r, http.StatusInternalServerError, t("save_failed"))
				return
			}
			s.auditRequest(r, "blocklist.source_removed", "admin", map[string]any{"id": name})
			message = t("source_removed")
		case "check":
			result, err := s.blocklists.CheckIP(r.FormValue("ip"))
			if err != nil {
				message = t("invalid_ip")
			} else if result.Blocked {
				message = t("blocked") + ": " + strings.Join(result.MatchedLists, ", ") + " " + result.MatchedRange
			} else {
				message = t("not_blocked")
			}
		default:
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
			return
		}
		if strings.TrimSpace(message) != "" && !validationFailure {
			http.Redirect(w, r, r.URL.Path+"?message="+urlQueryEscape(message), http.StatusSeeOther)
			return
		}
	}
	if r.Method != http.MethodGet && !validationFailure {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, i18n.Translate(lang, "errors.method_not_allowed"))
		return
	}
	if r.URL.Query().Get("message") != "" {
		message = r.URL.Query().Get("message")
	}
	stats := s.blocklists.Stats()
	rows := make([]adminBlocklistPageRow, 0, len(stats.Sources))
	for _, source := range stats.Sources {
		status := t(source.Status)
		icon := "●"
		if source.Status != "ok" {
			icon = "!"
		}
		updated := t("never")
		if !source.LastUpdated.IsZero() {
			updated = s.formatPageTime(r, source.LastUpdated, false)
		}
		enabled := t("no")
		toggleValue, toggleLabel := "true", t("enable")
		if source.Enabled {
			enabled, toggleValue, toggleLabel = t("yes"), "false", t("disable")
		}
		rows = append(rows, adminBlocklistPageRow{ID: source.ID, URL: source.URL, Type: source.Type, Format: source.Format, Enabled: enabled, RuleCount: fmt.Sprint(source.RuleCount), LastUpdated: updated, Status: status, StatusIcon: icon, ToggleValue: toggleValue, ToggleLabel: toggleLabel, UpdateLabel: t("update"), RemoveLabel: t("remove"), ConfirmLabel: t("confirm_remove"), UpdatePath: r.URL.Path + "/update/" + source.ID, SourcePath: r.URL.Path + "/sources/" + source.ID, RemovePath: r.URL.Path + "/sources/" + source.ID + "/remove", EnabledValue: source.Enabled, Builtin: source.ID == blocklist.BuiltinID})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Builtin && !rows[j].Builtin {
			return true
		}
		if rows[j].Builtin && !rows[i].Builtin {
			return false
		}
		return rows[i].ID < rows[j].ID
	})
	form := func(op, submit string, fields []adminFormField) *adminForm {
		return &adminForm{Action: r.URL.Path, SubmitName: "operation", SubmitValue: op, Submit: submit, Fields: fields}
	}
	actionOptions := []formOption{{Value: "reject", Label: t("reject"), Selected: settings.Action == "reject"}, {Value: "drop", Label: t("drop"), Selected: settings.Action == "drop"}}
	fields := []adminFormField{{Name: "enabled", Label: t("enabled"), Type: "checkbox", Checked: settings.Enabled}, {Name: "auto_update", Label: t("auto_update"), Type: "checkbox", Checked: settings.AutoUpdate}, {Name: "action", Label: t("action"), Options: actionOptions}, {Name: "reject_message", Label: t("reject_message"), Value: settings.RejectMessage}, {Name: "log_blocked", Label: t("log_blocked"), Type: "checkbox", Checked: settings.LogBlocked}}
	nameValue, typeValue, urlValue, formatValue := submittedSource["id"], submittedSource["type"], submittedSource["url"], submittedSource["format"]
	if typeValue == "" {
		typeValue = "ip"
	}
	if formatValue == "" {
		formatValue = "auto"
	}
	addFields := []adminFormField{{Name: "id", Label: t("name"), Value: nameValue, Required: true, Pattern: "[a-z0-9][a-z0-9_-]{0,63}", Error: sourceErrors["id"]}, {Name: "type", Label: t("type"), Value: typeValue, Error: sourceErrors["type"], Options: []formOption{{Value: "ip", Label: t("ip_type"), Selected: typeValue == "ip"}, {Value: "domain", Label: t("domain"), Selected: typeValue == "domain"}}}, {Name: "url", Label: t("url"), Value: urlValue, Required: true, Error: sourceErrors["url"]}, {Name: "format", Label: t("format"), Value: formatValue, Error: sourceErrors["format"], Options: []formOption{{Value: "auto", Label: t("auto"), Selected: formatValue == "auto"}, {Value: "plain", Label: t("plain"), Selected: formatValue == "plain"}, {Value: "cidr", Label: t("cidr"), Selected: formatValue == "cidr"}, {Value: "hosts", Label: t("hosts"), Selected: formatValue == "hosts"}}}, {Name: "enabled", Label: t("enabled"), Type: "checkbox", Checked: true}}
	statusCode := 0
	if validationFailure {
		statusCode = http.StatusUnprocessableEntity
	}
	settingsForm := form("settings", t("save"), fields)
	settingsForm.SubmitName = ""
	addForm := form("add", t("add_source"), addFields)
	addForm.SubmitName = ""
	addForm.Action = r.URL.Path + "/sources"
	s.renderAdminPage(w, r, adminPageData{Title: t("title"), Lead: t("lead"), SectionTitle: t("sources"), Message: message, StatusCode: statusCode, BlocklistRows: rows, BlocklistPage: true, BlocklistEmpty: t("empty"), Form: settingsForm, SecondaryForm: addForm, Fields: []pageField{{Label: t("total_rules"), Value: fmt.Sprint(stats.TotalRules)}, {Label: t("blocked_today"), Value: fmt.Sprint(stats.BlockedToday)}}})
}

func urlQueryEscape(value string) string { return url.QueryEscape(value) }
