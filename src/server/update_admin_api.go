package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

type adminUpdatePatch struct {
	Branch          *string `json:"branch"`
	AutoInstall     *bool   `json:"auto_install"`
	DeferDays       *int    `json:"defer_days"`
	CLIMinVersion   *string `json:"cli_min_version"`
	AgentMinVersion *string `json:"agent_min_version"`
}

type adminUpdateCheckResult struct {
	Current         string `json:"current"`
	Latest          string `json:"latest"`
	Channel         string `json:"channel"`
	UpdateAvailable bool   `json:"update_available"`
}

type adminUpdatesResponse struct {
	Settings       config.UpdateSettings `json:"settings"`
	CurrentVersion string                `json:"current_version"`
	Channel        string                `json:"channel"`
	StagedVersion  string                `json:"staged_version"`
	PendingUpdate  bool                  `json:"pending_update"`
}

type adminUpdateConfirmRequest struct {
	Confirm string `json:"confirm"`
}

type adminUpdateDismissRequest struct {
	Version string `json:"version"`
}

func updateAPIMessage(r *http.Request, key string) string {
	return i18n.Translate(i18n.LangFromRequest(r), "server_admin.updates."+key)
}

func (s *Server) updateAdminUpdateSettings(settings config.UpdateSettings, principal Principal, request *http.Request) error {
	branch, err := config.NormalizeUpdateBranch(settings.Branch)
	if err != nil {
		return err
	}
	settings.Branch = branch
	if s.db != nil && s.db.ClusterConfigEnabled() {
		candidate, err := cloneConfig(s.cfg)
		if err != nil {
			return err
		}
		candidate.Server.Update.Branch = settings.Branch
		candidate.Server.Update.AutoInstall = config.Boolean(settings.AutoInstall)
		candidate.Server.Update.DeferDays = settings.DeferDays
		candidate.Server.Update.CLIMinVersion = strings.TrimSpace(settings.CLIMinVersion)
		candidate.Server.Update.AgentMinVersion = strings.TrimSpace(settings.AgentMinVersion)
		if err := s.persistClusterConfigSnapshot(context.Background(), candidate, principal.Username); err != nil {
			return err
		}
	} else if err := config.UpdateUpdateSettings(settings); err != nil {
		return err
	}
	s.cfg.Server.Update.Branch = settings.Branch
	s.cfg.Server.Update.AutoInstall = config.Boolean(settings.AutoInstall)
	s.cfg.Server.Update.DeferDays = settings.DeferDays
	s.cfg.Server.Update.CLIMinVersion = strings.TrimSpace(settings.CLIMinVersion)
	s.cfg.Server.Update.AgentMinVersion = strings.TrimSpace(settings.AgentMinVersion)
	s.auditRequest(request, "update.settings_updated", principal.Username, map[string]any{"branch": s.cfg.Server.Update.Branch, "auto_install": settings.AutoInstall, "defer_days": settings.DeferDays})
	return nil
}

func (s *Server) handleAdminUpdatesAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, updateAPIMessage(r, "api_admin_required"))
		return
	}
	switch r.Method {
	case http.MethodGet:
		staged, pending := s.adminUpdateStagedState()
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{
			"settings": currentUpdateSettings(s.cfg), "current_version": currentBuild.Version,
			"channel": s.cfg.Server.Update.Branch, "staged_version": staged, "pending_update": pending,
		}})
	case http.MethodPatch:
		var patch adminUpdatePatch
		if !decodeProfileJSON(w, r, &patch) || patch.Branch == nil && patch.AutoInstall == nil && patch.DeferDays == nil && patch.CLIMinVersion == nil && patch.AgentMinVersion == nil {
			writeProfileAPIError(w, http.StatusBadRequest, updateAPIMessage(r, "api_request_invalid"))
			return
		}
		settings := currentUpdateSettings(s.cfg)
		if patch.Branch != nil {
			settings.Branch = *patch.Branch
		}
		if patch.AutoInstall != nil {
			settings.AutoInstall = *patch.AutoInstall
		}
		if patch.DeferDays != nil {
			settings.DeferDays = *patch.DeferDays
		}
		if patch.CLIMinVersion != nil {
			settings.CLIMinVersion = *patch.CLIMinVersion
		}
		if patch.AgentMinVersion != nil {
			settings.AgentMinVersion = *patch.AgentMinVersion
		}
		if err := s.updateAdminUpdateSettings(settings, principal, r); err != nil {
			writeProfileAPIError(w, http.StatusBadRequest, updateAPIMessage(r, "api_settings_invalid"))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"settings": currentUpdateSettings(s.cfg)}})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeProfileAPIError(w, http.StatusMethodNotAllowed, updateAPIMessage(r, "method_not_allowed"))
	}
}

func (s *Server) checkAdminUpdates(ctx context.Context) (adminUpdateCheckResult, error) {
	branch, err := config.NormalizeUpdateBranch(s.cfg.Server.Update.Branch)
	if err != nil {
		return adminUpdateCheckResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	client, err := s.outboundHTTPClient(nil)
	if err != nil {
		return adminUpdateCheckResult{}, err
	}
	client.Timeout = 20 * time.Second
	releases, err := fetchUpdateReleases(ctx, client)
	if err != nil {
		return adminUpdateCheckResult{}, err
	}
	candidate := selectUpdateRelease(releases, branch, strings.TrimPrefix(currentBuild.Version, "v"), currentBuildEpoch, time.Now().UTC(), 0)
	result := adminUpdateCheckResult{Current: currentBuild.Version, Latest: currentBuild.Version, Channel: branch}
	if candidate != nil {
		result.Latest = candidate.TagName
		result.UpdateAvailable = true
	}
	if err := s.saveUpdateCheck(ctx, branch, result.Current, result.Latest, result.UpdateAvailable, time.Now().UTC()); err != nil {
		return adminUpdateCheckResult{}, err
	}
	return result, nil
}

func (s *Server) handleAdminUpdatesCheckAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, updateAPIMessage(r, "api_admin_required"))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeProfileAPIError(w, http.StatusMethodNotAllowed, updateAPIMessage(r, "method_not_allowed"))
		return
	}
	result, err := s.checkAdminUpdates(r.Context())
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, updateAPIMessage(r, "check_failed"))
		return
	}
	s.auditRequest(r, "update.checked", principal.Username, map[string]any{"channel": result.Channel, "latest_version": result.Latest, "update_available": result.UpdateAvailable})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": result})
}

func (s *Server) applyAdminUpdate(ctx context.Context) error {
	if !s.startedElevated || runtime.GOOS == "windows" {
		return errors.New("NOT_ELEVATED")
	}
	if s.applicationPaths == nil {
		return errors.New("update staging paths are unavailable")
	}
	branch, err := config.NormalizeUpdateBranch(s.cfg.Server.Update.Branch)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	client, err := s.outboundHTTPClient(nil)
	if err != nil {
		return err
	}
	client.Timeout = 20 * time.Second
	releases, err := fetchUpdateReleases(ctx, client)
	if err != nil {
		return err
	}
	candidate := selectUpdateRelease(releases, branch, strings.TrimPrefix(currentBuild.Version, "v"), currentBuildEpoch, time.Now().UTC(), 0)
	if candidate == nil {
		return errors.New("UPDATE_NOT_AVAILABLE")
	}
	if err := s.stageScheduledUpdate(ctx, candidate); err != nil {
		return err
	}
	_ = s.notifyAdminsWebUI(ctx, "update_staged", "info", "Update staged", "The verified update is staged and will apply after restart.", "/server/"+s.cfg.Server.AdminPath+"/updates")
	_ = s.notifyAdminEmail(ctx, "update_staged", map[string]string{"new_version": candidate.TagName})
	s.RequestUpdateRestart()
	return nil
}

func (s *Server) handleAdminUpdatesApplyAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, updateAPIMessage(r, "api_admin_required"))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeProfileAPIError(w, http.StatusMethodNotAllowed, updateAPIMessage(r, "method_not_allowed"))
		return
	}
	var request adminUpdateConfirmRequest
	if !decodeProfileJSON(w, r, &request) || request.Confirm != "UPDATE" {
		writeProfileAPIError(w, http.StatusBadRequest, updateAPIMessage(r, "confirm_apply"))
		return
	}
	if err := s.applyAdminUpdate(r.Context()); err != nil {
		if err.Error() == "NOT_ELEVATED" {
			manualCommand := "postelyra --update yes"
			if runtime.GOOS != "windows" {
				manualCommand = "sudo postelyra --update yes"
			}
			writeJSON(w, http.StatusConflict, map[string]any{"success": false, "error": map[string]string{"code": "NOT_ELEVATED", "message": updateAPIMessage(r, "api_not_elevated"), "manual_command": manualCommand}})
			return
		}
		if err.Error() == "UPDATE_NOT_AVAILABLE" {
			writeJSON(w, http.StatusConflict, map[string]any{"success": false, "error": map[string]string{"code": "UPDATE_NOT_AVAILABLE", "message": updateAPIMessage(r, "api_not_available")}})
			return
		}
		writeProfileAPIError(w, http.StatusServiceUnavailable, updateAPIMessage(r, "apply_failed"))
		return
	}
	s.auditRequest(r, "update.apply_requested", principal.Username, map[string]any{"result": "staged"})
	writeJSON(w, http.StatusAccepted, map[string]any{"success": true, "data": map[string]string{"state": "staged"}})
}

func (s *Server) handleAdminUpdatesDismissAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, updateAPIMessage(r, "api_admin_required"))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeProfileAPIError(w, http.StatusMethodNotAllowed, updateAPIMessage(r, "method_not_allowed"))
		return
	}
	var request adminUpdateDismissRequest
	if !decodeProfileJSON(w, r, &request) {
		return
	}
	if err := s.dismissAdminUpdate(r.Context(), principal.ID, strings.TrimSpace(request.Version)); err != nil {
		writeProfileAPIError(w, http.StatusConflict, updateAPIMessage(r, "dismiss_failed"))
		return
	}
	s.auditRequest(r, "update.dismissed", principal.Username, map[string]any{"version": request.Version})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]string{"dismissed_version": request.Version}})
}

func (s *Server) dismissAdminUpdate(ctx context.Context, adminID int64, version string) error {
	if s.db == nil || !s.db.HasUsersStore() || adminID <= 0 || version == "" || len(version) > 128 {
		return errors.New("update dismissal is unavailable")
	}
	result, err := s.readPersistedUpdateCheckContext(ctx)
	if err != nil || result == nil || !result.available || result.latest != version {
		return errors.New("update is not currently available")
	}
	insert := `INSERT INTO admin_preferences (admin_id) VALUES (?) ON CONFLICT(admin_id) DO NOTHING`
	if s.db.Driver() == "mysql" {
		insert = `INSERT INTO admin_preferences (admin_id) VALUES (?) ON DUPLICATE KEY UPDATE admin_id=VALUES(admin_id)`
	}
	if _, err := usersExec(ctx, s.db, s.profileQuery(insert), adminID); err != nil {
		return err
	}
	_, err = usersExec(ctx, s.db, s.profileQuery(`UPDATE admin_preferences SET update_dismissed_version=?,updated_at=? WHERE admin_id=?`), version, time.Now().UTC().Unix(), adminID)
	return err
}

func (s *Server) adminUpdateDismissedVersion(ctx context.Context, adminID int64) string {
	if s.db == nil || !s.db.HasUsersStore() || adminID <= 0 {
		return ""
	}
	var version string
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT update_dismissed_version FROM admin_preferences WHERE admin_id=?`), adminID).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) || err != nil {
		return ""
	}
	return version
}

func (s *Server) adminUpdateStagedState() (string, bool) {
	if s.applicationPaths == nil {
		return "", false
	}
	stageDir := filepath.Join(s.applicationPaths.Data, "update")
	stagePath := filepath.Join(stageDir, "postelyra.new")
	info, err := os.Lstat(stagePath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", false
	}
	versionPath := filepath.Join(stageDir, "postelyra.new.version")
	versionInfo, err := os.Lstat(versionPath)
	if err != nil || !versionInfo.Mode().IsRegular() || versionInfo.Mode()&os.ModeSymlink != 0 || versionInfo.Size() > 128 {
		return "", false
	}
	versionData, err := os.ReadFile(versionPath)
	if err != nil || len(versionData) > 128 {
		return "", false
	}
	current, err := os.Executable()
	if err != nil {
		return strings.TrimSpace(string(versionData)), false
	}
	_, pendingErr := os.Lstat(current + ".update-pending.json")
	return strings.TrimSpace(string(versionData)), pendingErr == nil
}

func (s *Server) handleAdminRestartAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, updateAPIMessage(r, "api_admin_required"))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeProfileAPIError(w, http.StatusMethodNotAllowed, updateAPIMessage(r, "method_not_allowed"))
		return
	}
	var request adminUpdateConfirmRequest
	if !decodeProfileJSON(w, r, &request) {
		return
	}
	if request.Confirm != "RESTART" {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": map[string]string{"code": "INVALID_CONFIRMATION", "message": updateAPIMessage(r, "confirm_restart")}})
		return
	}
	if !HasServiceSupervisor() {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": map[string]string{"code": "NO_SUPERVISOR", "message": "No service manager is available to restart the server."}})
		return
	}
	s.RequestServiceRestart()
	s.auditRequest(r, "server.restart_requested", principal.Username, map[string]any{"source": "admin_api"})
	writeJSON(w, http.StatusAccepted, map[string]bool{"restarting": true})
}

func (s *Server) updateCheckBanner(ctx context.Context, adminID int64) (string, bool) {
	result, err := s.readPersistedUpdateCheckContext(ctx)
	if err != nil || result == nil || !result.available || result.current != currentBuild.Version || time.Since(result.checkedAt) > 48*time.Hour || time.Since(result.checkedAt) < 0 {
		return "", false
	}
	if result.latest == s.adminUpdateDismissedVersion(ctx, adminID) {
		return "", false
	}
	return result.latest, true
}
