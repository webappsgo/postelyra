package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/postelyra/src/config"
)

type adminSettingsPatch struct {
	AppName   *string `json:"app_name"`
	FQDN      *string `json:"fqdn"`
	Address   *string `json:"address"`
	Port      *int    `json:"port"`
	HTTPSPort *int    `json:"https_port"`
	Mode      *string `json:"mode"`
	Timezone  *string `json:"timezone"`
	Daemonize *bool   `json:"daemonize"`
	PIDFile   *bool   `json:"pidfile"`
}

func (s *Server) currentAdminSettings() config.AdminSettings {
	return config.AdminSettings{
		AppName: s.cfg.Server.AppName, FQDN: s.cfg.Server.FQDN,
		Address: s.cfg.Server.Address, Port: s.cfg.Server.Port, HTTPSPort: s.cfg.Server.HTTPSPort,
		Mode: s.cfg.Server.Mode, Timezone: s.cfg.Server.Timezone,
		Daemonize: bool(s.cfg.Server.Daemonize), PIDFile: s.cfg.Server.PIDFile == nil || bool(*s.cfg.Server.PIDFile),
	}
}

func (s *Server) setRestartPending(reasons []string) {
	s.restartMu.Lock()
	defer s.restartMu.Unlock()
	s.restartNeeded = true
	for _, reason := range reasons {
		found := false
		for _, existing := range s.restartReasons {
			if existing == reason {
				found = true
				break
			}
		}
		if !found {
			s.restartReasons = append(s.restartReasons, reason)
		}
	}
}

func (s *Server) restartState() (bool, []string) {
	s.restartMu.RLock()
	defer s.restartMu.RUnlock()
	return s.restartNeeded, append([]string(nil), s.restartReasons...)
}

func (s *Server) restartPending() bool {
	pending, _ := s.restartState()
	return pending
}

func (s *Server) updateAdminSettings(settings config.AdminSettings, principal Principal, request *http.Request) (bool, error) {
	old := s.currentAdminSettings()
	if s.clusterConfigMode() {
		candidate, err := cloneConfig(s.cfg)
		if err != nil {
			return false, err
		}
		candidate.Server.AppName = strings.TrimSpace(settings.AppName)
		candidate.Server.Timezone = strings.TrimSpace(settings.Timezone)
		if err := s.persistClusterConfigSnapshot(context.Background(), candidate, principal.Username); err != nil {
			return false, err
		}
	}
	restart, err := config.UpdateAdminSettings(settings)
	if err != nil {
		return false, err
	}
	s.cfg.Server.AppName = settings.AppName
	s.cfg.Server.FQDN = settings.FQDN
	s.cfg.Server.Address = settings.Address
	s.cfg.Server.Port = settings.Port
	s.cfg.Server.HTTPSPort = settings.HTTPSPort
	s.cfg.Server.Mode = settings.Mode
	s.cfg.Server.Timezone = settings.Timezone
	s.cfg.Server.Daemonize = config.Boolean(settings.Daemonize)
	pidfile := config.Boolean(settings.PIDFile)
	s.cfg.Server.PIDFile = &pidfile
	if restart {
		reasons := make([]string, 0, 5)
		if old.Address != settings.Address {
			reasons = append(reasons, "listen address changed")
		}
		if old.Port != settings.Port || old.HTTPSPort != settings.HTTPSPort {
			reasons = append(reasons, "listen port changed")
		}
		if old.Mode != settings.Mode {
			reasons = append(reasons, "runtime mode changed")
		}
		if old.Daemonize != settings.Daemonize {
			reasons = append(reasons, "daemonize setting changed")
		}
		if old.PIDFile != settings.PIDFile {
			reasons = append(reasons, "PID file setting changed")
		}
		s.setRestartPending(reasons)
	}
	s.auditRequest(request, "server.settings_updated", principal.Username, map[string]interface{}{"restart_required": restart})
	return restart, nil
}

func (s *Server) handleAdminSettingsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "Authentication is required.")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"settings": s.currentAdminSettings(), "restart_required": s.restartPending()}})
		return
	}
	var patch adminSettingsPatch
	if !decodeProfileJSON(w, r, &patch) {
		writeProfileAPIError(w, http.StatusBadRequest, "The settings request is invalid.")
		return
	}
	settings := s.currentAdminSettings()
	if patch.AppName != nil {
		settings.AppName = *patch.AppName
	}
	if patch.FQDN != nil {
		settings.FQDN = *patch.FQDN
	}
	if patch.Address != nil {
		settings.Address = *patch.Address
	}
	if patch.Port != nil {
		settings.Port = *patch.Port
	}
	if patch.HTTPSPort != nil {
		settings.HTTPSPort = *patch.HTTPSPort
	}
	if patch.Mode != nil {
		settings.Mode = *patch.Mode
	}
	if patch.Timezone != nil {
		settings.Timezone = *patch.Timezone
	}
	if patch.Daemonize != nil {
		settings.Daemonize = *patch.Daemonize
	}
	if patch.PIDFile != nil {
		settings.PIDFile = *patch.PIDFile
	}
	restart, err := s.updateAdminSettings(settings, principal, r)
	if err != nil {
		writeProfileAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"settings": s.currentAdminSettings(), "restart_required": restart || s.restartPending()}})
}

func (s *Server) handleAdminSettings(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	message := queryMessage(r, "saved", "Server settings were saved.")
	if r.URL.Query().Get("restart") == "1" {
		message = "Settings were saved. Restart the server to apply listener, runtime mode, daemon, or PID file changes."
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		port, httpsPort, err := config.ParsePortSpec(strings.TrimSpace(r.FormValue("port")))
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "Enter one listen port or an HTTP,HTTPS port pair.")
			return
		}
		daemonize, daemonizeErr := config.ParseBool(r.FormValue("daemonize"), false)
		pidFile, pidFileErr := config.ParseBool(r.FormValue("pidfile"), false)
		if daemonizeErr != nil || pidFileErr != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "Choose valid values for the daemon and PID file settings.")
			return
		}
		settings := config.AdminSettings{AppName: r.FormValue("app_name"), FQDN: r.FormValue("fqdn"), Address: r.FormValue("address"), Port: port, HTTPSPort: httpsPort, Mode: r.FormValue("mode"), Timezone: r.FormValue("timezone"), Daemonize: daemonize, PIDFile: pidFile}
		restart, err := s.updateAdminSettings(settings, principal, r)
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, err.Error())
			return
		}
		location := r.URL.Path + "?saved=1"
		if restart {
			location += "&restart=1"
		}
		http.Redirect(w, r, location, http.StatusSeeOther)
		return
	}
	settings := s.currentAdminSettings()
	portValue := strconv.Itoa(settings.Port)
	if settings.HTTPSPort > 0 {
		portValue = strconv.Itoa(settings.Port) + "," + strconv.Itoa(settings.HTTPSPort)
	}
	page := adminPageData{
		Title: "Server settings", Lead: "Update general and process settings. Listener, runtime mode, daemon, and PID file changes require a restart.",
		SectionTitle: "General", Message: message,
		Form: &adminForm{Action: r.URL.Path, Submit: "Save settings", Fields: []adminFormField{
			{Name: "app_name", Label: "Application name", Value: settings.AppName, Required: true},
			{Name: "fqdn", Label: "Fully qualified domain name", Value: settings.FQDN},
			{Name: "address", Label: "Listen address", Value: settings.Address, Required: true},
			{Name: "port", Label: "Port or HTTP,HTTPS pair", Value: portValue, Type: "text", Required: true},
			{Name: "mode", Label: "Runtime mode", Value: settings.Mode, Options: []formOption{{Value: "production", Label: "Production", Selected: settings.Mode == "production"}, {Value: "development", Label: "Development", Selected: settings.Mode == "development"}, {Value: "debug", Label: "Debug", Selected: settings.Mode == "debug"}}},
			{Name: "timezone", Label: "Timezone", Value: settings.Timezone, Required: true},
			{Name: "daemonize", Label: "Detach on manual start", Value: strconv.FormatBool(settings.Daemonize), Options: []formOption{{Value: "false", Label: "Off", Selected: !settings.Daemonize}, {Value: "true", Label: "On", Selected: settings.Daemonize}}},
			{Name: "pidfile", Label: "Create PID file", Value: strconv.FormatBool(settings.PIDFile), Options: []formOption{{Value: "false", Label: "Off", Selected: !settings.PIDFile}, {Value: "true", Label: "On", Selected: settings.PIDFile}}},
		}},
	}
	if s.restartPending() {
		page.Paragraphs = append(page.Paragraphs, "A restart is pending to apply saved listener, runtime mode, daemon, or PID file changes.")
	}
	s.renderAdminPage(w, r, page)
}
