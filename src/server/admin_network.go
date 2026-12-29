package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

type adminNetworkPatch struct {
	Address        *string  `json:"address"`
	Port           *int     `json:"port"`
	TrustedProxies []string `json:"trusted_proxies"`
}

func (s *Server) currentNetworkSettings() map[string]any {
	return map[string]any{
		"address":          s.cfg.Server.Address,
		"port":             s.cfg.Server.Port,
		"trusted_proxies":  append([]string{}, s.cfg.Server.TrustedProxies...),
		"https_port":       s.cfg.Server.HTTPSPort,
		"tls_enabled":      s.cfg.Server.SSL.Enabled,
		"tor_status":       s.torState,
		"i2p_status":       s.i2pState,
		"restart_required": s.restartPending(),
	}
}

func (s *Server) saveNetworkSettings(request *http.Request, address string, port int, proxies []string, username string) (bool, error) {
	previousAddress, previousPort := s.cfg.Server.Address, s.cfg.Server.Port
	previousProxies := append([]string(nil), s.cfg.Server.TrustedProxies...)
	if s.blocklists != nil {
		if err := s.blocklists.UpdateConfig(s.cfg.Server.Security.Blocklists, proxies); err != nil {
			return false, err
		}
	}
	restart, err := config.UpdateNetworkSettings(address, port, proxies)
	if err != nil {
		if s.blocklists != nil {
			if rollbackErr := s.blocklists.UpdateConfig(s.cfg.Server.Security.Blocklists, previousProxies); rollbackErr != nil {
				logger.Errorf("failed to restore blocklist proxy settings after network configuration write failure: %v", rollbackErr)
			}
		}
		return false, err
	}
	s.cfg.Server.Address = strings.TrimSpace(address)
	s.cfg.Server.Port = port
	s.cfg.Server.TrustedProxies = append([]string(nil), proxies...)
	if restart {
		reasons := []string{}
		if previousAddress != address {
			reasons = append(reasons, "listen address changed")
		}
		if previousPort != port {
			reasons = append(reasons, "listen port changed")
		}
		s.setRestartPending(reasons)
	}
	s.auditRequest(request, "server.network_updated", username, map[string]any{"restart_required": restart, "trusted_proxy_count": len(proxies)})
	return restart, nil
}

func (s *Server) handleAdminNetworkPage(w http.ResponseWriter, r *http.Request) {
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("server.port")))
		if err != nil {
			message = "Port must be a number between 1 and 65535."
		} else if principal, ok := s.auth.Authenticate(r); !ok || principal.Kind != "admin" {
			s.writeFailure(w, r, http.StatusUnauthorized, "Authentication is required.")
			return
		} else if _, err := s.saveNetworkSettings(r, r.FormValue("server.address"), port, strings.Split(r.FormValue("server.trusted_proxies"), "\n"), principal.Username); err != nil {
			message = err.Error()
		} else {
			message = "Network settings saved. Restart the server to apply listener changes."
		}
	}
	data := adminPageData{
		Title:        "Network",
		Lead:         "Review listeners and update the server address, port, and trusted proxy ranges.",
		SectionTitle: "Listener settings",
		Message:      message,
		Fields: []pageField{
			{Label: "HTTPS port", Value: strconv.Itoa(s.cfg.Server.HTTPSPort)},
			{Label: "TLS", Value: strconv.FormatBool(bool(s.cfg.Server.SSL.Enabled))},
			{Label: "Tor", Value: s.torState},
			{Label: "I2P", Value: s.i2pState},
			{Label: "Restart required", Value: strconv.FormatBool(s.restartPending())},
		},
		Form: &adminForm{Action: r.URL.Path, Submit: "Save network settings", Fields: []adminFormField{
			{Name: "server.address", Label: "Listen address", Type: "text", Value: s.cfg.Server.Address, Required: true},
			{Name: "server.port", Label: "HTTP port", Type: "number", Value: strconv.Itoa(s.cfg.Server.Port), Required: true},
			{Name: "server.trusted_proxies", Label: "Trusted proxies (one IP or CIDR per line)", Type: "textarea", Value: strings.Join(s.cfg.Server.TrustedProxies, "\n")},
		}},
	}
	s.renderAdminPage(w, r, data)
}

func (s *Server) handleAdminNetworkAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "Authentication is required.")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": s.currentNetworkSettings()})
		return
	}
	var patch adminNetworkPatch
	if !decodeProfileJSON(w, r, &patch) || patch.Address == nil || patch.Port == nil || patch.TrustedProxies == nil {
		writeProfileAPIError(w, http.StatusBadRequest, "Address, port, and trusted_proxies are required.")
		return
	}
	restart, err := s.saveNetworkSettings(r, *patch.Address, *patch.Port, patch.TrustedProxies, principal.Username)
	if err != nil {
		writeProfileAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"settings": s.currentNetworkSettings(), "restart_required": restart}})
}
