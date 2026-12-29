package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	i2pservice "github.com/webappsgo/postelyra/src/i2p"
)

func (s *Server) saveI2PConfig(settings config.I2PConfig, actor string) error {
	if !s.clusterConfigMode() {
		return config.UpdateI2PConfig(settings)
	}
	candidate, err := cloneConfig(s.cfg)
	if err != nil {
		return err
	}
	candidate.Server.I2P = settings
	return s.persistClusterConfigSnapshot(context.Background(), candidate, actor)
}

func (s *Server) handleAdminI2PPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	settings := s.i2pConfigSnapshot()
	pagePath := "/server/" + s.cfg.Server.AdminPath + "/network/i2p"
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "errors.forbidden"))
			return
		}
		operation := r.FormValue("operation")
		if operation == "" {
			switch r.URL.Path {
			case pagePath:
				operation = "save"
			case pagePath + "/validate":
				operation = "validate"
			case pagePath + "/restart":
				operation = "restart"
			case pagePath + "/regenerate":
				operation = "regenerate"
			}
		}
		switch operation {
		case "validate":
			submitted := make(map[string]string)
			for _, name := range []string{"binary", "sam_address", "virtual_port", "inbound_length", "outbound_length", "inbound_quantity", "outbound_quantity", "signature_type", "bootstrap_timeout"} {
				submitted[name] = r.FormValue(name)
			}
			settings = i2pSettingsFromForm(r, settings)
			fieldErrors := make(map[string]string)
			for _, failure := range config.ValidateI2PConfig(settings) {
				fieldErrors[failure.Field] = i18n.Translate(lang, "server_admin.i2p.field_error")
			}
			message := i18n.Translate(lang, "server_admin.i2p.valid")
			if len(fieldErrors) > 0 {
				message = i18n.Translate(lang, "server_admin.i2p.invalid")
			}
			s.renderAdminI2PPage(w, r, settings, message, fieldErrors, submitted)
			return
		case "save":
			submitted := make(map[string]string)
			for _, name := range []string{"binary", "sam_address", "virtual_port", "inbound_length", "outbound_length", "inbound_quantity", "outbound_quantity", "signature_type", "bootstrap_timeout"} {
				submitted[name] = r.FormValue(name)
			}
			settings = i2pSettingsFromForm(r, settings)
			if failures := config.ValidateI2PConfig(settings); len(failures) > 0 {
				fieldErrors := make(map[string]string, len(failures))
				for _, failure := range failures {
					fieldErrors[failure.Field] = i18n.Translate(lang, "server_admin.i2p.field_error")
				}
				s.renderAdminI2PPage(w, r, settings, i18n.Translate(lang, "server_admin.i2p.invalid"), fieldErrors, submitted)
				return
			}
			if err := s.saveI2PConfig(settings, "admin"); err != nil {
				s.writeFailure(w, r, http.StatusInternalServerError, i18n.Translate(lang, "server_admin.i2p.save_failed"))
				return
			}
			s.i2pMu.Lock()
			s.cfg.Server.I2P = settings
			s.i2pMu.Unlock()
			s.syncI2PHealthTask()
			if err := s.requestI2PRestart(false); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.i2p.restart_failed"))
				return
			}
			s.auditRequest(r, "i2p.configuration_updated", "admin", map[string]any{})
			http.Redirect(w, r, pagePath+"?saved=1", http.StatusSeeOther)
			return
		case "restart":
			if err := s.requestI2PRestart(false); err != nil {
				s.writeFailure(w, r, http.StatusConflict, i18n.Translate(lang, "server_admin.i2p.restart_failed"))
				return
			}
			s.auditRequest(r, "i2p.provider_restarted", "admin", map[string]any{})
			http.Redirect(w, r, pagePath+"?restarting=1", http.StatusSeeOther)
			return
		case "regenerate":
			if r.FormValue("confirm") != "REGENERATE" {
				s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "server_admin.i2p.confirm_regenerate"))
				return
			}
			done, err := s.queueI2PRestart(true)
			if err != nil {
				s.writeFailure(w, r, http.StatusConflict, i18n.Translate(lang, "server_admin.i2p.restart_failed"))
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
			err = awaitI2PRestart(ctx, done)
			cancel()
			if err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.i2p.restart_failed"))
				return
			}
			s.auditRequest(r, "i2p.address_regeneration_requested", "admin", map[string]any{})
			http.Redirect(w, r, pagePath+"?regenerating=1", http.StatusSeeOther)
			return
		default:
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
			return
		}
	}
	for _, key := range []string{"saved", "restarting", "regenerating"} {
		if r.URL.Query().Get(key) == "1" {
			message = i18n.Translate(lang, "server_admin.i2p."+key)
			break
		}
	}
	s.renderAdminI2PPage(w, r, settings, message, nil, nil)
}

func (s *Server) renderAdminI2PPage(w http.ResponseWriter, r *http.Request, settings config.I2PConfig, message string, fieldErrors, submitted map[string]string) {
	lang := i18n.LangFromRequest(r)
	pagePath := "/server/" + s.cfg.Server.AdminPath + "/network/i2p"
	status := s.i2pStatusSnapshot()
	copyTarget := "i2p-admin-address"
	fields := []pageField{
		{Label: i18n.Translate(lang, "server_admin.i2p.state"), Value: i18n.Translate(lang, "server_admin.i2p.state_"+status.State)},
		{Label: i18n.Translate(lang, "server_admin.i2p.provider"), Value: status.Provider},
		{Label: i18n.Translate(lang, "server_admin.i2p.binary"), Value: status.BinaryPath},
		{Label: i18n.Translate(lang, "server_admin.i2p.sam_address"), Value: status.SAMAddress},
		{Label: i18n.Translate(lang, "server_admin.i2p.address"), Value: status.EepsiteAddress, CopyTarget: copyTarget, CopyLabel: i18n.Translate(lang, "server_admin.i2p.copy"), CopiedLabel: i18n.Translate(lang, "server_admin.i2p.copied"), CopyFailure: i18n.Translate(lang, "server_admin.i2p.copy_failed")},
		{Label: i18n.Translate(lang, "server_admin.i2p.uptime"), Value: strconv.FormatInt(status.UptimeSeconds, 10)},
	}
	fieldsConfig := i2pPageFields(lang, settings, fieldErrors, submitted)
	statusCode := http.StatusOK
	if len(fieldErrors) > 0 && !strings.HasSuffix(r.URL.Path, "/validate") {
		statusCode = http.StatusUnprocessableEntity
	}
	page := adminPageData{StatusCode: statusCode, Title: i18n.Translate(lang, "server_admin.i2p.title"), Lead: i18n.Translate(lang, "server_admin.i2p.lead"), SectionTitle: i18n.Translate(lang, "server_admin.i2p.status"), Fields: fields, Message: message, TorSettings: true,
		Form:          &adminForm{Action: pagePath, Actions: []adminFormAction{{Label: i18n.Translate(lang, "server_admin.i2p.save")}, {Label: i18n.Translate(lang, "server_admin.i2p.validate"), Action: pagePath + "/validate"}}, Fields: fieldsConfig},
		SecondaryForm: &adminForm{Action: pagePath + "/restart", Submit: i18n.Translate(lang, "server_admin.i2p.restart")},
		TertiaryForm:  &adminForm{Action: pagePath + "/regenerate", Submit: i18n.Translate(lang, "server_admin.i2p.regenerate"), Fields: []adminFormField{{Name: "confirm", Label: i18n.Translate(lang, "server_admin.i2p.confirm_label"), Required: true, Pattern: "REGENERATE"}}},
	}
	page.Paragraphs = []string{i18n.Translate(lang, "server_admin.i2p.address_privacy")}
	page.Fields = fields
	pageRequest := r.Clone(r.Context())
	pageURL := *r.URL
	pageURL.Path = pagePath
	pageRequest.URL = &pageURL
	s.renderAdminPage(w, pageRequest, page)
}

func (s *Server) i2pStatusSnapshot() i2pservice.Status {
	service, state := s.i2pServiceSnapshot()
	if service != nil {
		return service.Status()
	}
	if state == "" {
		state = "disabled"
	}
	settings := s.i2pConfigSnapshot()
	return i2pservice.Status{State: state, Provider: s.i2pProviderSnapshot(), SAMAddress: settings.SAMAddress}
}

func i2pSettingsFromForm(r *http.Request, settings config.I2PConfig) config.I2PConfig {
	enabled := config.Boolean(formBool(r, "enabled"))
	settings.Enabled = &enabled
	settings.Binary = strings.TrimSpace(r.FormValue("binary"))
	settings.SAMAddress = strings.TrimSpace(r.FormValue("sam_address"))
	settings.Expose = formBool(r, "expose")
	for key, target := range map[string]*int{"virtual_port": &settings.VirtualPort, "inbound_length": &settings.InboundLength, "outbound_length": &settings.OutboundLength, "inbound_quantity": &settings.InboundQuantity, "outbound_quantity": &settings.OutboundQuantity, "signature_type": &settings.SignatureType, "bootstrap_timeout": &settings.BootstrapTimeout} {
		value, err := strconv.Atoi(strings.TrimSpace(r.FormValue(key)))
		if err != nil {
			value = 0
		}
		*target = value
	}
	return settings
}

func i2pPageFields(lang string, settings config.I2PConfig, errorsByField, submitted map[string]string) []adminFormField {
	value := func(key string, number int) string { return strconv.Itoa(number) }
	showSubmitted := func(key, fallback string) string {
		if submitted != nil {
			if value, ok := submitted[key]; ok {
				return value
			}
		}
		return fallback
	}
	fields := []adminFormField{
		{Name: "enabled", Label: i18n.Translate(lang, "server_admin.i2p.field.enabled"), Type: "checkbox", Checked: settings.Enabled != nil && bool(*settings.Enabled), Error: errorsByField["enabled"]},
		{Name: "expose", Label: i18n.Translate(lang, "server_admin.i2p.field.expose"), Type: "checkbox", Checked: settings.Expose, Error: errorsByField["expose"]},
		{Name: "binary", Label: i18n.Translate(lang, "server_admin.i2p.field.binary"), Value: showSubmitted("binary", settings.Binary), Error: errorsByField["binary"]},
		{Name: "sam_address", Label: i18n.Translate(lang, "server_admin.i2p.field.sam_address"), Value: showSubmitted("sam_address", settings.SAMAddress), Required: true, Error: errorsByField["sam_address"]},
	}
	for _, field := range []struct {
		name string
		val  int
		min  string
		max  string
	}{{"virtual_port", settings.VirtualPort, "1", "65535"}, {"inbound_length", settings.InboundLength, "0", "7"}, {"outbound_length", settings.OutboundLength, "0", "7"}, {"inbound_quantity", settings.InboundQuantity, "1", "16"}, {"outbound_quantity", settings.OutboundQuantity, "1", "16"}, {"signature_type", settings.SignatureType, "0", "7"}, {"bootstrap_timeout", settings.BootstrapTimeout, "30", "600"}} {
		fields = append(fields, adminFormField{Name: field.name, Label: i18n.Translate(lang, "server_admin.i2p.field."+field.name), Type: "number", Value: showSubmitted(field.name, value(field.name, field.val)), Min: field.min, Max: field.max, Required: true, Error: errorsByField[field.name]})
	}
	return fields
}

func (s *Server) handleAdminI2PAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": map[string]string{"code": "UNAUTHORIZED", "message": "A Server Admin token is required."}})
		return
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	root := s.apiBasePath() + "/server/" + s.cfg.Server.AdminPath + "/network/i2p"
	switch {
	case r.Method == http.MethodGet && path == root:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"status": s.i2pStatusSnapshot(), "config": s.i2pConfigSnapshot()}})
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/validate"):
		var settings config.I2PConfig
		if !decodeI2PJSON(w, r, &settings) {
			return
		}
		failures := config.ValidateI2PConfig(settings)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"valid": len(failures) == 0, "errors": failures}})
	case r.Method == http.MethodPatch && path == root:
		var settings config.I2PConfig
		if !decodeI2PJSON(w, r, &settings) {
			return
		}
		failures := config.ValidateI2PConfig(settings)
		if len(failures) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "data": map[string]any{"valid": false, "errors": failures}})
			return
		}
		if err := s.saveI2PConfig(settings, "admin"); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": map[string]string{"code": "SAVE_FAILED", "message": "I2P settings could not be saved."}})
			return
		}
		s.i2pMu.Lock()
		s.cfg.Server.I2P = settings
		s.i2pMu.Unlock()
		s.syncI2PHealthTask()
		if err := s.requestI2PRestart(false); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": map[string]string{"code": "RESTART_FAILED", "message": "I2P settings were saved, but the provider restart could not be queued."}})
			return
		}
		s.auditRequest(r, "i2p.configuration_updated", principal.Username, map[string]any{})
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"success": true, "state": "starting"}})
	case r.Method == http.MethodPost && (strings.HasSuffix(path, "/restart") || strings.HasSuffix(path, "/regenerate")):
		regenerate := strings.HasSuffix(path, "/regenerate")
		if regenerate {
			var confirmation torConfirmation
			if !decodeTorJSON(w, r, &confirmation) {
				return
			}
			if confirmation.Confirm != "regenerate" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": map[string]string{"code": "CONFIRMATION_REQUIRED", "message": "Confirm regeneration with confirm=regenerate."}})
				return
			}
		}
		done, err := s.queueI2PRestart(regenerate)
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": map[string]string{"code": "RESTART_PENDING", "message": "An I2P restart is already queued."}})
			return
		}
		if regenerate {
			ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
			err = awaitI2PRestart(ctx, done)
			cancel()
			if err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": map[string]string{"code": "REGENERATE_FAILED", "message": "The I2P identity could not be regenerated."}})
				return
			}
		}
		if regenerate {
			s.auditRequest(r, "i2p.address_regeneration_requested", principal.Username, map[string]any{})
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"state": "starting"}})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": map[string]string{"code": "METHOD_NOT_ALLOWED", "message": "The method is not allowed."}})
	}
}

func decodeI2PJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": map[string]string{"code": "BAD_REQUEST", "message": "The request body is invalid."}})
		return false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": map[string]string{"code": "BAD_REQUEST", "message": "The request body must contain one JSON value."}})
		return false
	}
	return true
}
