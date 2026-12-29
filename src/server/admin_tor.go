package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	torservice "github.com/webappsgo/postelyra/src/tor"
)

func (s *Server) saveTorConfig(settings config.TorConfig, actor string) error {
	if !s.clusterConfigMode() {
		return config.UpdateTorConfig(settings)
	}
	candidate, err := cloneConfig(s.cfg)
	if err != nil {
		return err
	}
	candidate.Server.Tor = settings
	return s.persistClusterConfigSnapshot(context.Background(), candidate, actor)
}

type torConfirmation struct {
	Confirm string `json:"confirm"`
}

type torVanityRequest struct {
	Prefix  string `json:"prefix"`
	Workers int    `json:"workers"`
}

type torVanityApplyRequest struct {
	Address string `json:"address"`
}

func (s *Server) handleAdminTorPage(w http.ResponseWriter, r *http.Request) {
	torRuntime, torState := s.torServiceSnapshot()
	lang := i18n.LangFromRequest(r)
	settings := s.cfg.Server.Tor
	pagePath := "/server/" + s.cfg.Server.AdminPath + "/network/tor"
	message := ""
	fieldErrors := map[string]string{}
	saveSucceeded := false
	validateOnly := false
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
			case pagePath + "/vanity":
				operation = "vanity_start"
			case pagePath + "/vanity/cancel":
				operation = "vanity_cancel"
			case pagePath + "/vanity/apply":
				operation = "vanity_apply"
			case pagePath + "/import":
				operation = "import"
			}
		}
		switch operation {
		case "regenerate":
			if r.FormValue("confirm") != "REGENERATE" {
				s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "server_admin.tor.confirm_regenerate"))
				return
			}
			if torRuntime == nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.tor.unavailable"))
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), time.Duration(settings.BootstrapTimeout+settings.StartupTimeout)*time.Second)
			err := torRuntime.RegenerateAddress(ctx)
			cancel()
			if err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.tor.restart_failed"))
				return
			}
			s.auditRequest(r, "tor.address_regenerated", "admin", map[string]any{})
			http.Redirect(w, r, pagePath+"?regenerated=1", http.StatusSeeOther)
			return
		case "restart":
			if torRuntime == nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.tor.unavailable"))
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), time.Duration(settings.BootstrapTimeout+settings.StartupTimeout)*time.Second)
			err := torRuntime.Restart(ctx, settings)
			cancel()
			if err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.tor.restart_failed"))
				return
			}
			s.auditRequest(r, "tor.process_restarted", "admin", map[string]any{})
			http.Redirect(w, r, pagePath, http.StatusSeeOther)
			return
		case "vanity_start":
			workers, parseErr := strconv.Atoi(strings.TrimSpace(r.FormValue("workers")))
			if r.FormValue("workers") == "" {
				workers = 0
			}
			if parseErr != nil || torRuntime == nil {
				s.writeFailure(w, r, http.StatusUnprocessableEntity, i18n.Translate(lang, "server_admin.tor.vanity_failed"))
				return
			}
			if err := torRuntime.StartVanity(r.FormValue("prefix"), workers); err != nil {
				status := http.StatusUnprocessableEntity
				if strings.Contains(err.Error(), "already running") {
					status = http.StatusConflict
				}
				s.writeFailure(w, r, status, i18n.Translate(lang, "server_admin.tor.vanity_failed"))
				return
			}
			s.auditRequest(r, "tor.vanity_started", "admin", map[string]any{"prefix_length": len(r.FormValue("prefix"))})
			http.Redirect(w, r, pagePath+"?vanity=started", http.StatusSeeOther)
			return
		case "vanity_cancel":
			if torRuntime == nil || torRuntime.CancelVanity() != nil {
				s.writeFailure(w, r, http.StatusConflict, i18n.Translate(lang, "server_admin.tor.vanity_not_running"))
				return
			}
			s.auditRequest(r, "tor.vanity_cancelled", "admin", map[string]any{})
			http.Redirect(w, r, pagePath+"?vanity=cancelled", http.StatusSeeOther)
			return
		case "vanity_apply":
			if torRuntime == nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.tor.unavailable"))
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), time.Duration(settings.StartupTimeout+settings.BootstrapTimeout)*time.Second)
			err := torRuntime.ApplyVanity(ctx, r.FormValue("address"))
			cancel()
			if err != nil {
				s.writeFailure(w, r, http.StatusConflict, i18n.Translate(lang, "server_admin.tor.vanity_failed"))
				return
			}
			s.auditRequest(r, "tor.vanity_applied", "admin", map[string]any{})
			http.Redirect(w, r, pagePath+"?vanity=applied", http.StatusSeeOther)
			return
		case "import":
			if torRuntime == nil {
				s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "server_admin.tor.import_failed"))
				return
			}
			files, err := readTorIdentityUpload(w, r)
			if err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "server_admin.tor.import_failed"))
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), time.Duration(settings.StartupTimeout+settings.BootstrapTimeout)*time.Second)
			err = torRuntime.ImportIdentity(ctx, files)
			cancel()
			if err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "server_admin.tor.import_failed"))
				return
			}
			s.auditRequest(r, "tor.identity_imported", "admin", map[string]any{})
			http.Redirect(w, r, pagePath+"?imported=1", http.StatusSeeOther)
			return
		case "validate":
			validateOnly = true
			settings = torSettingsFromForm(r, settings)
			for _, failure := range config.ValidateTorConfig(settings) {
				fieldErrors[failure.Field] = i18n.Translate(lang, "server_admin.tor.validation."+failure.Field)
			}
			message = i18n.Translate(lang, "server_admin.tor.valid")
		default:
		}
		if !validateOnly {
			settings = torSettingsFromForm(r, settings)
			for _, failure := range config.ValidateTorConfig(settings) {
				fieldErrors[failure.Field] = i18n.Translate(lang, "server_admin.tor.validation."+failure.Field)
			}
		}
		if len(fieldErrors) == 0 && !validateOnly {
			if err := s.saveTorConfig(settings, "admin"); err != nil {
				message = i18n.Translate(lang, "server_admin.tor.save_failed")
			} else {
				saveSucceeded = true
				s.setTorConfig(settings)
				if torRuntime != nil {
					ctx, cancel := context.WithTimeout(r.Context(), time.Duration(settings.BootstrapTimeout+settings.StartupTimeout)*time.Second)
					err := torRuntime.Restart(ctx, settings)
					cancel()
					if err != nil {
						message = i18n.Translate(lang, "server_admin.tor.restart_failed")
						s.setTorState("error")
					} else {
						message = i18n.Translate(lang, "server_admin.tor.saved_restarting")
						s.setTorState("connected")
					}
				} else {
					message = i18n.Translate(lang, "server_admin.tor.saved")
				}
				s.auditRequest(r, "tor.configuration_updated", "admin", map[string]any{})
			}
		}
		if saveSucceeded && r.URL.Query().Get("saved") != "1" && message != i18n.Translate(lang, "server_admin.tor.restart_failed") {
			http.Redirect(w, r, pagePath+"?saved=1", http.StatusSeeOther)
			return
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, i18n.Translate(lang, "errors.method_not_allowed"))
		return
	}
	if r.URL.Query().Get("saved") == "1" {
		message = i18n.Translate(lang, "server_admin.tor.saved")
	}
	if r.URL.Query().Get("regenerated") == "1" {
		message = i18n.Translate(lang, "server_admin.tor.regenerated")
	}
	if r.URL.Query().Get("vanity") != "" {
		message = i18n.Translate(lang, "server_admin.tor.vanity_"+r.URL.Query().Get("vanity"))
	}
	if r.URL.Query().Get("imported") == "1" {
		message = i18n.Translate(lang, "server_admin.tor.imported")
	}
	status := torservice.Status{State: torState}
	if torRuntime != nil {
		status = torRuntime.StatusSnapshot()
	} else if status.State == "" {
		status.State = "no_provider"
	}
	if status.State == "running" {
		status.State = "connected"
	}
	fields := torFormFields(lang, settings, fieldErrors)
	if r.Method == http.MethodPost {
		for index := range fields {
			field := &fields[index]
			if field.Type != "checkbox" {
				if raw := r.FormValue(field.Name); raw != "" {
					field.Value = raw
				}
			}
		}
	}
	vanity := torservice.VanityStatus{State: "idle"}
	if torRuntime != nil {
		vanity = torRuntime.VanityStatus()
	}
	copyTarget := ""
	if status.OnionAddress != "" {
		copyTarget = "tor-onion-address"
	}
	page := adminPageData{
		Title:        i18n.Translate(lang, "server_admin.tor.title"),
		Lead:         i18n.Translate(lang, "server_admin.tor.lead"),
		SectionTitle: i18n.Translate(lang, "server_admin.tor.status"),
		Message:      message,
		TorSettings:  true,
		Fields: []pageField{
			{Label: i18n.Translate(lang, "server_admin.tor.state"), Value: i18n.Translate(lang, "server_admin.tor.state_"+status.State)},
			{Label: i18n.Translate(lang, "server_admin.tor.binary"), Value: status.BinaryPath},
			{Label: i18n.Translate(lang, "server_admin.tor.version"), Value: status.BinaryVersion},
			{Label: i18n.Translate(lang, "server_admin.tor.address"), Value: status.OnionAddress, CopyTarget: copyTarget, CopyLabel: i18n.Translate(lang, "server_admin.tor.copy_address"), CopiedLabel: i18n.Translate(lang, "server_admin.tor.copied"), CopyFailure: i18n.Translate(lang, "server_admin.tor.copy_failure")},
			{Label: i18n.Translate(lang, "server_admin.tor.uptime"), Value: strconv.FormatInt(status.UptimeSeconds, 10)},
			{Label: i18n.Translate(lang, "server_admin.tor.circuits"), Value: strconv.Itoa(status.CircuitsActive)},
			{Label: i18n.Translate(lang, "server_admin.tor.vanity_state"), Value: vanity.State},
		},
		Form:           &adminForm{Action: pagePath, Actions: []adminFormAction{{Label: i18n.Translate(lang, "server_admin.tor.save")}, {Label: i18n.Translate(lang, "server_admin.tor.validate"), Action: pagePath + "/validate"}}, Fields: fields},
		SecondaryForm:  &adminForm{Action: pagePath + "/vanity", Submit: i18n.Translate(lang, "server_admin.tor.start_vanity"), Fields: []adminFormField{{Name: "prefix", Label: i18n.Translate(lang, "server_admin.tor.prefix"), Value: vanity.Prefix, Required: true}}},
		TertiaryForm:   &adminForm{Action: pagePath + "/import", Submit: i18n.Translate(lang, "server_admin.tor.import"), Enctype: "multipart/form-data", Fields: []adminFormField{{Name: "file", Label: i18n.Translate(lang, "server_admin.tor.import_file"), Type: "file", Required: true}}},
		QuaternaryForm: &adminForm{Action: pagePath + "/regenerate", Submit: i18n.Translate(lang, "server_admin.tor.regenerate"), Fields: []adminFormField{{Name: "confirm", Label: i18n.Translate(lang, "server_admin.tor.confirm_regenerate"), Required: true, Pattern: "REGENERATE"}}},
		AdditionalForms: []adminForm{
			{Action: pagePath + "/restart", Submit: i18n.Translate(lang, "server_admin.tor.restart")},
			{Action: pagePath + "/vanity/cancel", Submit: i18n.Translate(lang, "server_admin.tor.cancel_vanity")},
		},
	}
	for _, address := range vanity.Candidates {
		page.AdditionalForms = append(page.AdditionalForms, adminForm{Action: pagePath + "/vanity/apply", Submit: i18n.Translate(lang, "server_admin.tor.apply_vanity"), Fields: []adminFormField{{Name: "address", Type: "hidden", Value: address}}})
	}
	page.Paragraphs = []string{i18n.Translate(lang, "server_admin.tor.regenerate_warning")}
	pageRequest := r.Clone(r.Context())
	pageURL := *r.URL
	pageURL.Path = pagePath
	pageRequest.URL = &pageURL
	s.renderAdminPage(w, pageRequest, page)
}

func torFormFields(lang string, settings config.TorConfig, errorsByField map[string]string) []adminFormField {
	value := func(name string) string { return errorsByField[name] }
	text := func(name, label, fieldValue string) adminFormField {
		return adminFormField{Name: name, Label: i18n.Translate(lang, "server_admin.tor.field."+label), Value: fieldValue, Error: value(name)}
	}
	checked := func(name, label string, fieldValue bool) adminFormField {
		return adminFormField{Name: name, Label: i18n.Translate(lang, "server_admin.tor.field."+label), Type: "checkbox", Checked: fieldValue, Error: value(name)}
	}
	allowPreference := settings.AllowUserPreference != nil && bool(*settings.AllowUserPreference)
	safeLogging := settings.SafeLogging != nil && bool(*settings.SafeLogging)
	closeStreams := settings.CloseCircuitOnStreamLimit != nil && bool(*settings.CloseCircuitOnStreamLimit)
	fields := []adminFormField{
		text("binary", "binary", settings.Binary),
		checked("expose", "expose", settings.Expose),
		text("contact_email", "contact_email", settings.ContactEmail),
		checked("use_network", "use_network", settings.UseNetwork),
		checked("allow_user_preference", "allow_user_preference", allowPreference),
		text("max_circuits", "max_circuits", strconv.Itoa(settings.MaxCircuits)),
		text("startup_timeout", "startup_timeout", strconv.Itoa(settings.StartupTimeout)),
		text("circuit_timeout", "circuit_timeout", strconv.Itoa(settings.CircuitTimeout)),
		text("bootstrap_timeout", "bootstrap_timeout", strconv.Itoa(settings.BootstrapTimeout)),
		checked("safe_logging", "safe_logging", safeLogging),
		text("max_streams_per_circuit", "max_streams_per_circuit", strconv.Itoa(settings.MaxStreamsPerCircuit)),
		checked("close_circuit_on_stream_limit", "close_circuit_on_stream_limit", closeStreams),
		text("bandwidth_rate", "bandwidth_rate", settings.BandwidthRate),
		text("bandwidth_burst", "bandwidth_burst", settings.BandwidthBurst),
		text("max_monthly_bandwidth", "max_monthly_bandwidth", settings.MaxMonthlyBandwidth),
		text("num_intro_points", "num_intro_points", strconv.Itoa(settings.NumIntroPoints)),
		text("virtual_port", "virtual_port", strconv.Itoa(settings.VirtualPort)),
	}
	for index := range fields {
		field := &fields[index]
		switch field.Name {
		case "contact_email":
			field.Type = "email"
		case "max_circuits":
			field.Type, field.Min, field.Max = "number", "1", "128"
		case "startup_timeout", "circuit_timeout":
			field.Type, field.Min, field.Max = "number", "10", "300"
		case "bootstrap_timeout":
			field.Type, field.Min, field.Max = "number", "30", "600"
		case "max_streams_per_circuit":
			field.Type, field.Min, field.Max = "number", "10", "500"
		case "num_intro_points":
			field.Type, field.Min, field.Max = "number", "3", "10"
		case "virtual_port":
			field.Type, field.Min, field.Max = "number", "1", "65535"
		case "bandwidth_rate", "bandwidth_burst":
			field.Pattern = `^\d+\s*(KB|MB)$`
		case "max_monthly_bandwidth":
			field.Pattern = `^(\d+\s*(GB|TB)|unlimited)$`
		}
	}
	return fields
}

func torSettingsFromForm(r *http.Request, settings config.TorConfig) config.TorConfig {
	settings.Binary = strings.TrimSpace(r.FormValue("binary"))
	settings.Expose = formBool(r, "expose")
	settings.ContactEmail = strings.TrimSpace(r.FormValue("contact_email"))
	settings.UseNetwork = formBool(r, "use_network")
	allowPreference := config.Boolean(formBool(r, "allow_user_preference"))
	safeLogging := config.Boolean(formBool(r, "safe_logging"))
	closeStreams := config.Boolean(formBool(r, "close_circuit_on_stream_limit"))
	settings.AllowUserPreference, settings.SafeLogging, settings.CloseCircuitOnStreamLimit = &allowPreference, &safeLogging, &closeStreams
	for name, target := range map[string]*int{
		"max_circuits": &settings.MaxCircuits, "startup_timeout": &settings.StartupTimeout,
		"circuit_timeout": &settings.CircuitTimeout, "bootstrap_timeout": &settings.BootstrapTimeout,
		"max_streams_per_circuit": &settings.MaxStreamsPerCircuit, "num_intro_points": &settings.NumIntroPoints,
		"virtual_port": &settings.VirtualPort,
	} {
		if value, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name))); err == nil {
			*target = value
		} else {
			*target = 0
		}
	}
	settings.BandwidthRate = strings.TrimSpace(r.FormValue("bandwidth_rate"))
	settings.BandwidthBurst = strings.TrimSpace(r.FormValue("bandwidth_burst"))
	settings.MaxMonthlyBandwidth = strings.TrimSpace(r.FormValue("max_monthly_bandwidth"))
	return settings
}

func (s *Server) handleAdminTorAPI(w http.ResponseWriter, r *http.Request) {
	torRuntime, torState := s.torServiceSnapshot()
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": map[string]string{"code": "UNAUTHORIZED", "message": "A Server Admin token is required."}})
		return
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	root := s.apiBasePath() + "/server/" + s.cfg.Server.AdminPath + "/network/tor"
	switch {
	case r.Method == http.MethodGet && path == root:
		status := torservice.Status{State: torState}
		if torRuntime != nil {
			status = torRuntime.Status()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"status": status, "config": s.cfg.Server.Tor}})
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/validate"):
		var settings config.TorConfig
		if !decodeTorJSON(w, r, &settings) {
			return
		}
		failures := config.ValidateTorConfig(settings)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"valid": len(failures) == 0, "errors": failures}})
	case r.Method == http.MethodPatch && path == root:
		var settings config.TorConfig
		if !decodeTorJSON(w, r, &settings) {
			return
		}
		failures := config.ValidateTorConfig(settings)
		if len(failures) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "data": map[string]any{"valid": false, "errors": failures}})
			return
		}
		if err := s.saveTorConfig(settings, "admin"); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": map[string]string{"code": "INVALID_CONFIG", "message": "Tor settings could not be saved."}})
			return
		}
		s.setTorConfig(settings)
		if torRuntime != nil {
			ctx, cancel := context.WithTimeout(r.Context(), time.Duration(settings.BootstrapTimeout+settings.StartupTimeout)*time.Second)
			err := torRuntime.Restart(ctx, settings)
			cancel()
			if err != nil {
				s.setTorState("error")
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": map[string]string{"code": "RESTART_FAILED", "message": "Tor settings were saved, but Tor did not restart."}})
				return
			}
		}
		s.auditRequest(r, "tor.configuration_updated", principal.Username, map[string]any{})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"success": true, "message": "Configuration saved. Tor restarting...", "status": map[string]string{"state": "restarting"}}})
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/restart"):
		if torRuntime == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": map[string]string{"code": "UNAVAILABLE", "message": "Tor is not running."}})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Duration(s.cfg.Server.Tor.BootstrapTimeout+s.cfg.Server.Tor.StartupTimeout)*time.Second)
		err := torRuntime.Restart(ctx, s.cfg.Server.Tor)
		cancel()
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": map[string]string{"code": "RESTART_FAILED", "message": "Tor could not restart."}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"state": "running"}})
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/regenerate"):
		var confirmation torConfirmation
		if !decodeTorJSON(w, r, &confirmation) || confirmation.Confirm != "regenerate" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": map[string]string{"code": "CONFIRMATION_REQUIRED", "message": "Confirm address regeneration by sending confirm=regenerate."}})
			return
		}
		if torRuntime == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": map[string]string{"code": "UNAVAILABLE", "message": "Tor is not running."}})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Duration(s.cfg.Server.Tor.BootstrapTimeout+s.cfg.Server.Tor.StartupTimeout)*time.Second)
		err := torRuntime.RegenerateAddress(ctx)
		cancel()
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": map[string]string{"code": "RESTART_FAILED", "message": "The Tor address could not be regenerated."}})
			return
		}
		s.auditRequest(r, "tor.address_regenerated", principal.Username, map[string]any{})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"state": "running", "onion_address": torRuntime.OnionAddress()}})
	case strings.HasSuffix(path, "/vanity") && r.Method == http.MethodGet:
		if torRuntime == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": torservice.VanityStatus{State: "idle"}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": torRuntime.VanityStatus()})
	case strings.HasSuffix(path, "/vanity") && r.Method == http.MethodPost:
		var request torVanityRequest
		if !decodeTorJSON(w, r, &request) {
			return
		}
		if torRuntime == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": map[string]string{"code": "UNAVAILABLE", "message": "Tor is not running."}})
			return
		}
		if err := torRuntime.StartVanity(request.Prefix, request.Workers); err != nil {
			status := http.StatusUnprocessableEntity
			code := "INVALID_PREFIX"
			if strings.Contains(err.Error(), "already running") {
				status, code = http.StatusConflict, "SEARCH_RUNNING"
			}
			writeJSON(w, status, map[string]any{"ok": false, "error": map[string]string{"code": code, "message": err.Error()}})
			return
		}
		s.auditRequest(r, "tor.vanity_started", principal.Username, map[string]any{"prefix_length": len(request.Prefix)})
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": torRuntime.VanityStatus()})
	case strings.HasSuffix(path, "/vanity") && r.Method == http.MethodDelete:
		if torRuntime == nil || torRuntime.CancelVanity() != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": map[string]string{"code": "NOT_RUNNING", "message": "Vanity generation is not running."}})
			return
		}
		s.auditRequest(r, "tor.vanity_cancelled", principal.Username, map[string]any{})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": torRuntime.VanityStatus()})
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/vanity/apply"):
		var request torVanityApplyRequest
		if !decodeTorJSON(w, r, &request) {
			return
		}
		if torRuntime == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": map[string]string{"code": "UNAVAILABLE", "message": "Tor is not running."}})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Duration(s.cfg.Server.Tor.BootstrapTimeout+s.cfg.Server.Tor.StartupTimeout)*time.Second)
		err := torRuntime.ApplyVanity(ctx, request.Address)
		cancel()
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": map[string]string{"code": "VANITY_UNAVAILABLE", "message": "No complete generated Tor identity is available."}})
			return
		}
		s.auditRequest(r, "tor.vanity_applied", principal.Username, map[string]any{})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"onion_address": torRuntime.OnionAddress(), "state": "running"}})
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/import"):
		if torRuntime == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": map[string]string{"code": "UNAVAILABLE", "message": "Tor is not running."}})
			return
		}
		files, err := readTorIdentityUpload(w, r)
		if err != nil || r.FormValue("confirm") != "replace" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": map[string]string{"code": "INVALID_IMPORT", "message": "Provide a valid Tor identity archive and confirm replacement."}})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Duration(s.cfg.Server.Tor.BootstrapTimeout+s.cfg.Server.Tor.StartupTimeout)*time.Second)
		err = torRuntime.ImportIdentity(ctx, files)
		cancel()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": map[string]string{"code": "INVALID_IMPORT", "message": "The imported Tor identity is invalid or inconsistent."}})
			return
		}
		s.auditRequest(r, "tor.identity_imported", principal.Username, map[string]any{})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"onion_address": torRuntime.OnionAddress(), "state": "running"}})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": map[string]string{"code": "METHOD_NOT_ALLOWED", "message": "This Tor operation does not support the requested method."}})
	}
}

func readTorIdentityUpload(w http.ResponseWriter, r *http.Request) (map[string][]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		return nil, err
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		return nil, err
	}
	defer common.CloseOnReturn(file, "close uploaded Tor archive")
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return nil, errors.New("tor identity upload exceeds the supported size")
	}
	if filepath.Ext(header.Filename) != ".zip" {
		if filepath.Base(header.Filename) != "hs_ed25519_secret_key" {
			return nil, errors.New("tor identity file name is not supported")
		}
		return map[string][]byte{"hs_ed25519_secret_key": data}, nil
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	result := make(map[string][]byte)
	for _, entry := range archive.File {
		name := filepath.Base(entry.Name)
		if entry.FileInfo().IsDir() {
			continue
		}
		if name != "hs_ed25519_secret_key" && name != "hs_ed25519_public_key" && name != "hostname" {
			return nil, errors.New("tor identity archive contains an unsupported file")
		}
		if _, exists := result[name]; exists {
			return nil, errors.New("tor identity archive contains duplicate files")
		}
		reader, err := entry.Open()
		if err != nil {
			return nil, err
		}
		contents, err := io.ReadAll(io.LimitReader(reader, (64<<10)+1))
		closeErr := reader.Close()
		if err != nil || closeErr != nil || len(contents) > 64<<10 {
			return nil, errors.New("tor identity archive file is invalid")
		}
		result[name] = contents
	}
	if len(result["hs_ed25519_secret_key"]) == 0 {
		return nil, errors.New("tor identity archive must contain the private key")
	}
	return result, nil
}

func decodeTorJSON(w http.ResponseWriter, r *http.Request, target any) bool {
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
