package server

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

func (s *Server) saveGeoIPSettings(settings config.GeoIPSettings, actor string) error {
	if !s.clusterConfigMode() {
		return config.UpdateGeoIPSettings(settings)
	}
	candidate, err := cloneConfig(s.cfg)
	if err != nil {
		return err
	}
	candidate.Server.GeoIP.DenyCountries = append([]string(nil), settings.DenyCountries...)
	candidate.Server.GeoIP.AllowCountries = append([]string(nil), settings.AllowCountries...)
	candidate.Server.GeoIP.UnknownBehavior = settings.UnknownBehavior
	candidate.Server.GeoIP.TorBehavior = settings.TorBehavior
	candidate.Server.GeoIP.ContentRestrictions = settings.ContentRestrictions
	candidate.Server.GeoIP.Presets = settings.Presets
	return s.persistClusterConfigSnapshot(context.Background(), candidate, actor)
}

func (s *Server) handleAdminGeoIP(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "server_admin.geoip."+key) }
	settings := currentGeoIPSettings(s.cfg)
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "errors.forbidden"))
			return
		}
		switch r.FormValue("operation") {
		case "update":
			settings.DenyCountries = parseGeoIPCountryField(r.FormValue("deny_countries"))
			settings.AllowCountries = parseGeoIPCountryField(r.FormValue("allow_countries"))
			settings.UnknownBehavior = r.FormValue("unknown_behavior")
			settings.TorBehavior = r.FormValue("tor_behavior")
			settings, err := config.NormalizeGeoIPSettings(settings)
			if err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_settings"))
				return
			}
			if err := s.saveGeoIPSettings(settings, authenticatedAdmin(s, r)); err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_settings"))
				return
			}
			s.cfg.Server.GeoIP.DenyCountries = append([]string(nil), settings.DenyCountries...)
			s.cfg.Server.GeoIP.AllowCountries = append([]string(nil), settings.AllowCountries...)
			s.cfg.Server.GeoIP.UnknownBehavior = settings.UnknownBehavior
			s.cfg.Server.GeoIP.TorBehavior = settings.TorBehavior
			http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
			return
		case "save_preset":
			name := strings.TrimSpace(r.FormValue("preset_name"))
			var countries []string
			switch r.FormValue("preset_source") {
			case "deny":
				countries = settings.DenyCountries
			case "allow":
				countries = settings.AllowCountries
			default:
				s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_preset"))
				return
			}
			settings.Presets[name] = countries
			settings, err := config.NormalizeGeoIPSettings(settings)
			if err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_preset"))
				return
			}
			if err := s.saveGeoIPSettings(settings, authenticatedAdmin(s, r)); err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_preset"))
				return
			}
			s.cfg.Server.GeoIP.Presets = settings.Presets
			http.Redirect(w, r, r.URL.Path+"?preset_saved=1", http.StatusSeeOther)
			return
		case "apply_preset":
			name := r.FormValue("preset_name")
			if _, exists := settings.Presets[name]; !exists {
				s.writeFailure(w, r, http.StatusBadRequest, translate("preset_missing"))
				return
			}
			target := r.FormValue("preset_target")
			if target != "allow" && target != "deny" {
				s.writeFailure(w, r, http.StatusBadRequest, translate("invalid_settings"))
				return
			}
			http.Redirect(w, r, r.URL.Path+"?preset="+url.QueryEscape(name)+"&target="+target, http.StatusSeeOther)
			return
		default:
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
			return
		}
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, i18n.Translate(lang, "errors.method_not_allowed"))
		return
	}
	status := translate("unavailable")
	lastUpdated := translate("never")
	missing := translate("all_missing")
	stale := translate("yes")
	if s.geoIP != nil {
		health := s.geoIP.Status(time.Now().UTC())
		status = translate(health.Status)
		if !health.LastUpdated.IsZero() {
			lastUpdated = s.formatPageTime(r, health.LastUpdated, false)
		}
		if len(health.Missing) > 0 {
			missing = strings.Join(health.Missing, ", ")
		} else {
			missing = translate("none")
		}
		if !health.Stale {
			stale = translate("no")
		}
	}
	message := ""
	switch {
	case r.URL.Query().Get("saved") == "1":
		message = translate("settings_saved")
	case r.URL.Query().Get("preset_saved") == "1":
		message = translate("preset_saved")
	case r.URL.Query().Get("updated") == "1":
		message = translate("updated")
	}
	denyCountries := joinGeoIPCountryList(settings.DenyCountries)
	allowCountries := joinGeoIPCountryList(settings.AllowCountries)
	if presetName := r.URL.Query().Get("preset"); presetName != "" {
		if countries, exists := settings.Presets[presetName]; exists {
			if r.URL.Query().Get("target") == "allow" {
				allowCountries = joinGeoIPCountryList(countries)
			} else {
				denyCountries = joinGeoIPCountryList(countries)
			}
			message = translate("review_preset")
		}
	}
	presetNames := make([]string, 0, len(settings.Presets))
	for name := range settings.Presets {
		presetNames = append(presetNames, name)
	}
	sort.Strings(presetNames)
	presetOptions := make([]formOption, 0, len(presetNames))
	for _, name := range presetNames {
		presetOptions = append(presetOptions, formOption{Value: name, Label: name})
	}
	page := adminPageData{
		Title: translate("title"), Lead: translate("lead"), SectionTitle: translate("status_title"), Message: message,
		Fields: []pageField{{Label: translate("status"), Value: status}, {Label: translate("last_updated"), Value: lastUpdated}, {Label: translate("stale"), Value: stale}, {Label: translate("missing"), Value: missing}},
		Form: &adminForm{Action: r.URL.Path, Submit: translate("save_settings"), SubmitName: "operation", SubmitValue: "update", Fields: []adminFormField{
			{Name: "deny_countries", Label: translate("deny_countries"), Value: denyCountries, Type: "textarea"},
			{Name: "allow_countries", Label: translate("allow_countries"), Value: allowCountries, Type: "textarea"},
			{Name: "unknown_behavior", Label: translate("unknown_behavior"), Value: settings.UnknownBehavior, Options: []formOption{{Value: "allow", Label: translate("allow")}, {Value: "block", Label: translate("block")}}},
			{Name: "tor_behavior", Label: translate("tor_behavior"), Value: settings.TorBehavior, Options: []formOption{{Value: "allow", Label: translate("allow")}, {Value: "block", Label: translate("block")}}},
		}},
		SecondaryForm: &adminForm{Action: r.URL.Path, Submit: translate("save_preset"), SubmitName: "operation", SubmitValue: "save_preset", Fields: []adminFormField{
			{Name: "preset_name", Label: translate("preset_name"), Required: true},
			{Name: "preset_source", Label: translate("preset_source"), Options: []formOption{{Value: "deny", Label: translate("deny_countries")}, {Value: "allow", Label: translate("allow_countries")}}},
		}},
	}
	if len(presetOptions) > 0 {
		page.TertiaryForm = &adminForm{Action: r.URL.Path, Submit: translate("apply_preset"), SubmitName: "operation", SubmitValue: "apply_preset", Fields: []adminFormField{
			{Name: "preset_name", Label: translate("preset_select"), Options: presetOptions, Required: true},
			{Name: "preset_target", Label: translate("preset_target"), Options: []formOption{{Value: "deny", Label: translate("deny_countries")}, {Value: "allow", Label: translate("allow_countries")}}},
		}}
	}
	if s.geoIP != nil {
		page.QuaternaryForm = &adminForm{Action: "/server/" + s.cfg.Server.AdminPath + "/network/geoip/update", Submit: translate("refresh_button")}
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleAdminGeoIPUpdate(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "server_admin.geoip."+key) }
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.writeFailure(w, r, http.StatusMethodNotAllowed, i18n.Translate(lang, "errors.method_not_allowed"))
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "errors.forbidden"))
		return
	}
	if s.geoIP == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, translate("unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := s.geoIP.Update(ctx); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, translate("update_failed"))
		return
	}
	s.auditRequest(r, "server.geoip_database_updated", authenticatedAdmin(s, r), nil)
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/network/geoip?updated=1", http.StatusSeeOther)
}

func parseGeoIPCountryField(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' ' })
}

func joinGeoIPCountryList(values []string) string { return strings.Join(values, ", ") }

func (s *Server) handleAdminGeoIPAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok {
		writeGeoIPAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A Server Admin token is required.")
		return
	}
	if principal.Kind != "admin" {
		writeGeoIPAPIError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "A Server Admin token is required.")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": currentGeoIPSettings(s.cfg)})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeGeoIPAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	var settings config.GeoIPSettings
	if !decodeRateLimitJSON(w, r, &settings) {
		writeGeoIPAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "The GeoIP settings request is invalid.")
		return
	}
	settings, err := config.NormalizeGeoIPSettings(settings)
	if err != nil {
		writeGeoIPAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if err := s.saveGeoIPSettings(settings, principal.Username); err != nil {
		writeGeoIPAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	s.cfg.Server.GeoIP.DenyCountries = append([]string(nil), settings.DenyCountries...)
	s.cfg.Server.GeoIP.AllowCountries = append([]string(nil), settings.AllowCountries...)
	s.cfg.Server.GeoIP.UnknownBehavior = settings.UnknownBehavior
	s.cfg.Server.GeoIP.TorBehavior = settings.TorBehavior
	s.cfg.Server.GeoIP.ContentRestrictions = settings.ContentRestrictions
	s.cfg.Server.GeoIP.Presets = settings.Presets
	s.auditRequest(r, "server.geoip_settings_updated", principal.Username, map[string]any{"source": "api"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": currentGeoIPSettings(s.cfg)})
}

func currentGeoIPSettings(cfg *config.Config) config.GeoIPSettings {
	unknownBehavior := cfg.Server.GeoIP.UnknownBehavior
	if unknownBehavior == "" {
		unknownBehavior = "allow"
	}
	torBehavior := cfg.Server.GeoIP.TorBehavior
	if torBehavior == "" {
		torBehavior = "allow"
	}
	settings := config.GeoIPSettings{
		DenyCountries:       append([]string(nil), cfg.Server.GeoIP.DenyCountries...),
		AllowCountries:      append([]string(nil), cfg.Server.GeoIP.AllowCountries...),
		UnknownBehavior:     unknownBehavior,
		TorBehavior:         torBehavior,
		ContentRestrictions: make(map[string][]string, len(cfg.Server.GeoIP.ContentRestrictions)),
		Presets:             make(map[string][]string, len(cfg.Server.GeoIP.Presets)),
	}
	for key, ids := range cfg.Server.GeoIP.ContentRestrictions {
		settings.ContentRestrictions[key] = append([]string(nil), ids...)
	}
	for name, countries := range cfg.Server.GeoIP.Presets {
		settings.Presets[name] = append([]string(nil), countries...)
	}
	return settings
}

func writeGeoIPAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": code, "message": message})
}
