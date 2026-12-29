package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"golang.org/x/net/publicsuffix"
)

type urlDetectionPatch struct {
	Settings struct {
		URLDetection *struct {
			Learning     *bool   `json:"learning"`
			MinSamples   *int    `json:"min_samples"`
			SampleWindow *string `json:"sample_window"`
			LogChanges   *bool   `json:"log_changes"`
			LiveReload   *bool   `json:"live_reload"`
		} `json:"url_detection"`
		Server *struct {
			PublicOrigin *string `json:"public_origin"`
		} `json:"server"`
	} `json:"settings"`
}

type urlDetectionResponse struct {
	Settings struct {
		URLDetection struct {
			Learning     bool   `json:"learning"`
			MinSamples   int    `json:"min_samples"`
			SampleWindow string `json:"sample_window"`
			LogChanges   bool   `json:"log_changes"`
			LiveReload   bool   `json:"live_reload"`
		} `json:"url_detection"`
		Server struct {
			PublicOrigin string `json:"public_origin"`
		} `json:"server"`
		DetectedDomains  []string `json:"detected_domains"`
		InferredWildcard string   `json:"inferred_wildcard"`
	} `json:"settings"`
}

func (s *Server) currentURLDetectionSettings() config.URLDetectionSettings {
	settings := s.cfg.Server.URLDetection
	window := settings.SampleWindow
	if window == "" {
		window = "5m"
	}
	if settings.MinSamples < 1 {
		settings.MinSamples = 3
	}
	return config.URLDetectionSettings{
		Learning: bool(settings.Learning), MinSamples: settings.MinSamples, SampleWindow: window,
		LogChanges: bool(settings.LogChanges), LiveReload: bool(settings.LiveReload), PublicOrigin: s.cfg.Server.PublicOrigin,
	}
}

func (s *Server) urlDetectionResponse() urlDetectionResponse {
	settings := s.currentURLDetectionSettings()
	var result urlDetectionResponse
	result.Settings.URLDetection = struct {
		Learning     bool   `json:"learning"`
		MinSamples   int    `json:"min_samples"`
		SampleWindow string `json:"sample_window"`
		LogChanges   bool   `json:"log_changes"`
		LiveReload   bool   `json:"live_reload"`
	}{settings.Learning, settings.MinSamples, settings.SampleWindow, settings.LogChanges, settings.LiveReload}
	result.Settings.Server.PublicOrigin = settings.PublicOrigin
	result.Settings.DetectedDomains = s.detectedURLDomains()
	result.Settings.InferredWildcard = inferURLWildcard(configuredDomains(), result.Settings.DetectedDomains)
	return result
}

func (s *Server) detectedURLDomains() []string {
	if s.db == nil || !s.db.HasServerStore() {
		return []string{}
	}
	domains := []string{}
	settings := s.currentURLDetectionSettings()
	window, err := time.ParseDuration(settings.SampleWindow)
	if err != nil || window < time.Second {
		window = 5 * time.Minute
	}
	cutoff := time.Now().UTC().Add(-window).Unix()
	_ = serverRows(context.Background(), s.db, s.profileQuery(`SELECT host FROM learned_origins WHERE source='trusted_proxy' AND observed_at>? AND sample_count>=? ORDER BY host LIMIT 1000`), []any{cutoff, settings.MinSamples}, func(rows *sql.Rows) error {
		for rows.Next() {
			var host string
			if err := rows.Scan(&host); err != nil {
				return err
			}
			domains = append(domains, host)
		}
		return rows.Err()
	})
	return domains
}

func inferURLWildcard(explicit, learned []string) string {
	all := append(append([]string(nil), explicit...), learned...)
	hosts := make([]string, 0, len(all))
	seen := make(map[string]struct{}, len(all))
	for _, candidate := range all {
		host, _, valid := validURLHost(candidate)
		if !valid || net.ParseIP(host) != nil {
			continue
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		hosts = append(hosts, host)
	}
	for index, host := range hosts {
		base, err := publicsuffix.EffectiveTLDPlusOne(host)
		if err != nil || host == base {
			continue
		}
		for otherIndex, other := range hosts {
			if otherIndex != index && other != host {
				otherBase, err := publicsuffix.EffectiveTLDPlusOne(other)
				if err == nil && otherBase == base {
					return "*." + base
				}
			}
		}
	}
	return ""
}

func (s *Server) handleAdminURLPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	settings := s.currentURLDetectionSettings()
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		learning, learningErr := config.ParseBool(r.FormValue("learning"), false)
		logChanges, logErr := config.ParseBool(r.FormValue("log_changes"), false)
		liveReload, reloadErr := config.ParseBool(r.FormValue("live_reload"), false)
		minSamples, minErr := strconv.Atoi(strings.TrimSpace(r.FormValue("min_samples")))
		if minSamples < 1 || minSamples > 1000 {
			minErr = strconv.ErrSyntax
		}
		settings = config.URLDetectionSettings{Learning: learning, MinSamples: minSamples, SampleWindow: strings.TrimSpace(r.FormValue("sample_window")), LogChanges: logChanges, LiveReload: liveReload, PublicOrigin: strings.TrimSpace(r.FormValue("public_origin"))}
		if learningErr != nil || logErr != nil || reloadErr != nil || minErr != nil {
			message = i18n.Translate(lang, "server_admin.url_detection.invalid")
		} else if err := s.persistURLDetectionSettings(r.Context(), settings, []string{"url_detection.learning", "url_detection.min_samples", "url_detection.sample_window", "url_detection.log_changes", "url_detection.live_reload", "server.public_origin"}); err != nil {
			message = err.Error()
		} else {
			s.cfg.Server.URLDetection = config.URLDetectionConfig{Learning: config.Boolean(learning), MinSamples: minSamples, SampleWindow: settings.SampleWindow, LogChanges: config.Boolean(logChanges), LiveReload: config.Boolean(liveReload)}
			s.cfg.Server.PublicOrigin = settings.PublicOrigin
			s.refreshURLResolver()
			principal, _ := s.auth.Authenticate(r)
			s.auditRequest(r, "config.updated", principal.Username, map[string]any{"keys": []string{"url_detection.learning", "url_detection.min_samples", "url_detection.sample_window", "url_detection.log_changes", "url_detection.live_reload", "server.public_origin"}})
			message = i18n.Translate(lang, "server_admin.url_detection.saved")
		}
	}
	data := s.urlDetectionResponse().Settings
	paragraphs := []string{}
	if s.cfg.Server.PublicOrigin == "" && s.generatedLinkScheme() == "http" {
		paragraphs = append(paragraphs, i18n.Translate(lang, "server_admin.url_detection.http_notice"))
	}
	page := adminPageData{
		Title: i18n.Translate(lang, "server_admin.url_detection.title"), Lead: i18n.Translate(lang, "server_admin.url_detection.lead"),
		SectionTitle: i18n.Translate(lang, "server_admin.url_detection.section"), Message: message, Paragraphs: paragraphs,
		Fields: []pageField{{Label: i18n.Translate(lang, "server_admin.url_detection.detected_domains"), Value: strings.Join(data.DetectedDomains, ", ")}, {Label: i18n.Translate(lang, "server_admin.url_detection.inferred_wildcard"), Value: data.InferredWildcard}},
		Form: &adminForm{Action: r.URL.Path, Submit: i18n.Translate(lang, "server_admin.url_detection.save"), Fields: []adminFormField{
			{Name: "learning", Label: i18n.Translate(lang, "server_admin.url_detection.learning"), Type: "checkbox", Checked: settings.Learning},
			{Name: "min_samples", Label: i18n.Translate(lang, "server_admin.url_detection.min_samples"), Type: "number", Value: strconv.Itoa(settings.MinSamples), Required: true, Min: "1", Max: "1000"},
			{Name: "sample_window", Label: i18n.Translate(lang, "server_admin.url_detection.sample_window"), Value: settings.SampleWindow, Required: true},
			{Name: "log_changes", Label: i18n.Translate(lang, "server_admin.url_detection.log_changes"), Type: "checkbox", Checked: settings.LogChanges},
			{Name: "live_reload", Label: i18n.Translate(lang, "server_admin.url_detection.live_reload"), Type: "checkbox", Checked: settings.LiveReload},
			{Name: "public_origin", Label: i18n.Translate(lang, "server_admin.url_detection.public_origin"), Type: "url", Value: settings.PublicOrigin, Help: i18n.Translate(lang, "server_admin.url_detection.public_origin_help")},
		}},
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) handleAdminURLSettingsAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "Authentication is required.")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.urlDetectionResponse()})
		return
	}
	if r.Method != http.MethodPatch {
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	var raw map[string]json.RawMessage
	if !decodeProfileJSON(w, r, &raw) {
		writeProfileAPIError(w, http.StatusBadRequest, "The settings request is invalid.")
		return
	}
	if err := validateURLSettingsKeys(raw); err != nil {
		writeProfileAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	var patch urlDetectionPatch
	if err := json.Unmarshal(raw["settings"], &patch.Settings); err != nil {
		writeProfileAPIError(w, http.StatusBadRequest, "The settings request is invalid.")
		return
	}
	settings := s.currentURLDetectionSettings()
	var keys []string
	if p := patch.Settings.URLDetection; p != nil {
		if p.Learning != nil {
			settings.Learning = *p.Learning
			keys = append(keys, "url_detection.learning")
		}
		if p.MinSamples != nil {
			settings.MinSamples = *p.MinSamples
			keys = append(keys, "url_detection.min_samples")
		}
		if p.SampleWindow != nil {
			settings.SampleWindow = *p.SampleWindow
			keys = append(keys, "url_detection.sample_window")
		}
		if p.LogChanges != nil {
			settings.LogChanges = *p.LogChanges
			keys = append(keys, "url_detection.log_changes")
		}
		if p.LiveReload != nil {
			settings.LiveReload = *p.LiveReload
			keys = append(keys, "url_detection.live_reload")
		}
	}
	if p := patch.Settings.Server; p != nil && p.PublicOrigin != nil {
		settings.PublicOrigin = *p.PublicOrigin
		keys = append(keys, "server.public_origin")
	}
	if err := s.persistURLDetectionSettings(r.Context(), settings, keys); err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, database.ErrClusterConfigConflict) {
			status = http.StatusConflict
		}
		writeProfileAPIError(w, status, err.Error())
		return
	}
	s.cfg.Server.URLDetection = config.URLDetectionConfig{Learning: config.Boolean(settings.Learning), MinSamples: settings.MinSamples, SampleWindow: settings.SampleWindow, LogChanges: config.Boolean(settings.LogChanges), LiveReload: config.Boolean(settings.LiveReload)}
	s.cfg.Server.PublicOrigin = settings.PublicOrigin
	s.refreshURLResolver()
	s.auditRequest(r, "config.updated", principal.Username, map[string]any{"keys": keys})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.urlDetectionResponse()})
}

func (s *Server) persistURLDetectionSettings(ctx context.Context, settings config.URLDetectionSettings, keys []string) error {
	settings.SampleWindow = strings.TrimSpace(settings.SampleWindow)
	settings.PublicOrigin = strings.TrimSpace(settings.PublicOrigin)
	window, windowErr := time.ParseDuration(settings.SampleWindow)
	if settings.MinSamples < 1 || settings.MinSamples > 1000 || windowErr != nil || window < time.Second || window > 30*24*time.Hour {
		return fmt.Errorf("url_detection.min_samples or url_detection.sample_window is invalid")
	}
	if err := config.ValidatePublicOriginForMode(settings.PublicOrigin, s.cfg.Server.Mode); err != nil {
		return err
	}
	if !s.clusterConfigMode() {
		return config.UpdateURLDetectionSettings(settings)
	}
	values := map[string]any{
		"server.url_detection.learning":      settings.Learning,
		"server.url_detection.min_samples":   settings.MinSamples,
		"server.url_detection.sample_window": settings.SampleWindow,
		"server.url_detection.log_changes":   settings.LogChanges,
		"server.url_detection.live_reload":   settings.LiveReload,
		"server.public_origin":               settings.PublicOrigin,
	}
	updates := make(map[string]any, len(keys))
	for _, key := range keys {
		fullKey := key
		if !strings.HasPrefix(fullKey, "server.") {
			fullKey = "server." + fullKey
		}
		value, ok := values[fullKey]
		if !ok {
			return fmt.Errorf("unsupported URL setting %q", key)
		}
		updates[fullKey] = value
	}
	if len(updates) == 0 {
		return fmt.Errorf("at least one URL setting is required")
	}
	return s.persistSharedConfigSettings(ctx, updates, "admin")
}

func validateURLSettingsKeys(raw map[string]json.RawMessage) error {
	for key, value := range raw {
		if key != "settings" {
			return errInvalidURLSettings
		}
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(value, &nested); err != nil {
			return errInvalidURLSettings
		}
		for section, body := range nested {
			if section != "url_detection" && section != "server" {
				return errInvalidURLSettings
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(body, &fields); err != nil {
				return errInvalidURLSettings
			}
			for field := range fields {
				if section == "server" && field == "public_origin" {
					continue
				}
				if section == "url_detection" && (field == "learning" || field == "min_samples" || field == "sample_window" || field == "log_changes" || field == "live_reload") {
					continue
				}
				return errInvalidURLSettings
			}
		}
	}
	return nil
}

var errInvalidURLSettings = &urlSettingsError{}

type urlSettingsError struct{}

func (*urlSettingsError) Error() string { return "Only URL detection settings are writable." }
