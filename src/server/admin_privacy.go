package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func (s *Server) handleAdminPrivacyPage(w http.ResponseWriter, r *http.Request) {
	var requests []database.PrivacyRequest
	requestsUnavailable := s.db == nil || !s.db.HasUsersStore()
	if !requestsUnavailable {
		var err error
		requests, err = s.db.ListPrivacyRequests(r.Context(), 100)
		requestsUnavailable = err != nil
	}
	settings := s.cfg.Server.Privacy
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		settings, message = privacyFormSettings(r, settings)
		if message == "" {
			if err := config.ValidatePrivacySettings(settings); err != nil {
				message = err.Error()
			}
		}
		if message == "" {
			pageContent := r.FormValue("branding.content.privacy")
			if s.clusterConfigMode() {
				candidate, err := cloneConfig(s.cfg)
				if err == nil {
					candidate.Server.Privacy = settings
					candidate.Server.Branding.Content.Privacy = pageContent
					err = s.persistClusterConfigSnapshot(r.Context(), candidate, authenticatedAdmin(s, r))
				}
				if err != nil {
					message = "The shared privacy settings could not be saved."
				}
			} else {
				if err := config.UpdatePrivacySettings(settings); err != nil {
					message = err.Error()
				} else if err := config.UpdatePrivacyPageContent(pageContent); err != nil {
					message = "The privacy settings were saved, but the additional privacy page text could not be saved."
				}
			}
			if message == "" {
				s.cfg.Server.Privacy = settings
				s.cfg.Server.Branding.Content.Privacy = pageContent
				principal, _ := s.auth.Authenticate(r)
				s.auditRequest(r, "config.updated", principal.Username, map[string]any{"keys": privacyChangedKeys()})
				message = "Privacy settings were saved."
			}
		}
	}
	sharing, _ := json.Marshal(settings.Data.Sharing)
	services, _ := json.Marshal(settings.ThirdParty.Services)
	data := adminPageData{
		Title: "Privacy", Lead: "Configure consent, privacy policy facts, retention, and third-party services.",
		SectionTitle: "Privacy settings", Message: message,
		Form: &adminForm{Action: "/server/" + s.cfg.Server.AdminPath + "/privacy", Submit: "Save privacy settings", Fields: []adminFormField{
			{Name: "data.sold", Label: "Data may be sold", Type: "checkbox", Checked: settings.Data.Sold},
			{Name: "data.stored_on_server", Label: "Data is stored on this server", Type: "checkbox", Checked: settings.Data.StoredOnServer},
			{Name: "consent.show_until_acknowledged", Label: "Show consent banner until acknowledged", Type: "checkbox", Checked: settings.Consent.ShowUntilAcknowledged},
			{Name: "consent.message", Label: "Consent message (not sold)", Type: "textarea", Value: settings.Consent.Message},
			{Name: "consent.message_if_sold", Label: "Consent message (sold)", Type: "textarea", Value: settings.Consent.MessageIfSold},
			{Name: "consent.policy.text", Label: "Policy link label", Value: settings.Consent.Policy.Text},
			{Name: "consent.policy.url", Label: "Policy URL", Value: settings.Consent.Policy.URL},
			{Name: "consent.policy.version", Label: "Policy version", Value: settings.Consent.Policy.Version},
			{Name: "consent.buttons.accept", Label: "Accept button", Value: settings.Consent.Buttons.Accept},
			{Name: "consent.buttons.decline", Label: "Decline button", Value: settings.Consent.Buttons.Decline},
			{Name: "consent.show_preferences", Label: "Show manage preferences", Type: "checkbox", Checked: settings.Consent.ShowPreferences},
			{Name: "consent.preferences_text", Label: "Preferences link label", Value: settings.Consent.PreferencesText},
			{Name: "cookies.preferences.enabled", Label: "Offer preference cookies", Type: "checkbox", Checked: settings.Cookies.Preferences.Enabled},
			{Name: "cookies.essential.description", Label: "Essential cookie description", Type: "textarea", Value: settings.Cookies.Essential.Description},
			{Name: "cookies.preferences.description", Label: "Preference cookie description", Type: "textarea", Value: settings.Cookies.Preferences.Description},
			{Name: "cookies.analytics.enabled", Label: "Offer analytics cookies", Type: "checkbox", Checked: settings.Cookies.Analytics.Enabled},
			{Name: "cookies.analytics.description", Label: "Analytics cookie description", Type: "textarea", Value: settings.Cookies.Analytics.Description},
			{Name: "cookies.analytics.description_suffix_not_sold", Label: "Analytics suffix (not sold)", Type: "textarea", Value: settings.Cookies.Analytics.DescriptionSuffixNotSold},
			{Name: "cookies.analytics.description_suffix_sold", Label: "Analytics suffix (sold)", Type: "textarea", Value: settings.Cookies.Analytics.DescriptionSuffixSold},
			{Name: "retention.period", Label: "Retention period", Type: "textarea", Value: settings.Retention.Period},
			{Name: "retention.export_available", Label: "Data export available", Type: "checkbox", Checked: settings.Retention.ExportAvailable},
			{Name: "retention.deletion_available", Label: "Data deletion available", Type: "checkbox", Checked: settings.Retention.DeletionAvailable},
			{Name: "data.sharing", Label: "Data sharing conditions (JSON)", Type: "textarea", Value: string(sharing)},
			{Name: "third_party.services", Label: "Third-party services (JSON)", Type: "textarea", Value: string(services)},
			{Name: "branding.content.privacy", Label: "Additional privacy page text", Type: "textarea", Value: s.cfg.Server.Branding.Content.Privacy},
		}},
		Paragraphs: []string{"Essential cookies are always enabled. When data sale is enabled, the page shows the CCPA opt-out section."},
		Cards:      privacyRequestCards(requests),
	}
	if requestsUnavailable {
		data.Cards = []pageCard{{ID: "privacy-requests-unavailable", Title: "Data requests", Body: []string{"The data request store is temporarily unavailable."}}}
	}
	s.renderAdminPage(w, r, data)
}

func privacyRequestCards(requests []database.PrivacyRequest) []pageCard {
	if len(requests) == 0 {
		return []pageCard{{ID: "privacy-requests-empty", Title: "Data requests", Body: []string{"No data requests have been submitted."}}}
	}
	cards := make([]pageCard, 0, len(requests))
	for index, request := range requests {
		errorCode := request.ErrorCode
		if errorCode == "" {
			errorCode = "none"
		}
		cards = append(cards, pageCard{
			ID:    fmt.Sprintf("privacy-request-%d", index),
			Title: "Data request " + request.ID,
			Fields: []pageField{
				{Label: "Subject reference", Value: request.SubjectID},
				{Label: "Kind", Value: request.Kind},
				{Label: "Status", Value: request.State},
				{Label: "Error code", Value: errorCode},
				{Label: "Created", Value: time.Unix(request.CreatedAt, 0).UTC().Format(time.RFC3339)},
				{Label: "Updated", Value: time.Unix(request.UpdatedAt, 0).UTC().Format(time.RFC3339)},
			},
		})
	}
	return cards
}

func privacyFormSettings(r *http.Request, current config.PrivacySettings) (config.PrivacySettings, string) {
	current.Data.Sold = formBool(r, "data.sold")
	current.Data.StoredOnServer = formBool(r, "data.stored_on_server")
	current.Consent.ShowUntilAcknowledged = formBool(r, "consent.show_until_acknowledged")
	current.Consent.Message = r.FormValue("consent.message")
	current.Consent.MessageIfSold = r.FormValue("consent.message_if_sold")
	current.Consent.Policy.Text = r.FormValue("consent.policy.text")
	current.Consent.Policy.URL = r.FormValue("consent.policy.url")
	current.Consent.Policy.Version = r.FormValue("consent.policy.version")
	current.Consent.Buttons.Accept = r.FormValue("consent.buttons.accept")
	current.Consent.Buttons.Decline = r.FormValue("consent.buttons.decline")
	current.Consent.ShowPreferences = formBool(r, "consent.show_preferences")
	current.Consent.PreferencesText = r.FormValue("consent.preferences_text")
	current.Cookies.Essential.Enabled = true
	current.Cookies.Essential.Description = r.FormValue("cookies.essential.description")
	current.Cookies.Preferences.Enabled = formBool(r, "cookies.preferences.enabled")
	current.Cookies.Preferences.Description = r.FormValue("cookies.preferences.description")
	current.Cookies.Analytics.Enabled = formBool(r, "cookies.analytics.enabled")
	current.Cookies.Analytics.Description = r.FormValue("cookies.analytics.description")
	current.Cookies.Analytics.DescriptionSuffixNotSold = r.FormValue("cookies.analytics.description_suffix_not_sold")
	current.Cookies.Analytics.DescriptionSuffixSold = r.FormValue("cookies.analytics.description_suffix_sold")
	current.Retention.Period = r.FormValue("retention.period")
	current.Retention.ExportAvailable = formBool(r, "retention.export_available")
	current.Retention.DeletionAvailable = formBool(r, "retention.deletion_available")
	if err := json.Unmarshal([]byte(r.FormValue("data.sharing")), &current.Data.Sharing); err != nil {
		return current, "Data sharing must be valid JSON."
	}
	if err := json.Unmarshal([]byte(r.FormValue("third_party.services")), &current.ThirdParty.Services); err != nil {
		return current, "Third-party services must be valid JSON."
	}
	return current, ""
}

func privacyChangedKeys() []string {
	return []string{"server.privacy", "server.branding.content.privacy"}
}

func (s *Server) handleAdminPrivacyAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "UNAUTHORIZED", "message": "Authentication is required."})
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.cfg.Server.Privacy})
		return
	}
	var settings config.PrivacySettings
	if !decodeProfileJSON(w, r, &settings) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "The privacy settings request is invalid."})
		return
	}
	if s.clusterConfigMode() {
		candidate, err := cloneConfig(s.cfg)
		if err == nil {
			candidate.Server.Privacy = settings
			err = s.persistClusterConfigSnapshot(r.Context(), candidate, principal.Username)
		}
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "DATABASE_UNAVAILABLE", "message": "Shared privacy settings could not be saved."})
			return
		}
	} else if err := config.UpdatePrivacySettings(settings); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": strings.TrimSpace(err.Error())})
		return
	}
	s.cfg.Server.Privacy = settings
	s.auditRequest(r, "config.updated", principal.Username, map[string]any{"keys": privacyChangedKeys()})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
}
