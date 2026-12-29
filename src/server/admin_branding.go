package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

type adminBrandingPatch struct {
	Branding map[string]json.RawMessage `json:"branding"`
	SEO      map[string]json.RawMessage `json:"seo"`
	UI       map[string]json.RawMessage `json:"ui"`
}

func (s *Server) currentAdminBranding() config.BrandingSettings {
	return config.BrandingSettings{Branding: s.cfg.Server.Branding, SEO: s.cfg.Server.SEO, UI: s.cfg.Web.UI}
}

func (s *Server) handleAdminBrandingPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return
	}
	settings := s.currentAdminBranding()
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBrandingForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		var err error
		settings, err = brandingSettingsFromForm(settings, r)
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, err.Error())
			return
		}
		assets, err := s.saveBrandingUploads(r)
		if err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, err.Error())
			return
		}
		if value := assets["logo_upload"]; value != "" {
			settings.Branding.Logo = value
		}
		if value := assets["favicon_upload"]; value != "" {
			settings.Branding.Favicon = value
		}
		if value := assets["og_image_upload"]; value != "" {
			settings.SEO.OGImage = value
		}
		if s.clusterConfigMode() {
			candidate, err := cloneConfig(s.cfg)
			if err != nil {
				s.writeFailure(w, r, http.StatusInternalServerError, "Branding settings could not be saved.")
				return
			}
			candidate.Server.Branding = settings.Branding
			candidate.Server.SEO = settings.SEO
			candidate.Web.UI = settings.UI
			if err := s.persistClusterConfigSnapshot(r.Context(), candidate, principal.Username); err != nil {
				status := http.StatusServiceUnavailable
				if errors.Is(err, database.ErrClusterConfigConflict) {
					status = http.StatusConflict
				}
				s.writeFailure(w, r, status, "Shared branding settings could not be saved.")
				return
			}
		} else if err := config.UpdateBrandingSettings(settings); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.cfg.Server.Branding = settings.Branding
		s.cfg.Server.SEO = settings.SEO
		s.cfg.Web.UI = settings.UI
		s.auditRequest(r, "server.branding_updated", principal.Username, map[string]any{"fields": []string{"branding", "seo", "web.ui"}})
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	if r.URL.Query().Get("saved") == "1" {
		message = "Branding settings were saved."
	}
	s.renderAdminPage(w, r, adminPageData{
		Title: "Branding and SEO", Lead: "Edit the site identity, theme, and search and social metadata.",
		SectionTitle: "Branding and SEO settings", Message: message,
		Paragraphs: []string{"Images accept an HTTPS URL, a data URI up to 256 KiB decoded, or a file name in the private data assets directory. Uploads are limited to 256 KiB per image. An empty or unavailable image uses the embedded default."},
		Form:       &adminForm{Action: r.URL.Path, Submit: "Save branding", Enctype: "multipart/form-data", Fields: brandingFormFields(settings)},
	})
}

func (s *Server) handleAdminBrandingAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "A Server Admin token is required.")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"settings": s.currentAdminBranding()}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	var patch adminBrandingPatch
	if !decodeProfileJSON(w, r, &patch, 1<<20) || len(patch.Branding) == 0 && len(patch.SEO) == 0 && len(patch.UI) == 0 {
		writeProfileAPIError(w, http.StatusBadRequest, "The branding request is invalid.")
		return
	}
	settings := s.currentAdminBranding()
	if err := applyBrandingPatch(&settings, patch); err != nil {
		writeProfileAPIError(w, http.StatusBadRequest, "The branding request contains an unsupported or invalid field.")
		return
	}
	if s.clusterConfigMode() {
		candidate, err := cloneConfig(s.cfg)
		if err != nil {
			writeProfileAPIError(w, http.StatusInternalServerError, "Branding settings could not be saved.")
			return
		}
		candidate.Server.Branding = settings.Branding
		candidate.Server.SEO = settings.SEO
		candidate.Web.UI = settings.UI
		if err := s.persistClusterConfigSnapshot(r.Context(), candidate, principal.Username); err != nil {
			status := http.StatusServiceUnavailable
			if errors.Is(err, database.ErrClusterConfigConflict) {
				status = http.StatusConflict
			}
			writeProfileAPIError(w, status, "Shared branding settings could not be saved.")
			return
		}
	} else if err := config.UpdateBrandingSettings(settings); err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "exceeds 256 KiB decoded") {
			status = http.StatusRequestEntityTooLarge
		}
		writeProfileAPIError(w, status, err.Error())
		return
	}
	s.cfg.Server.Branding = settings.Branding
	s.cfg.Server.SEO = settings.SEO
	s.cfg.Web.UI = settings.UI
	s.auditRequest(r, "server.branding_updated", principal.Username, map[string]any{"fields": []string{"branding", "seo", "web.ui"}})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"settings": settings}})
}

func brandingSettingsFromForm(settings config.BrandingSettings, r *http.Request) (config.BrandingSettings, error) {
	settings.Branding.Title = r.FormValue("title")
	settings.Branding.Tagline = r.FormValue("tagline")
	settings.Branding.Description = r.FormValue("description")
	settings.Branding.Logo = r.FormValue("logo")
	settings.Branding.Favicon = r.FormValue("favicon")
	settings.SEO.Keywords = splitCommaValues(r.FormValue("keywords"))
	settings.SEO.Author = r.FormValue("author")
	settings.SEO.OGImage = r.FormValue("og_image")
	settings.SEO.TwitterHandle = r.FormValue("twitter_handle")
	settings.SEO.TitleSeparator = r.FormValue("title_separator")
	settings.SEO.Canonical = r.FormValue("canonical")
	settings.SEO.MetaTags = parseMetaTags(r.FormValue("meta_tags"))
	settings.SEO.Verification.Google = r.FormValue("verify_google")
	settings.SEO.Verification.Bing = r.FormValue("verify_bing")
	settings.SEO.Verification.Yandex = r.FormValue("verify_yandex")
	settings.SEO.Verification.Baidu = r.FormValue("verify_baidu")
	settings.SEO.Verification.Pinterest = r.FormValue("verify_pinterest")
	settings.SEO.Verification.Facebook = r.FormValue("verify_facebook")
	settings.SEO.Verification.Custom = parseVerificationTags(r.FormValue("verify_custom"))
	var err error
	if settings.SEO.NoIndex, err = parseAdminBoolean(r.FormValue("noindex")); err != nil {
		return settings, err
	}
	if settings.SEO.OpenGraph.Enabled, err = parseAdminBoolean(r.FormValue("opengraph_enabled")); err != nil {
		return settings, err
	}
	settings.SEO.OpenGraph.Type = r.FormValue("opengraph_type")
	settings.SEO.OpenGraph.SiteName = r.FormValue("opengraph_site_name")
	if settings.SEO.Twitter.Enabled, err = parseAdminBoolean(r.FormValue("twitter_enabled")); err != nil {
		return settings, err
	}
	settings.SEO.Twitter.Card = r.FormValue("twitter_card")
	settings.SEO.Twitter.Creator = r.FormValue("twitter_creator")
	settings.UI.Theme = r.FormValue("theme")
	settings.UI.Accent = r.FormValue("accent")
	return settings, nil
}

func parseAdminBoolean(value string) (bool, error) {
	parsed, err := config.ParseBool(value, false)
	if err != nil {
		return false, fmt.Errorf("a boolean setting is invalid")
	}
	return parsed, nil
}

func splitCommaValues(value string) []string {
	values := strings.Split(value, ",")
	result := make([]string, 0, len(values))
	for _, item := range values {
		if item = strings.TrimSpace(item); item != "" {
			result = append(result, item)
		}
	}
	return result
}

func parseMetaTags(value string) map[string]string {
	result := make(map[string]string)
	for _, line := range strings.Split(value, "\n") {
		name, content, ok := strings.Cut(line, "=")
		if ok {
			result[strings.TrimSpace(name)] = strings.TrimSpace(content)
		}
	}
	return result
}

func parseVerificationTags(value string) []config.VerificationMeta {
	var result []config.VerificationMeta
	for _, line := range strings.Split(value, "\n") {
		key, content, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		key, content = strings.TrimSpace(key), strings.TrimSpace(content)
		if strings.HasPrefix(key, "property:") {
			result = append(result, config.VerificationMeta{Property: strings.TrimPrefix(key, "property:"), Content: content})
		} else if strings.HasPrefix(key, "name:") {
			result = append(result, config.VerificationMeta{Name: strings.TrimPrefix(key, "name:"), Content: content})
		}
	}
	return result
}

func brandingFormFields(settings config.BrandingSettings) []adminFormField {
	metaNames := make([]string, 0, len(settings.SEO.MetaTags))
	for name := range settings.SEO.MetaTags {
		metaNames = append(metaNames, name)
	}
	sort.Strings(metaNames)
	metaTags := make([]string, 0, len(metaNames))
	for _, name := range metaNames {
		metaTags = append(metaTags, name+"="+settings.SEO.MetaTags[name])
	}
	return []adminFormField{
		{Name: "title", Label: "Application title", Value: settings.Branding.Title, Required: true},
		{Name: "tagline", Label: "Tagline", Value: settings.Branding.Tagline},
		{Name: "description", Label: "Description", Value: settings.Branding.Description, Type: "textarea"},
		{Name: "logo", Label: "Logo URL, data URI, or asset file name", Value: settings.Branding.Logo},
		{Name: "logo_upload", Label: "Upload logo (optional; overrides the URL above)", Type: "file"},
		{Name: "favicon", Label: "Favicon URL, data URI, or asset file name", Value: settings.Branding.Favicon},
		{Name: "favicon_upload", Label: "Upload favicon (optional; overrides the URL above)", Type: "file"},
		{Name: "theme", Label: "Default theme", Value: settings.UI.Theme, Options: orderedOptions(settings.UI.Theme, "dark", "light", "auto")},
		{Name: "accent", Label: "Accent color (#RRGGBB; blank uses built-in)", Value: settings.UI.Accent},
		{Name: "keywords", Label: "Keywords (comma-separated)", Value: strings.Join(settings.SEO.Keywords, ", ")},
		{Name: "author", Label: "Author or organization", Value: settings.SEO.Author},
		{Name: "og_image", Label: "OpenGraph image URL, data URI, or asset file name", Value: settings.SEO.OGImage},
		{Name: "og_image_upload", Label: "Upload OpenGraph image (optional; overrides the URL above)", Type: "file"},
		{Name: "twitter_handle", Label: "Twitter site handle", Value: settings.SEO.TwitterHandle},
		{Name: "title_separator", Label: "Title separator", Value: settings.SEO.TitleSeparator},
		{Name: "meta_tags", Label: "Extra meta tags (one name=value per line)", Value: strings.Join(metaTags, "\n"), Type: "textarea"},
		{Name: "verify_google", Label: "Google verification code", Value: settings.SEO.Verification.Google},
		{Name: "verify_bing", Label: "Bing verification code", Value: settings.SEO.Verification.Bing},
		{Name: "verify_yandex", Label: "Yandex verification code", Value: settings.SEO.Verification.Yandex},
		{Name: "verify_baidu", Label: "Baidu verification code", Value: settings.SEO.Verification.Baidu},
		{Name: "verify_pinterest", Label: "Pinterest verification code", Value: settings.SEO.Verification.Pinterest},
		{Name: "verify_facebook", Label: "Facebook verification code", Value: settings.SEO.Verification.Facebook},
		{Name: "verify_custom", Label: "Custom verification tags (name:key=value or property:key=value)", Value: formatVerificationTags(settings.SEO.Verification.Custom), Type: "textarea"},
		{Name: "canonical", Label: "Canonical HTTPS origin", Value: settings.SEO.Canonical, Type: "url"},
		{Name: "noindex", Label: "Mark every page noindex", Value: boolString(settings.SEO.NoIndex), Options: orderedBoolOptions(settings.SEO.NoIndex)},
		{Name: "opengraph_enabled", Label: "OpenGraph tags enabled", Value: boolString(settings.SEO.OpenGraph.Enabled), Options: orderedBoolOptions(settings.SEO.OpenGraph.Enabled)},
		{Name: "opengraph_type", Label: "OpenGraph type", Value: settings.SEO.OpenGraph.Type},
		{Name: "opengraph_site_name", Label: "OpenGraph site name", Value: settings.SEO.OpenGraph.SiteName},
		{Name: "twitter_enabled", Label: "Twitter cards enabled", Value: boolString(settings.SEO.Twitter.Enabled), Options: orderedBoolOptions(settings.SEO.Twitter.Enabled)},
		{Name: "twitter_card", Label: "Twitter card type", Value: settings.SEO.Twitter.Card, Options: orderedOptions(settings.SEO.Twitter.Card, "summary_large_image", "summary")},
		{Name: "twitter_creator", Label: "Twitter creator handle", Value: settings.SEO.Twitter.Creator},
	}
}

func formatVerificationTags(tags []config.VerificationMeta) string {
	lines := make([]string, 0, len(tags))
	for _, tag := range tags {
		if tag.Name != "" {
			lines = append(lines, "name:"+tag.Name+"="+tag.Content)
		} else if tag.Property != "" {
			lines = append(lines, "property:"+tag.Property+"="+tag.Content)
		}
	}
	return strings.Join(lines, "\n")
}

func orderedOptions(current string, choices ...string) []formOption {
	options := make([]formOption, 0, len(choices))
	if current != "" {
		options = append(options, formOption{Value: current, Label: current})
	}
	for _, choice := range choices {
		if choice != current {
			options = append(options, formOption{Value: choice, Label: choice})
		}
	}
	return options
}

func orderedBoolOptions(current bool) []formOption {
	first, second := "true", "false"
	if !current {
		first, second = second, first
	}
	return []formOption{{Value: first, Label: first}, {Value: second, Label: second}}
}

func boolString(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

func applyBrandingPatch(settings *config.BrandingSettings, patch adminBrandingPatch) error {
	if err := applyJSONFields(patch.Branding, map[string]any{"title": &settings.Branding.Title, "tagline": &settings.Branding.Tagline, "description": &settings.Branding.Description, "logo": &settings.Branding.Logo, "favicon": &settings.Branding.Favicon}); err != nil {
		return err
	}
	flatSEO := make(map[string]json.RawMessage, len(patch.SEO))
	for name, value := range patch.SEO {
		if name != "verification" && name != "opengraph" && name != "twitter" {
			flatSEO[name] = value
		}
	}
	if err := applyJSONFields(flatSEO, map[string]any{"keywords": &settings.SEO.Keywords, "author": &settings.SEO.Author, "og_image": &settings.SEO.OGImage, "twitter_handle": &settings.SEO.TwitterHandle, "title_separator": &settings.SEO.TitleSeparator, "meta_tags": &settings.SEO.MetaTags, "canonical": &settings.SEO.Canonical, "noindex": &settings.SEO.NoIndex}); err != nil {
		return err
	}
	if value, ok := patch.SEO["verification"]; ok {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(value, &nested); err != nil {
			return err
		}
		if err := applyJSONFields(nested, map[string]any{"google": &settings.SEO.Verification.Google, "bing": &settings.SEO.Verification.Bing, "yandex": &settings.SEO.Verification.Yandex, "baidu": &settings.SEO.Verification.Baidu, "pinterest": &settings.SEO.Verification.Pinterest, "facebook": &settings.SEO.Verification.Facebook, "custom": &settings.SEO.Verification.Custom}); err != nil {
			return err
		}
	}
	if value, ok := patch.SEO["opengraph"]; ok {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(value, &nested); err != nil {
			return err
		}
		if err := applyJSONFields(nested, map[string]any{"enabled": &settings.SEO.OpenGraph.Enabled, "type": &settings.SEO.OpenGraph.Type, "site_name": &settings.SEO.OpenGraph.SiteName}); err != nil {
			return err
		}
	}
	if value, ok := patch.SEO["twitter"]; ok {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(value, &nested); err != nil {
			return err
		}
		if err := applyJSONFields(nested, map[string]any{"enabled": &settings.SEO.Twitter.Enabled, "card": &settings.SEO.Twitter.Card, "creator": &settings.SEO.Twitter.Creator}); err != nil {
			return err
		}
	}
	return applyJSONFields(patch.UI, map[string]any{"theme": &settings.UI.Theme, "accent": &settings.UI.Accent})
}

func applyJSONFields(fields map[string]json.RawMessage, destinations map[string]any) error {
	for name, raw := range fields {
		destination, ok := destinations[name]
		if !ok {
			return fmt.Errorf("unknown field")
		}
		if err := json.Unmarshal(raw, destination); err != nil {
			return fmt.Errorf("invalid field")
		}
	}
	return nil
}
