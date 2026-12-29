package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/postelyra/src/auth"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/common/markdown"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

//go:embed template static/*
var webFiles embed.FS

type pageField struct {
	Label       string
	Value       string
	Enabled     bool
	StatusClass string
	CopyTarget  string
	CopyLabel   string
	CopiedLabel string
	CopyFailure string
}

type adminFormField struct {
	Name     string
	Label    string
	Value    string
	Type     string
	Required bool
	Checked  bool
	Disabled bool
	Help     string
	Error    string
	Min      string
	Max      string
	Pattern  string
	Options  []formOption
}

type formOption struct {
	Value    string
	Label    string
	Selected bool
}

type userSessionPageRow struct {
	IPAddress  string
	UserAgent  string
	LastActive string
	Expires    string
	RevokeURL  string
}

type userTokenPageRow struct {
	ID      int64
	Name    string
	Token   string
	Scope   string
	Created string
	Expiry  string
	Last    string
}

func formBool(r *http.Request, name string) bool {
	if r.PostForm == nil {
		_ = r.ParseForm()
	}
	for _, value := range r.PostForm[name] {
		if value == "true" || value == "1" || value == "on" {
			return true
		}
	}
	return false
}

type adminForm struct {
	Heading             string
	Action              string
	Submit              string
	SubmitName          string
	SubmitValue         string
	Enctype             string
	ReadOnly            bool
	PasskeyChallengeURL string
	Fields              []adminFormField
	Actions             []adminFormAction
}

type adminFormAction struct {
	Operation string
	Label     string
	Action    string
}

type adminPagePrincipalOverrideKey struct{}

type adminPageData struct {
	Lang                     string
	Direction                string
	Title                    string
	Lead                     string
	SectionTitle             string
	Paragraphs               []string
	Fields                   []pageField
	Headers                  []string
	Rows                     [][]string
	ListEmpty                string
	Message                  string
	PreviewHTML              template.HTML
	Announcements            []siteAnnouncement
	CustomFooterHTML         template.HTML
	StatusCode               int
	CSRF                     string
	AdminRoot                string
	Breadcrumbs              []adminBreadcrumb
	SMTPUnavailable          bool
	Theme                    string
	BrandTitle               string
	Version                  string
	ToastDuration            int
	ToastWarningDuration     int
	BrandLogo                string
	Favicon                  string
	Accent                   string
	AccentCSSURL             string
	RuntimeCSSURL            string
	BuildStamp               string
	ServerStatus             string
	ServerStatusClass        string
	Robots                   string
	MetaRefresh              bool
	MetaRefreshSeconds       int
	MetaRefreshURL           string
	NextTheme                string
	Path                     string
	Form                     *adminForm
	SecondaryForm            *adminForm
	TertiaryForm             *adminForm
	QuaternaryForm           *adminForm
	AdditionalForms          []adminForm
	TorSettings              bool
	Cards                    []pageCard
	MailCharts               []adminGraphChart
	Principal                Principal
	UpdateNoticeVersion      string
	AdminNotifications       []adminNotificationRecord
	UnreadNotificationCount  int
	UnreadNotificationLabel  string
	ShowNotificationCenter   bool
	UsersEnabled             bool
	ClusterEnabled           bool
	MFAPage                  bool
	MFAEnabled               bool
	RecoveryCount            int
	SetupSecret              string
	OTPAuthURL               string
	SetupQR                  string
	RecoveryCodes            []string
	RecoveryAckPath          string
	RecoveryAcknowledgmentID string
	TOTPSetupPath            string
	TOTPEnablePath           string
	OneTimeURL               string
	OneTimeToken             string
	OneTimeExpires           string
	InviteRows               []adminInvitePageRow
	ModerationUsers          []adminModerationUserRow
	ModerationOrgs           []adminModerationOrgRow
	ModerationOrg            *organizationModerationDetail
	ModerationActivity       []adminModerationActivityRow
	ModerationAPIUsage       []adminModerationAPIUsageRow
	ModerationUser           *adminModerationUser
	BlocklistRows            []adminBlocklistPageRow
	BlocklistPage            bool
	BlocklistEmpty           string
}

type homepageItem struct {
	ID          string
	Label       string
	Description string
	URL         string
}

type homepageSection struct {
	ID          string
	Title       string
	Description string
	Items       []homepageItem
}

type helpPageRegistration struct {
	Path           string
	TitleKey       string
	DescriptionKey string
	Order          int
	Enabled        func(*config.Config) bool
}

func helpPageRegistry() []helpPageRegistration {
	return []helpPageRegistration{{
		Path:           "/server/help/mcp",
		TitleKey:       "public_pages.help_mcp",
		DescriptionKey: "public_pages.help_mcp_description",
		Order:          1,
		Enabled:        func(*config.Config) bool { return true },
	}}
}

func registeredHelpPages(cfg *config.Config) []helpPageRegistration {
	pages := helpPageRegistry()
	registered := make([]helpPageRegistration, 0, len(pages))
	for _, page := range pages {
		if page.Enabled == nil || cfg == nil || page.Enabled(cfg) {
			registered = append(registered, page)
		}
	}
	sort.SliceStable(registered, func(left, right int) bool {
		return registered[left].Order < registered[right].Order
	})
	return registered
}

func isRegisteredHelpPage(path string, cfg *config.Config) bool {
	for _, page := range registeredHelpPages(cfg) {
		if page.Path == path {
			return true
		}
	}
	return false
}

type pageData struct {
	ComponentGallery             bool
	ComponentGalleryHTML         template.HTML
	ContentTemplate              string
	ExtraStyles                  []string
	Lang                         string
	LangName                     string
	Direction                    string
	Version                      string
	ToastDuration                int
	ToastWarningDuration         int
	PlatformRepoURL              string
	BuildDateTime                string
	TorEnabled                   bool
	TorRunning                   bool
	OnionAddress                 string
	TorExpose                    bool
	I2PEnabled                   bool
	I2PRunning                   bool
	I2PAddress                   string
	Title                        string
	Description                  string
	Tagline                      string
	Lead                         string
	SectionTitle                 string
	Paragraphs                   []string
	Items                        []string
	HomepageSections             []homepageSection
	Fields                       []pageField
	Cards                        []pageCard
	Form                         *adminForm
	SecondaryForm                *adminForm
	TertiaryForm                 *adminForm
	QuaternaryForm               *adminForm
	OrgDangerZone                *organizationDangerZoneData
	OrgEmail                     *organizationEmailView
	OrgEmailAction               string
	OrgAudit                     *organizationAuditPageView
	OrgAuditExportAction         string
	Path                         string
	Passkeys                     []passkeyPageCredential
	SetupPath                    string
	RegisterPath                 string
	AckPath                      string
	Headers                      []string
	Rows                         [][]string
	UserSessionRows              []userSessionPageRow
	UserTokenRows                []userTokenPageRow
	ListEmpty                    string
	Principal                    Principal
	UpdateNoticeVersion          string
	UserNotifications            []userNotificationRecord
	UnreadUserNotificationCount  int
	UnreadUserNotificationLabel  string
	ShowUserNotificationCenter   bool
	Parent                       string
	ParentLabel                  string
	AdminRoot                    string
	SMTPUnavailable              bool
	Message                      string
	ServerStatus                 string
	ServerStatusClass            string
	OneTimeToken                 string
	PreferenceSyncURL            string
	PreferenceSyncCode           string
	PreferenceSyncPage           bool
	PreferenceSettingsPage       bool
	PreferenceTheme              string
	PreferenceLanguage           string
	PreferenceLanguages          []formOption
	PreferenceConsentPreferences bool
	PreferenceConsentAnalytics   bool
	PreferenceCCPAOptOut         bool
	PreferenceCCPAEnabled        bool
	PreferenceConsentRequired    bool
	PreferenceCancelURL          string
	CSRF                         string
	Consent                      bool
	ConsentBannerEnabled         bool
	ConsentMessage               string
	ConsentPolicyText            string
	ConsentPolicyURL             string
	ConsentAcceptText            string
	ConsentDeclineText           string
	ConsentPreferencesText       string
	ConsentPreferencesOffered    bool
	ConsentAnalyticsOffered      bool
	ConsentPreferences           bool
	ConsentAnalytics             bool
	PrivacySold                  bool
	PrivacyOptedOut              bool
	TrackingMarkup               template.HTML
	TrackingNoscript             template.HTML
	Announcements                []siteAnnouncement
	CustomHeaderHTML             template.HTML
	CustomFooterHTML             template.HTML
	Theme                        string
	Accent                       string
	AccentCSSURL                 string
	RuntimeCSSURL                string
	BuildStamp                   string
	OfflineVariant               string
	UsersEnabled                 bool
	RegistrationEnabled          bool
	NextTheme                    string
	HealthPage                   bool
	StatusClass                  string
	StatusIcon                   string
	StatusCode                   int
	Action                       string
	Token                        string
	Username                     string
	SafeHTML                     template.HTML
	BrandTitle                   string
	BrandLogo                    string
	Favicon                      string
	SetupQR                      string
	MetaKeywords                 string
	MetaAuthor                   string
	Robots                       string
	TitleSeparator               string
	OpenGraphEnabled             bool
	TwitterEnabled               bool
	Canonical                    string
	OGTitle                      string
	OGDescription                string
	OGImage                      string
	OGType                       string
	OGSiteName                   string
	TwitterCard                  string
	TwitterSite                  string
	TwitterCreator               string
	JSONLD                       template.JS
	ExtraMeta                    []metaTag
	VerificationMeta             []metaTag
}

// SharedShellData contains the view fields required by the shared site shell.
type SharedShellData struct {
	ComponentGallery            bool
	Path                        string
	Parent                      string
	ParentLabel                 string
	CSRF                        string
	NextTheme                   string
	Theme                       string
	BuildStamp                  string
	ToastDuration               int
	ToastWarningDuration        int
	Principal                   Principal
	UnreadUserNotificationCount int
	UnreadUserNotificationLabel string
	ShowUserNotificationCenter  bool
	UsersEnabled                bool
	RegistrationEnabled         bool
	LangName                    string
	Version                     string
	PlatformRepoURL             string
	BuildDateTime               string
	TorEnabled                  bool
	TorRunning                  bool
	OnionAddress                string
	TorExpose                   bool
	I2PEnabled                  bool
	I2PRunning                  bool
	I2PAddress                  string
	BrandLogo                   string
	Favicon                     string
	Tagline                     string
	Consent                     bool
	ConsentBannerEnabled        bool
	ConsentMessage              string
	ConsentPolicyText           string
	ConsentPolicyURL            string
	ConsentAcceptText           string
	ConsentDeclineText          string
	ConsentPreferencesText      string
	ConsentPreferencesOffered   bool
	ConsentAnalyticsOffered     bool
	ConsentPreferences          bool
	ConsentAnalytics            bool
	PrivacySold                 bool
	PrivacyOptedOut             bool
	TrackingMarkup              template.HTML
	TrackingNoscript            template.HTML
	Announcements               []siteAnnouncement
	CustomHeaderHTML            template.HTML
	CustomFooterHTML            template.HTML
	UpdateNoticeVersion         string
}

type metaTag struct {
	Name     string
	Property string
	Content  string
}

type setupPageData struct {
	Lang              string
	Direction         string
	Step              int
	SetupToken        string
	GeneratedPassword string
	Username          string
	Email             string
	AppName           string
	FQDN              string
	Mode              string
	Timezone          string
	HTTPSMode         string
	EnableTOTP        bool
	EnableMultiUser   bool
	AdminPath         string
	Action            string
	VerifyURL         string
	CSRF              string
	Theme             string
	BrandTitle        string
	Favicon           string
	Accent            string
	AccentCSSURL      string
	RuntimeCSSURL     string
	BuildStamp        string
	NextTheme         string
	Message           string
	RecoveryMode      bool
	Result            SetupResult
}

type setupTOTPPageData struct {
	SharedShellData
	Lang, Direction, SetupToken, CSRF, SetupURL, VerifyURL, AckURL, ContinueURL, Secret, OTPAuthURL, QRCode, AcknowledgmentID, Message string
	Theme, Accent, RuntimeCSSURL, AccentCSSURL, BuildStamp, BrandTitle, Favicon                                                        string
	RecoveryCodes                                                                                                                      []string
}

type pageCard struct {
	ID         string
	Title      string
	Body       []string
	Fields     []pageField
	Layout     string
	URL        string
	PostAction string
	PostLabel  string
	PostOp     string
	PostValue  string
}

var (
	parsePagesOnce   sync.Once
	pageTemplates    *template.Template
	pageTemplatesErr error
)

func templates() (*template.Template, error) {
	parsePagesOnce.Do(func() {
		pageTemplates, pageTemplatesErr = template.New("pages").Funcs(template.FuncMap{
			"tr":           i18n.Translate,
			"asset":        assetURL,
			"hasPrefix":    strings.HasPrefix,
			"internalURL":  safeInternalURL,
			"shellContext": shellTemplateContext,
			"renderContent": func(name string, data any) (template.HTML, error) {
				var rendered bytes.Buffer
				if err := pageTemplates.ExecuteTemplate(&rendered, name, data); err != nil {
					return "", err
				}
				return template.HTML(rendered.String()), nil
			},
			"dict": func(values ...any) (map[string]any, error) {
				if len(values)%2 != 0 {
					return nil, fmt.Errorf("template dictionary requires key-value pairs")
				}
				result := make(map[string]any, len(values)/2)
				for index := 0; index < len(values); index += 2 {
					key, ok := values[index].(string)
					if !ok {
						return nil, fmt.Errorf("template dictionary key must be a string")
					}
					result[key] = values[index+1]
				}
				return result, nil
			},
		}).ParseFS(webFiles, "template/*/*.tmpl", "template/*/*/*.tmpl")
	})
	return pageTemplates, pageTemplatesErr
}

func shellTemplateContext(value any) map[string]any {
	if context, ok := value.(map[string]any); ok {
		if _, wrapped := context["Data"]; wrapped {
			return context
		}
		return map[string]any{"Data": context, "Admin": false}
	}
	data := make(map[string]any)
	reflected := reflect.ValueOf(value)
	for reflected.IsValid() && reflected.Kind() == reflect.Pointer {
		if reflected.IsNil() {
			return map[string]any{"Data": data, "Admin": false}
		}
		reflected = reflected.Elem()
	}
	if reflected.IsValid() && reflected.Kind() == reflect.Struct {
		flattenShellFields(data, reflected)
	}
	return map[string]any{"Data": data, "Admin": false}
}

func flattenShellFields(target map[string]any, value reflect.Value) {
	typeOfValue := value.Type()
	for index := 0; index < value.NumField(); index++ {
		field := typeOfValue.Field(index)
		fieldValue := value.Field(index)
		if field.Anonymous && fieldValue.Kind() == reflect.Struct {
			flattenShellFields(target, fieldValue)
		} else if field.IsExported() {
			target[field.Name] = fieldValue.Interface()
		}
	}
}

func safeInternalURL(value string) template.URL {
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Opaque != "" || !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") {
		return ""
	}
	return template.URL(parsed.String())
}

func (s *Server) renderPage(w http.ResponseWriter, r *http.Request, name string, data pageData) {
	s.renderPageStatus(w, r, name, data, http.StatusOK)
}

func (s *Server) renderPageStatus(w http.ResponseWriter, r *http.Request, name string, data pageData, status int) {
	w.Header().Set("Cache-Control", "no-store")
	if data.OneTimeToken != "" {
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	if strings.HasPrefix(r.URL.Path, "/users") || strings.HasPrefix(r.URL.Path, "/orgs") {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	mode := clientType(r)
	if mode == "json" {
		page := map[string]any{"title": data.Title, "description": data.Description, "lead": data.Lead, "section": data.SectionTitle, "paragraphs": data.Paragraphs, "items": data.Items}
		if data.OneTimeToken != "" {
			page["one_time_token"] = data.OneTimeToken
		}
		writeJSON(w, status, map[string]any{"success": status < 400, "data": page})
		return
	}
	if mode == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		var lines []string
		lines = append(lines, data.Title, strings.Repeat("=", len(data.Title)))
		if data.Lead != "" {
			lines = append(lines, "", data.Lead)
		}
		if data.SectionTitle != "" {
			lines = append(lines, "", data.SectionTitle)
		}
		lines = append(lines, data.Paragraphs...)
		lines = append(lines, data.Items...)
		if data.OneTimeToken != "" {
			lines = append(lines, i18n.Translate(i18n.LangFromRequest(r), "user_tokens.token")+": "+data.OneTimeToken)
		}
		writeResponse(w, []byte(strings.Join(lines, "\n")+"\n"))
		return
	}
	tmpl, err := templates()
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The page could not be rendered.")
		return
	}
	data.Path = r.URL.Path
	data.PreferenceConsentRequired = r.URL.Query().Get("consent_required") == "1"
	data.Lang = i18n.LangFromRequest(r)
	data.Direction = i18n.Direction(data.Lang)
	data.CSRF = s.csrfToken(w, r)
	data.Announcements = activeSiteAnnouncements(r)
	if footer, err := readBrandingFooter(); err == nil {
		data.CustomFooterHTML = template.HTML(sanitizeFooterHTML(footer))
	}
	data.Consent = consentAccepted(r)
	privacy := s.cfg.Server.Privacy
	data.ConsentBannerEnabled = privacy.Consent.ShowUntilAcknowledged
	data.ConsentMessage = privacy.Consent.Message
	if privacy.Data.Sold && privacy.Consent.MessageIfSold != "" {
		data.ConsentMessage = privacy.Consent.MessageIfSold
	}
	data.ConsentPolicyText, data.ConsentPolicyURL = privacy.Consent.Policy.Text, privacy.Consent.Policy.URL
	data.ConsentAcceptText, data.ConsentDeclineText = privacy.Consent.Buttons.Accept, privacy.Consent.Buttons.Decline
	data.ConsentPreferencesText = privacy.Consent.PreferencesText
	data.ConsentPreferencesOffered, data.ConsentAnalyticsOffered = privacy.Cookies.Preferences.Enabled, privacy.Cookies.Analytics.Enabled
	consent, consentValid := readCookieConsent(r)
	if consentValid {
		data.ConsentPreferences, data.ConsentAnalytics = consent.Preferences, consent.Analytics
	}
	data.PrivacySold = privacy.Data.Sold
	if s.cfg.Server.Tracking.Type != "" {
		data.TrackingMarkup, data.TrackingNoscript = s.trackingMarkup(r)
	}
	data.Theme = themeFromRequest(r, s.cfg.Web.UI.Theme)
	data.Accent = s.cfg.Web.UI.Accent
	data.AccentCSSURL = s.accentCSSURL()
	data.ToastDuration = s.cfg.Server.Notifications.WebUI.Duration
	data.ToastWarningDuration = s.cfg.Server.Notifications.WebUI.WarningDuration
	data.RuntimeCSSURL = s.runtimeCSSURL()
	data.ToastDuration = s.cfg.Server.Notifications.WebUI.Duration
	data.ToastWarningDuration = s.cfg.Server.Notifications.WebUI.WarningDuration
	data.BuildStamp = assetStamp()
	data.Version = currentBuild.Version
	data.NextTheme = nextTheme(data.Theme)
	data.ServerStatus = i18n.Translate(data.Lang, "health.status_values.healthy")
	data.ServerStatusClass = "healthy"
	if state := s.maintenanceSnapshot(); state.Reason != "" {
		data.ServerStatus = i18n.Translate(data.Lang, "health.status_values.maintenance")
		data.ServerStatusClass = "degraded"
		if state.Exhausted {
			data.ServerStatus = i18n.Translate(data.Lang, "health.status_values.unhealthy")
			data.ServerStatusClass = "unhealthy"
		}
	}
	if override, ok := r.Context().Value(adminPagePrincipalOverrideKey{}).(Principal); ok {
		data.Principal = override
	} else if s.auth != nil {
		data.Principal, _ = s.auth.Authenticate(r)
	}
	data.AdminRoot = "/server/" + s.cfg.Server.AdminPath
	data.SMTPUnavailable = data.Principal.Kind == "admin" && !s.emailTransportAvailable()
	data.UsersEnabled = bool(s.cfg.Server.Users.Enabled) || data.Principal.Kind == "user"
	data.RegistrationEnabled = data.UsersEnabled && s.registrationEnabled()
	if data.Principal.Kind == "admin" && data.Principal.ID > 0 {
		if version, available := s.updateCheckBanner(r.Context(), data.Principal.ID); available {
			data.UpdateNoticeVersion = version
		}
	}
	if data.Principal.Kind == "user" && data.Principal.ID > 0 && s.db != nil && s.db.HasUsersStore() {
		_ = usersRow(r.Context(), s.db, s.profileQuery(`SELECT COUNT(*) FROM user_notifications WHERE user_id=? AND is_read=FALSE`), data.Principal.ID).Scan(&data.UnreadUserNotificationCount)
	}
	data.UnreadUserNotificationLabel = unreadNotificationLabel(data.Lang, data.UnreadUserNotificationCount)
	s.applyPageBranding(r, &data)
	offlineEligible := status == http.StatusOK && publicOfflinePage(r.URL.Path) && data.Principal.ID == 0 && !s.hasOwnerCookie(r)
	for _, announcement := range data.Announcements {
		if announcement.Dismissible {
			offlineEligible = false
			break
		}
	}
	if offlineEligible {
		data.OfflineVariant = offlineVariant(data.Theme, data.Lang, r)
	}
	var out bytes.Buffer
	templateName := name
	if r.URL.Path == "/users" || strings.HasPrefix(r.URL.Path, "/users/") || r.URL.Path == "/orgs" || strings.HasPrefix(r.URL.Path, "/orgs/") {
		templateName = "account-layout"
	}
	if err := tmpl.ExecuteTemplate(&out, templateName, data); err != nil {
		logger.Errorf("page template execution failed for %q: %v", name, err)
		s.writeFailure(w, r, http.StatusInternalServerError, "The page could not be rendered.")
		return
	}
	body := out.Bytes()
	if len(body) == 0 || body[len(body)-1] != '\n' {
		body = append(body, '\n')
	}
	setHTMLResponseHeaders(w, r, body, status)
	if offlineEligible {
		w.Header().Set("X-Offline-Cache", "public")
		w.Header().Set("X-Offline-Variant", data.OfflineVariant)
		w.Header().Set("Vary", "Cookie, Accept-Language")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	writeResponse(w, body)
}

func (s *Server) renderAdminPage(w http.ResponseWriter, r *http.Request, data adminPageData) {
	w.Header().Set("Cache-Control", "private, no-store")
	if data.OneTimeToken != "" || data.OneTimeURL != "" {
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	mode := clientType(r)
	if mode == "json" {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"title": data.Title, "lead": data.Lead, "section": data.SectionTitle, "fields": data.Fields, "headers": data.Headers, "rows": data.Rows, "empty": data.ListEmpty}})
		return
	}
	if mode == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		var output strings.Builder
		output.WriteString(data.Title + "\n" + strings.Repeat("=", len(data.Title)) + "\n\n")
		output.WriteString(data.Lead + "\n\n")
		for _, field := range data.Fields {
			output.WriteString(field.Label + ": " + field.Value + "\n")
		}
		if len(data.Fields) > 0 {
			output.WriteString("\n")
		}
		output.WriteString(data.SectionTitle + "\n")
		for _, row := range data.Rows {
			output.WriteString(strings.Join(row, " | ") + "\n")
		}
		if len(data.Rows) == 0 && data.ListEmpty != "" {
			output.WriteString(data.ListEmpty + "\n")
		}
		writeResponse(w, []byte(output.String()))
		return
	}
	data.AdminRoot = "/server/" + s.cfg.Server.AdminPath
	data.ClusterEnabled = s.db != nil && s.db.ClusterConfigEnabled()
	pageTemplateName, ok := adminPageTemplateForPath(data.AdminRoot, r.URL.Path)
	if !ok {
		logger.Errorf("admin page template is not mapped for %q", r.URL.Path)
		s.writeFailure(w, r, http.StatusInternalServerError, "The page could not be rendered.")
		return
	}
	tmpl, err := adminPageTemplate(pageTemplateName)
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The page could not be rendered.")
		return
	}
	data.UsersEnabled = bool(s.cfg.Server.Users.Enabled)
	data.Lang = i18n.LangFromRequest(r)
	data.Direction = i18n.Direction(data.Lang)
	data.CSRF = s.csrfToken(w, r)
	data.Theme = themeFromRequest(r, s.cfg.Web.UI.Theme)
	data.Accent = s.cfg.Web.UI.Accent
	data.AccentCSSURL = s.accentCSSURL()
	data.RuntimeCSSURL = s.runtimeCSSURL()
	data.BuildStamp = assetStamp()
	data.Version = currentBuild.Version
	data.ServerStatus = i18n.Translate(data.Lang, "health.status_values.healthy")
	data.ServerStatusClass = "healthy"
	if state := s.maintenanceSnapshot(); state.Reason != "" {
		data.ServerStatus = i18n.Translate(data.Lang, "health.status_values.maintenance")
		data.ServerStatusClass = "degraded"
		if state.Exhausted {
			data.ServerStatus = i18n.Translate(data.Lang, "health.status_values.unhealthy")
			data.ServerStatusClass = "unhealthy"
		}
	}
	data.NextTheme = nextTheme(data.Theme)
	data.BrandTitle = s.cfg.Server.Branding.Title
	if data.BrandTitle == "" {
		data.BrandTitle = "postelyra"
	}
	data.BrandLogo = s.brandingImageURL(s.cfg.Server.Branding.Logo)
	data.Favicon = s.brandingImageURL(s.cfg.Server.Branding.Favicon)
	if data.Favicon == "" {
		data.Favicon = "/favicon.ico"
	}
	data.Robots = "noindex,nofollow"
	data.Path = r.URL.Path
	data.Breadcrumbs = adminBreadcrumbs(data.AdminRoot, data.Path, data.Title, data.Lang)
	data.Announcements = activeSiteAnnouncements(r)
	if footer, err := readBrandingFooter(); err == nil {
		data.CustomFooterHTML = template.HTML(sanitizeFooterHTML(footer))
	}
	if s.auth != nil {
		data.Principal, _ = s.auth.Authenticate(r)
	}
	data.SMTPUnavailable = data.Principal.Kind == "admin" && !s.emailTransportAvailable()
	if data.Principal.Kind == "admin" && data.Principal.ID > 0 && s.db != nil && s.db.HasUsersStore() {
		_ = usersRow(r.Context(), s.db, s.profileQuery(`SELECT COUNT(*) FROM admin_notifications WHERE admin_id=? AND is_read=FALSE`), data.Principal.ID).Scan(&data.UnreadNotificationCount)
	}
	data.UnreadNotificationLabel = unreadNotificationLabel(data.Lang, data.UnreadNotificationCount)
	var out bytes.Buffer
	if err := tmpl.ExecuteTemplate(&out, "base", data); err != nil {
		logger.Errorf("admin page template execution failed for %q: %v", data.Path, err)
		s.writeFailure(w, r, http.StatusInternalServerError, "The page could not be rendered.")
		return
	}
	body := out.Bytes()
	if len(body) == 0 || body[len(body)-1] != '\n' {
		body = append(body, '\n')
	}
	status := data.StatusCode
	if status < 100 {
		status = http.StatusOK
	}
	setHTMLResponseHeaders(w, r, body, status)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	writeResponse(w, body)
}

type adminBreadcrumb struct {
	Label   string
	Href    string
	Current bool
}

func adminBreadcrumbs(adminRoot, pagePath, title, lang string) []adminBreadcrumb {
	root := strings.TrimSuffix(adminRoot, "/")
	if root == "" || pagePath == root || !strings.HasPrefix(pagePath, root+"/") {
		return nil
	}
	relative := strings.Trim(strings.TrimPrefix(pagePath, root+"/"), "/")
	if relative == "" {
		return nil
	}
	parts := strings.Split(relative, "/")
	crumbs := []adminBreadcrumb{{Label: i18n.Translate(lang, "server_admin.nav.dashboard"), Href: root}}
	if !validAdminRootPaths[parts[0]] {
		crumbs = append(crumbs, adminBreadcrumb{Label: parts[0]})
		return append(crumbs, adminBreadcrumb{Label: title, Current: true})
	}
	if len(parts) == 1 {
		return append(crumbs, adminBreadcrumb{Label: title, Current: true})
	}
	sectionPath := root + "/" + parts[0]
	section := adminBreadcrumbSectionLabel(lang, parts[0])
	if _, ok := adminPageTemplateForPath(root, sectionPath); ok {
		crumbs = append(crumbs, adminBreadcrumb{Label: section, Href: sectionPath})
	} else {
		crumbs = append(crumbs, adminBreadcrumb{Label: section})
	}
	return append(crumbs, adminBreadcrumb{Label: title, Current: true})
}

func adminBreadcrumbSectionLabel(lang, section string) string {
	keys := map[string]string{
		"admins":     "server_admin.nav.administrators",
		"agents":     "server_admin.nav.agents",
		"backup":     "server_admin.nav.backup",
		"compliance": "server_admin.nav.compliance",
		"domains":    "server_admin.nav.domains",
		"email":      "server_admin.nav.email",
		"logs":       "server_admin.nav.logs",
		"mail":       "server_admin.nav.mail",
		"moderation": "server_admin.nav.user_moderation",
		"network":    "server_admin.shell.network",
		"nodes":      "server_admin.nav.nodes",
		"orgs":       "server_admin.nav.organizations",
		"pages":      "server_admin.nav.pages",
		"proxy":      "server_admin.nav.proxy",
		"security":   "server_admin.nav.security",
		"users":      "server_admin.nav.users",
		"web":        "server_admin.nav.web_settings",
	}
	if key := keys[section]; key != "" {
		return i18n.Translate(lang, key)
	}
	return section
}

func unreadNotificationLabel(lang string, count int) string {
	if count <= 0 {
		return i18n.Translate(lang, "site.notifications")
	}
	return i18n.TranslateFormat(lang, "site.notification_unread", map[string]string{"count": fmt.Sprint(count)})
}

func (s *Server) applyPageBranding(r *http.Request, data *pageData) {
	branding := s.cfg.Server.Branding
	seo := s.cfg.Server.SEO
	data.BrandTitle = strings.TrimSpace(branding.Title)
	if data.BrandTitle == "" {
		data.BrandTitle = "postelyra"
	}
	data.Accent = s.cfg.Web.UI.Accent
	s.applyFooterData(r, data)
	if header, err := readBrandingHeader(); err == nil {
		data.CustomHeaderHTML = template.HTML(sanitizeFooterHTML(header))
	}
	data.Tagline = branding.Tagline
	if branding.Description != "" {
		data.Description = branding.Description
	}
	data.BrandLogo = s.brandingImageURL(branding.Logo)
	data.Favicon = s.brandingImageURL(branding.Favicon)
	if data.Favicon == "" {
		data.Favicon = "/favicon.ico"
	}
	data.MetaKeywords = strings.Join(seo.Keywords, ", ")
	data.MetaAuthor = seo.Author
	data.TitleSeparator = seo.TitleSeparator
	if data.TitleSeparator == "" {
		data.TitleSeparator = " - "
	}
	data.OpenGraphEnabled = seo.OpenGraph.Enabled
	data.TwitterEnabled = seo.Twitter.Enabled
	public := r.URL.Path == "/" || r.URL.Path == "/server/about" || r.URL.Path == "/server/help" || r.URL.Path == "/server/privacy" || r.URL.Path == "/server/terms" || isRegisteredHelpPage(r.URL.Path, s.cfg)
	data.Robots = "noindex,nofollow"
	if public && !seo.NoIndex {
		data.Robots = "index,follow"
	}
	data.Canonical = s.buildURL(r, r.URL.Path)
	if canonicalOrigin := strings.TrimRight(strings.TrimSpace(seo.Canonical), "/"); canonicalOrigin != "" {
		data.Canonical = canonicalOrigin + r.URL.Path
	}
	data.OGTitle = data.BrandTitle
	data.OGDescription = data.Description
	data.OGImage = s.brandingImageURL(seo.OGImage)
	data.OGType = seo.OpenGraph.Type
	data.OGSiteName = seo.OpenGraph.SiteName
	if data.OGSiteName == "" {
		data.OGSiteName = data.BrandTitle
	}
	data.TwitterCard = seo.Twitter.Card
	data.TwitterSite = seo.TwitterHandle
	data.TwitterCreator = seo.Twitter.Creator
	if seo.Twitter.Enabled && data.TwitterCard == "" {
		data.TwitterCard = "summary"
	}
	names := make([]string, 0, len(seo.MetaTags))
	for name := range seo.MetaTags {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		data.ExtraMeta = append(data.ExtraMeta, metaTag{Name: name, Content: seo.MetaTags[name]})
	}
	if public {
		verification := seo.Verification
		for _, item := range []struct{ name, value string }{{"google-site-verification", verification.Google}, {"msvalidate.01", verification.Bing}, {"yandex-verification", verification.Yandex}, {"baidu-site-verification", verification.Baidu}, {"p:domain_verify", verification.Pinterest}} {
			if item.value != "" {
				data.VerificationMeta = append(data.VerificationMeta, metaTag{Name: item.name, Content: item.value})
			}
		}
		if verification.Facebook != "" {
			data.VerificationMeta = append(data.VerificationMeta, metaTag{Property: "fb:domain_verification", Content: verification.Facebook})
		}
		for _, tag := range verification.Custom {
			if tag.Name != "" {
				data.VerificationMeta = append(data.VerificationMeta, metaTag{Name: tag.Name, Content: tag.Content})
			} else {
				data.VerificationMeta = append(data.VerificationMeta, metaTag{Property: tag.Property, Content: tag.Content})
			}
		}
	}
	structured, err := json.Marshal(map[string]string{"@context": "https://schema.org", "@type": "WebSite", "name": data.BrandTitle, "description": data.Description, "url": data.Canonical})
	if err == nil {
		data.JSONLD = template.JS(string(structured))
	}
}

func (s *Server) applyFooterData(r *http.Request, data *pageData) {
	data.Version = currentBuild.Version
	data.PlatformRepoURL = "https://github.com/webappsgo/postelyra"
	data.BuildDateTime = s.buildDateTime(r, currentBuild.BuildDate)
	for _, locale := range i18n.Registry() {
		if locale.Code == data.Lang {
			data.LangName = locale.NativeName
			break
		}
	}
	tor, _ := s.torHealthSnapshot()
	data.TorEnabled, data.TorRunning = tor.Enabled, tor.Running
	data.OnionAddress = tor.Hostname
	data.TorExpose = s.torConfigSnapshot().Expose
	i2p, _ := s.i2pHealthSnapshot()
	data.I2PEnabled, data.I2PRunning = i2p.Enabled, i2p.Running
	data.I2PAddress = i2p.Hostname
}

func (s *Server) sharedShellData(w http.ResponseWriter, r *http.Request, csrf string) SharedShellData {
	lang := i18n.LangFromRequest(r)
	if csrf == "" {
		csrf = s.csrfToken(w, r)
	}
	data := pageData{
		Lang: lang, Direction: i18n.Direction(lang), Path: r.URL.Path,
		CSRF: csrf, Consent: consentAccepted(r),
		Theme: themeFromRequest(r, s.cfg.Web.UI.Theme), Accent: s.cfg.Web.UI.Accent,
		AccentCSSURL: s.accentCSSURL(), RuntimeCSSURL: s.runtimeCSSURL(), BuildStamp: assetStamp(),
		UsersEnabled: bool(s.cfg.Server.Users.Enabled), RegistrationEnabled: s.registrationEnabled(),
	}
	data.Announcements = activeSiteAnnouncements(r)
	if footer, err := readBrandingFooter(); err == nil {
		data.CustomFooterHTML = template.HTML(sanitizeFooterHTML(footer))
	}
	privacy := s.cfg.Server.Privacy
	data.ConsentBannerEnabled = privacy.Consent.ShowUntilAcknowledged
	data.ConsentMessage = privacy.Consent.Message
	if privacy.Data.Sold && privacy.Consent.MessageIfSold != "" {
		data.ConsentMessage = privacy.Consent.MessageIfSold
	}
	data.ConsentPolicyText, data.ConsentPolicyURL = privacy.Consent.Policy.Text, privacy.Consent.Policy.URL
	data.ConsentAcceptText, data.ConsentDeclineText = privacy.Consent.Buttons.Accept, privacy.Consent.Buttons.Decline
	data.ConsentPreferencesText = privacy.Consent.PreferencesText
	data.ConsentPreferencesOffered, data.ConsentAnalyticsOffered = privacy.Cookies.Preferences.Enabled, privacy.Cookies.Analytics.Enabled
	if consent, valid := readCookieConsent(r); valid {
		data.ConsentPreferences, data.ConsentAnalytics = consent.Preferences, consent.Analytics
	}
	data.PrivacySold = privacy.Data.Sold
	if s.auth != nil {
		data.Principal, _ = s.auth.Authenticate(r)
	}
	data.UsersEnabled = data.UsersEnabled || data.Principal.Kind == "user"
	data.RegistrationEnabled = data.UsersEnabled && s.registrationEnabled()
	if data.Principal.Kind == "user" && data.Principal.ID > 0 && s.db != nil && s.db.HasUsersStore() {
		_ = usersRow(r.Context(), s.db, s.profileQuery(`SELECT COUNT(*) FROM user_notifications WHERE user_id=? AND is_read=FALSE`), data.Principal.ID).Scan(&data.UnreadUserNotificationCount)
	}
	data.UnreadUserNotificationLabel = unreadNotificationLabel(lang, data.UnreadUserNotificationCount)
	data.NextTheme = nextTheme(data.Theme)
	if s.cfg.Server.Tracking.Type != "" {
		data.TrackingMarkup, data.TrackingNoscript = s.trackingMarkup(r)
	}
	s.applyPageBranding(r, &data)
	return SharedShellData{
		Path: data.Path, CSRF: data.CSRF, NextTheme: data.NextTheme, Theme: data.Theme, BuildStamp: data.BuildStamp,
		ToastDuration: s.cfg.Server.Notifications.WebUI.Duration, ToastWarningDuration: s.cfg.Server.Notifications.WebUI.WarningDuration,
		Principal:                   data.Principal,
		UnreadUserNotificationCount: data.UnreadUserNotificationCount, UnreadUserNotificationLabel: data.UnreadUserNotificationLabel,
		ShowUserNotificationCenter: data.ShowUserNotificationCenter, UsersEnabled: data.UsersEnabled,
		RegistrationEnabled: data.RegistrationEnabled, LangName: data.LangName, Version: data.Version,
		PlatformRepoURL: data.PlatformRepoURL, BuildDateTime: data.BuildDateTime,
		TorEnabled: data.TorEnabled, TorRunning: data.TorRunning, OnionAddress: data.OnionAddress, TorExpose: data.TorExpose,
		I2PEnabled: data.I2PEnabled, I2PRunning: data.I2PRunning, I2PAddress: data.I2PAddress,
		BrandLogo: data.BrandLogo, Favicon: data.Favicon, Tagline: data.Tagline,
		Consent: data.Consent, ConsentBannerEnabled: data.ConsentBannerEnabled, ConsentMessage: data.ConsentMessage,
		ConsentPolicyText: data.ConsentPolicyText, ConsentPolicyURL: data.ConsentPolicyURL,
		ConsentAcceptText: data.ConsentAcceptText, ConsentDeclineText: data.ConsentDeclineText,
		ConsentPreferencesText: data.ConsentPreferencesText, ConsentPreferencesOffered: data.ConsentPreferencesOffered,
		ConsentAnalyticsOffered: data.ConsentAnalyticsOffered, ConsentPreferences: data.ConsentPreferences,
		ConsentAnalytics: data.ConsentAnalytics, PrivacySold: data.PrivacySold, PrivacyOptedOut: data.PrivacyOptedOut,
		TrackingMarkup: data.TrackingMarkup, TrackingNoscript: data.TrackingNoscript,
		Announcements: data.Announcements, CustomHeaderHTML: data.CustomHeaderHTML, CustomFooterHTML: data.CustomFooterHTML,
		UpdateNoticeVersion: func() string {
			if data.Principal.Kind == "admin" && data.Principal.ID > 0 {
				version, _ := s.updateCheckBanner(r.Context(), data.Principal.ID)
				return version
			}
			return ""
		}(),
	}
}

func (s *Server) applySharedShellToPageData(w http.ResponseWriter, r *http.Request, data *pageData) {
	shell := s.sharedShellData(w, r, data.CSRF)
	shell.applyToPageData(data)
}

func (data SharedShellData) applyToPageData(page *pageData) {
	page.Path, page.CSRF, page.NextTheme = data.Path, data.CSRF, data.NextTheme
	page.Theme, page.BuildStamp = data.Theme, data.BuildStamp
	page.ToastDuration, page.ToastWarningDuration = data.ToastDuration, data.ToastWarningDuration
	page.Principal = data.Principal
	page.UnreadUserNotificationCount, page.UnreadUserNotificationLabel = data.UnreadUserNotificationCount, data.UnreadUserNotificationLabel
	page.ShowUserNotificationCenter, page.LangName = data.ShowUserNotificationCenter, data.LangName
	page.UsersEnabled, page.RegistrationEnabled = data.UsersEnabled, data.RegistrationEnabled
	page.Version, page.PlatformRepoURL, page.BuildDateTime = data.Version, data.PlatformRepoURL, data.BuildDateTime
	page.TorEnabled, page.TorRunning, page.OnionAddress, page.TorExpose = data.TorEnabled, data.TorRunning, data.OnionAddress, data.TorExpose
	page.I2PEnabled, page.I2PRunning, page.I2PAddress = data.I2PEnabled, data.I2PRunning, data.I2PAddress
	page.BrandLogo, page.Favicon, page.Tagline = data.BrandLogo, data.Favicon, data.Tagline
	page.Consent, page.ConsentBannerEnabled, page.ConsentMessage = data.Consent, data.ConsentBannerEnabled, data.ConsentMessage
	page.ConsentPolicyText, page.ConsentPolicyURL = data.ConsentPolicyText, data.ConsentPolicyURL
	page.ConsentAcceptText, page.ConsentDeclineText = data.ConsentAcceptText, data.ConsentDeclineText
	page.ConsentPreferencesText = data.ConsentPreferencesText
	page.ConsentPreferencesOffered, page.ConsentAnalyticsOffered = data.ConsentPreferencesOffered, data.ConsentAnalyticsOffered
	page.ConsentPreferences, page.ConsentAnalytics = data.ConsentPreferences, data.ConsentAnalytics
	page.PrivacySold, page.PrivacyOptedOut = data.PrivacySold, data.PrivacyOptedOut
	page.TrackingMarkup, page.TrackingNoscript = data.TrackingMarkup, data.TrackingNoscript
	page.Announcements, page.CustomHeaderHTML, page.CustomFooterHTML = data.Announcements, data.CustomHeaderHTML, data.CustomFooterHTML
	page.UpdateNoticeVersion = data.UpdateNoticeVersion
}

func (s *Server) applySharedShellToMap(w http.ResponseWriter, r *http.Request, values map[string]any) {
	csrf, _ := values["CSRF"].(string)
	s.sharedShellData(w, r, csrf).applyToMap(values)
	values["ToastDuration"] = s.cfg.Server.Notifications.WebUI.Duration
	values["ToastWarningDuration"] = s.cfg.Server.Notifications.WebUI.WarningDuration
}

func (data SharedShellData) applyToMap(values map[string]any) {
	for key, value := range map[string]any{
		"Path": data.Path, "CSRF": data.CSRF, "NextTheme": data.NextTheme, "Principal": data.Principal,
		"UnreadUserNotificationCount": data.UnreadUserNotificationCount, "UnreadUserNotificationLabel": data.UnreadUserNotificationLabel,
		"ShowUserNotificationCenter": data.ShowUserNotificationCenter, "UsersEnabled": data.UsersEnabled,
		"RegistrationEnabled": data.RegistrationEnabled, "LangName": data.LangName, "Version": data.Version,
		"PlatformRepoURL": data.PlatformRepoURL, "BuildDateTime": data.BuildDateTime,
		"TorEnabled": data.TorEnabled, "TorRunning": data.TorRunning, "OnionAddress": data.OnionAddress, "TorExpose": data.TorExpose,
		"I2PEnabled": data.I2PEnabled, "I2PRunning": data.I2PRunning, "I2PAddress": data.I2PAddress,
		"BrandLogo": data.BrandLogo, "Favicon": data.Favicon, "Tagline": data.Tagline,
		"Consent": data.Consent, "ConsentBannerEnabled": data.ConsentBannerEnabled, "ConsentMessage": data.ConsentMessage,
		"ConsentPolicyText": data.ConsentPolicyText, "ConsentPolicyURL": data.ConsentPolicyURL,
		"ConsentAcceptText": data.ConsentAcceptText, "ConsentDeclineText": data.ConsentDeclineText,
		"ConsentPreferencesText": data.ConsentPreferencesText, "ConsentPreferencesOffered": data.ConsentPreferencesOffered,
		"ConsentAnalyticsOffered": data.ConsentAnalyticsOffered, "ConsentPreferences": data.ConsentPreferences,
		"ConsentAnalytics": data.ConsentAnalytics, "PrivacySold": data.PrivacySold, "PrivacyOptedOut": data.PrivacyOptedOut,
		"TrackingMarkup": data.TrackingMarkup, "TrackingNoscript": data.TrackingNoscript,
		"Announcements": data.Announcements, "CustomHeaderHTML": data.CustomHeaderHTML, "CustomFooterHTML": data.CustomFooterHTML,
	} {
		values[key] = value
	}
}

func (s *Server) buildDateTime(r *http.Request, buildDate string) string {
	var parsed time.Time
	if currentBuildEpoch > 0 {
		parsed = time.Unix(currentBuildEpoch, 0)
	} else {
		var err error
		parsed, err = time.Parse(time.RFC3339, buildDate)
		if err != nil {
			return buildDate
		}
	}
	return s.formatPageTime(r, parsed, false)
}

func publicImageURL(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "data:") || strings.HasPrefix(value, "/") {
		return value
	}
	if filepath.Base(value) == value && !strings.ContainsAny(value, `/\\`) {
		return "/assets/" + url.PathEscape(value)
	}
	return ""
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	if domain, ok := CustomDomainFromContext(r.Context()); ok {
		switch domain.OwnerType {
		case "user":
			http.Redirect(w, r, "/users", http.StatusTemporaryRedirect)
			return
		case "org":
			if s.store == nil || s.db == nil || !s.db.HasUsersStore() {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization storage is not available.")
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			query := `SELECT slug FROM orgs WHERE id=?`
			if s.db.Driver() == "pgx" {
				query = `SELECT slug FROM orgs WHERE id=$1`
			}
			var slug string
			if err := usersRow(ctx, s.db, query, domain.OwnerID).Scan(&slug); err != nil {
				s.writeFailure(w, r, http.StatusNotFound, "The organization for this custom domain is unavailable.")
				return
			}
			org, err := s.store.GetOrganization(ctx, Principal{Kind: "admin"}, slug)
			if err != nil {
				s.writeStoreError(w, r, err)
				return
			}
			http.Redirect(w, r, "/orgs/"+org.Slug, http.StatusTemporaryRedirect)
			return
		}
	}
	lang := i18n.LangFromRequest(r)
	s.renderPage(w, r, "home", pageData{
		Title:       i18n.Translate(lang, "public_pages.home_title"),
		Description: i18n.Translate(lang, "public_pages.home_description"),
		HomepageSections: []homepageSection{{
			ID: "explore", Title: i18n.Translate(lang, "public_pages.home_explore_title"), Description: i18n.Translate(lang, "public_pages.home_explore_description"), Items: []homepageItem{
				{ID: "sign-in", Label: i18n.Translate(lang, "public_pages.home_sign_in"), Description: i18n.Translate(lang, "public_pages.home_sign_in_description"), URL: "/server/auth/login"},
				{ID: "about", Label: i18n.Translate(lang, "public_pages.home_about"), Description: i18n.Translate(lang, "public_pages.home_about_description"), URL: "/server/about"},
				{ID: "health", Label: i18n.Translate(lang, "public_pages.home_health"), Description: i18n.Translate(lang, "public_pages.home_health_description"), URL: "/server/healthz"},
			},
		}},
	})
}

func (s *Server) handleAboutPage(w http.ResponseWriter, r *http.Request) {
	content, err := readAdminContentPage(adminContentPageForMust("about"))
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "About page settings are unavailable.")
		return
	}
	name := strings.TrimSpace(s.cfg.Server.Branding.Title)
	if name == "" {
		name = strings.TrimSpace(s.cfg.Server.AppName)
	}
	if name == "" {
		name = "Postelyra"
	}
	lang := i18n.LangFromRequest(r)
	tagline := strings.TrimSpace(s.cfg.Server.Branding.Tagline)
	description := strings.TrimSpace(s.cfg.Server.Branding.Description)
	if description == "" {
		description = i18n.Translate(lang, "public_pages.about_description")
	}
	lead := ""
	if tagline == "" {
		lead = i18n.TranslateFormat(lang, "public_pages.about_lead", map[string]string{"name": name})
	}
	features := strings.Split(i18n.Translate(lang, "public_pages.about_features"), "\n")
	var aboutContent strings.Builder
	aboutContent.WriteString(`<section class="section-card" aria-labelledby="about-description-heading"><h2 id="about-description-heading">` + html.EscapeString(i18n.TranslateFormat(lang, "public_pages.about_section", map[string]string{"name": name})) + `</h2><p>` + html.EscapeString(description) + `</p><p>` + html.EscapeString(i18n.Translate(lang, "public_pages.about_non_goal")) + `</p></section>`)
	aboutContent.WriteString(`<section class="section-card" aria-labelledby="about-features-heading"><h2 id="about-features-heading">` + html.EscapeString(i18n.Translate(lang, "public_pages.about_features_title")) + `</h2><ul>`)
	for _, feature := range features {
		aboutContent.WriteString(`<li>` + html.EscapeString(feature) + `</li>`)
	}
	aboutContent.WriteString(`</ul></section><section class="section-card" aria-labelledby="about-version-heading"><h2 id="about-version-heading">` + html.EscapeString(i18n.Translate(lang, "health.version")) + `</h2><p>` + html.EscapeString(fmt.Sprintf("%s (%s)", currentBuild.Version, currentBuild.BuildDate)) + `</p></section>`)
	aboutContent.WriteString(`<section class="section-card" aria-labelledby="about-links-heading"><h2 id="about-links-heading">` + html.EscapeString(i18n.Translate(lang, "public_pages.about_links")) + `</h2><ul><li><a href="https://github.com/webappsgo/postelyra">` + html.EscapeString(i18n.Translate(lang, "public_pages.about_source_code")) + `</a></li><li><a href="https://webappsgo-postelyra.readthedocs.io/en/latest/">` + html.EscapeString(i18n.Translate(lang, "public_pages.about_documentation")) + `</a></li></ul></section><section class="section-card" aria-labelledby="geoip-attribution-heading"><h2 id="geoip-attribution-heading">` + html.EscapeString(i18n.Translate(lang, "public_pages.about_attribution")) + `</h2><p><a href="https://db-ip.com/">IP Geolocation by DB-IP</a></p></section>`)
	aboutContent.WriteString(string(renderPublicMarkdownCard("about-additional-heading", i18n.Translate(lang, "public_pages.about_additional"), content)))
	s.renderPage(w, r, "about", pageData{
		Title:       i18n.TranslateFormat(lang, "public_pages.about_title", map[string]string{"name": name}),
		Tagline:     tagline,
		Description: description,
		Lead:        lead,
		SafeHTML:    template.HTML(aboutContent.String()),
	})
}

var publicMarkdownHeading = regexp.MustCompile(`<(/?)h[1-6]([^>]*)>`)

func renderPublicMarkdownCard(id, title, content string) template.HTML {
	if strings.TrimSpace(content) == "" {
		return ""
	}
	rendered := publicMarkdownHeading.ReplaceAllString(string(markdown.Render(content)), `<${1}h3${2}>`)
	return template.HTML(`<section class="section-card" aria-labelledby="` + id + `"><h2 id="` + id + `">` + html.EscapeString(title) + `</h2>` + rendered + `</section>`)
}

func publicHelpContent(s *Server, r *http.Request, content string, data pageData) template.HTML {
	translate := func(key string) string {
		value := html.EscapeString(i18n.Translate(data.Lang, "public_pages."+key))
		return strings.ReplaceAll(value, "mail:send", "<code>mail:send</code>")
	}
	list := func(key string) []string {
		return strings.Split(i18n.Translate(data.Lang, "public_pages."+key), "\n")
	}
	var output strings.Builder
	output.WriteString(string(renderPublicMarkdownCard("help-guide-heading", i18n.Translate(data.Lang, "public_pages.help_guide"), content)))
	output.WriteString(`<section class="section-card" aria-labelledby="help-features-heading"><h2 id="help-features-heading">` + translate("help_features") + `</h2><ul>`)
	for _, feature := range []string{"help_services", "help_transactional", "help_aliases", "help_monitoring"} {
		output.WriteString(`<li>` + translate(feature) + `</li>`)
	}
	output.WriteString(`</ul></section>`)
	apiAboutURL := s.buildURL(r, "/api/"+s.apiVersion()+"/server/about")
	output.WriteString(`<section class="section-card" aria-labelledby="help-start-heading"><h2 id="help-start-heading">` + translate("help_api_start") + `</h2><p>` + translate("help_api_public") + `</p><pre class="code-block"><code>curl -H 'Accept: application/json' '` + html.EscapeString(apiAboutURL) + `'</code></pre><p>` + translate("help_api_send") + `</p><p><code>POST /api/` + html.EscapeString(s.apiVersion()) + `/mail/send</code></p></section>`)
	output.WriteString(`<section class="section-card install-card" id="install" aria-labelledby="install-heading"><h2 id="install-heading">` + translate("help_install") + `</h2><ul>`)
	for _, reason := range list("help_install_why") {
		output.WriteString(`<li>` + html.EscapeString(reason) + `</li>`)
	}
	output.WriteString(`</ul><p>` + translate("help_install_limits") + `</p><h3>` + translate("help_install_how") + `</h3><ul class="install-steps">`)
	for _, step := range list("help_install_steps") {
		output.WriteString(`<li>` + html.EscapeString(step) + `</li>`)
	}
	output.WriteString(`</ul><button type="button" class="btn btn-primary" data-install-action hidden>` + translate("help_install_button") + `</button></section>`)
	output.WriteString(`<section class="section-card" aria-labelledby="help-api-docs-heading"><h2 id="help-api-docs-heading">` + translate("help_api_docs") + `</h2><p>` + translate("help_api_docs_lead") + `</p><ul><li><a href="/server/docs/swagger">Swagger UI</a></li><li><a href="/server/docs/graphql">GraphiQL</a></li></ul></section>`)
	faqPairs := list("help_faq_pairs")
	output.WriteString(`<section class="section-card" aria-labelledby="help-faq-heading"><h2 id="help-faq-heading">` + translate("help_faq") + `</h2>`)
	for index := 0; index+1 < len(faqPairs); index += 2 {
		output.WriteString(`<h3>` + html.EscapeString(faqPairs[index]) + `</h3><p>` + html.EscapeString(faqPairs[index+1]) + `</p>`)
	}
	output.WriteString(`</section><section class="section-card" aria-labelledby="help-troubleshooting-heading"><h2 id="help-troubleshooting-heading">` + translate("help_troubleshooting") + `</h2><p>` + translate("help_troubleshooting_body") + `</p></section>`)
	if data.TorEnabled && data.TorRunning && data.OnionAddress != "" && data.TorExpose {
		address := html.EscapeString(data.OnionAddress)
		output.WriteString(`<section class="section-card" id="tor-access" aria-labelledby="help-tor-heading"><h2 id="help-tor-heading">` + translate("help_tor") + `</h2><p>` + translate("help_tor_body") + `</p><div class="code-block"><code class="copy-value onion-address">` + address + `</code><button type="button" class="btn btn-secondary copy-btn" data-js-copy data-copy="` + address + `" data-copied-label="` + translate("help_copied") + `" data-copy-failure="` + translate("help_copy_failure") + `">` + translate("help_copy") + `</button><span data-copy-status aria-live="polite"></span></div><h3>` + translate("help_connect") + `</h3><ol>`)
		for _, step := range list("help_tor_steps") {
			output.WriteString(`<li>` + html.EscapeString(step) + `</li>`)
		}
		output.WriteString(`</ol></section>`)
	}
	if data.I2PEnabled && data.I2PRunning && data.I2PAddress != "" {
		address := html.EscapeString(data.I2PAddress)
		output.WriteString(`<section class="section-card" id="i2p-access" aria-labelledby="help-i2p-heading"><h2 id="help-i2p-heading">` + translate("help_i2p") + `</h2><p>` + translate("help_i2p_body") + `</p><div class="code-block"><code class="copy-value i2p-address">` + address + `</code><button type="button" class="btn btn-secondary copy-btn" data-js-copy data-copy="` + address + `" data-copied-label="` + translate("help_copied") + `" data-copy-failure="` + translate("help_copy_failure") + `">` + translate("help_copy") + `</button><span data-copy-status aria-live="polite"></span></div><h3>` + translate("help_connect") + `</h3><ol>`)
		for _, step := range list("help_i2p_steps") {
			output.WriteString(`<li>` + html.EscapeString(step) + `</li>`)
		}
		output.WriteString(`</ol><p>` + translate("help_i2p_transport") + `</p></section>`)
	}
	output.WriteString(`<section class="section-card" aria-labelledby="more-help-heading"><h2 id="more-help-heading">` + translate("help_more") + `</h2><ul class="hub-list">`)
	for _, page := range registeredHelpPages(s.cfg) {
		output.WriteString(`<li class="hub-item"><a class="hub-link" href="` + template.HTMLEscapeString(page.Path) + `"><span class="hub-title">` + html.EscapeString(i18n.Translate(data.Lang, page.TitleKey)) + `</span><span class="hub-desc">` + html.EscapeString(i18n.Translate(data.Lang, page.DescriptionKey)) + `</span></a></li>`)
	}
	output.WriteString(`</ul></section>`)
	return template.HTML(output.String())
}

func (s *Server) handleHelpPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	content := strings.TrimSpace(s.cfg.Page.Help.Content)
	if content == "" {
		content = i18n.Translate(lang, "public_pages.help_default")
	}
	contentData := pageData{Lang: lang}
	s.applyFooterData(r, &contentData)
	s.renderPage(w, r, "help", pageData{
		Title:       i18n.Translate(contentData.Lang, "public_pages.help_title"),
		Description: i18n.Translate(contentData.Lang, "public_pages.help_description"),
		Lead:        i18n.Translate(contentData.Lang, "public_pages.help_lead"),
		SafeHTML:    publicHelpContent(s, r, content, contentData),
	})
}

func (s *Server) handleMCPHelpPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	endpoint := s.BuildURL(r, "/api/"+s.apiVersion()+"/server/mcp")
	apiAlias := s.BuildURL(r, "/api/mcp")
	rootAlias := s.BuildURL(r, "/mcp")
	project := strings.TrimSpace(s.cfg.Page.Help.MCP)
	if project == "" {
		project = mcpProjectHelpFallback(s.mcpHelpTools())
	}
	tools := s.mcpHelpTools()
	copyLabel := html.EscapeString(i18n.Translate(lang, "public_pages.help_copy"))
	copiedLabel := html.EscapeString(i18n.Translate(lang, "public_pages.help_copied"))
	copyFailure := html.EscapeString(i18n.Translate(lang, "public_pages.help_copy_failure"))
	var output strings.Builder
	copyBlock := func(id, value, class string) {
		escaped := html.EscapeString(value)
		output.WriteString(`<div class="code-block"><code id="` + id + `" class="copy-value ` + class + `">` + escaped + `</code><button class="btn btn-secondary copy-btn" type="button" data-js-copy data-copy="` + escaped + `" data-copied-label="` + copiedLabel + `" data-copy-failure="` + copyFailure + `">` + copyLabel + `</button><span data-copy-status aria-live="polite"></span></div>`)
	}
	section := func(id, titleKey, bodyKey string) {
		output.WriteString(`<section class="section-card" id="` + id + `" aria-labelledby="` + id + `-heading"><h2 id="` + id + `-heading">` + html.EscapeString(i18n.Translate(lang, titleKey)) + `</h2><p>` + html.EscapeString(i18n.Translate(lang, bodyKey)) + `</p></section>`)
	}
	section("overview", "public_pages.mcp_help_overview_title", "public_pages.mcp_help_overview")
	output.WriteString(`<section class="section-card" id="endpoint" aria-labelledby="endpoint-heading"><h2 id="endpoint-heading">` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_endpoint_title")) + `</h2><p>` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_endpoint_lead")) + `</p>`)
	copyBlock("mcp-endpoint-url", endpoint, "long-string")
	output.WriteString(`<p>` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_aliases")) + `</p>`)
	copyBlock("mcp-api-alias", apiAlias, "long-string")
	copyBlock("mcp-root-alias", rootAlias, "long-string")
	output.WriteString(`</section>`)
	authCopy := html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_auth"))
	for _, literal := range []string{"Authorization: Bearer", "/users/tokens", "adm_"} {
		authCopy = strings.ReplaceAll(authCopy, literal, "<code>"+literal+"</code>")
	}
	scopePattern := regexp.MustCompile(`\b(?:read-write|read)\b`)
	authCopy = scopePattern.ReplaceAllStringFunc(authCopy, func(scope string) string { return "<code>" + scope + "</code>" })
	output.WriteString(`<section class="section-card" id="authentication" aria-labelledby="authentication-heading"><h2 id="authentication-heading">` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_auth_title")) + `</h2><p>` + authCopy + `</p></section>`)
	output.WriteString(`<section class="section-card" id="connect" aria-labelledby="connect-heading"><h2 id="connect-heading">` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_connect_title")) + `</h2><p>` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_connect_lead")) + `</p>`)
	command := "claude mcp add --transport http postelyra " + endpoint + ` --header "Authorization: Bearer $MCP_TOKEN"`
	output.WriteString(`<h3>` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_claude_title")) + `</h3>`)
	copyBlock("mcp-claude-command", command, "")
	clientConfig, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"postelyra": map[string]any{"type": "http", "url": endpoint, "headers": map[string]string{"Authorization": "Bearer $MCP_TOKEN"}}}}, "", "  ")
	output.WriteString(`<h3>` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_json_title")) + `</h3>`)
	copyBlock("mcp-client-config", string(clientConfig), "")
	requestBody := `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`
	curl := "curl --fail-with-body --silent --show-error " +
		"-H 'Accept: application/json' -H 'Content-Type: application/json' " +
		"-H 'Authorization: Bearer $MCP_TOKEN' " +
		"-H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/list' " +
		"--data '" + requestBody + "' '" + endpoint + "'"
	output.WriteString(`<h3>` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_curl_title")) + `</h3>`)
	copyBlock("mcp-tools-list-curl", curl, "")
	output.WriteString(`</section>`)
	output.WriteString(`<section class="section-card" id="tools" aria-labelledby="tools-heading"><h2 id="tools-heading">` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_tools_title")) + `</h2><p>` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_tools_lead")) + `</p>`)
	if len(tools) == 0 {
		output.WriteString(`<p class="empty-state">` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_tools_empty")) + `</p>`)
	} else {
		output.WriteString(`<div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_tool_name")) + `</th><th scope="col">` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_tool_description")) + `</th></tr></thead><tbody>`)
		for _, tool := range tools {
			output.WriteString(`<tr><td><code>` + html.EscapeString(tool.Name) + `</code></td><td>` + string(markdown.Render(tool.Description)) + `</td></tr>`)
		}
		output.WriteString(`</tbody></table></div>`)
	}
	output.WriteString(`<p>` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_operator_tools")) + `</p></section>`)
	output.WriteString(`<section class="section-card" id="limits" aria-labelledby="limits-heading"><h2 id="limits-heading">` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_limits_title")) + `</h2><ul>`)
	for _, limit := range strings.Split(i18n.Translate(lang, "public_pages.mcp_help_limits"), "\n") {
		output.WriteString(`<li>` + html.EscapeString(limit) + `</li>`)
	}
	output.WriteString(`</ul></section>`)
	output.WriteString(`<section class="section-card" id="troubleshooting" aria-labelledby="troubleshooting-heading"><h2 id="troubleshooting-heading">` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_troubleshooting_title")) + `</h2><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_status")) + `</th><th scope="col">` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_issue")) + `</th><th scope="col">` + html.EscapeString(i18n.Translate(lang, "public_pages.mcp_help_resolution")) + `</th></tr></thead><tbody>`)
	for _, row := range strings.Split(i18n.Translate(lang, "public_pages.mcp_help_troubleshooting_rows"), "\n") {
		columns := strings.SplitN(row, "|", 3)
		if len(columns) != 3 {
			continue
		}
		output.WriteString(`<tr><th scope="row"><code>` + html.EscapeString(columns[0]) + `</code></th><td>` + html.EscapeString(columns[1]) + `</td><td>` + html.EscapeString(columns[2]) + `</td></tr>`)
	}
	output.WriteString(`</tbody></table></div></section>`)
	output.WriteString(string(renderPublicMarkdownCard("project", i18n.Translate(lang, "public_pages.mcp_help_project_title"), project)))
	s.renderPage(w, r, "help", pageData{
		Title:       i18n.Translate(lang, "public_pages.help_mcp"),
		Description: i18n.Translate(lang, "public_pages.help_mcp_description"),
		Lead:        i18n.Translate(lang, "public_pages.mcp_help_lead"),
		Parent:      "/server/help",
		ParentLabel: i18n.Translate(lang, "public_pages.help_title"),
		SafeHTML:    template.HTML(output.String()),
	})
}

func (s *Server) handlePrivacyPage(w http.ResponseWriter, r *http.Request) {
	privacy := s.cfg.Server.Privacy
	data := pageData{ContentTemplate: "privacy-content", Title: "Privacy Policy", Description: "Privacy information for this mail service.", Lead: "Last updated: " + currentBuild.BuildDate}
	data.CSRF = s.csrfToken(w, r)
	data.SafeHTML = s.renderPrivacyPolicy(r, privacy, data.CSRF)
	s.renderPage(w, r, "privacy", data)
}

func (s *Server) renderPrivacyPolicy(r *http.Request, privacy config.PrivacySettings, csrf string) template.HTML {
	var out strings.Builder
	text := func(value string) string { return html.EscapeString(value) }
	out.WriteString(`<section id="summary" class="section-card"><h2>Summary</h2><p>Your data is stored on our servers.</p>`)
	if privacy.Data.Sold {
		out.WriteString(`<p class="alert alert-warning">Your data may be sold or shared with third parties. <a href="#ccpa-opt-out">Opt out</a>.</p>`)
	} else {
		out.WriteString(`<p>Your personal data is never sold.</p>`)
	}
	out.WriteString(`<p>You control your data and can use available account controls.</p></section>`)
	out.WriteString(`<section id="cookies" class="section-card"><h2>Cookie Policy</h2><p>Essential cookies are always enabled.</p><h3>Essential Cookies</h3><p>` + text(privacy.Cookies.Essential.Description) + `</p>`)
	if privacy.Cookies.Preferences.Enabled {
		out.WriteString(`<h3>Preference Cookies</h3><p>` + text(privacy.Cookies.Preferences.Description) + `</p>`)
	}
	if privacy.Cookies.Analytics.Enabled {
		out.WriteString(`<h3>Analytics Cookies</h3><p>` + text(privacy.Cookies.Analytics.Description) + ` `)
		if privacy.Data.Sold {
			out.WriteString(text(privacy.Cookies.Analytics.DescriptionSuffixSold))
		} else {
			out.WriteString(text(privacy.Cookies.Analytics.DescriptionSuffixNotSold))
		}
		if s.cfg.Server.Tracking.Type != "" && s.cfg.Server.Tracking.Type != "none" {
			out.WriteString(`</p><p>Analytics provider: <strong>` + text(s.cfg.Server.Tracking.Type) + `</strong>.`)
		} else {
			out.WriteString(`</p><p>No analytics tracking is configured.`)
		}
	}
	out.WriteString(`<form method="post" action="/server/consent"><input type="hidden" name="csrf_token" value="` + text(csrf) + `"><input type="hidden" name="choice" value="save"><label><input type="checkbox" checked disabled> Essential cookies (always on)</label>`)
	if privacy.Cookies.Preferences.Enabled {
		out.WriteString(`<input type="hidden" name="consent_preferences" value="0"><label><input type="checkbox" name="consent_preferences" value="1"`)
		if consent, ok := readCookieConsent(r); ok && consent.Preferences {
			out.WriteString(` checked`)
		}
		out.WriteString(`> Preference cookies</label>`)
	}
	if privacy.Cookies.Analytics.Enabled {
		out.WriteString(`<input type="hidden" name="consent_analytics" value="0"><label><input type="checkbox" name="consent_analytics" value="1"`)
		if consent, ok := readCookieConsent(r); ok && consent.Analytics {
			out.WriteString(` checked`)
		}
		out.WriteString(`> Analytics cookies</label>`)
	}
	out.WriteString(`<button type="submit">Save Cookie Preferences</button></form><p><a class="btn btn-secondary" href="/server/preferences#privacy" data-js-cookie-preferences>Manage Preferences</a></p></section>`)
	collection := `**We collect only what is necessary to provide our service:**

**Account Information:**
- Email address (for account recovery and notifications)
- Username (for identification)
- Password (stored securely hashed, never in plain text)

**Usage Information (with consent):**
- Pages visited and features used
- Browser type and device information
- Approximate location (country/region from IP, not precise)

**Technical Information:**
- IP address (for security and abuse prevention)
- Session data (for keeping you logged in)

**We do NOT collect:**
- Payment information (unless explicitly required by the service)
- Precise location data
- Data from other websites or apps`
	usage := `**Your data is used solely to:**

- **Provide the service:** Account management, authentication, core functionality
- **Improve the experience:** Performance optimization, bug fixes, feature improvements
- **Ensure security:** Prevent abuse, detect fraud, protect your account
- **Communicate:** Service updates, security alerts, and (with consent) product news

**Your data is NEVER:**
- Sold to third parties
- Used for targeted advertising
- Shared without your explicit consent (except as required by law)`
	if privacy.Data.Sold {
		usage = `**Your data may be used to:**

- **Provide the service:** Account management, authentication, core functionality
- **Improve the experience:** Performance optimization, bug fixes, feature improvements
- **Ensure security:** Prevent abuse, detect fraud, protect your account
- **Communicate:** Service updates, security alerts, and (with consent) product news
- **Third-party sharing:** Your data may be shared with or sold to third parties for analytics, advertising, or other purposes as described below

**Your rights:**
- You can opt out of data sales via your account privacy settings
- You can request deletion of your data at any time
- See "Your Rights" section below for details`
	}
	security := `**How we protect your data:**

- All data is stored on our servers (not third-party cloud services unless specified)
- Passwords are hashed using Argon2id (industry-standard, memory-hard algorithm)
- Connections are encrypted with HTTPS/TLS when the site is served that way; the page says "This site is currently served without TLS" instead when the request did not arrive over TLS (as URL detection sees it, trusted reverse proxy headers included)
- Regular security audits and updates
- Access controls and audit logging for admin actions`
	security = strings.Replace(security, `Connections are encrypted with HTTPS/TLS when the site is served that way; the page says "This site is currently served without TLS" instead when the request did not arrive over TLS (as URL detection sees it, trusted reverse proxy headers included)`, `Connections are encrypted with HTTPS/TLS when the site is served that way; `+map[bool]string{true: "this site is currently served over HTTPS.", false: "This site is currently served without TLS."}[s.secureRequest(r)], 1)
	out.WriteString(`<section id="data-collection" class="section-card"><h2>Data We Collect</h2>` + string(markdown.Render(collection)) + `</section><section id="data-usage" class="section-card"><h2>How We Use Your Data</h2>` + string(markdown.Render(usage)) + `</section><section id="data-security" class="section-card"><h2>Data Security</h2>` + string(markdown.Render(security)) + `</section>`)
	out.WriteString(`<section id="data-storage" class="section-card"><h2>Data Storage &amp; Third-Party Sharing</h2><p>` + text(map[bool]string{true: "Data is stored on this server.", false: "Data may be stored outside this server."}[privacy.Data.StoredOnServer]) + `</p><ul>`)
	for _, share := range privacy.Data.Sharing {
		out.WriteString(`<li><strong>` + text(share.Condition) + `:</strong> ` + text(share.When) + ` — ` + text(share.Data) + `</li>`)
	}
	out.WriteString(`</ul></section><section id="data-retention" class="section-card"><h2>Data Retention</h2><p>` + text(privacy.Retention.Period) + `</p></section><section id="third-parties" class="section-card"><h2>Third-Party Services</h2>`)
	if len(privacy.ThirdParty.Services) == 0 {
		out.WriteString(`<p>No third-party services are configured in this policy.</p>`)
	} else {
		out.WriteString(`<div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Service</th><th scope="col">Purpose</th><th scope="col">Data Sent</th><th scope="col">Privacy Policy</th></tr></thead><tbody>`)
		for _, service := range privacy.ThirdParty.Services {
			out.WriteString(`<tr><td>` + text(service.Name) + `</td><td>` + text(service.Purpose) + `</td><td>` + text(service.DataSent) + `</td><td><a href="` + text(service.PolicyURL) + `" target="_blank" rel="noopener noreferrer">View Policy</a></td></tr>`)
		}
		out.WriteString(`</tbody></table></div>`)
	}
	out.WriteString(`</section><section id="your-rights" class="section-card"><h2>Your Rights</h2><ul><li>Access and correction: review and update your account information.</li>`)
	if privacy.Retention.ExportAvailable {
		out.WriteString(`<li>Export: download a copy of available account data.</li>`)
	}
	if privacy.Retention.DeletionAvailable {
		out.WriteString(`<li>Deletion: request deletion of your account and associated data.</li>`)
	}
	out.WriteString(`<li>Cookie control: manage your preferences above.</li></ul></section>`)
	if privacy.Data.Sold {
		out.WriteString(`<section id="ccpa-opt-out" class="section-card"><h2>California Privacy Rights (CCPA)</h2><p>California residents may opt out of the sale of personal information.</p>`)
		if cookie, err := r.Cookie("ccpa_opt_out"); err == nil && cookie.Value == "true" {
			out.WriteString(`<p>You have opted out of data sales.</p><form method="post" action="/server/ccpa"><input type="hidden" name="csrf_token" value="` + text(csrf) + `"><input type="hidden" name="choice" value="opt-in"><button type="submit">Opt Back In</button></form>`)
		} else {
			out.WriteString(`<form method="post" action="/server/ccpa"><input type="hidden" name="csrf_token" value="` + text(csrf) + `"><input type="hidden" name="choice" value="opt-out"><button type="submit">Do Not Sell My Personal Information</button></form>`)
		}
		out.WriteString(`</section>`)
	} else {
		out.WriteString(`<section id="ccpa-notice" class="section-card"><h2>California Privacy Notice</h2><p>We do not sell your personal information.</p></section>`)
	}
	extra := strings.TrimSpace(s.cfg.Server.Branding.Content.Privacy)
	if configured, err := readAdminContentPage(adminContentPageForMust("privacy")); err == nil && strings.TrimSpace(configured) != "" {
		extra = configured
	}
	if extra != "" {
		out.WriteString(`<section id="operator-extension" class="section-card">` + string(markdown.Render(extra)) + `</section>`)
	}
	contact := strings.TrimSpace(s.cfg.Server.Contact.DPO.Email)
	out.WriteString(`<section id="contact" class="section-card"><h2>Contact</h2>`)
	if contact != "" {
		out.WriteString(`<p>For privacy inquiries, contact <a href="mailto:` + text(contact) + `">` + text(contact) + `</a>.</p>`)
	} else {
		out.WriteString(`<p>For privacy inquiries, see <a href="/server/security">how to reach the operator</a>.</p>`)
	}
	out.WriteString(`</section>`)
	return template.HTML(out.String())
}

func (s *Server) handleTermsPage(w http.ResponseWriter, r *http.Request) {
	content, err := readAdminContentPage(adminContentPageForMust("terms"))
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Terms page settings are unavailable.")
		return
	}
	name := strings.TrimSpace(s.cfg.Server.Branding.Title)
	if name == "" {
		name = strings.TrimSpace(s.cfg.Server.AppName)
	}
	if name == "" {
		name = "Postelyra"
	}
	terms := markdown.Render(content)
	if strings.TrimSpace(content) == "" {
		terms = defaultTermsHTML(name)
	}
	s.renderPage(w, r, "terms", pageData{
		ContentTemplate: "terms-content",
		Title:           "Terms of Service",
		Description:     "Terms for using " + name + ".",
		Lead:            "These terms describe acceptable use, account responsibilities, and the limits of the service.",
		SafeHTML:        terms,
	})
}

func defaultTermsHTML(appName string) template.HTML {
	name := html.EscapeString(appName)
	return template.HTML(`<section class="section-card" id="acceptance"><h2>Acceptance</h2><p>Using ` + name + ` means accepting these terms. Stop using the service if you do not agree.</p></section><section class="section-card" id="account-terms"><h2>Account terms</h2><p>You are responsible for activity under your account and for keeping your credentials secret. Tell the operator about misuse of your account.</p></section><section class="section-card" id="acceptable-use"><h2>Acceptable use</h2><p>Do not use the service unlawfully, abuse other people, or try to bypass rate limits or access controls. Security testing must follow the policy at <a href="/server/security/policy">/server/security/policy</a>.</p></section><section class="section-card" id="content"><h2>Content</h2><p>You keep the rights to what you submit and give the operator the permission needed to store and show it as the service works. Do not submit content you have no right to share.</p></section><section class="section-card" id="termination"><h2>Termination</h2><p>The operator may suspend or end access that breaks these terms. You may stop using the service at any time.</p></section><section class="section-card" id="liability"><h2>Liability</h2><p>The service is provided as is, without warranty of any kind. To the extent the law allows, the operator is not liable for loss arising from its use.</p></section><section class="section-card" id="changes"><h2>Changes</h2><p>These terms may change. The current text on this page applies from the moment it is published.</p></section><section class="section-card" id="governing-law"><h2>Governing law</h2><p>The laws of the United States apply without regard to conflict-of-law rules, unless the operator's own terms text names another jurisdiction.</p></section>`)
}

func adminContentPageForMust(name string) adminContentPage {
	page, _ := adminContentPageFor(name)
	return page
}

func (s *Server) handlePreferences(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		if r.FormValue("action") == "reset" {
			for _, name := range []string{"theme", "lang", "cookie_consent", "ccpa_opt_out", "postelyra_build", "postelyra_consent", "dismissed_announcements"} {
				http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: 0, SameSite: http.SameSiteLaxMode, Secure: s.securePreferenceRequest(r)})
			}
			for _, cookie := range r.Cookies() {
				if strings.HasPrefix(cookie.Name, "postelyra_pref_") {
					http.SetCookie(w, &http.Cookie{Name: cookie.Name, Value: "", Path: "/", MaxAge: 0, SameSite: http.SameSiteLaxMode, Secure: s.securePreferenceRequest(r)})
				}
			}
			setClearSiteDataHeader(w)
			w.Header().Set("Cache-Control", "no-store")
			writePreferenceRedirect(w, "/server/preferences")
			return
		}
		if r.FormValue("consent_form") == "1" {
			s.savePreferenceConsent(w, r)
		}
		if r.PostForm.Has("lang") && r.FormValue("lang") == "" {
			consent, valid := readCookieConsent(r)
			if valid && consent.Preferences {
				http.SetCookie(w, &http.Cookie{Name: "lang", Value: "", Path: "/", MaxAge: 0, SameSite: http.SameSiteLaxMode, Secure: s.securePreferenceRequest(r)})
				removeRequestCookie(r, "lang")
			}
			r.PostForm.Del("lang")
		}
		result := s.applyPreferenceValues(w, r, r.PostForm, false)
		target := preferenceRedirectTarget(r, "/")
		if result.ConsentRequired {
			parsed, _ := url.Parse(target)
			query := parsed.Query()
			query.Set("consent_required", "1")
			parsed.RawQuery = query.Encode()
			target = parsed.String()
		}
		w.Header().Set("Cache-Control", "no-store")
		writePreferenceRedirect(w, target)
		return
	}
	lang := i18n.Language(r)
	options := []formOption{{Value: "", Label: i18n.Translate(lang, "guest_preferences.automatic")}}
	for _, locale := range i18n.Registry() {
		options = append(options, formOption{Value: locale.Code, Label: locale.Name + " (" + locale.NativeName + ")"})
	}
	consent, hasConsent := readCookieConsent(r)
	theme := "dark"
	if cookie, err := r.Cookie("theme"); err == nil && validPreferenceTheme(cookie.Value) {
		theme = cookie.Value
	}
	preferenceLanguage := ""
	if cookie, err := r.Cookie("lang"); err == nil && i18n.IsSupported(cookie.Value) {
		preferenceLanguage = cookie.Value
	}
	preferenceCards := []pageCard{{ID: "preferences-sync", Title: i18n.Translate(lang, "guest_preferences.sync"), Body: []string{i18n.Translate(lang, "guest_preferences.sync_description")}, URL: "/server/preferences/sync"}}
	if s.auth != nil {
		if principal, ok := s.auth.Authenticate(r); ok && principal.Kind == "user" {
			preferenceCards = append(preferenceCards, pageCard{ID: "preferences-tokens", Title: i18n.Translate(lang, "guest_preferences.api_tokens"), Body: []string{i18n.Translate(lang, "guest_preferences.api_tokens_description")}, URL: "/users/tokens"})
		}
	}
	s.renderPage(w, r, "preferences", pageData{
		Title: i18n.Translate(lang, "guest_preferences.title"), Description: i18n.Translate(lang, "guest_preferences.description"),
		Lead:                   i18n.Translate(lang, "guest_preferences.lead"),
		SectionTitle:           i18n.Translate(lang, "guest_preferences.language"),
		PreferenceSettingsPage: true, PreferenceTheme: theme, PreferenceLanguage: preferenceLanguage, PreferenceLanguages: options, PreferenceCCPAEnabled: s.cfg.Server.Privacy.Data.Sold,
		PreferenceConsentPreferences: hasConsent && consent.Preferences, PreferenceConsentAnalytics: hasConsent && consent.Analytics,
		PreferenceCCPAOptOut: preferenceCCPAOptOut(r),
		PreferenceCancelURL:  preferenceRedirectTarget(r, "/"),
		Cards:                preferenceCards,
	})
}

func (s *Server) handleConsent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	settings := s.cfg.Server.Privacy
	previousConsent, hasPreviousConsent := readCookieConsent(r)
	choice := r.FormValue("choice")
	state := cookieConsentState{Essential: true, Timestamp: time.Now().Unix()}
	switch choice {
	case "decline":
	case "accept":
		state.Preferences = settings.Cookies.Preferences.Enabled
		state.Analytics = settings.Cookies.Analytics.Enabled
	case "save":
		if settings.Cookies.Preferences.Enabled {
			state.Preferences = formBool(r, "consent_preferences")
		}
		if settings.Cookies.Analytics.Enabled {
			state.Analytics = formBool(r, "consent_analytics")
		}
	default:
		s.writeFailure(w, r, http.StatusBadRequest, "The consent choice is invalid.")
		return
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The consent choice could not be saved.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(string(encoded)), Path: "/", MaxAge: 31536000, SameSite: http.SameSiteLaxMode, Secure: s.secureRequest(r)})
	http.SetCookie(w, &http.Cookie{Name: "postelyra_consent", Value: "", Path: "/", MaxAge: -1, SameSite: http.SameSiteLaxMode, Secure: s.secureRequest(r)})
	withdrewConsent := hasPreviousConsent && ((previousConsent.Preferences && !state.Preferences) || (previousConsent.Analytics && !state.Analytics))
	if withdrewConsent && s.shouldClearSiteDataOnConsentWithdrawal() {
		setClearSiteDataHeader(w)
	}
	actor := ""
	actorType := "anonymous"
	if s.auth != nil {
		if principal, ok := s.auth.Authenticate(r); ok {
			actor, actorType = principal.Username, principal.Kind
		}
	}
	s.auditRequest(r, "compliance.consent_updated", actor, map[string]any{"actor.type": actorType, "ip": profileClientIP(r), "preferences": state.Preferences, "analytics": state.Analytics, "policy_version": settings.Consent.Policy.Version})
	http.Redirect(w, r, safeReturnPath(r), http.StatusSeeOther)
}

func (s *Server) handleCCPAOptOut(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	if !s.cfg.Server.Privacy.Data.Sold {
		s.writeFailure(w, r, http.StatusNotFound, "The privacy choice is not available.")
		return
	}
	switch r.FormValue("choice") {
	case "opt-out":
		http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "true", Path: "/", MaxAge: 31536000, SameSite: http.SameSiteLaxMode, Secure: s.secureRequest(r)})
	case "opt-in":
		http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "", Path: "/", MaxAge: -1, SameSite: http.SameSiteLaxMode, Secure: s.secureRequest(r)})
	default:
		s.writeFailure(w, r, http.StatusBadRequest, "The privacy choice is invalid.")
		return
	}
	http.Redirect(w, r, "/server/privacy#ccpa-opt-out", http.StatusSeeOther)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Authentication is not available.")
		return
	}
	required, err := s.auth.SetupRequired()
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Setup status is unavailable.")
		return
	}
	if required {
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/setup", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.renderLogin(w, r, "The form expired. Reload the page and try again.")
			return
		}
		operatorLogin := r.Form.Has("server_token")
		adminID, newLogin, userID, newUserLogin := int64(0), false, int64(0), false
		if !operatorLogin {
			alertCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			var alertErr, userAlertErr error
			adminID, newLogin, alertErr = s.prepareAdminLoginAlert(alertCtx, r.FormValue("username"), profileClientIP(r), r.UserAgent())
			userID, newUserLogin, userAlertErr = s.prepareUserLoginAlert(alertCtx, r.FormValue("username"), profileClientIP(r), r.UserAgent())
			cancel()
			if alertErr != nil {
				logger.Warn("could not check whether admin login came from a new device")
			}
			if userAlertErr != nil {
				logger.Warn("could not check whether user login came from a new device")
			}
		}
		loginMethod := "password"
		if operatorLogin {
			loginMethod = "server_token"
		}
		if err := s.auth.Login(w, r); err != nil {
			if !errors.Is(err, auth.ErrMFARequired) && !errors.Is(err, auth.ErrRateLimited) && !auth.IsInvalidCredentials(err) {
				logger.Warnf("web authentication failed: %v", err)
			}
			switch {
			case errors.Is(err, auth.ErrMFARequired):
				s.recordAuthMetric(loginMethod, "success")
			case errors.Is(err, auth.ErrRateLimited):
				s.recordAuthMetric(loginMethod, "blocked")
			default:
				s.recordAuthMetric(loginMethod, "failed")
			}
			if !operatorLogin {
				if activityErr := s.recordUserActivity(r.Context(), r.FormValue("username"), "failed"); activityErr != nil {
					logger.Warnf("failed to record regular-user login activity: %v", activityErr)
				}
			}
			if errors.Is(err, auth.ErrMFARequired) {
				http.Redirect(w, r, "/server/auth/2fa?redirect="+url.QueryEscape(safeUserLoginRedirect(r)), http.StatusSeeOther)
				return
			}
			if errors.Is(err, auth.ErrRateLimited) {
				w.Header().Set("Retry-After", strconv.FormatInt(auth.RetryAfterSeconds(err), 10))
				s.writeFailure(w, r, http.StatusTooManyRequests, "Too many sign-in attempts. Try again later.")
				return
			}
			s.renderLogin(w, r, "login_failed")
			return
		}
		s.recordAuthMetric(loginMethod, "success")
		if !operatorLogin {
			if activityErr := s.recordUserActivity(r.Context(), r.FormValue("username"), "success"); activityErr != nil {
				logger.Warnf("failed to record regular-user login activity: %v", activityErr)
			}
		}
		if newLogin {
			if err := s.notifyAdminEmailTo(r.Context(), adminID, "login_alert", map[string]string{"recipient_username": strings.TrimSpace(r.FormValue("username")), "ip": profileClientIP(r), "location": "Unknown", "device": r.UserAgent(), "time": time.Now().UTC().Format(time.RFC3339)}); err != nil {
				logger.Warn("failed to send new admin login notification")
			}
		}
		if newUserLogin {
			if err := s.createUserNotification(r.Context(), userID, "login_alert", "security", "New sign-in detected", "Your account was accessed from a new IP address or device.", "/users/security"); err != nil {
				logger.Warn("failed to store new user login notification")
			}
		}
		location := "/server/" + s.cfg.Server.AdminPath
		if userID > 0 {
			location = safeUserLoginRedirect(r)
		}
		http.Redirect(w, r, location, http.StatusSeeOther)
		return
	}
	message := ""
	if r.URL.Query().Get("reset") == "1" {
		message = "Your password was reset. Sign in with your new password."
	}
	s.renderLogin(w, r, message)
}

func setupMessage(r *http.Request, key string) string {
	return i18n.Translate(i18n.LangFromRequest(r), "setup."+key)
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusNotFound, setupMessage(r, "not_found"))
		return
	}
	required, err := s.auth.SetupRequired()
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, setupMessage(r, "status_unavailable"))
		return
	}
	if !required {
		s.writeFailure(w, r, http.StatusNotFound, setupMessage(r, "already_completed"))
		return
	}
	setupPath := "/server/" + s.cfg.Server.AdminPath + "/setup"
	if r.Method == http.MethodGet {
		s.renderSetupWizard(w, r, http.StatusOK, "", SetupResult{}, 0, "", "", "", false)
		return
	}
	step := "verify"
	switch strings.TrimPrefix(strings.TrimSuffix(r.URL.Path, "/"), setupPath) {
	case "":
	case "/account":
		step = "account"
	case "/token":
		step = "token"
	case "/config":
		step = "config"
	case "/security":
		step = "security"
	case "/services":
		step = "services"
	case "/complete":
		step = "complete"
	case "/recovery":
		step = "recovery"
	default:
		s.writeFailure(w, r, http.StatusNotFound, setupMessage(r, "not_found"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
	if err := r.ParseForm(); err != nil || step != "verify" && !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.renderSetupWizard(w, r, http.StatusForbidden, setupMessage(r, "form_expired"), SetupResult{}, 0, "", "", "", false)
		return
	}
	workflow, ok := s.auth.(setupWorkflowAuthenticator)
	if !ok {
		s.writeFailure(w, r, http.StatusServiceUnavailable, setupMessage(r, "workflow_unavailable"))
		return
	}
	token := strings.TrimSpace(r.FormValue("setup_token"))
	if token == "" || workflow.VerifySetupToken(token) != nil {
		s.renderSetupWizard(w, r, http.StatusBadRequest, setupMessage(r, "token_invalid"), SetupResult{}, 0, "", "", "", false)
		return
	}
	if step == "verify" {
		if scoped, ok := s.auth.(interface{ SetupTokenScope(string) (string, error) }); ok {
			scope, err := scoped.SetupTokenScope(token)
			if err != nil {
				s.renderSetupWizard(w, r, http.StatusBadRequest, setupMessage(r, "token_invalid"), SetupResult{}, 0, "", "", "", false)
				return
			}
			if scope == "credentials" {
				s.renderSetupRecovery(w, r, http.StatusOK, setupMessage(r, "token_verified_status"), token, "")
				return
			}
			if scope == "restore" {
				restorer, ok := s.auth.(interface {
					ConsumeRestoreSetupToken(*http.Request, string) error
				})
				if !ok || restorer.ConsumeRestoreSetupToken(r, token) != nil {
					s.renderSetupWizard(w, r, http.StatusConflict, setupMessage(r, "token_invalid"), SetupResult{}, 0, "", "", "", false)
					return
				}
				http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
				return
			}
		}
	}
	username := strings.TrimSpace(r.FormValue("username"))
	switch step {
	case "verify":
		next, err := workflow.SetupWorkflowStep(token)
		if err != nil {
			s.renderSetupWizard(w, r, http.StatusBadRequest, setupMessage(r, "token_invalid"), SetupResult{}, 0, "", "", "", false)
			return
		}
		if next == 1 {
			s.renderSetupWizard(w, r, http.StatusOK, setupMessage(r, "token_verified_status"), SetupResult{}, 1, token, "steward", "", false)
			return
		}
		s.renderSetupWizard(w, r, http.StatusOK, setupMessage(r, "resume"), SetupResult{}, next, token, "", "", false)
	case "account":
		email := strings.TrimSpace(r.FormValue("email"))
		password := r.FormValue("password")
		policy := s.cfg.Server.Security.Password
		policy.MinLength = max(policy.MinLength, 12)
		if password != r.FormValue("confirm_password") || !validAdminUsername(username) || (email != "" && !validEmail(email)) || config.ValidatePassword(password, policy) != nil {
			s.renderSetupWizard(w, r, http.StatusBadRequest, setupMessage(r, "account_details_invalid"), SetupResult{}, 1, token, username, email, false)
			return
		}
		if _, err := workflow.CreateSetupAccount(r.Context(), token, username, email, password); err != nil {
			s.renderSetupWizard(w, r, http.StatusBadRequest, setupMessage(r, "account_create_failed"), SetupResult{}, 1, token, username, email, false)
			return
		}
		s.renderSetupWizard(w, r, http.StatusOK, "", SetupResult{}, 2, token, username, email, false)
	case "token":
		result := SetupResult{}
		var err error
		result.APIToken, err = workflow.GenerateSetupAPIToken(r.Context(), token)
		if err != nil {
			s.renderSetupWizard(w, r, http.StatusBadRequest, setupMessage(r, "token_issue_failed"), SetupResult{}, 2, token, username, "", false)
			return
		}
		s.renderSetupWizard(w, r, http.StatusOK, setupMessage(r, "token_copy_instructions"), result, 2, token, username, "", false)
	case "config":
		if r.FormValue("token_ack") != "1" {
			result := SetupResult{}
			result.APIToken, err = workflow.GenerateSetupAPIToken(r.Context(), token)
			if err != nil {
				s.renderSetupWizard(w, r, http.StatusConflict, setupMessage(r, "token_ack_required"), SetupResult{}, 2, token, username, "", false)
				return
			}
			s.renderSetupWizard(w, r, http.StatusConflict, setupMessage(r, "token_ack_required"), result, 2, token, username, "", false)
			return
		}
		if strings.TrimSpace(r.FormValue("app_name")) == "" {
			next, err := workflow.SetupWorkflowStep(token)
			if err != nil || next < 3 {
				s.renderSetupWizard(w, r, http.StatusConflict, setupMessage(r, "current_step_incomplete"), SetupResult{}, 2, token, username, "", false)
				return
			}
			s.renderSetupWizard(w, r, http.StatusOK, "", SetupResult{}, 3, token, username, "", false)
			return
		}
		appName := strings.TrimSpace(r.FormValue("app_name"))
		fqdn := strings.TrimSpace(r.FormValue("fqdn"))
		mode := strings.TrimSpace(r.FormValue("mode"))
		timezone := strings.TrimSpace(r.FormValue("timezone"))
		if len(appName) < 2 || len(appName) > 100 || (fqdn != "" && !validDomain(fqdn)) || !validTimezone(timezone) || (mode != "production" && mode != "development") {
			s.renderSetupWizard(w, r, http.StatusBadRequest, setupMessage(r, "config_review"), SetupResult{}, 3, token, username, "", false)
			return
		}
		if err := workflow.SaveSetupConfiguration(r.Context(), token, appName, fqdn, mode, timezone); err != nil {
			s.renderSetupWizard(w, r, http.StatusBadRequest, setupMessage(r, "config_save_failed"), SetupResult{}, 3, token, username, "", false)
			return
		}
		s.renderSetupWizard(w, r, http.StatusOK, "", SetupResult{}, 4, token, username, "", false)
	case "security":
		enableTOTP := formBool(r, "enable_totp")
		if err := workflow.SaveSetupSecurity(r.Context(), token, r.FormValue("backup_encryption_password"), enableTOTP); err != nil {
			s.renderSetupWizard(w, r, http.StatusBadRequest, setupMessage(r, "security_save_failed"), SetupResult{}, 4, token, username, "", enableTOTP)
			return
		}
		s.renderSetupWizard(w, r, http.StatusOK, "", SetupResult{}, 5, token, username, "", enableTOTP)
	case "services":
		httpsMode := strings.TrimSpace(r.FormValue("https_mode"))
		enableMultiUser := formBool(r, "enable_multi_user")
		if err := workflow.SaveSetupServices(r.Context(), token, httpsMode, enableMultiUser); err != nil {
			s.renderSetupWizard(w, r, http.StatusBadRequest, setupMessage(r, "services_save_failed"), SetupResult{}, 5, token, username, "", formBool(r, "enable_totp"))
			return
		}
		s.renderSetupWizard(w, r, http.StatusOK, setupMessage(r, "review_complete"), SetupResult{}, 6, token, username, "", formBool(r, "enable_totp"))
	case "complete":
		usersEnabled := s.multiUserEnabled()
		if err := workflow.CompleteSetupWorkflow(w, r, token); err != nil {
			s.renderSetupWizard(w, r, http.StatusConflict, setupMessage(r, "complete_requirements"), SetupResult{}, 6, token, username, "", formBool(r, "enable_totp"))
			return
		}
		if usersEnabled != s.multiUserEnabled() {
			s.refreshRoutes()
		}
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
	case "recovery":
		recovery, ok := s.auth.(setupRecoveryAuthenticator)
		if !ok {
			s.writeFailure(w, r, http.StatusServiceUnavailable, setupMessage(r, "workflow_unavailable"))
			return
		}
		scope, err := recovery.SetupTokenScope(token)
		if err != nil || scope != "credentials" {
			s.renderSetupRecovery(w, r, http.StatusConflict, setupMessage(r, "token_invalid"), "", "")
			return
		}
		if r.FormValue("password") != r.FormValue("confirm_password") || r.FormValue("password") == "" {
			s.renderSetupRecovery(w, r, http.StatusBadRequest, setupMessage(r, "account_details_invalid"), token, "")
			return
		}
		apiToken, err := recovery.RecoverPrimaryAdminCredentials(r.Context(), r, token, r.FormValue("password"))
		if err != nil {
			s.renderSetupRecovery(w, r, http.StatusBadRequest, setupMessage(r, "account_details_invalid"), token, "")
			return
		}
		s.renderSetupRecovery(w, r, http.StatusOK, setupMessage(r, "recovery_success"), "", apiToken)
	default:
		s.renderSetupWizard(w, r, http.StatusBadRequest, setupMessage(r, "invalid_step"), SetupResult{}, 0, "", "", "", false)
	}
}

func (s *Server) handleSetupVerify(w http.ResponseWriter, r *http.Request) {
	token := setupBearerToken(r)
	verifier, ok := s.auth.(interface{ VerifySetupToken(string) error })
	if !ok || token == "" || verifier.VerifySetupToken(token) != nil {
		writeBearerError(w, http.StatusUnauthorized, "INVALID_SETUP_TOKEN", setupMessage(r, "api_token_required"), "")
		return
	}
	if scoped, ok := s.auth.(interface{ SetupTokenScope(string) (string, error) }); ok {
		scope, err := scoped.SetupTokenScope(token)
		if err != nil {
			writeBearerError(w, http.StatusUnauthorized, "INVALID_SETUP_TOKEN", setupMessage(r, "api_token_required"), "")
			return
		}
		if scope == "credentials" {
			writeJSON(w, http.StatusOK, map[string]any{"success": true, "valid": true, "data": map[string]any{"scope": scope, "recovery_required": true}})
			return
		}
		if scope == "restore" {
			restorer, ok := s.auth.(interface {
				ConsumeRestoreSetupToken(*http.Request, string) error
			})
			if !ok || restorer.ConsumeRestoreSetupToken(r, token) != nil {
				writeBearerError(w, http.StatusConflict, "SETUP_STEP_ORDER", setupMessage(r, "api_setup_order"), "")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"success": true, "valid": true, "data": map[string]any{"scope": scope, "restore_verified": true}})
			return
		}
		if scope != "setup" && scope != "restore" {
			writeBearerError(w, http.StatusConflict, "SETUP_STEP_ORDER", setupMessage(r, "api_setup_order"), "")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "valid": true, "data": map[string]string{"message": setupMessage(r, "token_verified_status")}})
}

func (s *Server) renderSetupRecovery(w http.ResponseWriter, r *http.Request, status int, message, setupToken, apiToken string) {
	tmpl, err := templates()
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, setupMessage(r, "page_render_failed"))
		return
	}
	brandTitle := s.cfg.Server.Branding.Title
	if brandTitle == "" {
		brandTitle = "postelyra"
	}
	favicon := s.brandingImageURL(s.cfg.Server.Branding.Favicon)
	if favicon == "" {
		favicon = "/favicon.ico"
	}
	theme := themeFromRequest(r, s.cfg.Web.UI.Theme)
	lang := i18n.LangFromRequest(r)
	data := setupPageData{
		Lang: lang, Direction: i18n.Direction(lang), SetupToken: setupToken, AdminPath: s.cfg.Server.AdminPath,
		Action: r.URL.Path, CSRF: s.csrfToken(w, r), Theme: theme, NextTheme: nextTheme(theme),
		Message: message, RecoveryMode: true, Result: SetupResult{APIToken: apiToken}, BrandTitle: brandTitle,
		Favicon: favicon, Accent: s.cfg.Web.UI.Accent, AccentCSSURL: s.accentCSSURL(),
		RuntimeCSSURL: s.runtimeCSSURL(), BuildStamp: assetStamp(),
	}
	var out bytes.Buffer
	if err := tmpl.ExecuteTemplate(&out, "setup", data); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, setupMessage(r, "page_render_failed"))
		return
	}
	out.WriteByte('\n')
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	writeResponse(w, out.Bytes())
}

func (s *Server) renderSetupWizard(w http.ResponseWriter, r *http.Request, status int, message string, result SetupResult, step int, setupToken, username, email string, enableTOTP bool) {
	tmpl, err := templates()
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, setupMessage(r, "page_render_failed"))
		return
	}
	theme := themeFromRequest(r, s.cfg.Web.UI.Theme)
	lang := i18n.LangFromRequest(r)
	brandTitle := s.cfg.Server.Branding.Title
	if brandTitle == "" {
		brandTitle = "postelyra"
	}
	favicon := s.brandingImageURL(s.cfg.Server.Branding.Favicon)
	if favicon == "" {
		favicon = "/favicon.ico"
	}
	appName := s.cfg.Server.AppName
	if appName == "" {
		appName = "postelyra"
	}
	mode := s.cfg.Server.Mode
	if mode == "" {
		mode = "production"
	}
	timezone := s.cfg.Server.Timezone
	if timezone == "" {
		timezone = "UTC"
	}
	httpsMode := "disabled"
	if bool(s.cfg.Server.SSL.LetsEncrypt) {
		httpsMode = "auto"
	} else if bool(s.cfg.Server.SSL.Enabled) {
		httpsMode = "required"
	}
	generatedPassword := ""
	if step == 1 {
		var entropy [24]byte
		if _, err := rand.Read(entropy[:]); err != nil {
			s.writeFailure(w, r, http.StatusInternalServerError, setupMessage(r, "password_generate_failed"))
			return
		}
		generatedPassword = hex.EncodeToString(entropy[:])
	}
	data := setupPageData{
		Lang: lang, Direction: i18n.Direction(lang), Step: step, SetupToken: setupToken, GeneratedPassword: generatedPassword,
		Username: username, Email: email, AppName: appName, FQDN: s.cfg.Server.FQDN, Mode: mode,
		Timezone: timezone, HTTPSMode: httpsMode, EnableTOTP: enableTOTP,
		EnableMultiUser: bool(s.cfg.Server.Users.Enabled), AdminPath: s.cfg.Server.AdminPath,
		Action: r.URL.Path, VerifyURL: s.apiBasePath() + "/server/" + s.cfg.Server.AdminPath + "/setup/verify",
		CSRF: s.csrfToken(w, r), Theme: theme, NextTheme: nextTheme(theme), Message: message, Result: result,
		BrandTitle: brandTitle, Favicon: favicon, Accent: s.cfg.Web.UI.Accent,
		AccentCSSURL: s.accentCSSURL(), RuntimeCSSURL: s.runtimeCSSURL(), BuildStamp: assetStamp(),
	}
	var out bytes.Buffer
	if err := tmpl.ExecuteTemplate(&out, "setup", data); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, setupMessage(r, "page_render_failed"))
		return
	}
	out.WriteByte('\n')
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	writeResponse(w, out.Bytes())
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, message string) {
	s.renderLoginPage(w, r, message, false, "")
}

func (s *Server) renderLoginChallenge(w http.ResponseWriter, r *http.Request, message, username string) {
	s.renderLoginPage(w, r, message, true, username)
}

func (s *Server) renderLoginPage(w http.ResponseWriter, r *http.Request, message string, mfaChallenge bool, username string) {
	lang := i18n.LangFromRequest(r)
	loginFailed := message == "login_failed"
	if loginFailed {
		message = i18n.Translate(lang, "auth.invalid_credentials")
	}
	if clientType(r) != "html" {
		title := i18n.Translate(lang, "auth.sign_in_title")
		lead := title
		if mfaChallenge {
			lead = i18n.Translate(lang, "auth.mfa_continue")
		}
		page := pageData{Title: title, Description: lead, Lead: lead}
		if message != "" {
			page.Paragraphs = append(page.Paragraphs, message)
		}
		s.renderPageStatus(w, r, "login", page, http.StatusOK)
		return
	}
	tmpl, err := templates()
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The page could not be rendered.")
		return
	}
	var out bytes.Buffer
	theme := themeFromRequest(r, s.cfg.Web.UI.Theme)
	brandTitle := s.cfg.Server.Branding.Title
	if brandTitle == "" {
		brandTitle = "postelyra"
	}
	favicon := s.brandingImageURL(s.cfg.Server.Branding.Favicon)
	if favicon == "" {
		favicon = "/favicon.ico"
	}
	data := map[string]any{"Lang": lang, "Direction": i18n.Direction(lang), "CSRF": s.csrfToken(w, r), "Message": message, "LoginFailed": loginFailed, "Version": currentBuild.Version, "Theme": theme, "NextTheme": nextTheme(theme), "MFAChallenge": mfaChallenge, "Username": username, "LoginRedirect": safeUserLoginRedirect(r), "BrandTitle": brandTitle, "BrandLogo": s.brandingImageURL(s.cfg.Server.Branding.Logo), "Tagline": s.cfg.Server.Branding.Tagline, "Path": "/server/auth/login", "Principal": Principal{}, "Favicon": favicon, "Accent": s.cfg.Web.UI.Accent, "AccentCSSURL": s.accentCSSURL(), "RuntimeCSSURL": s.runtimeCSSURL(), "BuildStamp": assetStamp(), "Robots": "noindex,nofollow", "PasswordResetEnabled": s.emailTransportAvailable(), "RegistrationEnabled": s.registrationEnabled(), "OIDCProviders": s.externalOIDCLoginProviders(), "LDAPProviders": s.externalLDAPLoginProviders(), "SAMLProviders": s.samlLoginProviders()}
	footer := pageData{Lang: lang}
	s.applyFooterData(r, &footer)
	data["LangName"], data["PlatformRepoURL"], data["BuildDateTime"] = footer.LangName, footer.PlatformRepoURL, footer.BuildDateTime
	data["TorEnabled"], data["TorRunning"], data["OnionAddress"], data["TorExpose"] = footer.TorEnabled, footer.TorRunning, footer.OnionAddress, footer.TorExpose
	data["I2PEnabled"], data["I2PRunning"], data["I2PAddress"] = footer.I2PEnabled, footer.I2PRunning, footer.I2PAddress
	s.applySharedShellToMap(w, r, data)
	if err := tmpl.ExecuteTemplate(&out, "login", data); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The page could not be rendered.")
		return
	}
	out.WriteByte('\n')
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	writeResponse(w, out.Bytes())
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
		return
	}
	if reader, ok := s.auth.(externalSessionReader); ok {
		if info, authenticated := reader.CurrentExternalSession(r); authenticated && strings.HasPrefix(info.Source, "saml:") {
			if s.shouldClearSiteDataOnLogout() {
				setClearSiteDataHeader(w)
			}
			routeRequest := r.Clone(r.Context())
			routeRequest = routeRequest.WithContext(context.WithValue(routeRequest.Context(), chi.RouteCtxKey, chi.NewRouteContext()))
			chi.RouteContext(routeRequest.Context()).URLParams.Add("provider", strings.TrimPrefix(info.Source, "saml:"))
			s.startSAMLSLO(w, routeRequest)
			return
		}
	}
	if err := s.auth.Logout(w, r); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "Sign-out failed.")
		return
	}
	if s.shouldClearSiteDataOnLogout() {
		setClearSiteDataHeader(w)
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleAdminDashboard(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	databaseState := "unavailable"
	if s.db != nil && s.db.HasServerStore() && s.db.PingServer(ctx) == nil {
		databaseState = "available"
	}
	root := "/server/" + s.cfg.Server.AdminPath
	resources := s.dashboardResourceSnapshot(ctx)
	requestStats := s.requestStatsSnapshot()
	status := "Online"
	alerts := make([]string, 0, 4)
	maintenance := s.maintenanceSnapshot()
	if maintenance.Reason != "" {
		status = "Maintenance"
		alerts = append(alerts, maintenance.Message)
	}
	if databaseState != "available" {
		status = "Error"
		alerts = append(alerts, "The server database is unavailable.")
	}
	if resources.diskPercent >= 80 {
		alerts = append(alerts, fmt.Sprintf("Disk usage is %.0f%%, above the 80%% warning threshold.", resources.diskPercent))
	}
	formatBytes := func(value uint64) string {
		return fmt.Sprintf("%.1f GiB", float64(value)/(1<<30))
	}
	resourceFields := []pageField{
		{Label: "System CPU", Value: fmt.Sprintf("%.1f%%", resources.cpuPercent)},
		{Label: "System memory", Value: fmt.Sprintf("%.1f%% (%s of %s)", resources.memoryPercent, formatBytes(resources.memoryUsedBytes), formatBytes(resources.memoryTotalBytes))},
		{Label: "Disk", Value: fmt.Sprintf("%.1f%% used (%s available)", resources.diskPercent, formatBytes(resources.diskAvailable))},
	}
	if resources.unavailable {
		alerts = append(alerts, "One or more system resource readings are unavailable.")
		for i := range resourceFields {
			resourceFields[i].Value = "Unavailable"
			resourceFields[i].StatusClass = "warning"
		}
	}
	if len(alerts) == 0 {
		alerts = append(alerts, "No active alerts.")
	}
	s.renderAdminPage(w, r, adminPageData{
		Title: "Dashboard", Lead: "Mail server status and administration.", SectionTitle: "System status",
		Fields: []pageField{
			{Label: "Status", Value: status},
			{Label: "Uptime", Value: formatUptime(time.Since(serverStartedAt))},
			{Label: "Requests (24 hours)", Value: strconv.FormatInt(requestStats.Requests24h, 10)},
			{Label: "Errors (24 hours)", Value: strconv.FormatInt(s.errorStats24h(), 10)},
			{Label: "Database", Value: databaseState},
			{Label: "Version", Value: currentBuild.Version},
		},
		Cards: []pageCard{
			{ID: "resources", Title: "System resources", Fields: resourceFields},
			{ID: "quick-actions", Title: "Quick actions", Body: []string{"Open Server Settings to review or change the listener.", "Create or verify a backup before maintenance.", "Review recent access, error, and audit logs."}},
			{ID: "activity", Title: "Recent activity", Body: s.dashboardRecentActivity(r)},
			{ID: "scheduled-tasks", Title: "Scheduled tasks", Body: s.dashboardScheduledTasks(r)},
			{ID: "alerts", Title: "Alerts and warnings", Body: alerts},
			{ID: "settings-action", Title: "Server Settings", URL: root + "/settings"},
			{ID: "backup-action", Title: "Create or test a backup", URL: root + "/backup"},
			{ID: "logs-action", Title: "View logs", URL: root + "/logs"},
			{ID: "logs", Title: i18n.Translate(lang, "server_admin.logs.title"), Body: []string{i18n.Translate(lang, "server_admin.logs.lead")}, URL: root + "/logs"},
			{ID: "stats", Title: i18n.Translate(lang, "server_admin.stats.title"), Body: []string{i18n.Translate(lang, "server_admin.stats.lead")}, URL: root + "/stats"},
			{ID: "settings", Title: "Server settings", Body: []string{"Configure the panel listener and runtime settings."}, URL: root + "/settings"},
			{ID: "branding", Title: "Branding and SEO", Body: []string{"Configure site identity, search metadata, and the default theme."}, URL: root + "/branding"},
			{ID: "email", Title: "Email", Body: []string{"Configure notification email and send a test message."}, URL: root + "/email"},
			{ID: "maintenance", Title: "Maintenance", Body: []string{"Review maintenance mode and critical component status."}, URL: root + "/maintenance"},
			{ID: "ssl", Title: "SSL/TLS", Body: []string{"Review panel HTTPS and Let's Encrypt status."}, URL: root + "/ssl"},
			{ID: "domains", Title: "Custom domains", Body: []string{"Review verified panel domains and certificate status."}, URL: root + "/domains"},
			{ID: "info", Title: "Server information", Body: []string{"Review build and runtime details."}, URL: root + "/info"},
			{ID: "mail-queue", Title: "Mail queue", Body: []string{"Review and manage native queue metadata."}, URL: root + "/mail/queue"},
			{ID: "mail-logs", Title: i18n.Translate(lang, "server_admin.mail_logs.title"), Body: []string{i18n.Translate(lang, "server_admin.mail_logs.lead")}, URL: root + "/mail/logs"},
			{ID: "mail-stats", Title: i18n.Translate(lang, "server_admin.mail_stats.title"), Body: []string{i18n.Translate(lang, "server_admin.mail_stats.lead")}, URL: root + "/mail/stats"},
			{ID: "mail-services", Title: i18n.Translate(lang, "server_admin.mail_services.title"), Body: []string{i18n.Translate(lang, "server_admin.mail_services.lead")}, URL: root + "/mail/services"},
		},
	})
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/static/")
	if name == "." || name == "sw.js" || name == "js/sw.js" || strings.HasPrefix(name, "manifest.") || strings.Contains(name, "\\") || strings.HasPrefix(name, "../") || path.IsAbs(name) {
		s.writeFailure(w, r, http.StatusNotFound, "Not found.")
		return
	}
	data, err := fs.ReadFile(webFiles, "static/"+name)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "Not found.")
		return
	}
	contentType := "text/plain; charset=utf-8"
	switch path.Ext(name) {
	case ".css":
		contentType = "text/css; charset=utf-8"
	case ".js":
		contentType = "text/javascript; charset=utf-8"
	case ".html":
		contentType = "text/html; charset=utf-8"
	case ".svg":
		contentType = "image/svg+xml"
	}
	serveStaticAsset(w, r, name, contentType, data, assetStamp())
}

func serveStaticAsset(w http.ResponseWriter, r *http.Request, name, contentType string, data []byte, stamp string) {
	digest := sha256.Sum256(append([]byte(name+":"+stamp+":"), data...))
	etag := strconv.Quote(hex.EncodeToString(digest[:]))
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("ETag", etag)
	if r.URL.Query().Get("v") == stamp {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	if r.Header.Get("If-None-Match") == etag || r.Header.Get("If-None-Match") == "*" {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		writeResponse(w, data)
	}
}

func (s *Server) runtimeCSSURL() string {
	settings := s.cfg.Server.Notifications.WebUI
	version := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%d:%s", settings.Position, settings.Duration, settings.WarningDuration, s.cfg.Web.UI.Accent)))
	return "/static/css/runtime.css?v=" + assetStamp() + "-" + hex.EncodeToString(version[:8])
}

func assetStamp() string {
	commit := strings.TrimSpace(currentBuild.Commit)
	if commit == "" || commit == "unknown" {
		commit = "unknown"
	} else if len(commit) > 8 {
		commit = commit[:8]
	}
	version := strings.TrimSpace(currentBuild.Version)
	if version == "" {
		version = "dev"
	}
	return version + "-" + commit
}

func assetURL(name string) string {
	name = strings.TrimSpace(name)
	if strings.HasPrefix(name, "/") {
		return name + "?v=" + assetStamp()
	}
	name = strings.TrimPrefix(name, "static/")
	return "/static/" + name + "?v=" + assetStamp()
}

func (s *Server) handleRuntimeCSS(w http.ResponseWriter, r *http.Request) {
	settings := s.cfg.Server.Notifications.WebUI
	if settings.Duration < 0 {
		settings.Duration = 3
	}
	if settings.WarningDuration < 0 {
		settings.WarningDuration = 5
	}
	blockStart, blockEnd, inlineStart, inlineEnd := "1rem", "auto", "auto", "1rem"
	switch settings.Position {
	case "top-left":
		inlineStart, inlineEnd = "1rem", "auto"
	case "bottom-right":
		blockStart, blockEnd = "auto", "1rem"
	case "bottom-left":
		blockStart, blockEnd, inlineStart, inlineEnd = "auto", "1rem", "1rem", "auto"
	}
	cssText := fmt.Sprintf("@layer tokens { :root { --toast-duration: %ds; --toast-duration-warning: %ds; --toast-block-start: %s; --toast-block-end: %s; --toast-inline-start: %s; --toast-inline-end: %s; } }\n", settings.Duration, settings.WarningDuration, blockStart, blockEnd, inlineStart, inlineEnd)
	if dark, light, ok := accentThemeColors(s.cfg.Web.UI.Accent); ok {
		cssText += fmt.Sprintf("@layer tokens { :root { --color-primary: %s; --color-primary-bg: %s; } html.theme-light { --color-primary: %s; --color-primary-bg: %s; } @media (prefers-color-scheme: light) { html.theme-auto { --color-primary: %s; --color-primary-bg: %s; } } }\n", dark, accentTint(dark, 15), light, accentTint(light, 12), light, accentTint(light, 12))
	}
	css := []byte(cssText)
	stamp := strings.TrimPrefix(s.runtimeCSSURL(), "/static/css/runtime.css?v=")
	serveStaticAsset(w, r, "css/runtime.css", "text/css; charset=utf-8", css, stamp)
}

func (s *Server) handleLocale(w http.ResponseWriter, r *http.Request) {
	lang := chi.URLParam(r, "lang")
	data, err := i18n.LocaleJSON(lang)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "The requested language is not supported.")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	writeResponse(w, data)
}

func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	data, err := webFiles.ReadFile("static/manifest.webmanifest")
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The application manifest is unavailable.")
		return
	}
	data = []byte(strings.ReplaceAll(string(data), `"/static/icon.svg"`, `"/static/icon.svg?v=`+assetStamp()+`"`))
	serveControlAsset(w, r, "application/manifest+json; charset=utf-8", data)
}

func (s *Server) handleServiceWorker(w http.ResponseWriter, r *http.Request) {
	data, err := webFiles.ReadFile("static/js/sw.js")
	if err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "The service worker is unavailable.")
		return
	}
	data = []byte(strings.ReplaceAll(string(data), "__ASSET_STAMP__", assetStamp()))
	serveControlAsset(w, r, "text/javascript; charset=utf-8", data)
}

func serveControlAsset(w http.ResponseWriter, r *http.Request, contentType string, data []byte) {
	etag := strconv.Quote(assetStamp())
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag || r.Header.Get("If-None-Match") == "*" {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		writeResponse(w, data)
	}
}

func setHTMLResponseHeaders(w http.ResponseWriter, r *http.Request, body []byte, _ int) {
	digest := sha256.Sum256(append([]byte(assetStamp()+":"+r.URL.Path+":"), body...))
	w.Header().Set("ETag", strconv.Quote(hex.EncodeToString(digest[:])))
}

func setVersionPurgeCookie(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("postelyra_build"); err == nil && cookie.Value != assetStamp() {
		w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	}
	secure := true
	host := strings.ToLower(r.Host)
	if strings.HasSuffix(host, ".i2p") || strings.Contains(host, ".i2p:") {
		secure = false
	}
	http.SetCookie(w, &http.Cookie{Name: "postelyra_build", Value: assetStamp(), Path: "/", MaxAge: 31536000, Secure: secure, SameSite: http.SameSiteLaxMode})
}

func isTopLevelNavigation(r *http.Request) bool {
	destination, mode := r.Header.Get("Sec-Fetch-Dest"), r.Header.Get("Sec-Fetch-Mode")
	if destination == "" && mode == "" {
		return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
	}
	return (destination == "" || destination == "document") && (mode == "" || mode == "navigate")
}

func publicOfflinePage(path string) bool {
	switch path {
	case "/", "/server/about", "/server/help", "/server/terms":
		return true
	default:
		return false
	}
}

func offlineVariant(theme, lang string, r *http.Request) string {
	consent := "none"
	if state, valid := readCookieConsent(r); valid {
		consent = fmt.Sprintf("p%t-a%t", state.Preferences, state.Analytics)
	} else if consentAccepted(r) {
		consent = "essential"
	}
	return theme + "." + lang + "." + consent
}

func (s *Server) hasOwnerCookie(r *http.Request) bool {
	configured := map[string]struct{}{
		strings.ToLower(s.cfg.Server.Session.Admin.CookieName): {},
		strings.ToLower(s.cfg.Server.Session.User.CookieName):  {},
		"partial_session": {},
	}
	for _, cookie := range r.Cookies() {
		name := strings.ToLower(cookie.Name)
		if _, ok := configured[name]; ok || strings.Contains(name, "session") || strings.Contains(name, "owner") || strings.Contains(name, "token") {
			return true
		}
	}
	return false
}

func (s *Server) handleRobots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writeResponse(w, []byte(renderRobotsConfig(s, s.currentWebSettings().Robots, r)))
}

func (s *Server) handleSitemap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	paths := []struct {
		path     string
		priority string
	}{
		{path: "/", priority: "1.0"},
		{path: "/server/about", priority: "0.7"},
		{path: "/server/help", priority: "0.7"},
		{path: "/server/privacy", priority: "0.3"},
		{path: "/server/terms", priority: "0.3"},
		{path: "/server/docs/swagger", priority: "0.5"},
		{path: "/server/docs/graphql", priority: "0.5"},
	}
	settings := s.currentWebSettings().Robots
	now := time.Now().UTC().Format("2006-01-02")
	var output strings.Builder
	output.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n")
	for _, entry := range paths {
		if isRegisteredHelpPage(entry.path, s.cfg) || !robotsAllowsPath(settings, entry.path) {
			continue
		}
		location := s.BuildURL(r, entry.path)
		if location == "" {
			continue
		}
		output.WriteString("<url><loc>" + template.HTMLEscapeString(location) + "</loc><lastmod>" + now + "</lastmod><changefreq>monthly</changefreq><priority>" + entry.priority + "</priority></url>\n")
	}
	output.WriteString("</urlset>\n")
	writeXMLCacheResponse(w, r, []byte(output.String()), time.Now().UTC())
}

func robotsAllowsPath(settings config.RobotsConfig, requestPath string) bool {
	bestSpecificity := -1
	allowed := true
	for _, rule := range settings.Deny {
		if robotsPathMatches(rule, requestPath) && len(rule) > bestSpecificity {
			bestSpecificity = len(rule)
			allowed = false
		}
	}
	for _, rule := range settings.Allow {
		if robotsPathMatches(rule, requestPath) && len(rule) >= bestSpecificity {
			bestSpecificity = len(rule)
			allowed = true
		}
	}
	return allowed
}

func robotsPathMatches(rule, requestPath string) bool {
	rule = strings.TrimSpace(rule)
	if strings.HasSuffix(rule, "*") {
		return strings.HasPrefix(requestPath, strings.TrimSuffix(rule, "*"))
	}
	return strings.HasPrefix(requestPath, rule)
}

func (s *Server) handleAtomFeed(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	feedURL := s.BuildURL(r, "/feed.xml")
	if feedURL == "" {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The feed URL is unavailable.")
		return
	}
	data := []byte("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<feed xmlns=\"http://www.w3.org/2005/Atom\"><id>" + xmlEscape(feedURL) + "</id><title>" + xmlEscape(s.cfg.Server.Branding.Title) + "</title><updated>" + now.Format(time.RFC3339) + "</updated><link href=\"" + xmlEscape(feedURL) + "\" rel=\"self\" type=\"application/atom+xml\"/></feed>\n")
	w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
	writeXMLCacheResponse(w, r, data, now)
}

func (s *Server) handleRSSFeed(w http.ResponseWriter, r *http.Request) {
	feedURL := s.BuildURL(r, "/rss.xml")
	if feedURL == "" {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The feed URL is unavailable.")
		return
	}
	data := []byte("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<rss version=\"2.0\"><channel><title>" + xmlEscape(s.cfg.Server.Branding.Title) + "</title><link>" + xmlEscape(feedURL) + "</link><description></description><atom:link xmlns:atom=\"http://www.w3.org/2005/Atom\" href=\"" + xmlEscape(feedURL) + "\" rel=\"self\" type=\"application/rss+xml\"/></channel></rss>\n")
	w.Header().Set("Content-Type", "application/rss+xml; charset=utf-8")
	writeXMLCacheResponse(w, r, data, time.Now().UTC())
}

func xmlEscape(value string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&apos;").Replace(value)
}

func writeXMLCacheResponse(w http.ResponseWriter, r *http.Request, data []byte, modified time.Time) {
	digest := sha256.Sum256(data)
	etag := strconv.Quote(hex.EncodeToString(digest[:]))
	modified = modified.UTC().Truncate(time.Second)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", modified.Format(http.TimeFormat))
	if value := r.Header.Get("If-None-Match"); value != "" {
		if weakETagMatches(value, etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	} else if since, err := http.ParseTime(r.Header.Get("If-Modified-Since")); err == nil && !modified.After(since) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		writeResponse(w, data)
	}
}

func weakETagMatches(header, etag string) bool {
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(candidate), "W/"))
		if candidate == "*" || candidate == etag {
			return true
		}
	}
	return false
}

func (s *Server) buildURL(r *http.Request, requestPath string) string {
	return s.BuildURL(r, requestPath)
}

func (s *Server) csrfToken(w http.ResponseWriter, r *http.Request) string {
	if s.auth != nil {
		return s.auth.CSRFToken(r)
	}
	if cookie, err := r.Cookie("postelyra_csrf"); err == nil && cookie.Value != "" {
		return cookie.Value
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return ""
	}
	value := fmt.Sprintf("%x", token[:])
	http.SetCookie(w, &http.Cookie{Name: "postelyra_csrf", Value: value, Path: "/", MaxAge: 3600, HttpOnly: true, Secure: s.secureRequest(r), SameSite: http.SameSiteStrictMode})
	return value
}

func (s *Server) validCSRF(r *http.Request, token string) bool {
	if token == "" {
		return false
	}
	if s.auth != nil {
		return s.auth.ValidateCSRF(r, token)
	}
	cookie, err := r.Cookie("postelyra_csrf")
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(token)) == 1
}

func consentAccepted(r *http.Request) bool {
	_, valid := readCookieConsent(r)
	if valid {
		return true
	}
	cookie, err := r.Cookie("postelyra_consent")
	return err == nil && cookie.Value == "essential"
}

type cookieConsentState struct {
	Essential   bool  `json:"essential"`
	Preferences bool  `json:"preferences"`
	Analytics   bool  `json:"analytics"`
	Timestamp   int64 `json:"timestamp"`
}

func readCookieConsent(r *http.Request) (cookieConsentState, bool) {
	cookie, err := r.Cookie("cookie_consent")
	if err != nil {
		return cookieConsentState{}, false
	}
	value, err := url.QueryUnescape(cookie.Value)
	if err != nil {
		return cookieConsentState{}, false
	}
	var state cookieConsentState
	if json.Unmarshal([]byte(value), &state) != nil || !state.Essential || state.Timestamp <= 0 {
		return cookieConsentState{}, false
	}
	return state, true
}

func themeFromRequest(r *http.Request, defaults ...string) string {
	cookie, err := r.Cookie("theme")
	if err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
		return cookie.Value
	}
	if len(defaults) > 0 && (defaults[0] == "dark" || defaults[0] == "light" || defaults[0] == "auto") {
		return defaults[0]
	}
	return "auto"
}

func nextTheme(theme string) string {
	switch theme {
	case "dark":
		return "light"
	case "light":
		return "auto"
	default:
		return "dark"
	}
}

func safeReturnPath(r *http.Request) string {
	value := r.FormValue("return_to")
	if strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") && !strings.ContainsAny(value, "\\\r\n") {
		return value
	}
	return "/"
}

func safeUserLoginRedirect(r *http.Request) string {
	value := r.URL.Query().Get("redirect")
	if value == "" {
		value = r.FormValue("redirect")
	}
	if value == "" {
		return "/users"
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Fragment != "" || strings.Contains(value, "\\") {
		return "/users"
	}
	clean := path.Clean(parsed.Path)
	if clean != "/users" && !strings.HasPrefix(clean, "/users/") {
		return "/users"
	}
	return (&url.URL{Path: clean, RawQuery: parsed.RawQuery}).String()
}

func (s *Server) secureRequest(r *http.Request) bool {
	if s.i2pRequestHost(r) != "" {
		return false
	}
	return r.TLS != nil || bool(s.cfg.Server.SSL.Enabled)
}

func (s *Server) securePreferenceRequest(r *http.Request) bool {
	return strings.HasPrefix(strings.ToLower(s.BuildURL(r, "/")), "https://")
}

func (s *Server) setPreferenceCookie(w http.ResponseWriter, r *http.Request, name, value string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: 31536000, SameSite: http.SameSiteLaxMode, Secure: s.securePreferenceRequest(r), Expires: time.Now().Add(365 * 24 * time.Hour)})
}
