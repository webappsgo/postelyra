package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/geoip"
	"github.com/webappsgo/postelyra/src/publicip"
)

type healthResponse struct {
	Project         projectInfo        `json:"project"`
	Status          string             `json:"status"`
	DegradedReasons []string           `json:"degraded_reasons,omitempty"`
	PendingRestart  bool               `json:"pending_restart,omitempty"`
	RestartReason   []string           `json:"restart_reason,omitempty"`
	Maintenance     *maintenanceHealth `json:"maintenance,omitempty"`
	Version         string             `json:"version"`
	GoVersion       string             `json:"go_version"`
	Build           buildInfo          `json:"build"`
	Uptime          string             `json:"uptime"`
	Mode            string             `json:"mode"`
	Timestamp       time.Time          `json:"timestamp"`
	Cluster         clusterInfo        `json:"cluster"`
	Features        featuresInfo       `json:"features"`
	Checks          checksInfo         `json:"checks"`
	Stats           healthStats        `json:"stats"`
	PublicIPs       publicip.Snapshot  `json:"public_ips"`
}

type maintenanceHealth struct {
	Reason      string `json:"reason"`
	Message     string `json:"message"`
	Since       string `json:"since"`
	SelfHealing struct {
		Enabled     bool    `json:"enabled"`
		Exhausted   bool    `json:"exhausted"`
		Attempts    int     `json:"attempts"`
		LastAttempt *string `json:"last_attempt"`
		NextAttempt *string `json:"next_attempt"`
	} `json:"self_healing"`
}

type projectInfo struct {
	Name        string `json:"name"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
}

type buildInfo struct {
	Commit string `json:"commit"`
	Date   string `json:"date"`
}

type clusterInfo struct {
	Enabled   bool     `json:"enabled"`
	Status    string   `json:"status,omitempty"`
	Primary   string   `json:"primary,omitempty"`
	Nodes     []string `json:"nodes,omitempty"`
	NodeCount int      `json:"node_count,omitempty"`
	Role      string   `json:"role,omitempty"`
}

type featuresInfo struct {
	Tor           networkHealth `json:"tor"`
	I2P           networkHealth `json:"i2p"`
	Cache         cacheFeature  `json:"cache"`
	GeoIP         string        `json:"geoip"`
	MultiUser     bool          `json:"multi_user"`
	Organizations bool          `json:"organizations"`
	CustomDomains bool          `json:"custom_domains"`
}

type cacheFeature struct {
	Fallback bool `json:"fallback"`
}

type networkHealth struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
	Provider string `json:"provider,omitempty"`
}

type checksInfo struct {
	Database      string            `json:"database"`
	Cache         string            `json:"cache"`
	Disk          string            `json:"disk"`
	Scheduler     string            `json:"scheduler"`
	Cluster       string            `json:"cluster,omitempty"`
	Tor           string            `json:"tor,omitempty"`
	I2P           string            `json:"i2p,omitempty"`
	GeoIPASN      string            `json:"geoip_asn,omitempty"`
	GeoIPCountry  string            `json:"geoip_country,omitempty"`
	GeoIPCityIPv4 string            `json:"geoip_city_ipv4,omitempty"`
	GeoIPCityIPv6 string            `json:"geoip_city_ipv6,omitempty"`
	Datasets      map[string]string `json:"-"`
}

func (checks checksInfo) MarshalJSON() ([]byte, error) {
	var output bytes.Buffer
	output.WriteByte('{')
	first := true
	appendField := func(key, value string) error {
		if value == "" {
			return nil
		}
		encodedKey, err := json.Marshal(key)
		if err != nil {
			return err
		}
		encodedValue, err := json.Marshal(value)
		if err != nil {
			return err
		}
		if !first {
			output.WriteByte(',')
		}
		first = false
		output.Write(encodedKey)
		output.WriteByte(':')
		output.Write(encodedValue)
		return nil
	}
	for _, field := range []struct{ key, value string }{
		{"database", checks.Database}, {"cache", checks.Cache}, {"disk", checks.Disk},
		{"scheduler", checks.Scheduler}, {"cluster", checks.Cluster}, {"tor", checks.Tor}, {"i2p", checks.I2P},
		{"geoip_asn", checks.GeoIPASN}, {"geoip_country", checks.GeoIPCountry},
		{"geoip_city_ipv4", checks.GeoIPCityIPv4}, {"geoip_city_ipv6", checks.GeoIPCityIPv6},
	} {
		if err := appendField(field.key, field.value); err != nil {
			return nil, err
		}
	}
	keys := make([]string, 0, len(checks.Datasets))
	for key := range checks.Datasets {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := appendField(key, checks.Datasets[key]); err != nil {
			return nil, err
		}
	}
	output.WriteByte('}')
	return output.Bytes(), nil
}

type healthStats struct {
	RequestsTotal int64 `json:"requests_total"`
	Requests24h   int64 `json:"requests_24h"`
	ActiveConns   int   `json:"active_connections"`
}

type aboutResponse struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Version     string   `json:"version"`
	Features    []string `json:"features"`
}

type publicPageAPIResponse struct {
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Lead        string   `json:"lead"`
	Section     string   `json:"section"`
	Paragraphs  []string `json:"paragraphs"`
	Items       []string `json:"items"`
}

type publicHelpAPIResponse struct {
	Title   string              `json:"title"`
	Content string              `json:"content"`
	Format  string              `json:"format"`
	Pages   []publicHelpPageRef `json:"pages"`
}

type publicHelpPageRef struct {
	Title string `json:"title"`
	Path  string `json:"path"`
}

type contactFormAPIResponse struct {
	Fields      []contactFormFieldAPIResponse `json:"fields"`
	Captcha     contactCaptchaAPIResponse     `json:"captcha"`
	FormToken   string                        `json:"form_token"`
	Types       []contactOption               `json:"types"`
	SecurityURL string                        `json:"security_url"`
	AbuseEmail  string                        `json:"abuse_email"`
	SecurityID  string                        `json:"security_id,omitempty"`
}

type contactFormFieldAPIResponse struct {
	Name          string                 `json:"name"`
	Label         string                 `json:"label,omitempty"`
	Type          string                 `json:"type"`
	Required      bool                   `json:"required"`
	MaxLength     int                    `json:"max_length,omitempty"`
	RequiredWhen  *contactFieldCondition `json:"required_when,omitempty"`
	MaxLengthWhen []contactMaxLengthWhen `json:"max_length_when,omitempty"`
	Options       []string               `json:"options,omitempty"`
}

type contactFieldCondition struct {
	Field  string   `json:"field"`
	Equals string   `json:"equals,omitempty"`
	In     []string `json:"in,omitempty"`
}

type contactMaxLengthWhen struct {
	Prefix    string `json:"prefix"`
	MaxLength int    `json:"max_length"`
}

type contactCaptchaAPIResponse struct {
	Provider  string                           `json:"provider"`
	CaptchaID string                           `json:"captcha_id,omitempty"`
	Question  string                           `json:"question,omitempty"`
	SiteKey   string                           `json:"site_key,omitempty"`
	Fallback  *contactCaptchaSimpleAPIResponse `json:"fallback,omitempty"`
}

type contactCaptchaSimpleAPIResponse struct {
	Provider  string `json:"provider"`
	CaptchaID string `json:"captcha_id"`
	Question  string `json:"question"`
}

type securityContactAPIResponse struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type securityOverviewAPIResponse struct {
	Contacts  []securityContactAPIResponse `json:"contacts"`
	Expires   string                       `json:"expires"`
	PGP       securityPGPAPIResponse       `json:"pgp"`
	PolicyURL string                       `json:"policy_url"`
	ThanksURL string                       `json:"thanks_url"`
	ReportURL string                       `json:"report_url"`
}

type securityPGPAPIResponse struct {
	Available   bool   `json:"available"`
	URL         string `json:"url,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type securityPolicyAPIResponse struct {
	Policy string `json:"policy"`
}

type securityThanksAPIResponse struct {
	Credit   string `json:"credit"`
	Handle   string `json:"handle,omitempty"`
	Year     string `json:"year"`
	Severity string `json:"severity"`
}

type versionResponse struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	GoVersion string `json:"go_version"`
	Platform  string `json:"platform"`
}

var currentBuild = versionResponse{Version: "dev", Commit: "unknown", BuildDate: "unknown"}
var currentBuildEpoch int64
var serverStartedAt = time.Now()

// SetBuildInfo supplies linker-provided build metadata before the server starts.
func SetBuildInfo(version, commit, buildDate string) {
	if version != "" {
		currentBuild.Version = version
	}
	if commit != "" {
		currentBuild.Commit = commit
	}
	if buildDate != "" {
		currentBuild.BuildDate = buildDate
	}
}

// SetBuildEpoch supplies the UTC Unix build time used by rolling-release comparisons.
func SetBuildEpoch(epoch int64) {
	currentBuildEpoch = epoch
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	status := http.StatusOK
	state := "healthy"
	databaseCheck, cacheCheck, diskCheck, schedulerCheck := "error", "error", "error", "error"
	if s.scheduler != nil {
		core := s.scheduler.CoreHealthSnapshot()
		databaseCheck, cacheCheck, diskCheck, schedulerCheck = core.Database, core.Cache, core.Disk, core.Scheduler
	}
	geoipEnabled := geoIPEnabled(s.cfg)
	geoipChecks := map[string]string{}
	if diskCheck == "error" || databaseCheck == "error" {
		status = http.StatusServiceUnavailable
		state = "unhealthy"
	}
	datasetChecks := s.securityDatasetHealthSnapshot()
	for _, check := range datasetChecks {
		if (check == "degraded" || check == "error") && state == "healthy" {
			state = "degraded"
		}
	}
	if databaseCheck == "error" || s.db == nil || !s.db.HasServerStore() {
		s.setMaintenanceFailure("database_connection", "Database connection is unavailable", false)
	} else if !s.db.HasUsersStore() {
		status = http.StatusServiceUnavailable
		state = "unhealthy"
		s.setMaintenanceFailure("users_database_connection", "Users database connection is unavailable", false)
	}
	state = cacheFallbackHealthState(s, state, cacheCheck)
	if geoipEnabled {
		geoipState := geoip.Health{Status: "degraded", Missing: []string{geoip.ASNDatabase, geoip.CountryDatabase, geoip.CityIPv4Database, geoip.CityIPv6Database}, Stale: true}
		if s.geoIP != nil {
			geoipState = s.geoIP.Status(time.Now().UTC())
		}
		geoipChecks = map[string]string{
			geoip.ASNDatabase:      geoipCheckStatus(geoipState, geoip.ASNDatabase),
			geoip.CountryDatabase:  geoipCheckStatus(geoipState, geoip.CountryDatabase),
			geoip.CityIPv4Database: geoipCheckStatus(geoipState, geoip.CityIPv4Database),
			geoip.CityIPv6Database: geoipCheckStatus(geoipState, geoip.CityIPv6Database),
		}
		if geoipState.Status == "degraded" && state == "healthy" {
			state = "degraded"
		}
	}
	_, torCheck := s.torHealthSnapshot()
	if torCheck == "degraded" && state == "healthy" {
		state = "degraded"
	}
	state, degradedReasons := credentialHealthState(s.cfg, state)
	pendingRestart, _ := s.restartState()
	s.restartMu.RLock()
	shuttingDown := s.shuttingDown
	s.restartMu.RUnlock()
	maintenance := s.maintenanceSnapshot().Reason != ""
	state = resolveHealthStatus(state, maintenance, shuttingDown, pendingRestart)
	if state == "unhealthy" || state == "maintenance" || state == "shutting_down" {
		status = http.StatusServiceUnavailable
	} else {
		status = http.StatusOK
	}
	response := s.buildHealthResponse(r.Context(), state, databaseCheck, cacheCheck, diskCheck, schedulerCheck, geoipEnabled, geoipChecks, i18n.LangFromRequest(r))
	response.DegradedReasons = degradedReasons
	mode := clientType(r)
	if mode == "html" {
		s.renderPageStatus(w, r, "about", s.healthPage(r, response), status)
		return
	}
	if mode == "json" {
		writeJSON(w, status, response)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeResponse(w, []byte(healthAPIText(response)))
		return
	}
	writeResponse(w, []byte(s.healthText(r, response)))
}

func credentialHealthState(cfg *config.Config, state string) (string, []string) {
	return credentialHealthStateWithConfigConflict(cfg, state, config.ConfigConflictDetected())
}

func credentialHealthStateWithConfigConflict(cfg *config.Config, state string, configConflict bool) (string, []string) {
	reasons := make([]string, 0, 2)
	if cfg != nil {
		if cfg.OperatorTokenInvalid {
			reasons = append(reasons, "server_token_invalid")
		}
		if cfg.SecretsUnreadable {
			reasons = append(reasons, "secrets_unreadable")
		}
	}
	if configConflict {
		reasons = append(reasons, "config_conflict")
	}
	if state == "healthy" && len(reasons) > 0 {
		state = "degraded"
	}
	return state, reasons
}

func cacheFallbackHealthState(s *Server, state, cacheCheck string) string {
	if state == "healthy" && s.cacheFallbackActive(cacheCheck) {
		return "degraded"
	}
	return state
}

func resolveHealthStatus(checkStatus string, maintenance, shuttingDown, pendingRestart bool) string {
	switch {
	case shuttingDown:
		return "shutting_down"
	case maintenance:
		return "maintenance"
	case checkStatus == "unhealthy":
		return "unhealthy"
	case checkStatus == "degraded":
		return "degraded"
	case pendingRestart:
		return "restart_required"
	default:
		return "healthy"
	}
}

func geoipCheckStatus(state geoip.Health, name string) string {
	id := map[string]string{
		geoip.ASNDatabase: "asn", geoip.CountryDatabase: "country",
		geoip.CityIPv4Database: "city_ipv4", geoip.CityIPv6Database: "city_ipv6",
	}[name]
	if dataset, ok := state.Databases[id]; ok {
		if dataset.Missing {
			return "error"
		}
		if dataset.Status != "" {
			return dataset.Status
		}
	}
	for _, missing := range state.Missing {
		if missing == name {
			return "error"
		}
	}
	if state.Stale {
		return "degraded"
	}
	return "ok"
}

func formatUptime(duration time.Duration) string {
	if duration < 0 {
		duration = 0
	}
	days := int64(duration / (24 * time.Hour))
	duration -= time.Duration(days) * 24 * time.Hour
	hours := int64(duration / time.Hour)
	duration -= time.Duration(hours) * time.Hour
	minutes := int64(duration / time.Minute)
	seconds := int64(duration / time.Second)
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, minutes)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, minutes)
	}
	if minutes == 0 {
		return fmt.Sprintf("%ds", seconds)
	}
	return fmt.Sprintf("%dm", minutes)
}

func (s *Server) handleAPIHealth(w http.ResponseWriter, r *http.Request) {
	accept := strings.TrimSpace(r.Header.Get("Accept"))
	if accept == "" || accept == "*/*" {
		request := r.Clone(r.Context())
		request.Header = r.Header.Clone()
		request.Header.Set("Accept", "application/json")
		r = request
	}
	s.handleHealth(w, r)
}

func (s *Server) handleAbout(w http.ResponseWriter, r *http.Request) {
	data := aboutResponse{
		Name:        "postelyra",
		Description: "A web administration panel for managing complete mail server infrastructure.",
		Version:     currentBuild.Version,
		Features:    []string{"server-rendered administration pages", "mailbox self-service pages", "tenant-scoped organization pages", "health and build information"},
	}
	if clientType(r) == "json" {
		writeJSON(w, http.StatusOK, data)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writeResponse(w, []byte("postelyra\n"+data.Description+"\nVersion: "+data.Version+"\nFeatures: "+strings.Join(data.Features, ", ")+"\n"))
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	info := currentBuild
	info.GoVersion = runtime.Version()
	info.Platform = runtime.GOOS + "/" + runtime.GOARCH
	if clientType(r) == "json" {
		writeJSON(w, http.StatusOK, info)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writeResponse(w, []byte("Version: "+info.Version+"\nCommit: "+info.Commit+"\nBuild date: "+info.BuildDate+"\nGo: "+info.GoVersion+"\nPlatform: "+info.Platform+"\n"))
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	var body bytes.Buffer
	value = canonicalJSONEnvelope(status, value)
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(true)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		log.Printf("http.json_encode_failed error=%q", err.Error())
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		writeResponse(w, []byte("{\"ok\":false,\"error\":\"INTERNAL_ERROR\",\"message\":\"Response encoding failed\"}\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	writeResponse(w, body.Bytes())
}

func canonicalJSONEnvelope(status int, value any) any {
	payload, ok := value.(map[string]any)
	if !ok {
		return value
	}
	success, hasSuccess := payload["success"].(bool)
	if !hasSuccess {
		return value
	}
	if success {
		data, hasData := payload["data"]
		if !hasData {
			data = make(map[string]any)
		}
		if fields, ok := data.(map[string]any); ok {
			for key, item := range payload {
				if key != "success" && key != "pagination" && key != "data" {
					fields[key] = item
				}
			}
			data = fields
		}
		result := map[string]any{"ok": true, "data": data}
		if pagination, exists := payload["pagination"]; exists {
			result["pagination"] = pagination
		}
		return result
	}
	code := apiErrorCode(status)
	message := http.StatusText(status)
	if nested, exists := payload["error"].(map[string]string); exists {
		if value := nested["code"]; value != "" {
			code = value
		}
		if value := nested["message"]; value != "" {
			message = value
		}
	}
	if nested, exists := payload["error"].(map[string]any); exists {
		if value, ok := nested["code"].(string); ok && value != "" {
			code = value
		}
		if value, ok := nested["message"].(string); ok && value != "" {
			message = value
		}
	}
	return map[string]any{"ok": false, "error": code, "message": message}
}

func apiErrorCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "BAD_REQUEST"
	case http.StatusUnauthorized:
		return "UNAUTHORIZED"
	case http.StatusForbidden:
		return "FORBIDDEN"
	case http.StatusNotFound:
		return "NOT_FOUND"
	case http.StatusMethodNotAllowed:
		return "METHOD_NOT_ALLOWED"
	case http.StatusConflict:
		return "CONFLICT"
	case http.StatusUnprocessableEntity:
		return "VALIDATION_FAILED"
	case http.StatusServiceUnavailable:
		return "UNAVAILABLE"
	default:
		return "INTERNAL_ERROR"
	}
}
