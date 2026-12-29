package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/geoip"
	"github.com/webappsgo/postelyra/src/publicip"
)

func (s *Server) buildHealthResponse(ctx context.Context, state, databaseCheck, cacheCheck, diskCheck, schedulerCheck string, geoipEnabled bool, geoipChecks map[string]string, lang string) healthResponse {
	appName := "postelyra"
	appTagline := ""
	appDescription := i18n.Translate(lang, "health.project.description")
	appMode := "production"
	if s.cfg != nil {
		if s.cfg.Server.AppName != "" {
			appName = s.cfg.Server.AppName
		}
		if s.cfg.Server.Branding.Title != "" {
			appName = s.cfg.Server.Branding.Title
		}
		appTagline = s.cfg.Server.Branding.Tagline
		if s.cfg.Server.Branding.Description != "" {
			appDescription = s.cfg.Server.Branding.Description
		}
		if s.cfg.Server.Mode != "" {
			appMode = s.cfg.Server.Mode
		}
	}
	pendingRestart, restartReasons := s.restartState()
	torNetwork, torCheck := s.torHealthSnapshot()
	i2pNetwork, i2pCheck := s.i2pHealthSnapshot()
	publicIPs := publicip.Snapshot{}
	if s.scheduler != nil {
		publicIPs = s.scheduler.PublicIPSnapshot()
	}
	if s.db != nil && s.db.Ready() {
		if manager, err := publicip.NewManager(s.db); err == nil {
			if cached, readErr := manager.Snapshot(ctx); readErr == nil {
				publicIPs = cached
			}
		}
	}
	cluster := s.clusterHealthSnapshot()
	clusterCheck := ""
	if cluster.Enabled {
		clusterCheck = "error"
		if cluster.Status == "connected" {
			clusterCheck = "ok"
		}
	}
	response := healthResponse{
		Project: projectInfo{Name: appName, Tagline: appTagline, Description: appDescription},
		Status:  state, Version: currentBuild.Version, GoVersion: runtime.Version(),
		PendingRestart: pendingRestart, RestartReason: restartReasons,
		PublicIPs: publicIPs,
		Build:     buildInfo{Commit: currentBuild.Commit, Date: currentBuild.BuildDate},
		Uptime:    formatUptime(time.Since(serverStartedAt)), Mode: appMode, Timestamp: time.Now().UTC().Truncate(time.Second),
		Cluster: cluster,
		Features: featuresInfo{
			Tor:       torNetwork,
			I2P:       i2pNetwork,
			Cache:     cacheFeature{Fallback: s.cacheFallbackActive(cacheCheck)},
			GeoIP:     "active",
			MultiUser: true, Organizations: true, CustomDomains: true,
		},
		Checks: checksInfo{
			Database: databaseCheck, Cache: cacheCheck, Disk: diskCheck, Scheduler: schedulerCheck,
			Cluster: clusterCheck,
			Tor:     torCheck, I2P: i2pCheck,
			GeoIPASN: geoipChecks[geoip.ASNDatabase], GeoIPCountry: geoipChecks[geoip.CountryDatabase],
			GeoIPCityIPv4: geoipChecks[geoip.CityIPv4Database], GeoIPCityIPv6: geoipChecks[geoip.CityIPv6Database],
			Datasets: s.securityDatasetHealthSnapshot(),
		},
		Stats: s.requestStatsSnapshot(),
	}
	maintenanceState := s.maintenanceSnapshot()
	if state == "maintenance" && maintenanceState.Reason != "" {
		maintenance := &maintenanceHealth{Reason: maintenanceState.Reason, Message: maintenanceState.Message, Since: maintenanceState.Since.UTC().Format(time.RFC3339)}
		maintenance.SelfHealing.Enabled = !maintenanceState.Exhausted
		maintenance.SelfHealing.Exhausted = maintenanceState.Exhausted
		maintenance.SelfHealing.Attempts = maintenanceState.Attempts
		if !maintenanceState.LastAttempt.IsZero() {
			value := maintenanceState.LastAttempt.UTC().Format(time.RFC3339)
			maintenance.SelfHealing.LastAttempt = &value
		}
		if !maintenanceState.NextAttempt.IsZero() {
			value := maintenanceState.NextAttempt.UTC().Format(time.RFC3339)
			maintenance.SelfHealing.NextAttempt = &value
		}
		response.Maintenance = maintenance
	}
	return response
}

func (s *Server) torHealthSnapshot() (networkHealth, string) {
	service, lifecycle := s.torServiceSnapshot()
	network := networkHealth{State: lifecycle, Status: "disabled"}
	switch lifecycle {
	case "", "disabled", "no_provider":
		network.State, network.Status = "disabled", "disabled"
		return network, ""
	case "starting", "building":
		network.Enabled, network.Status = true, "starting"
		return network, "ok"
	case "connected", "running":
		network.Enabled, network.Running, network.State, network.Status = true, service != nil, "running", "healthy"
		if service == nil {
			network.Running, network.State, network.Status = false, "error", "unavailable"
			return network, "degraded"
		}
		if s.torConfigSnapshot().Expose {
			network.Hostname = service.OnionAddress()
		}
		return network, "ok"
	default:
		network.Enabled, network.State, network.Status = true, "error", "unavailable"
		return network, "degraded"
	}
}

func (s *Server) i2pHealthSnapshot() (networkHealth, string) {
	settings := s.i2pConfigSnapshot()
	service, lifecycle := s.i2pServiceSnapshot()
	network := networkHealth{State: "disabled", Status: "disabled", Provider: "none"}
	if settings.Enabled == nil || !bool(*settings.Enabled) || lifecycle == "disabled" {
		return network, ""
	}
	switch lifecycle {
	case "no_provider":
		network.State = "no_provider"
		return network, ""
	case "starting", "building":
		network.Enabled, network.State, network.Status = true, lifecycle, "starting"
		network.Provider = s.i2pProviderSnapshot()
		return network, "ok"
	case "running":
		if service == nil {
			network.Enabled, network.State, network.Status = true, "error", "unavailable"
			network.Provider = s.i2pProviderSnapshot()
			return network, "degraded"
		}
		status := service.Status()
		network.Enabled, network.Running, network.State, network.Status = true, true, "running", "healthy"
		if status.Provider != "" {
			network.Provider = status.Provider
		}
		if settings.Expose {
			network.Hostname = status.EepsiteAddress
		}
		return network, "ok"
	default:
		network.Enabled, network.State, network.Status = true, "error", "unavailable"
		network.Provider = s.i2pProviderSnapshot()
		return network, "degraded"
	}
}

func (s *Server) cacheFallbackActive(cacheCheck string) bool {
	if s == nil || s.cfg == nil || cacheCheck != "error" && cacheCheck != "degraded" {
		return false
	}
	typeName := strings.ToLower(strings.TrimSpace(s.cfg.Server.Cache.Type))
	return typeName == "valkey" || typeName == "redis"
}

func checkDiskHealth(directory string) string {
	if directory == "" {
		return "error"
	}
	for current := filepath.Clean(directory); ; current = filepath.Dir(current) {
		info, err := os.Stat(current)
		if err == nil {
			if !info.IsDir() {
				return "error"
			}
			_, _, available, err := common.FilesystemCapacity(current)
			if err != nil || available == 0 {
				return "error"
			}
			return "ok"
		}
		if !os.IsNotExist(err) || filepath.Dir(current) == current {
			return "error"
		}
	}
}

func (s *Server) healthPage(r *http.Request, response healthResponse) pageData {
	lang := i18n.LangFromRequest(r)
	tr := func(key string) string { return i18n.Translate(lang, key) }
	status := tr("health.status_values." + response.Status)
	boolean := func(value bool) string {
		if value {
			return tr("health.enabled")
		}
		return tr("health.disabled")
	}
	checks := []pageField{
		{Label: tr("health.check.database"), Value: tr("health.check." + response.Checks.Database), StatusClass: healthCheckClass(response.Checks.Database)},
		{Label: tr("health.check.cache"), Value: tr("health.check." + response.Checks.Cache), StatusClass: healthCheckClass(response.Checks.Cache)},
		{Label: tr("health.check.disk"), Value: tr("health.check." + response.Checks.Disk), StatusClass: healthCheckClass(response.Checks.Disk)},
		{Label: tr("health.check.scheduler"), Value: tr("health.check." + response.Checks.Scheduler), StatusClass: healthCheckClass(response.Checks.Scheduler)},
	}
	if response.Checks.I2P != "" {
		checks = append(checks, pageField{Label: tr("health.check.i2p"), Value: tr("health.check." + response.Checks.I2P), StatusClass: healthCheckClass(response.Checks.I2P)})
	}
	for _, check := range []struct{ name, value string }{
		{"geoip_asn", response.Checks.GeoIPASN}, {"geoip_country", response.Checks.GeoIPCountry},
		{"geoip_city_ipv4", response.Checks.GeoIPCityIPv4}, {"geoip_city_ipv6", response.Checks.GeoIPCityIPv6},
	} {
		if check.value != "" {
			checks = append(checks, pageField{Label: tr("health.check." + check.name), Value: tr("health.check." + check.value), StatusClass: healthCheckClass(check.value)})
		}
	}
	datasetKeys := make([]string, 0, len(response.Checks.Datasets))
	for key := range response.Checks.Datasets {
		datasetKeys = append(datasetKeys, key)
	}
	sort.Strings(datasetKeys)
	for _, key := range datasetKeys {
		value := response.Checks.Datasets[key]
		label := i18n.TranslateFormat(lang, "health.check.unknown", map[string]string{"key": key})
		checks = append(checks, pageField{Label: label, Value: tr("health.check." + value), StatusClass: healthCheckClass(value)})
	}
	features := []pageField{
		{Label: tr("health.feature.tor"), Value: localizedNetworkHealth(tr, response.Features.Tor), Enabled: response.Features.Tor.Enabled},
		{Label: tr("health.feature.i2p"), Value: localizedNetworkHealth(tr, response.Features.I2P), Enabled: response.Features.I2P.Enabled},
		{Label: tr("health.feature.cache_fallback"), Value: boolean(response.Features.Cache.Fallback), Enabled: response.Features.Cache.Fallback},
		{Label: tr("health.feature.geoip"), Value: response.Features.GeoIP, Enabled: true},
		{Label: tr("health.feature.multi_user"), Value: boolean(response.Features.MultiUser), Enabled: response.Features.MultiUser},
		{Label: tr("health.feature.organizations"), Value: boolean(response.Features.Organizations), Enabled: response.Features.Organizations},
		{Label: tr("health.feature.custom_domains"), Value: boolean(response.Features.CustomDomains), Enabled: response.Features.CustomDomains},
	}
	clusterState := tr("health.disabled")
	if response.Cluster.Enabled {
		clusterState = tr("health.enabled")
	}
	cluster := []pageField{
		{Label: tr("health.cluster.enabled"), Value: clusterState},
		{Label: tr("health.cluster.status"), Value: localizedHealthValue(tr, response.Cluster.Status)},
		{Label: tr("health.cluster.primary"), Value: displayHealthValue(tr, response.Cluster.Primary)},
		{Label: tr("health.cluster.nodes"), Value: strconv.Itoa(response.Cluster.NodeCount)},
		{Label: tr("health.cluster.role"), Value: displayHealthValue(tr, response.Cluster.Role)},
	}
	runtime := []pageField{
		{Label: tr("health.go_version"), Value: response.GoVersion},
		{Label: tr("health.build.commit"), Value: response.Build.Commit},
		{Label: tr("health.build.date"), Value: s.humanHealthTimestamp(r, response.Build.Date)},
		{Label: tr("health.uptime"), Value: humanHealthUptime(time.Since(serverStartedAt), tr)},
		{Label: tr("health.mode"), Value: response.Mode},
		{Label: tr("health.timestamp"), Value: s.humanHealthTimestamp(r, response.Timestamp.Format(time.RFC3339))},
		{Label: tr("health.public_ip.ipv4"), Value: displayHealthValue(tr, response.PublicIPs.IPv4)},
		{Label: tr("health.public_ip.ipv6"), Value: displayHealthValue(tr, response.PublicIPs.IPv6)},
	}
	if response.PublicIPs.CheckedAt != nil {
		runtime = append(runtime, pageField{Label: tr("health.public_ip.checked_at"), Value: s.humanHealthTimestamp(r, response.PublicIPs.CheckedAt.UTC().Format(time.RFC3339))})
	}
	stats := []pageField{
		{Label: tr("health.stats.requests_total"), Value: i18n.FormatInteger(response.Stats.RequestsTotal, lang)},
		{Label: tr("health.stats.requests_24h"), Value: i18n.FormatInteger(response.Stats.Requests24h, lang)},
		{Label: tr("health.stats.active_connections"), Value: i18n.FormatInteger(int64(response.Stats.ActiveConns), lang)},
	}
	card := func(id, title string, fields []pageField) pageCard {
		return pageCard{ID: id, Title: title, Fields: fields}
	}
	cards := []pageCard{
		card("version", tr("health.section.version"), append([]pageField{{Label: tr("health.version"), Value: response.Version}}, runtime[:3]...)),
		card("runtime", tr("health.section.runtime"), runtime[3:]),
		card("cluster", tr("health.section.cluster"), cluster),
		{ID: "features", Title: tr("health.section.features"), Fields: features, Layout: "features"},
		{ID: "checks", Title: tr("health.section.checks"), Fields: checks, Layout: "checks"},
		{ID: "stats", Title: tr("health.section.stats"), Fields: stats, Layout: "stats"},
	}
	if response.Maintenance != nil {
		maintenanceFields := []pageField{
			{Label: "Reason", Value: response.Maintenance.Reason},
			{Label: "Details", Value: response.Maintenance.Message},
			{Label: "Since", Value: s.humanHealthTimestamp(r, response.Maintenance.Since)},
			{Label: "Self-healing attempts", Value: strconv.Itoa(response.Maintenance.SelfHealing.Attempts)},
		}
		if response.Maintenance.SelfHealing.NextAttempt != nil {
			maintenanceFields = append(maintenanceFields, pageField{Label: "Next retry", Value: s.humanHealthTimestamp(r, *response.Maintenance.SelfHealing.NextAttempt)})
		}
		cards = append([]pageCard{card("maintenance", "Maintenance", maintenanceFields)}, cards...)
	}
	return pageData{
		Title:        response.Project.Name,
		Description:  response.Project.Description,
		Tagline:      response.Project.Tagline,
		HealthPage:   true,
		StatusClass:  healthStatusClass(response.Status),
		StatusIcon:   healthStatusIcon(response.Status),
		Lead:         status,
		SectionTitle: tr("health.section.checks"),
		Cards:        cards,
	}
}

func localizedNetworkHealth(translate func(string) string, network networkHealth) string {
	value := translate("health.status_values." + network.Status)
	if network.Hostname != "" {
		value += " - " + network.Hostname
	}
	if network.Provider != "" && network.Provider != "none" {
		value += " (" + network.Provider + ")"
	}
	return value
}

func (s *Server) healthText(r *http.Request, response healthResponse) string {
	lang := i18n.LangFromRequest(r)
	tr := func(key string) string { return i18n.Translate(lang, key) }
	lines := []string{"Project: " + safeHealthText(response.Project.Name)}
	if len(response.DegradedReasons) > 0 {
		lines = append(lines, "Degraded reasons: "+strings.Join(response.DegradedReasons, ", "))
	}
	if response.Project.Tagline != "" {
		lines = append(lines, tr("health.project.tagline")+": "+safeHealthText(response.Project.Tagline))
	}
	if response.Project.Description != "" {
		lines = append(lines, tr("health.project.description")+": "+safeHealthText(response.Project.Description))
	}
	lines = append(lines,
		tr("health.status")+": "+tr("health.status_values."+response.Status),
		tr("health.version")+": "+response.Version,
		tr("health.go_version")+": "+response.GoVersion,
		tr("health.build.commit")+": "+response.Build.Commit,
		tr("health.build.date")+": "+response.Build.Date,
		tr("health.uptime")+": "+humanHealthUptime(time.Since(serverStartedAt), tr),
		tr("health.mode")+": "+response.Mode,
		tr("health.timestamp")+": "+s.humanHealthTimestamp(r, response.Timestamp.Format(time.RFC3339)),
		"",
		tr("health.cluster.title")+": "+localizedHealthValue(tr, response.Cluster.Status),
	)
	if response.Cluster.NodeCount > 0 {
		lines[len(lines)-1] += fmt.Sprintf(", %s %d", tr("health.cluster.nodes"), response.Cluster.NodeCount)
	}
	if response.Cluster.Role != "" {
		lines[len(lines)-1] += " (" + displayHealthValue(tr, response.Cluster.Role) + ")"
	}
	lines = append(lines, "", tr("health.features"))
	lines = append(lines,
		tr("health.feature.tor")+": "+networkHealthText(response.Features.Tor),
		tr("health.feature.i2p")+": "+networkHealthText(response.Features.I2P),
		tr("health.feature.cache_fallback")+": "+booleanHealthText(response.Features.Cache.Fallback, tr),
		tr("health.feature.geoip")+": "+response.Features.GeoIP,
	)
	if response.Features.MultiUser {
		lines = append(lines, tr("health.feature.multi_user")+": "+tr("health.enabled"))
	}
	if response.Features.Organizations {
		lines = append(lines, tr("health.feature.organizations")+": "+tr("health.enabled"))
	}
	if response.Features.CustomDomains {
		lines = append(lines, tr("health.feature.custom_domains")+": "+tr("health.enabled"))
	}
	lines = append(lines, "", tr("health.checks"))
	for _, check := range []struct{ key, value string }{
		{"database", response.Checks.Database}, {"cache", response.Checks.Cache}, {"tor", response.Checks.Tor}, {"i2p", response.Checks.I2P},
		{"disk", response.Checks.Disk}, {"scheduler", response.Checks.Scheduler},
		{"geoip_asn", response.Checks.GeoIPASN}, {"geoip_country", response.Checks.GeoIPCountry},
		{"geoip_city_ipv4", response.Checks.GeoIPCityIPv4}, {"geoip_city_ipv6", response.Checks.GeoIPCityIPv6},
	} {
		if check.value != "" {
			lines = append(lines, tr("health.check."+check.key)+": "+tr("health.check."+check.value))
		}
	}
	datasetKeys := make([]string, 0, len(response.Checks.Datasets))
	for key := range response.Checks.Datasets {
		datasetKeys = append(datasetKeys, key)
	}
	sort.Strings(datasetKeys)
	for _, key := range datasetKeys {
		value := response.Checks.Datasets[key]
		label := i18n.TranslateFormat(lang, "health.check.unknown", map[string]string{"key": key})
		lines = append(lines, label+": "+tr("health.check."+value))
	}
	lines = append(lines, "", tr("health.stats.title"),
		tr("health.stats.requests_total")+": "+i18n.FormatInteger(response.Stats.RequestsTotal, lang),
		tr("health.stats.requests_24h")+": "+i18n.FormatInteger(response.Stats.Requests24h, lang),
		tr("health.stats.active_connections")+": "+i18n.FormatInteger(int64(response.Stats.ActiveConns), lang),
	)
	return strings.Join(lines, "\n") + "\n"
}

func healthAPIText(response healthResponse) string {
	lines := []string{
		"project.name: " + safeHealthText(response.Project.Name),
		"project.tagline: " + safeHealthText(response.Project.Tagline),
		"project.description: " + safeHealthText(response.Project.Description),
		"status: " + response.Status,
		"version: " + response.Version,
		"go_version: " + response.GoVersion,
		"build.commit: " + response.Build.Commit,
		"build.date: " + response.Build.Date,
		"uptime: " + response.Uptime,
		"mode: " + response.Mode,
		"timestamp: " + response.Timestamp.UTC().Format(time.RFC3339),
		fmt.Sprintf("cluster.enabled: %t", response.Cluster.Enabled),
	}
	if len(response.DegradedReasons) > 0 {
		lines = append(lines, "degraded_reasons: "+strings.Join(response.DegradedReasons, ", "))
	}
	if response.Cluster.Status != "" {
		lines = append(lines, "cluster.status: "+response.Cluster.Status)
	}
	if response.Cluster.Primary != "" {
		lines = append(lines, "cluster.primary: "+safeHealthText(response.Cluster.Primary))
	}
	if len(response.Cluster.Nodes) > 0 {
		lines = append(lines, "cluster.nodes: "+strings.Join(response.Cluster.Nodes, ", "))
	}
	if response.Cluster.NodeCount > 0 {
		lines = append(lines, fmt.Sprintf("cluster.node_count: %d", response.Cluster.NodeCount))
	}
	if response.Cluster.Role != "" {
		lines = append(lines, "cluster.role: "+response.Cluster.Role)
	}
	for _, feature := range []struct {
		name    string
		network networkHealth
	}{{"tor", response.Features.Tor}, {"i2p", response.Features.I2P}} {
		line := "features." + feature.name + ": " + feature.network.Status
		if feature.network.Hostname != "" {
			line += " " + safeHealthText(feature.network.Hostname)
		}
		if feature.network.Provider != "" && feature.network.Provider != "none" {
			line += " provider=" + feature.network.Provider
		}
		if feature.network.State != "" {
			line += " state=" + feature.network.State
		}
		lines = append(lines, line)
	}
	lines = append(lines, "features.geoip: "+response.Features.GeoIP)
	lines = append(lines, fmt.Sprintf("features.cache.fallback: %t", response.Features.Cache.Fallback))
	for _, feature := range []struct {
		name    string
		enabled bool
	}{{"multi_user", response.Features.MultiUser}, {"organizations", response.Features.Organizations}, {"custom_domains", response.Features.CustomDomains}} {
		lines = append(lines, fmt.Sprintf("features.%s: %t", feature.name, feature.enabled))
	}
	for _, check := range []struct{ key, value string }{
		{"database", response.Checks.Database}, {"cache", response.Checks.Cache}, {"disk", response.Checks.Disk}, {"scheduler", response.Checks.Scheduler}, {"tor", response.Checks.Tor}, {"i2p", response.Checks.I2P},
		{"geoip_asn", response.Checks.GeoIPASN}, {"geoip_country", response.Checks.GeoIPCountry}, {"geoip_city_ipv4", response.Checks.GeoIPCityIPv4}, {"geoip_city_ipv6", response.Checks.GeoIPCityIPv6},
	} {
		if check.value != "" {
			lines = append(lines, "checks."+check.key+": "+check.value)
		}
	}
	datasetKeys := make([]string, 0, len(response.Checks.Datasets))
	for key := range response.Checks.Datasets {
		datasetKeys = append(datasetKeys, key)
	}
	sort.Strings(datasetKeys)
	for _, key := range datasetKeys {
		lines = append(lines, "checks."+key+": "+response.Checks.Datasets[key])
	}
	lines = append(lines,
		fmt.Sprintf("stats.requests_total: %d", response.Stats.RequestsTotal),
		fmt.Sprintf("stats.requests_24h: %d", response.Stats.Requests24h),
		fmt.Sprintf("stats.active_connections: %d", response.Stats.ActiveConns),
	)
	return strings.Join(lines, "\n") + "\n"
}

func safeHealthText(value string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(value)
}

func humanHealthUptime(duration time.Duration, translate func(string) string) string {
	if duration < time.Minute {
		return healthDurationUnit(int64(duration/time.Second), "second", translate)
	}
	units := []struct {
		duration time.Duration
		key      string
	}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}}
	parts := make([]string, 0, len(units))
	for _, unit := range units {
		count := int64(duration / unit.duration)
		duration %= unit.duration
		if count > 0 {
			parts = append(parts, healthDurationUnit(count, unit.key, translate))
		}
	}
	return strings.Join(parts, " ")
}

func healthDurationUnit(count int64, unit string, translate func(string) string) string {
	form := "other"
	if count == 1 {
		form = "one"
	}
	return strings.ReplaceAll(translate("health.duration."+unit+"_"+form), "{count}", strconv.FormatInt(count, 10))
}

func (s *Server) humanHealthTimestamp(r *http.Request, value string) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}
	return s.formatPageTime(r, parsed, false)
}

func networkHealthText(network networkHealth) string {
	line := network.Status
	if network.Hostname != "" {
		line += " - " + network.Hostname
	}
	if network.Provider != "" && network.Provider != "none" {
		line += " provider=" + network.Provider
	}
	return line
}

func booleanHealthText(enabled bool, translate func(string) string) string {
	if enabled {
		return translate("health.enabled")
	}
	return translate("health.disabled")
}

func healthStatusClass(status string) string {
	switch status {
	case "healthy":
		return "status-ok"
	case "degraded", "restart_required":
		return "status-warning"
	default:
		return "status-error"
	}
}

func healthStatusIcon(status string) string {
	switch status {
	case "healthy":
		return "✅"
	case "degraded":
		return "⚠️"
	case "restart_required":
		return "🔄"
	case "maintenance":
		return "🚧"
	case "shutting_down":
		return "🛑"
	default:
		return "❌"
	}
}

func healthCheckClass(status string) string {
	switch status {
	case "ok":
		return "status-ok"
	case "degraded":
		return "status-warning"
	default:
		return "status-error"
	}
}

func localizedHealthValue(translate func(string) string, value string) string {
	if value == "" {
		return translate("health.not_configured")
	}
	return translate("health.status_values." + value)
}

func displayHealthValue(translate func(string) string, value string) string {
	if value == "" {
		return translate("health.not_configured")
	}
	return value
}
