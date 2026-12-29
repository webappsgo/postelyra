package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/api"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
)

const (
	systemAliasesSecret      = "mail.system_aliases"
	mailReportSettingsSecret = "mail.report_settings"
)

type systemMailAlias struct {
	Name         string   `json:"name"`
	Destinations []string `json:"destinations"`
	Enabled      bool     `json:"enabled"`
}

type mailReportSettings struct {
	Enabled              bool     `json:"enabled"`
	Hour                 int      `json:"hour"`
	Minute               int      `json:"minute"`
	Timezone             string   `json:"timezone"`
	Recipients           []string `json:"recipients"`
	MetricsRetentionDays int      `json:"metrics_retention_days"`
}

type mailDiagnosticResult struct {
	ID        string    `json:"id"`
	Domain    string    `json:"domain"`
	CheckedAt time.Time `json:"checked_at"`
	MXRecords int       `json:"mx_records"`
	Addresses int       `json:"addresses"`
	MXOK      bool      `json:"mx_ok"`
	DNSOK     bool      `json:"dns_ok"`
	MXError   string    `json:"mx_error,omitempty"`
	DNSError  string    `json:"dns_error,omitempty"`
	ExpiresAt int64     `json:"expires_at"`
}

var systemAliasNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$`)
var mailDiagnosticIDPattern = regexp.MustCompile(`^dns-[0-9a-f]{32}$`)

func (s *Server) handleAdminSystemMailAliases(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	aliases, err := s.loadSystemMailAliases(ctx)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "System mail aliases are unavailable.")
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "The form data is invalid.")
			return
		}
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The request could not be verified.")
			return
		}
		if r.FormValue("operation") == "import_aliases" {
			imported, err := parseSystemMailAliasesImport(r.FormValue("source"))
			if err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, err.Error())
				return
			}
			aliases = mergeSystemMailAliases(aliases, imported)
			if err := s.saveSystemMailAliases(ctx, aliases); err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "System mail aliases could not be saved.")
				return
			}
			s.auditRequest(r, "mail.system_aliases_imported", "admin", map[string]any{"count": len(imported)})
			http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
			return
		}
		alias := systemMailAlias{Name: strings.TrimSpace(r.FormValue("name")), Enabled: r.FormValue("enabled") == "on"}
		for _, destination := range strings.Split(r.FormValue("destinations"), ",") {
			if destination = strings.TrimSpace(destination); destination != "" {
				alias.Destinations = append(alias.Destinations, destination)
			}
		}
		if !validSystemMailAlias(alias) || alias.Name == "postmaster" && !alias.Enabled {
			s.writeFailure(w, r, http.StatusBadRequest, "The alias name or destination is invalid.")
			return
		}
		found := false
		for i := range aliases {
			if strings.EqualFold(aliases[i].Name, alias.Name) {
				aliases[i], found = alias, true
				break
			}
		}
		if !found {
			aliases = append(aliases, alias)
		}
		if err := s.saveSystemMailAliases(ctx, aliases); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "System mail aliases could not be saved.")
			return
		}
		s.auditRequest(r, "mail.system_alias_updated", "admin", map[string]any{"alias": alias.Name})
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	rows := make([][]string, 0, len(aliases))
	for _, alias := range aliases {
		rows = append(rows, []string{alias.Name, strings.Join(alias.Destinations, ", "), fmt.Sprint(alias.Enabled)})
	}
	s.renderAdminPage(w, r, adminPageData{Title: "System mail aliases", Lead: "Manage application-owned aliases. Changes do not create operating-system accounts.", SectionTitle: "Aliases", Headers: []string{"Alias", "Destinations", "Enabled"}, Rows: rows, ListEmpty: "No aliases are configured.", Form: &adminForm{Action: r.URL.Path, SubmitName: "operation", SubmitValue: "save_alias", Submit: "Save alias", Fields: []adminFormField{{Name: "name", Label: "Alias", Required: true}, {Name: "destinations", Label: "Comma-separated email destinations", Required: true}, {Name: "enabled", Label: "Enabled"}}}, SecondaryForm: &adminForm{Heading: "Import /etc/aliases", Action: r.URL.Path, SubmitName: "operation", SubmitValue: "import_aliases", Submit: "Import aliases", Fields: []adminFormField{{Name: "source", Label: "Alias file contents", Type: "textarea", Required: true, Help: "Imports alias: email@example.test entries and indented continuations. Unsupported local accounts, files, includes, and commands are rejected; nothing is executed. Imported names replace matching aliases, and other current aliases remain."}}}})
}

func (s *Server) loadSystemMailAliases(ctx context.Context) ([]systemMailAlias, error) {
	if s.db == nil || !s.db.HasServerStore() {
		return nil, errors.New("server store unavailable")
	}
	var encoded string
	err := serverRow(ctx, s.db, `SELECT value FROM app_secrets WHERE name=?`, systemAliasesSecret).Scan(&encoded)
	if err == nil {
		var aliases []systemMailAlias
		err = json.Unmarshal([]byte(encoded), &aliases)
		return aliases, err
	}
	if !errors.Is(err, sql.ErrNoRows) && !strings.Contains(strings.ToLower(err.Error()), "no rows") {
		return nil, err
	}
	admin := strings.TrimSpace(s.cfg.Server.Contact.Admin.Email)
	if !validMailAddress(admin) {
		return []systemMailAlias{}, nil
	}
	return []systemMailAlias{{Name: "administrator", Destinations: []string{admin}, Enabled: true}, {Name: "postmaster", Destinations: []string{admin}, Enabled: true}, {Name: "root", Destinations: []string{admin}, Enabled: true}}, nil
}

func (s *Server) saveSystemMailAliases(ctx context.Context, aliases []systemMailAlias) error {
	encoded, err := json.Marshal(aliases)
	if err != nil {
		return err
	}
	statement := `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`
	if s.db.Driver() == "mysql" {
		statement = `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value),updated_at=VALUES(updated_at)`
	}
	_, err = serverExec(ctx, s.db, statement, systemAliasesSecret, string(encoded), time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func validSystemMailAlias(alias systemMailAlias) bool {
	if !systemAliasNamePattern.MatchString(alias.Name) || len(alias.Destinations) == 0 {
		return false
	}
	for _, destination := range alias.Destinations {
		if !validMailAddress(destination) {
			return false
		}
	}
	return true
}

func (s *Server) handleAdminMailGraphs(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Mail graph data is unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	cutoff := time.Now().UTC().Add(-7 * 24 * time.Hour).Unix()
	points, err := s.readMailGraphPoints(ctx, cutoff)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Mail graph data is unavailable.")
		return
	}
	queueSamples, err := s.db.ListNativeMailQueueSamples(ctx, time.Unix(cutoff, 0).UTC(), time.Now().UTC().Add(time.Minute))
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Mail graph data is unavailable.")
		return
	}
	queuePoints := make([]mailQueueGraphPoint, 0, len(queueSamples))
	for _, sample := range queueSamples {
		queuePoints = append(queuePoints, mailQueueGraphPoint{Timestamp: sample.SampledAt.Unix(), QueueDepth: sample.QueueDepth, QueuedBytes: sample.QueuedBytes, OldestAgeSeconds: sample.OldestAgeSeconds})
	}
	rows := make([][]string, 0, len(points))
	for _, point := range points {
		rows = append(rows, []string{time.Unix(point.Timestamp, 0).UTC().Format(time.RFC3339), fmt.Sprint(point.Sent), fmt.Sprint(point.Received), fmt.Sprint(point.Delivered), fmt.Sprint(point.Rejected), fmt.Sprint(point.Bounced), fmt.Sprint(point.Deferred), fmt.Sprint(point.Spam), fmt.Sprint(point.Virus), fmt.Sprint(point.Bytes)})
	}
	lang := i18n.LangFromRequest(r)
	s.renderAdminPage(w, r, adminPageData{
		Title:        i18n.Translate(lang, "server_admin.mail_graphs.page_title"),
		Lead:         i18n.Translate(lang, "server_admin.mail_graphs.page_lead"),
		SectionTitle: i18n.Translate(lang, "server_admin.mail_graphs.data_title"),
		Headers: []string{
			i18n.Translate(lang, "server_admin.mail_graphs.x_axis"),
			i18n.Translate(lang, "server_admin.mail_graphs.sent"),
			i18n.Translate(lang, "server_admin.mail_graphs.received"),
			i18n.Translate(lang, "server_admin.mail_graphs.delivered"),
			i18n.Translate(lang, "server_admin.mail_graphs.rejected"),
			i18n.Translate(lang, "server_admin.mail_graphs.bounced"),
			i18n.Translate(lang, "server_admin.mail_graphs.deferred"),
			i18n.Translate(lang, "server_admin.mail_graphs.spam"),
			i18n.Translate(lang, "server_admin.mail_graphs.malware"),
			i18n.Translate(lang, "server_admin.mail_graphs.bytes"),
		},
		Rows:       rows,
		ListEmpty:  i18n.Translate(lang, "server_admin.mail_graphs.data_empty"),
		MailCharts: append(buildMailGraphCharts(lang, points, time.Now().UTC()), buildMailQueueGraphCharts(lang, queuePoints, time.Now().UTC())...),
	})
}

type mailStatsGraphPoint struct {
	Timestamp                                                                  int64
	Sent, Received, Delivered, Rejected, Bounced, Deferred, Spam, Virus, Bytes int64
}

func (s *Server) readMailGraphPoints(ctx context.Context, cutoff int64) ([]mailStatsGraphPoint, error) {
	points := make([]mailStatsGraphPoint, 0, 168)
	err := usersRows(ctx, s.db, `SELECT hour_timestamp,SUM(sent_count),SUM(received_count),SUM(delivered_count),SUM(rejected_count),SUM(bounced_count),SUM(deferred_count),SUM(spam_count),SUM(virus_count),SUM(total_size_bytes) FROM mail_stats_hourly WHERE hour_timestamp>=? GROUP BY hour_timestamp ORDER BY hour_timestamp`, []any{cutoff}, func(rows *sql.Rows) error {
		for rows.Next() {
			var point mailStatsGraphPoint
			if err := rows.Scan(&point.Timestamp, &point.Sent, &point.Received, &point.Delivered, &point.Rejected, &point.Bounced, &point.Deferred, &point.Spam, &point.Virus, &point.Bytes); err != nil {
				return err
			}
			points = append(points, point)
		}
		return rows.Err()
	})
	return points, err
}

func (s *Server) handleAdminMailReports(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	settings := s.readMailReportSettings(ctx)
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "The report settings form is invalid or too large.")
			return
		}
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The request could not be verified.")
			return
		}
		enabled, enabledErr := config.ParseBool(r.FormValue("enabled"), false)
		hour, hourErr := strconv.Atoi(strings.TrimSpace(r.FormValue("hour")))
		minute, minuteErr := strconv.Atoi(strings.TrimSpace(r.FormValue("minute")))
		retentionDays, retentionErr := strconv.Atoi(strings.TrimSpace(r.FormValue("metrics_retention_days")))
		if enabledErr != nil || hourErr != nil || minuteErr != nil || retentionErr != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "The report schedule values are invalid.")
			return
		}
		settings.Enabled = enabled
		settings.Hour = hour
		settings.Minute = minute
		settings.MetricsRetentionDays = retentionDays
		if settings.MetricsRetentionDays == 0 {
			settings.MetricsRetentionDays = 365
		}
		settings.Timezone = strings.TrimSpace(r.FormValue("timezone"))
		settings.Recipients = splitEmailList(r.FormValue("recipients"))
		if err := s.validateMailReportSettings(settings); err != nil {
			s.writeFailure(w, r, http.StatusBadRequest, "The report schedule or recipients are invalid.")
			return
		}
		if err := s.storeMailReportSettings(ctx, settings); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Report settings could not be saved.")
			return
		}
		if err := s.updateMailReportSchedule(settings); err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Report schedule could not be activated.")
			return
		}
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	reports := make([]mailDailyReport, 0, 30)
	if s.db != nil && s.db.HasUsersStore() {
		cutoff := time.Now().UTC().Add(-30 * 24 * time.Hour).Unix()
		err := usersRows(ctx, s.db, `SELECT stats_json FROM mail_daily_reports WHERE day_timestamp>=? ORDER BY day_timestamp DESC`, []any{cutoff}, func(rows *sql.Rows) error {
			for rows.Next() {
				var report mailDailyReport
				var encoded string
				if err := rows.Scan(&encoded); err != nil {
					return err
				}
				if err := json.Unmarshal([]byte(encoded), &report); err != nil {
					return err
				}
				reports = append(reports, report)
			}
			return rows.Err()
		})
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Mail reports are unavailable.")
			return
		}
	}
	rows := make([][]string, 0, len(reports))
	for _, report := range reports {
		date := report.Date
		if date == "" {
			date = time.Unix(report.Timestamp, 0).UTC().Format("2006-01-02")
		}
		rows = append(rows, []string{date, fmt.Sprint(report.Sent), fmt.Sprint(report.Received), fmt.Sprint(report.Delivered), fmt.Sprint(report.Rejected), fmt.Sprint(report.Bounced), fmt.Sprint(report.Deferred), fmt.Sprint(report.Spam), fmt.Sprint(report.Virus), fmt.Sprint(report.Bytes), fmt.Sprint(report.QueueDepthAverage), fmt.Sprint(report.QueueDepthMaximum), fmt.Sprint(report.QueuedBytesAverage), fmt.Sprint(report.QueuedBytesMaximum), fmt.Sprint(report.OldestQueueAgeSecondsMaximum), fmt.Sprint(report.HealthSamples), fmt.Sprint(report.DatabaseErrorSamples), fmt.Sprint(report.CacheErrorSamples), fmt.Sprint(report.DiskErrorSamples), fmt.Sprint(report.SchedulerErrorSamples)})
	}
	s.renderAdminPage(w, r, adminPageData{Title: "Daily mail reports", Lead: "Reports summarize the prior local day and are delivered by the server scheduler. Stored totals contain no message bodies.", SectionTitle: "Recent reports", Headers: []string{"Date", "Sent", "Received", "Delivered", "Rejected", "Bounced", "Deferred", "Spam", "Malware", "Bytes", "Queue depth average", "Queue depth peak", "Queued bytes average", "Queued bytes peak", "Oldest message age peak (seconds)", "Health samples", "Database errors", "Cache errors", "Disk errors", "Scheduler errors"}, Rows: rows, ListEmpty: "No daily reports have been stored.", Fields: []pageField{{Label: "Schedule", Value: fmt.Sprintf("%02d:%02d %s", settings.Hour, settings.Minute, settings.Timezone)}, {Label: "Recipients", Value: strings.Join(settings.Recipients, ", ")}, {Label: "Metrics retention", Value: fmt.Sprintf("%d days", settings.MetricsRetentionDays)}}, Form: &adminForm{Action: r.URL.Path, Submit: "Save schedule", Fields: []adminFormField{{Name: "enabled", Label: "Enabled"}, {Name: "hour", Label: "Hour", Required: true}, {Name: "minute", Label: "Minute", Required: true}, {Name: "timezone", Label: "IANA timezone", Required: true, Help: "Must match the server.scheduler.timezone setting."}, {Name: "recipients", Label: "Comma-separated recipients", Required: true}, {Name: "metrics_retention_days", Label: "Metrics retention days (30–3650)", Required: true, Help: "Queue and service-health samples are recorded every minute. The default is 365 days."}}}})
}

type mailDailyReport struct {
	Date                         string
	Timestamp                    int64
	Sent, Received, Delivered    int64
	Rejected, Bounced, Deferred  int64
	Spam, Virus, Bytes           int64
	QueueSamples                 int64
	QueueDepthAverage            float64
	QueueDepthMaximum            int64
	QueuedBytesAverage           float64
	QueuedBytesMaximum           int64
	OldestQueueAgeSecondsMaximum int64
	HealthSamples                int64
	DatabaseErrorSamples         int64
	CacheErrorSamples            int64
	DiskErrorSamples             int64
	SchedulerErrorSamples        int64
}

func (s *Server) readMailReportSettings(ctx context.Context) mailReportSettings {
	settings := mailReportSettings{Enabled: true, Hour: 1, Timezone: s.defaultMailReportTimezone(), Recipients: []string{"administrator"}, MetricsRetentionDays: 365}
	if s.db == nil || !s.db.HasServerStore() {
		return settings
	}
	var encoded string
	if err := serverRow(ctx, s.db, `SELECT value FROM app_secrets WHERE name=?`, mailReportSettingsSecret).Scan(&encoded); err == nil {
		_ = json.Unmarshal([]byte(encoded), &settings)
	}
	if settings.Timezone != s.defaultMailReportTimezone() {
		settings.Timezone = s.defaultMailReportTimezone()
	}
	if settings.MetricsRetentionDays == 0 {
		settings.MetricsRetentionDays = 365
	}
	return settings
}

func (s *Server) defaultMailReportTimezone() string {
	if s.cfg != nil && strings.TrimSpace(s.cfg.Server.Scheduler.Timezone) != "" {
		return s.cfg.Server.Scheduler.Timezone
	}
	if s.cfg != nil && strings.TrimSpace(s.cfg.Server.Timezone) != "" {
		return s.cfg.Server.Timezone
	}
	return "America/New_York"
}

func (s *Server) validateMailReportSettings(settings mailReportSettings) error {
	if err := validateMailReportSettings(settings); err != nil {
		return err
	}
	if settings.Timezone != s.defaultMailReportTimezone() {
		return errors.New("timezone must match the scheduler timezone")
	}
	return nil
}

func (s *Server) storeMailReportSettings(ctx context.Context, settings mailReportSettings) error {
	if settings.MetricsRetentionDays == 0 {
		settings.MetricsRetentionDays = 365
	}
	encoded, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	statement := `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`
	if s.db.Driver() == "mysql" {
		statement = `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value),updated_at=VALUES(updated_at)`
	}
	_, err = serverExec(ctx, s.db, statement, mailReportSettingsSecret, string(encoded), time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func validateMailReportSettings(settings mailReportSettings) error {
	if settings.Hour < 0 || settings.Hour > 23 || settings.Minute < 0 || settings.Minute > 59 || (settings.MetricsRetentionDays != 0 && (settings.MetricsRetentionDays < 30 || settings.MetricsRetentionDays > 3650)) || len(settings.Recipients) == 0 {
		return errors.New("invalid schedule")
	}
	if _, err := time.LoadLocation(settings.Timezone); err != nil {
		return err
	}
	for _, recipient := range settings.Recipients {
		if !validMailAddress(recipient) && recipient != "administrator" && recipient != "postmaster" && recipient != "root" {
			return errors.New("invalid recipient")
		}
	}
	return nil
}

func splitEmailList(value string) []string {
	var result []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			result = append(result, item)
		}
	}
	return result
}

func (s *Server) handleAdminMailDiagnostics(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The request could not be verified.")
			return
		}
		domain := strings.TrimSpace(strings.ToLower(r.FormValue("domain")))
		if !domainPattern.MatchString(domain) {
			s.writeFailure(w, r, http.StatusBadRequest, "Enter a valid public mail domain.")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		mx, mxErr := net.DefaultResolver.LookupMX(ctx, domain)
		ips, ipErr := net.DefaultResolver.LookupIPAddr(ctx, domain)
		result := map[string]any{"domain": domain, "checked_at": time.Now().UTC(), "mx_records": len(mx), "addresses": len(ips), "mx_ok": mxErr == nil && len(mx) > 0, "dns_ok": ipErr == nil && len(ips) > 0}
		if mxErr != nil {
			result["mx_error"] = "MX lookup failed"
		}
		if ipErr != nil {
			result["dns_error"] = "Address lookup failed"
		}
		fields := []pageField{{Label: "Domain", Value: domain}, {Label: "Checked at", Value: time.Now().UTC().Format(time.RFC3339)}, {Label: "MX records", Value: fmt.Sprint(result["mx_records"])}, {Label: "Addresses", Value: fmt.Sprint(result["addresses"])}, {Label: "MX lookup", Value: fmt.Sprint(result["mx_ok"])}, {Label: "Address lookup", Value: fmt.Sprint(result["dns_ok"])}}
		s.renderAdminPage(w, r, adminPageData{Title: "Mail diagnostics", Lead: "DNS checks completed. No mail or credentials were sent to a third party.", SectionTitle: "Results", Fields: fields})
		return
	}
	s.renderAdminPage(w, r, adminPageData{Title: "Mail diagnostics", Lead: "Run bounded public DNS checks for a mail domain. Checks do not send mail or credentials to third parties.", SectionTitle: "DNS checks", Form: &adminForm{Action: r.URL.Path, Submit: "Run DNS checks", Fields: []adminFormField{{Name: "domain", Label: "Mail domain", Required: true}}}})
}

func registerServerMailAdminAPIRoutes(registry *api.Registry, s *Server) {
	base := "/api/{api_version}/server/{admin_path}/mail"
	for _, route := range []api.Route{
		{Method: http.MethodGet, Path: base + "/aliases", OperationID: "getSystemMailAliases", Summary: "Read native system aliases", Auth: "operator", Request: nil, Response: []systemMailAlias{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleSystemMailAliasesAPI)},
		{Method: http.MethodPut, Path: base + "/aliases", OperationID: "updateSystemMailAliases", Summary: "Replace native system aliases", Auth: "operator", Request: []systemMailAlias{}, Response: []systemMailAlias{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleSystemMailAliasesAPI)},
		{Method: http.MethodPost, Path: base + "/migrations/procmail/preview", OperationID: "previewProcmailMigration", Summary: "Preview a conservative Procmail-to-Sieve conversion", Auth: "operator", Request: procmailImportRequest{}, Response: procmailImportResult{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleProcmailImportAPI)},
		{Method: http.MethodGet, Path: base + "/reports", OperationID: "listMailDailyReports", Summary: "List daily mail report totals", Auth: "operator", Response: []mailDailyReport{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailReportsAPI)},
		{Method: http.MethodGet, Path: base + "/reports/{date}", OperationID: "getMailDailyReport", Summary: "Read daily mail report totals by date", Auth: "operator", Response: mailDailyReport{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailReportsAPI)},
		{Method: http.MethodGet, Path: base + "/reports/settings", OperationID: "getMailReportSettings", Summary: "Read the daily mail report schedule", Auth: "operator", Response: mailReportSettings{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailReportSettingsAPI)},
		{Method: http.MethodPut, Path: base + "/reports/settings", OperationID: "updateMailReportSettings", Summary: "Update the daily mail report schedule", Auth: "operator", Request: mailReportSettings{}, Response: mailReportSettings{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailReportSettingsAPI)},
		{Method: http.MethodPost, Path: base + "/diagnostics", OperationID: "runMailDiagnostics", Summary: "Run bounded mail DNS diagnostics", Auth: "operator", Request: map[string]string{"domain": "domain"}, Response: map[string]any{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailDiagnosticsAPI)},
		{Method: http.MethodGet, Path: base + "/diagnostics/{id}", OperationID: "getMailDiagnostic", Summary: "Read a mail diagnostic result", Auth: "operator", Response: map[string]any{}, Handler: guardedAPIHandler(s.requireAdminAPI, s.handleMailDiagnosticsAPI)},
	} {
		addAPIRoute(registry, route)
	}
}

func (s *Server) handleSystemMailAliasesAPI(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if r.Method == http.MethodGet {
		aliases, err := s.loadSystemMailAliases(ctx)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "System aliases are unavailable.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": aliases})
		return
	}
	var aliases []systemMailAlias
	if !decodeMailFeatureJSON(w, r, &aliases) || len(aliases) == 0 {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Provide a non-empty alias list.", "")
		return
	}
	seen := map[string]bool{}
	for _, alias := range aliases {
		key := strings.ToLower(alias.Name)
		if !validSystemMailAlias(alias) || seen[key] || key == "postmaster" && !alias.Enabled {
			writeBearerError(w, http.StatusBadRequest, "INVALID_ALIAS", "Alias names and destinations must be valid; postmaster must remain enabled.", "")
			return
		}
		seen[key] = true
	}
	if !seen["postmaster"] {
		writeBearerError(w, http.StatusBadRequest, "POSTMASTER_REQUIRED", "The postmaster alias must remain configured and enabled.", "")
		return
	}
	if err := s.saveSystemMailAliases(ctx, aliases); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "System aliases could not be saved.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": aliases})
}

func (s *Server) handleMailReportsAPI(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Daily mail reports are unavailable.", "")
		return
	}
	date := chi.URLParam(r, "date")
	if date != "" {
		if _, err := time.Parse("2006-01-02", date); err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_DATE", "Date must use YYYY-MM-DD.", "")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	query := `SELECT stats_json FROM mail_daily_reports`
	args := []any{}
	if date != "" {
		query += ` WHERE report_date=?`
		args = []any{date}
	}
	query += ` ORDER BY day_timestamp DESC`
	reports := []mailDailyReport{}
	err := usersRows(ctx, s.db, query, args, func(rows *sql.Rows) error {
		for rows.Next() {
			var report mailDailyReport
			var encoded string
			if err := rows.Scan(&encoded); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(encoded), &report); err != nil {
				return err
			}
			reports = append(reports, report)
		}
		return rows.Err()
	})
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Daily mail reports are unavailable.", "")
		return
	}
	if date != "" {
		if len(reports) == 0 {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "No report is stored for that date.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": reports[0]})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": reports})
}

func (s *Server) handleMailReportSettingsAPI(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	settings := s.readMailReportSettings(ctx)
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
		return
	}
	if !decodeMailFeatureJSON(w, r, &settings) || s.validateMailReportSettings(settings) != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_SETTINGS", "Report schedule and recipients are invalid.", "")
		return
	}
	if err := s.storeMailReportSettings(ctx, settings); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Report settings could not be saved.", "")
		return
	}
	if err := s.updateMailReportSchedule(settings); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Report schedule could not be activated.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
}

func (s *Server) handleMailDiagnosticsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		id := chi.URLParam(r, "id")
		if !mailDiagnosticIDPattern.MatchString(id) || s.db == nil || !s.db.HasServerStore() {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The diagnostic result was not found.", "")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		result, err := s.loadMailDiagnosticResult(ctx, id, time.Now().UTC())
		if err != nil {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The diagnostic result was not found.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
		return
	}
	var request struct {
		Domain string `json:"domain"`
	}
	if !decodeMailFeatureJSON(w, r, &request) || !domainPattern.MatchString(strings.ToLower(strings.TrimSpace(request.Domain))) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_DOMAIN", "A valid public mail domain is required.", "")
		return
	}
	domain := strings.ToLower(strings.TrimSpace(request.Domain))
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	mx, mxErr := net.DefaultResolver.LookupMX(ctx, domain)
	ips, ipErr := net.DefaultResolver.LookupIPAddr(ctx, domain)
	var randomID [16]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		writeBearerError(w, http.StatusInternalServerError, "UNAVAILABLE", "A diagnostic ID could not be created.", "")
		return
	}
	randomID[6] = randomID[6]&0x0f | 0x40
	randomID[8] = randomID[8]&0x3f | 0x80
	id := "dns-" + hex.EncodeToString(randomID[:])
	now := time.Now().UTC()
	record := mailDiagnosticResult{ID: id, Domain: domain, CheckedAt: now, MXRecords: len(mx), Addresses: len(ips), MXOK: mxErr == nil && len(mx) > 0, DNSOK: ipErr == nil && len(ips) > 0, ExpiresAt: now.Add(24 * time.Hour).Unix()}
	if mxErr != nil {
		record.MXError = "MX lookup failed"
	}
	if ipErr != nil {
		record.DNSError = "Address lookup failed"
	}
	if err := s.saveMailDiagnosticResult(ctx, record); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The diagnostic result could not be saved.", "")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": record})
}

func (s *Server) saveMailDiagnosticResult(ctx context.Context, result mailDiagnosticResult) error {
	if s.db == nil || !s.db.HasServerStore() || !mailDiagnosticIDPattern.MatchString(result.ID) || result.ExpiresAt <= result.CheckedAt.Unix() {
		return ErrInvalidRequest
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	statement := `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`
	if s.db.Driver() == "mysql" {
		statement = `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value),updated_at=VALUES(updated_at)`
	}
	_, err = serverExec(ctx, s.db, statement, "mail.diagnostic."+result.ID, string(encoded), result.CheckedAt.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Server) loadMailDiagnosticResult(ctx context.Context, id string, now time.Time) (mailDiagnosticResult, error) {
	if s.db == nil || !s.db.HasServerStore() || !mailDiagnosticIDPattern.MatchString(id) {
		return mailDiagnosticResult{}, ErrResourceNotFound
	}
	var encoded string
	if err := serverRow(ctx, s.db, `SELECT value FROM app_secrets WHERE name=?`, "mail.diagnostic."+id).Scan(&encoded); err != nil {
		return mailDiagnosticResult{}, err
	}
	var result mailDiagnosticResult
	if err := json.Unmarshal([]byte(encoded), &result); err != nil || result.ID != id || result.ExpiresAt <= now.UTC().Unix() {
		return mailDiagnosticResult{}, ErrResourceNotFound
	}
	return result, nil
}
