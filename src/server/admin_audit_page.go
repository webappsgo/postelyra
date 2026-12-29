package server

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/logger"
)

type auditPageEntry struct {
	Time     string         `json:"time"`
	Event    string         `json:"event"`
	Category string         `json:"category"`
	Actor    string         `json:"actor"`
	Target   string         `json:"target"`
	IP       string         `json:"ip"`
	Result   string         `json:"result"`
	Details  map[string]any `json:"details"`
}

func (s *Server) handleAdminAuditLogs(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "errors.forbidden"))
			return
		}
		query := url.Values{}
		for _, name := range []string{"category", "severity", "result", "date_range", "from", "to", "actor", "ip", "search", "limit", "offset", "format", "range"} {
			if value := strings.TrimSpace(r.FormValue(name)); value != "" {
				query.Set(name, value)
			}
		}
		query.Set("lang", lang)
		http.Redirect(w, r, r.URL.Path+"?"+query.Encode(), http.StatusSeeOther)
		return
	}
	limit := 100
	filters := map[string]string{}
	for _, name := range []string{"category", "severity", "result", "date_range", "from", "to", "actor", "ip", "search"} {
		filters[name] = strings.TrimSpace(r.URL.Query().Get(name))
		if len(filters[name]) > 200 {
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
			return
		}
	}
	if r.URL.Query().Get("format") != "" && r.URL.Query().Get("range") == "full" {
		for key := range filters {
			filters[key] = ""
		}
	}
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 500 {
			limit = parsed
		} else {
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
			return
		}
	}
	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
			return
		}
		offset = parsed
	}
	entries, err := s.readAuditPageEntries(filters)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.logs.unavailable"))
		return
	}
	matched := len(entries)
	if r.URL.Query().Get("format") != "" {
		format := r.URL.Query().Get("format")
		if format != "json" && format != "csv" {
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
			return
		}
		if r.URL.Query().Get("range") == "current" {
			start := min(offset, matched)
			end := min(start+limit, matched)
			entries = entries[start:end]
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Disposition", `attachment; filename="postelyra-audit.`+format+`"`)
		if format == "json" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": entries, "total": matched})
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		writer := csv.NewWriter(w)
		_ = writer.Write([]string{"time", "event", "actor", "target", "ip", "result", "details"})
		for _, entry := range entries {
			details, _ := json.Marshal(entry.Details)
			_ = writer.Write([]string{entry.Time, entry.Event, entry.Actor, entry.Target, entry.IP, entry.Result, string(details)})
		}
		writer.Flush()
		return
	}
	if offset > matched {
		offset = matched
	}
	start := offset
	end := min(start+limit, matched)
	rows := make([][]string, 0, end-start)
	for _, entry := range entries[start:end] {
		details, _ := json.Marshal(entry.Details)
		rows = append(rows, []string{entry.Time, entry.Event, entry.Actor, entry.Target, entry.IP, entry.Result, string(details)})
	}
	query := url.Values{}
	for key, value := range filters {
		if value != "" {
			query.Set(key, value)
		}
	}
	query.Set("limit", strconv.Itoa(limit))
	query.Set("range", "all")
	cards := []pageCard{}
	for _, format := range []string{"json", "csv"} {
		for _, exportRange := range []string{"current", "all", "full"} {
			copy := cloneURLValues(query)
			copy.Set("format", format)
			copy.Set("range", exportRange)
			if exportRange == "current" {
				copy.Set("offset", strconv.Itoa(offset))
			}
			cards = append(cards, pageCard{ID: "audit-" + format + "-" + exportRange, Title: "Download " + strings.ToUpper(format) + " — " + exportRange, URL: r.URL.Path + "?" + copy.Encode()})
		}
	}
	if offset > 0 {
		copy := cloneURLValues(query)
		copy.Set("offset", strconv.Itoa(max(0, offset-limit)))
		cards = append(cards, pageCard{ID: "audit-previous", Title: "Previous page", URL: r.URL.Path + "?" + copy.Encode()})
	}
	if end < matched {
		copy := cloneURLValues(query)
		copy.Set("offset", strconv.Itoa(end))
		cards = append(cards, pageCard{ID: "audit-next", Title: "Next page", URL: r.URL.Path + "?" + copy.Encode()})
	}
	data := adminPageData{
		Title: "Audit Log", Lead: "Search and export append-only audit events.", SectionTitle: "Audit entries",
		Headers: []string{"Time", "Event", "Actor", "Target", "IP", "Result", "Details"}, Rows: rows,
		ListEmpty: "No audit events match these filters.", Cards: cards,
		Fields: []pageField{{Label: "Matching events", Value: strconv.Itoa(matched)}, {Label: "Retention", Value: "Configured audit log rotation and retention"}},
		Form: &adminForm{Action: r.URL.Path + "?lang=" + url.QueryEscape(lang), Submit: "Filter audit log", Fields: []adminFormField{
			{Name: "category", Label: "Category", Value: filters["category"], Options: auditOptions(filters["category"], []string{"", "authentication", "configuration", "security", "admin", "user", "mail"})},
			{Name: "severity", Label: "Severity", Value: filters["severity"], Options: auditOptions(filters["severity"], []string{"", "info", "warn", "error", "critical"})},
			{Name: "result", Label: "Result", Value: filters["result"], Options: auditOptions(filters["result"], []string{"", "success", "failure"})},
			{Name: "date_range", Label: "Date range", Value: filters["date_range"], Options: auditOptions(filters["date_range"], []string{"", "today", "7d", "30d", "custom"})},
			{Name: "from", Label: "From", Type: "date", Value: filters["from"]},
			{Name: "to", Label: "To", Type: "date", Value: filters["to"]},
			{Name: "actor", Label: "Actor", Value: filters["actor"]},
			{Name: "ip", Label: "IP", Value: filters["ip"]},
			{Name: "search", Label: "Search", Type: "search", Value: filters["search"]},
		}},
	}
	s.renderAdminPage(w, r, data)
}

func (s *Server) readAuditPageEntries(filters map[string]string) ([]auditPageEntry, error) {
	first, total, err := logger.ReadLogAt(s.logDirectory, s.auditLogFile(), 500, 0, filters["search"], s.auditLogFile())
	if err != nil {
		return nil, err
	}
	lines := first
	for offset := 500; offset < total; offset += 500 {
		page, _, err := logger.ReadLogAt(s.logDirectory, s.auditLogFile(), 500, offset, filters["search"], s.auditLogFile())
		if err != nil {
			return nil, err
		}
		lines = append(lines, page...)
	}
	entries := make([]auditPageEntry, 0, len(lines))
	now := time.Now()
	for _, line := range lines {
		var raw map[string]any
		if json.Unmarshal([]byte(line), &raw) != nil {
			continue
		}
		entry := makeAuditPageEntry(raw)
		if auditEntryMatches(entry, filters, now) {
			entries = append(entries, entry)
		}
	}
	return entries, nil
}

func auditOptions(selected string, values []string) []formOption {
	options := make([]formOption, 0, len(values))
	for _, value := range values {
		label := value
		if label == "" {
			label = "All"
		}
		options = append(options, formOption{Value: value, Label: label, Selected: value == selected})
	}
	return options
}

func makeAuditPageEntry(raw map[string]any) auditPageEntry {
	entry := auditPageEntry{Details: map[string]any{}}
	for key, value := range raw {
		switch key {
		case "time", "timestamp":
			entry.Time = auditString(value)
		case "event", "event_type":
			entry.Event = auditString(value)
		case "category":
			entry.Category = auditString(value)
		case "actor", "username":
			entry.Actor = auditString(value)
		case "target":
			entry.Target = auditString(value)
		case "ip", "client_ip", "source_ip":
			entry.IP = auditString(value)
		case "result", "success":
			entry.Result = auditResult(value)
		default:
			entry.Details[key] = value
		}
	}
	if len(entry.Details) == 0 {
		entry.Details = nil
	}
	if entry.Category == "" {
		if separator := strings.IndexByte(entry.Event, '.'); separator > 0 {
			entry.Category = entry.Event[:separator]
		}
	}
	return entry
}

func auditEntryMatches(entry auditPageEntry, filters map[string]string, now time.Time) bool {
	contains := func(haystack, needle string) bool {
		return needle == "" || strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
	}
	if !contains(entry.Category, filters["category"]) || !contains(auditString(entry.Details["severity"]), filters["severity"]) || !contains(entry.Result, filters["result"]) || !contains(entry.Actor, filters["actor"]) || !contains(entry.IP, filters["ip"]) {
		return false
	}
	stamp, err := time.Parse(time.RFC3339Nano, entry.Time)
	if err != nil {
		return filters["from"] == "" && filters["to"] == "" && filters["date_range"] == ""
	}
	if date := filters["date_range"]; date != "" {
		days := map[string]time.Duration{"today": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}[date]
		if date == "custom" {
			if filters["from"] == "" && filters["to"] == "" {
				return false
			}
		} else if days == 0 || stamp.Before(now.Add(-days)) {
			return false
		}
	}
	if filters["from"] != "" {
		from, err := time.Parse("2006-01-02", filters["from"])
		if err != nil || stamp.Before(from) {
			return false
		}
	}
	if filters["to"] != "" {
		to, err := time.Parse("2006-01-02", filters["to"])
		if err != nil || stamp.After(to.Add(24*time.Hour)) {
			return false
		}
	}
	return true
}

func auditResult(value any) string {
	if success, ok := value.(bool); ok {
		if success {
			return "success"
		}
		return "failure"
	}
	return auditString(value)
}

func auditString(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func cloneURLValues(source url.Values) url.Values {
	copy := url.Values{}
	for key, values := range source {
		copy[key] = append([]string(nil), values...)
	}
	return copy
}
