package server

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

func (s *Server) auditLogFile() string {
	if s != nil && s.cfg != nil && config.IsValidAuditFileName(s.cfg.Log.Audit.File) {
		return s.cfg.Log.Audit.File
	}
	return "audit.log"
}

func (s *Server) configuredLogFiles() []string {
	if s == nil || s.cfg == nil { return []string{"access.log", "server.log", "error.log", "audit.log", "security.log", "debug.log"} }
	values := []string{s.cfg.Log.Access.File, s.cfg.Log.Server.File, s.cfg.Log.Error.File, s.auditLogFile(), s.cfg.Log.Security.File, s.cfg.Log.Debug.File}
	defaults := []string{"access.log", "server.log", "error.log", "audit.log", "security.log", "debug.log"}
	seen := map[string]bool{}
	files := make([]string, 0, len(values))
	for i, value := range values {
		if !config.ValidLogFileName(value) { value = defaults[i] }
		if !seen[value] { seen[value] = true; files = append(files, value) }
	}
	return files
}

func (s *Server) configuredClearableLogFiles() []string {
	if s == nil || s.cfg == nil { return []string{"access.log", "error.log", "security.log", "server.log", "debug.log"} }
	return []string{s.configuredLogFiles()[0], s.cfg.Log.Error.File, s.cfg.Log.Security.File, s.cfg.Log.Server.File, s.cfg.Log.Debug.File}
}

func (s *Server) isClearableLogFile(name string) bool {
	if clearableLog(name) { return true }
	for _, allowed := range s.configuredClearableLogFiles() { if allowed == name && config.ValidLogFileName(name) { return true } }
	return false
}

func (s *Server) logFileOptions(lang, selected string) []formOption {
	files := s.configuredLogFiles()
	labels := []string{"server_admin.logs.access", "server_admin.logs.server", "server_admin.logs.error", "server_admin.logs.audit", "server_admin.logs.security", "server_admin.logs.debug"}
	options := make([]formOption, 0, len(files))
	for i, file := range files {
		label := file
		if i < len(labels) { label = i18n.Translate(lang, labels[i]) }
		options = append(options, formOption{Value: file, Label: label, Selected: file == selected})
	}
	return options
}

func adminLogQuery(r *http.Request, configuredAuditFile ...string) (string, int, int, string, bool) {
	name := strings.TrimSpace(r.URL.Query().Get("log"))
	if name == "" {
		name = "access.log"
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 500 {
			return "", 0, 0, "", false
		}
		limit = value
	}
	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 0 {
			return "", 0, 0, "", false
		}
		offset = value
	}
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	if len(search) > 200 {
		return "", 0, 0, "", false
	}
	allowed := map[string]bool{"access.log": true, "error.log": true, "security.log": true, "server.log": true, "debug.log": true, "audit.log": true}
	for _, file := range configuredAuditFile { if config.ValidLogFileName(file) { allowed[file] = true } }
	if allowed[name] && config.ValidLogFileName(name) { return name, limit, offset, search, true }
	return "", 0, 0, "", false
}

func (s *Server) handleAdminLogTypePage(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(chi.URLParam(r, "type"))
	configured := false
	for _, file := range s.configuredLogFiles() { if name == file { configured = true; break } }
	if !configured && !strings.HasSuffix(name, ".log") {
		name += ".log"
	}
	query := r.URL.Query()
	query.Set("log", name)
	requestURL := *r.URL
	requestURL.RawQuery = query.Encode()
	request := r.Clone(r.Context())
	request.URL = &requestURL
	s.handleAdminLogs(w, request)
}

func (s *Server) handleAdminLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(i18n.LangFromRequest(r), "errors.forbidden"))
			return
		}
		query := r.URL.Query()
		query.Set("log", r.FormValue("log"))
		query.Set("search", r.FormValue("search"))
		http.Redirect(w, r, r.URL.Path+"?"+query.Encode(), http.StatusSeeOther)
		return
	}
	auditFile := s.auditLogFile()
	files := s.configuredLogFiles()
	name, limit, offset, search, valid := adminLogQuery(r, files...)
	if !valid {
		s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(i18n.LangFromRequest(r), "errors.bad_request"))
		return
	}
	autoRefresh := r.URL.Query().Get("refresh") == "30"
	if autoRefresh {
		offset = 0
	}
	entries, total, err := logger.ReadLogAt(s.logDirectory, name, limit, offset, search, files...)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(i18n.LangFromRequest(r), "server_admin.logs.unavailable"))
		return
	}
	if format := r.URL.Query().Get("format"); format != "" {
		filename := strings.TrimSuffix(name, ".log")
		w.Header().Set("Cache-Control", "private, no-store")
		if format != "json" && format != "csv" {
			w.Header().Del("Content-Disposition")
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(i18n.LangFromRequest(r), "errors.bad_request"))
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="postelyra-`+filename+`.`+format+`"`)
		switch format {
		case "json":
			w.Header().Set("Content-Disposition", `attachment; filename="postelyra-`+filename+`.json"`)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(map[string]any{"log": name, "entries": entries, "pagination": map[string]int{"limit": limit, "offset": offset, "total": total}})
		case "csv":
			w.Header().Set("Content-Disposition", `attachment; filename="postelyra-`+filename+`.csv"`)
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			writer := csv.NewWriter(w)
			_ = writer.Write([]string{"entry"})
			for _, entry := range entries {
				_ = writer.Write([]string{entry})
			}
			writer.Flush()
		default:
			w.Header().Del("Content-Disposition")
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(i18n.LangFromRequest(r), "errors.bad_request"))
		}
		return
	}
	lang := i18n.LangFromRequest(r)
	rows := make([][]string, 0, len(entries))
	for _, entry := range entries {
		rows = append(rows, []string{entry})
	}
	fields := []pageField{{Label: i18n.Translate(lang, "server_admin.logs.selected_log"), Value: name}, {Label: i18n.Translate(lang, "server_admin.logs.match_count"), Value: strconv.Itoa(total)}}
	pageCount := (total + limit - 1) / limit
	if pageCount < 1 {
		pageCount = 1
	}
	pageNumber := offset/limit + 1
	fields = append(fields, pageField{Label: i18n.Translate(lang, "server_admin.logs.page"), Value: i18n.TranslateFormat(lang, "server_admin.logs.page_of", map[string]string{"current": strconv.Itoa(pageNumber), "total": strconv.Itoa(pageCount)})})
	baseQuery := url.Values{"lang": {lang}, "log": {name}, "search": {search}, "limit": {strconv.Itoa(limit)}}
	cards := []pageCard{
		{ID: "download-json", Title: i18n.Translate(lang, "server_admin.logs.download_json"), URL: r.URL.Path + "?" + withLogOffset(baseQuery, offset).Encode() + "&format=json"},
		{ID: "download-csv", Title: i18n.Translate(lang, "server_admin.logs.download_csv"), URL: r.URL.Path + "?" + withLogOffset(baseQuery, offset).Encode() + "&format=csv"},
		{ID: "download-file", Title: i18n.Translate(lang, "server_admin.logs.download_file"), URL: adminLogDownloadPath(r.URL.Path, name)},
	}
	if kind := logKindForFile(s.cfg, name); kind != "" {
		apiVersion := s.cfg.Server.APIVersion
		if apiVersion == "" {
			apiVersion = "v1"
		}
		filters := url.Values{"format": {"text"}, "q": {search}}
		apiPath := "/api/" + url.PathEscape(apiVersion) + "/server/" + url.PathEscape(s.cfg.Server.AdminPath) + "/logs/" + kind + "/export?" + filters.Encode()
		cards = append(cards, pageCard{ID: "export-filtered", Title: i18n.Translate(lang, "server_admin.logs.export_filtered"), URL: apiPath})
	}
	refreshQuery := withLogOffset(baseQuery, 0)
	refreshLabel := i18n.Translate(lang, "server_admin.logs.enable_auto_refresh")
	if autoRefresh {
		refreshQuery.Del("refresh")
		refreshLabel = i18n.Translate(lang, "server_admin.logs.disable_auto_refresh")
	} else {
		refreshQuery.Set("refresh", "30")
	}
	cards = append(cards, pageCard{ID: "auto-refresh", Title: refreshLabel, URL: r.URL.Path + "?" + refreshQuery.Encode()})
	var clearForm *adminForm
	if name != auditFile {
		clearPath := r.URL.Path
		if clearPath == "/server/"+s.cfg.Server.AdminPath+"/logs" {
			clearPath += "/" + name
		}
		clearForm = &adminForm{Action: clearPath + "/clear?lang=" + url.QueryEscape(lang), Submit: i18n.Translate(lang, "server_admin.logs.clear"), Fields: []adminFormField{{Name: "confirm", Label: i18n.Translate(lang, "server_admin.logs.clear_confirmation"), Type: "text", Required: true}}}
	}
	if offset > 0 {
		previousOffset := offset - limit
		if previousOffset < 0 {
			previousOffset = 0
		}
		cards = append(cards, pageCard{ID: "previous", Title: i18n.Translate(lang, "server_admin.logs.previous"), URL: r.URL.Path + "?" + withLogOffset(baseQuery, previousOffset).Encode()})
	}
	if offset+limit < total {
		cards = append(cards, pageCard{ID: "next", Title: i18n.Translate(lang, "server_admin.logs.next"), URL: r.URL.Path + "?" + withLogOffset(baseQuery, offset+limit).Encode()})
	}
	data := adminPageData{
		Title: i18n.Translate(lang, "server_admin.logs.title"), Lead: i18n.Translate(lang, "server_admin.logs.lead"),
		SectionTitle: i18n.Translate(lang, "server_admin.logs.entries"), Fields: fields,
		Headers: []string{i18n.Translate(lang, "server_admin.logs.entry")}, Rows: rows,
		ListEmpty:   i18n.Translate(lang, "server_admin.logs.empty"),
		MetaRefresh: autoRefresh, MetaRefreshSeconds: 30,
		Cards:         cards,
		SecondaryForm: clearForm,
		Form: &adminForm{Action: r.URL.Path + "?lang=" + url.QueryEscape(lang), Submit: i18n.Translate(lang, "server_admin.logs.search_button"), Fields: []adminFormField{
			{Name: "log", Label: i18n.Translate(lang, "server_admin.logs.type"), Options: s.logFileOptions(lang, name)},
			{Name: "search", Label: i18n.Translate(lang, "server_admin.logs.search"), Value: search, Type: "search"},
		}},
	}
	s.renderAdminPage(w, r, data)
}

func adminLogDownloadPath(pagePath, name string) string {
	if pagePath == "/server/administration/logs" || strings.HasSuffix(pagePath, "/logs") {
		return pagePath + "/" + name + "/download"
	}
	return pagePath + "/download"
}

func (s *Server) handleAdminLogFileDownload(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(chi.URLParam(r, "type"))
	if name == "" || filepath.Base(name) != name {
		s.writeFailure(w, r, http.StatusNotFound, i18n.Translate(i18n.LangFromRequest(r), "errors.not_found"))
		return
	}
	allowed := map[string]bool{}
	for _, file := range s.configuredLogFiles() { allowed[file] = true }
	if !allowed[name] || strings.TrimSpace(s.logDirectory) == "" {
		s.writeFailure(w, r, http.StatusNotFound, i18n.Translate(i18n.LangFromRequest(r), "errors.not_found"))
		return
	}
	path := filepath.Join(s.logDirectory, name)
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(i18n.LangFromRequest(r), "server_admin.logs.unavailable"))
		return
	}
	file, err := os.Open(path)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(i18n.LangFromRequest(r), "server_admin.logs.unavailable"))
		return
	}
	defer func() {
		if err := file.Close(); err != nil {
			logger.Warnf("admin log download close failed for %q: %v", name, err)
		}
	}()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(i18n.LangFromRequest(r), "server_admin.logs.unavailable"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="postelyra-`+name+`"`)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if _, err := io.Copy(w, file); err != nil {
		logger.Warnf("admin log download failed for %q: %v", name, err)
	}
}

func withLogOffset(values url.Values, offset int) url.Values {
	copy := url.Values{}
	for key, items := range values {
		copy[key] = append([]string(nil), items...)
	}
	copy.Set("offset", strconv.Itoa(offset))
	return copy
}

func clearableLog(name string) bool {
	switch name {
	case "access.log", "error.log", "security.log", "server.log", "debug.log":
		return true
	default:
		return false
	}
}

func (s *Server) handleAdminLogClear(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	if r.Method != http.MethodPost {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, i18n.Translate(lang, "errors.bad_request"))
		return
	}
	name := strings.TrimSpace(chi.URLParam(r, "type"))
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "errors.forbidden"))
		return
	}
	if name == s.auditLogFile() {
		s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "server_admin.logs.audit_protected"))
		return
	}
	if !s.isClearableLogFile(name) || strings.TrimSpace(s.logDirectory) == "" || r.FormValue("confirm") != "CLEAR" {
		s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
		return
	}
	if err := truncateAdminLog(s.logDirectory, name, s.configuredClearableLogFiles()...); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.logs.unavailable"))
		return
	}
	principal, _ := s.auth.Authenticate(r)
	s.auditRequest(r, "server.log_cleared", principal.Username, map[string]interface{}{"log": name, "ip": profileClientIP(r)})
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/logs?log="+url.QueryEscape(name), http.StatusSeeOther)
}

func truncateAdminLog(directory, name string, configured ...string) error {
	allowed := clearableLog(name)
	for _, file := range configured { allowed = allowed || file == name && config.ValidLogFileName(name) }
	if !allowed || strings.TrimSpace(directory) == "" {
		return os.ErrPermission
	}
	logPath := filepath.Join(directory, name)
	info, err := os.Lstat(logPath)
	if err != nil || !info.Mode().IsRegular() {
		return os.ErrNotExist
	}
	file, err := os.OpenFile(logPath, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	return file.Close()
}

func (s *Server) handleAdminLogClearAPI(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	name := strings.TrimSpace(chi.URLParam(r, "type"))
	if name == s.auditLogFile() || !s.isClearableLogFile(name) {
		writeProfileAPIError(w, http.StatusForbidden, i18n.Translate(lang, "server_admin.logs.audit_protected"))
		return
	}
	if err := truncateAdminLog(s.logDirectory, name, s.configuredClearableLogFiles()...); err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.logs.unavailable"))
		return
	}
	principal, _ := s.auth.Authenticate(r)
	s.auditRequest(r, "server.log_cleared", principal.Username, map[string]interface{}{"log": name, "ip": profileClientIP(r)})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]string{"log": name}})
}

func (s *Server) handleAdminLogsAPI(w http.ResponseWriter, r *http.Request) {
	files := s.configuredLogFiles()
	name, limit, offset, search, valid := adminLogQuery(r, files...)
	if !valid {
		writeProfileAPIError(w, http.StatusBadRequest, i18n.Translate(i18n.LangFromRequest(r), "errors.bad_request"))
		return
	}
	entries, total, err := logger.ReadLogAt(s.logDirectory, name, limit, offset, search, files...)
	if err != nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, i18n.Translate(i18n.LangFromRequest(r), "server_admin.logs.unavailable"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"log": name, "entries": entries, "pagination": map[string]int{"limit": limit, "offset": offset, "total": total}}})
}
