package server

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

func (s *Server) handleAdminMailLogs(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, i18n.Translate(lang, "errors.forbidden"))
			return
		}
		query := strings.TrimSpace(r.FormValue("q"))
		if len(query) > 200 {
			s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
			return
		}
		limit := 50
		if rawLimit := strings.TrimSpace(r.FormValue("limit")); rawLimit != "" {
			value, err := strconv.Atoi(rawLimit)
			if err != nil || value < 1 || value > 100 {
				s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
				return
			}
			limit = value
		}
		values := url.Values{"lang": {lang}, "q": {query}, "limit": {strconv.Itoa(limit)}}
		http.Redirect(w, r, r.URL.Path+"?"+values.Encode(), http.StatusSeeOther)
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.mail_logs.unavailable"))
		return
	}
	limit, offset, err := mailLogPagination(r)
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(query) > 200 {
		s.writeFailure(w, r, http.StatusBadRequest, i18n.Translate(lang, "errors.bad_request"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	countBinder := mailLogBinder{postgres: s.db.Driver() == "pgx"}
	where, args := mailLogFilter(&countBinder, query)
	var total int
	if err := usersRow(ctx, s.db, `SELECT COUNT(*) FROM mail_delivery_log`+where, args...).Scan(&total); err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.mail_logs.unavailable"))
		return
	}
	dataBinder := mailLogBinder{postgres: s.db.Driver() == "pgx"}
	dataWhere, dataArgs := mailLogFilter(&dataBinder, query)
	limitParam, offsetParam := dataBinder.next(), dataBinder.next()
	dataArgs = append(dataArgs, limit, offset)
	statement := `SELECT id, COALESCE(queue_id,''), sender, recipient, COALESCE(size_bytes,0), status, COALESCE(delay_seconds,0), COALESCE(dsn,''), timestamp FROM mail_delivery_log` + dataWhere + ` ORDER BY timestamp DESC, id DESC LIMIT ` + limitParam + ` OFFSET ` + offsetParam
	entries := make([]mailLogEntry, 0, limit)
	err = usersRows(ctx, s.db, statement, dataArgs, func(rows *sql.Rows) error {
		for rows.Next() {
			var entry mailLogEntry
			if err := rows.Scan(&entry.ID, &entry.QueueID, &entry.Sender, &entry.Recipient, &entry.SizeBytes, &entry.Status, &entry.DelaySeconds, &entry.DSN, &entry.Timestamp); err != nil {
				return err
			}
			entries = append(entries, entry)
		}
		return rows.Err()
	})
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, i18n.Translate(lang, "server_admin.mail_logs.unavailable"))
		return
	}
	values := make([][]string, 0, len(entries))
	for _, entry := range entries {
		values = append(values, []string{entry.QueueID, entry.Sender, entry.Recipient, strconv.FormatInt(entry.SizeBytes, 10), entry.Status, strconv.FormatInt(entry.DelaySeconds, 10), entry.DSN, s.formatPageTime(r, time.Unix(entry.Timestamp, 0), false)})
	}
	pageCount := (total + limit - 1) / limit
	if pageCount < 1 {
		pageCount = 1
	}
	base := url.Values{"lang": {lang}, "q": {query}, "limit": {strconv.Itoa(limit)}}
	cards := make([]pageCard, 0, 2)
	if offset > 0 {
		previous := max(0, offset-limit)
		base.Set("offset", strconv.Itoa(previous))
		cards = append(cards, pageCard{ID: "mail-logs-previous", Title: i18n.Translate(lang, "server_admin.mail_logs.previous"), URL: r.URL.Path + "?" + base.Encode()})
	}
	if offset+limit < total {
		base.Set("offset", strconv.Itoa(offset+limit))
		cards = append(cards, pageCard{ID: "mail-logs-next", Title: i18n.Translate(lang, "server_admin.mail_logs.next"), URL: r.URL.Path + "?" + base.Encode()})
	}
	pageNumber := offset/limit + 1
	fields := []pageField{
		{Label: i18n.Translate(lang, "server_admin.mail_logs.count"), Value: strconv.Itoa(total)},
		{Label: i18n.Translate(lang, "server_admin.logs.page"), Value: i18n.TranslateFormat(lang, "server_admin.mail_logs.page_of", map[string]string{"current": strconv.Itoa(pageNumber), "total": strconv.Itoa(pageCount)})},
	}
	s.renderAdminPage(w, r, adminPageData{
		Title: i18n.Translate(lang, "server_admin.mail_logs.title"), Lead: i18n.Translate(lang, "server_admin.mail_logs.lead"),
		SectionTitle: i18n.Translate(lang, "server_admin.mail_logs.entries"), Fields: fields,
		Headers: []string{
			i18n.Translate(lang, "server_admin.mail_logs.queue_id"), i18n.Translate(lang, "server_admin.mail_logs.sender"),
			i18n.Translate(lang, "server_admin.mail_logs.recipient"), i18n.Translate(lang, "server_admin.mail_logs.size"),
			i18n.Translate(lang, "server_admin.mail_logs.status"), i18n.Translate(lang, "server_admin.mail_logs.delay"),
			i18n.Translate(lang, "server_admin.mail_logs.dsn"), i18n.Translate(lang, "server_admin.mail_logs.timestamp"),
		},
		Rows: values, ListEmpty: i18n.Translate(lang, "server_admin.mail_logs.empty"), Cards: cards,
		Form: &adminForm{Action: r.URL.Path, Submit: i18n.Translate(lang, "server_admin.mail_logs.search_button"), Fields: []adminFormField{
			{Name: "q", Label: i18n.Translate(lang, "server_admin.mail_logs.query"), Value: query, Type: "search"},
			{Name: "limit", Label: i18n.Translate(lang, "server_admin.logs.limit"), Value: strconv.Itoa(limit), Type: "number"},
		}},
	})
}
