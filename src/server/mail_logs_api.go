package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type mailLogEntry struct {
	ID           int64  `json:"id"`
	QueueID      string `json:"queue_id,omitempty"`
	Sender       string `json:"sender"`
	Recipient    string `json:"recipient"`
	SizeBytes    int64  `json:"size_bytes,omitempty"`
	Status       string `json:"status"`
	DelaySeconds int64  `json:"delay_seconds,omitempty"`
	DSN          string `json:"dsn,omitempty"`
	Timestamp    int64  `json:"timestamp"`
}

func (s *Server) handleMailLogsAPI(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mail log storage is not available.", "")
		return
	}
	limit, offset, err := mailLogPagination(r)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_PAGINATION", "Use a limit from 1 to 100 and a nonnegative offset.", "")
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(query) > 200 {
		writeBearerError(w, http.StatusBadRequest, "INVALID_QUERY", "The mail log search query is too long.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	countBinder := mailLogBinder{postgres: s.db.Driver() == "pgx"}
	where, args := mailLogFilter(&countBinder, query)
	var total int
	if err := usersRow(ctx, s.db, `SELECT COUNT(*) FROM mail_delivery_log`+where, args...).Scan(&total); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mail log data is not available.", "")
		return
	}
	dataBinder := mailLogBinder{postgres: s.db.Driver() == "pgx"}
	dataWhere, dataArgs := mailLogFilter(&dataBinder, query)
	limitParam := dataBinder.next()
	offsetParam := dataBinder.next()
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
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Mail log data is not available.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "data": entries,
		"pagination": map[string]int{"limit": limit, "offset": offset, "total": total},
	})
}

func mailLogPagination(r *http.Request) (int, int, error) {
	limit, offset := 50, 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 100 {
			return 0, 0, errors.New("invalid pagination")
		}
		limit = value
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 0 {
			return 0, 0, errors.New("invalid pagination")
		}
		offset = value
	}
	return limit, offset, nil
}

type mailLogBinder struct {
	postgres bool
	count    int
}

func (b *mailLogBinder) next() string {
	b.count++
	if b.postgres {
		return "$" + strconv.Itoa(b.count)
	}
	return "?"
}

func mailLogFilter(binder *mailLogBinder, query string) (string, []any) {
	if query == "" {
		return "", nil
	}
	pattern := "%" + query + "%"
	queueID, sender, recipient, status := binder.next(), binder.next(), binder.next(), binder.next()
	return ` WHERE queue_id LIKE ` + queueID + ` OR sender LIKE ` + sender + ` OR recipient LIKE ` + recipient + ` OR status LIKE ` + status,
		[]any{pattern, pattern, pattern, pattern}
}
