package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

var queueIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

type MailQueueEntry struct {
	ID          string   `json:"id"`
	Status      string   `json:"status"`
	ArrivalTime int64    `json:"arrival_time"`
	MessageSize int64    `json:"message_size"`
	Sender      string   `json:"sender"`
	Recipients  []string `json:"recipients"`
	Reason      string   `json:"reason,omitempty"`
	Held        bool     `json:"held"`
}

type MailQueueManager interface {
	List(context.Context) ([]MailQueueEntry, error)
	Flush(context.Context) error
	SetHeld(context.Context, string, bool) error
	Delete(context.Context, string) error
	Retry(context.Context, string) error
}

func (s *Server) handleMailQueueAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "admin" {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "Only Server Admins can manage the mail queue.", `Bearer error="insufficient_scope"`)
		return
	}
	if s.mailQueue == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "QUEUE_UNAVAILABLE", "Native mail queue management is not available.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if strings.HasSuffix(r.URL.Path, "/flushes") {
		if r.Method != http.MethodPost {
			writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
			return
		}
		if err := s.mailQueue.Flush(ctx); err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "QUEUE_OPERATION_FAILED", "The queue could not be flushed.", "")
			return
		}
		s.auditRequest(r, "mail.queue_flushed", principal.Username, nil)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"message": "The mail queue was flushed."}})
		return
	}
	id := chi.URLParam(r, "id")
	if strings.HasSuffix(r.URL.Path, "/retries") {
		if r.Method != http.MethodPost || !queueIDPattern.MatchString(id) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_QUEUE_ID", "A valid queue ID is required.", "")
			return
		}
		if err := s.mailQueue.Retry(ctx, id); err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "QUEUE_OPERATION_FAILED", "The queued message could not be retried.", "")
			return
		}
		s.auditRequest(r, "mail.queue_message_retried", principal.Username, map[string]interface{}{"queue_id": id})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": id, "message": "The queued message was marked for retry."}})
		return
	}
	if id != "" {
		if !queueIDPattern.MatchString(id) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_QUEUE_ID", "The queue ID is invalid.", "")
			return
		}
		s.handleMailQueueItemAPI(w, r, ctx, principal, id)
		return
	}
	s.handleMailQueueListAPI(w, r, ctx)
}

func (s *Server) handleMailQueueItemAPI(w http.ResponseWriter, r *http.Request, ctx context.Context, principal Principal, id string) {
	switch r.Method {
	case http.MethodPatch:
		var input struct {
			Held *bool `json:"held"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil || input.Held == nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Set held to true or false.", "")
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The request contains trailing data.", "")
			return
		}
		if err := s.mailQueue.SetHeld(ctx, id, *input.Held); err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "QUEUE_OPERATION_FAILED", "The queue status could not be changed.", "")
			return
		}
		action := "released"
		if *input.Held {
			action = "held"
		}
		s.auditRequest(r, "mail.queue_message_"+action, principal.Username, map[string]interface{}{"queue_id": id})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": id, "held": *input.Held}})
	case http.MethodDelete:
		if err := s.mailQueue.Delete(ctx, id); err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "QUEUE_OPERATION_FAILED", "The queued message could not be deleted.", "")
			return
		}
		s.auditRequest(r, "mail.queue_message_deleted", principal.Username, map[string]interface{}{"queue_id": id})
		w.WriteHeader(http.StatusNoContent)
	default:
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
	}
}

func (s *Server) handleMailQueueListAPI(w http.ResponseWriter, r *http.Request, ctx context.Context) {
	if r.Method != http.MethodGet {
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
		return
	}
	limit, offset, err := queuePageOptions(r)
	if err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_PAGINATION", "Use a limit from 1 to 100 and a nonnegative offset.", "")
		return
	}
	entries, err := s.mailQueue.List(ctx)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "QUEUE_UNAVAILABLE", "Native mail queue data is not available.", "")
		return
	}
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	filtered := make([]MailQueueEntry, 0, len(entries))
	for _, entry := range entries {
		if query == "" || strings.Contains(strings.ToLower(entry.Sender+" "+strings.Join(entry.Recipients, " ")+" "+entry.ID+" "+entry.Reason), query) {
			filtered = append(filtered, entry)
		}
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].ArrivalTime > filtered[j].ArrivalTime })
	total := len(filtered)
	start, end := min(offset, total), min(offset+limit, total)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": filtered[start:end], "pagination": map[string]int{"limit": limit, "offset": offset, "total": total}})
}

func queuePageOptions(r *http.Request) (int, int, error) {
	limit, offset := 50, 0
	var err error
	if value := r.URL.Query().Get("limit"); value != "" {
		limit, err = strconv.Atoi(value)
		if err != nil || limit < 1 || limit > 100 {
			return 0, 0, ErrInvalidRequest
		}
	}
	if value := r.URL.Query().Get("offset"); value != "" {
		offset, err = strconv.Atoi(value)
		if err != nil || offset < 0 {
			return 0, 0, ErrInvalidRequest
		}
	}
	return limit, offset, nil
}

func (s *Server) handleAdminMailQueue(w http.ResponseWriter, r *http.Request) {
	principal, _ := s.auth.Authenticate(r)
	if s.mailQueue == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Native mail queue management is not available.")
		return
	}
	if r.Method == http.MethodPost {
		if !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired. Reload the page and try again.")
			return
		}
		if r.FormValue("confirm") != "yes" {
			s.writeFailure(w, r, http.StatusBadRequest, "Type yes to confirm the queue operation.")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		id := r.FormValue("queue_id")
		var err error
		switch r.FormValue("operation") {
		case "flush":
			err = s.mailQueue.Flush(ctx)
			if err == nil {
				s.auditRequest(r, "mail.queue_flushed", principal.Username, nil)
			}
		case "hold", "release":
			if !queueIDPattern.MatchString(id) {
				err = ErrInvalidRequest
			} else {
				held := r.FormValue("operation") == "hold"
				err = s.mailQueue.SetHeld(ctx, id, held)
				if err == nil {
					s.auditRequest(r, "mail.queue_message_status_changed", principal.Username, map[string]interface{}{"queue_id": id, "held": held})
				}
			}
		case "delete":
			if !queueIDPattern.MatchString(id) {
				err = ErrInvalidRequest
			} else {
				err = s.mailQueue.Delete(ctx, id)
				if err == nil {
					s.auditRequest(r, "mail.queue_message_deleted", principal.Username, map[string]interface{}{"queue_id": id})
				}
			}
		case "retry":
			if !queueIDPattern.MatchString(id) {
				err = ErrInvalidRequest
			} else {
				err = s.mailQueue.Retry(ctx, id)
				if err == nil {
					s.auditRequest(r, "mail.queue_message_retried", principal.Username, map[string]interface{}{"queue_id": id})
				}
			}
		default:
			err = ErrInvalidRequest
		}
		if err != nil {
			s.writeStoreError(w, r, err)
			return
		}
		http.Redirect(w, r, r.URL.Path+"?updated=1", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	entries, err := s.mailQueue.List(ctx)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Native mail queue data is not available.")
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ArrivalTime > entries[j].ArrivalTime })
	limit, offset, err := queuePageOptions(r)
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "Use a limit from 1 to 100 and a nonnegative offset.")
		return
	}
	total := len(entries)
	start, end := min(offset, total), min(offset+limit, total)
	entries = entries[start:end]
	rows := make([][]string, 0, len(entries))
	for _, entry := range entries {
		status := entry.Status
		if entry.Held {
			status += " (held)"
		}
		rows = append(rows, []string{entry.ID, status, s.formatPageTime(r, time.Unix(entry.ArrivalTime, 0), false), strconv.FormatInt(entry.MessageSize, 10), entry.Sender, strings.Join(entry.Recipients, ", "), entry.Reason})
	}
	rangeDescription := fmt.Sprintf("Showing %d–%d of %d queue entries.", start+1, end, total)
	if total == 0 {
		rangeDescription = "There are no queue entries to display."
	}
	page := adminPageData{Title: "Mail queue", Lead: "Inspect native queue metadata and perform controlled queue actions. Message contents are never displayed.", SectionTitle: "Queued messages", Headers: []string{"Queue ID", "Status", "Arrival", "Size (bytes)", "Sender", "Recipients", "Reason"}, Rows: rows, Paragraphs: []string{rangeDescription}, Message: queryMessage(r, "updated", "The queue operation completed."), Form: &adminForm{Action: r.URL.Path, Submit: "Apply queue operation", Fields: []adminFormField{{Name: "operation", Label: "Operation", Options: []formOption{{Value: "flush", Label: "Flush entire queue"}, {Value: "hold", Label: "Hold message"}, {Value: "release", Label: "Release message"}, {Value: "retry", Label: "Retry message"}, {Value: "delete", Label: "Delete message"}}}, {Name: "queue_id", Label: "Queue ID (not required for flush)"}, {Name: "confirm", Label: "Type yes to confirm"}}}}
	if offset > 0 {
		previous := max(0, offset-limit)
		page.Cards = append(page.Cards, pageCard{ID: "previous-queue-page", Title: "Previous queue page", URL: fmt.Sprintf("%s?limit=%d&offset=%d", r.URL.Path, limit, previous)})
	}
	if end < total {
		page.Cards = append(page.Cards, pageCard{ID: "next-queue-page", Title: "Next queue page", URL: fmt.Sprintf("%s?limit=%d&offset=%d", r.URL.Path, limit, end)})
	}
	if total == 0 {
		page.ListEmpty = "The native mail queue is empty."
	}
	s.renderAdminPage(w, r, page)
}
