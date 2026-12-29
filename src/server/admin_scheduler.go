package server

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
)

func (s *Server) handleAdminScheduler(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return
	}
	if s.scheduler == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The scheduler is unavailable.")
		return
	}
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "admin_scheduler."+key) }
	message := ""
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		taskID := chi.URLParam(r, "id")
		root := "/server/" + s.cfg.Server.AdminPath + "/scheduler"
		operation := strings.TrimPrefix(r.URL.Path, root+"/"+taskID)
		operation = strings.TrimPrefix(operation, "/")
		if taskID == "" {
			s.writeFailure(w, r, http.StatusNotFound, "The scheduled task was not found.")
			return
		}
		switch operation {
		case "run":
			if err := s.scheduler.RunNow(taskID); err != nil {
				s.writeFailure(w, r, http.StatusConflict, "The scheduled task could not be started.")
				return
			}
			s.auditRequest(r, "task.triggered", principal.Username, map[string]interface{}{"task": taskID})
			http.Redirect(w, r, root+"?triggered=1", http.StatusSeeOther)
			return
		case "enable", "disable":
			enabled := operation == "enable"
			if err := s.scheduler.UpdateTask(taskID, "", &enabled); err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, "Scheduled task settings could not be updated.")
				return
			}
			s.auditRequest(r, "scheduler.task_updated", principal.Username, map[string]interface{}{"task": taskID, "enabled": enabled})
			http.Redirect(w, r, root+"?saved=1", http.StatusSeeOther)
			return
		case "":
			schedule := strings.TrimSpace(r.FormValue("schedule"))
			if schedule == "" {
				s.writeFailure(w, r, http.StatusBadRequest, "Provide a schedule.")
				return
			}
			if err := s.scheduler.UpdateTask(taskID, schedule, nil); err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, "Scheduled task settings could not be updated.")
				return
			}
			s.auditRequest(r, "scheduler.task_updated", principal.Username, map[string]interface{}{"task": taskID, "schedule_changed": true})
			http.Redirect(w, r, root+"?saved=1", http.StatusSeeOther)
			return
		default:
			s.writeFailure(w, r, http.StatusBadRequest, "Choose a scheduled task action.")
			return
		}
	}
	if r.URL.Query().Get("triggered") == "1" {
		message = translate("queued")
	} else if r.URL.Query().Get("saved") == "1" {
		message = translate("updated")
	}
	statuses := s.scheduler.TaskStatuses()
	rows := make([][]string, 0, len(statuses))
	root := "/server/" + s.cfg.Server.AdminPath + "/scheduler"
	data := adminPageData{
		Title: translate("title"), Lead: translate("lead"),
		SectionTitle: translate("section"), Headers: []string{translate("task"), translate("state"), translate("schedule"), translate("last_run"), translate("next_run"), translate("last_result"), translate("runs"), translate("failures")},
		Rows: rows, ListEmpty: translate("empty"), Message: message,
	}
	for _, status := range statuses {
		state := translate("disabled")
		if status.Enabled {
			state = translate("enabled")
		}
		if status.Running {
			state = translate("running")
		}
		rows = append(rows, []string{status.Name, state, status.Schedule, s.schedulerTime(r, status.LastRun, translate("never")), s.schedulerTime(r, status.NextRun, translate("never")), status.LastStatus, strconv.FormatInt(status.RunCount, 10), strconv.FormatInt(status.FailCount, 10)})
		taskRoot := root + "/" + status.ID
		data.AdditionalForms = append(data.AdditionalForms,
			adminForm{Heading: status.Name, Action: taskRoot, Submit: translate("update"), Fields: []adminFormField{{Name: "schedule", Label: translate("schedule_field"), Value: status.Schedule, Required: true}}},
			adminForm{Heading: status.Name, Action: taskRoot + "/run", Submit: translate("run_now")},
		)
		if status.Enabled {
			data.AdditionalForms = append(data.AdditionalForms, adminForm{Heading: status.Name, Action: taskRoot + "/disable", Submit: translate("disable")})
		} else {
			data.AdditionalForms = append(data.AdditionalForms, adminForm{Heading: status.Name, Action: taskRoot + "/enable", Submit: translate("enable")})
		}
	}
	data.Rows = rows
	s.renderAdminPage(w, r, data)
}

func (s *Server) schedulerTime(r *http.Request, value time.Time, never string) string {
	if value.IsZero() {
		return never
	}
	return s.formatPageTime(r, value, false)
}
