package server

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/scheduler"
)

type schedulerTaskPatch struct {
	Schedule *string `json:"schedule"`
	Enabled  *bool   `json:"enabled"`
}

func (s *Server) handleAdminSchedulerAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "A Server Admin token is required.")
		return
	}
	if s.scheduler == nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The scheduler is unavailable.")
		return
	}
	id := chi.URLParam(r, "id")
	if id == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"tasks": s.scheduler.TaskStatuses()}})
		return
	}
	if r.Method == http.MethodGet {
		task, err := s.scheduler.TaskStatus(id)
		if err != nil {
			writeProfileAPIError(w, http.StatusNotFound, "The scheduled task was not found.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": task})
		return
	}
	if r.Method == http.MethodPatch {
		var patch schedulerTaskPatch
		if !decodeProfileJSON(w, r, &patch) || (patch.Schedule == nil && patch.Enabled == nil) {
			writeProfileAPIError(w, http.StatusBadRequest, "Provide a valid schedule or enabled value.")
			return
		}
		schedule := ""
		if patch.Schedule != nil {
			schedule = *patch.Schedule
		}
		if err := s.scheduler.UpdateTask(id, schedule, patch.Enabled); err != nil {
			writeSchedulerAPIError(w, err)
			return
		}
		s.auditRequest(r, "scheduler.task_updated", principal.Username, map[string]interface{}{"task": id})
		task, _ := s.scheduler.TaskStatus(id)
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": task})
		return
	}
	writeProfileAPIError(w, http.StatusMethodNotAllowed, "Method not allowed.")
}

func (s *Server) handleAdminSchedulerRunAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "A Server Admin token is required.")
		return
	}
	if s.scheduler == nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The scheduler is unavailable.")
		return
	}
	id := chi.URLParam(r, "id")
	if err := s.scheduler.RunNow(id); err != nil {
		writeSchedulerAPIError(w, err)
		return
	}
	s.auditRequest(r, "task.triggered", principal.Username, map[string]interface{}{"task": id, "source": "api"})
	task, _ := s.scheduler.TaskStatus(id)
	writeJSON(w, http.StatusAccepted, map[string]any{"success": true, "data": task})
}

func (s *Server) handleAdminSchedulerEnableAPI(w http.ResponseWriter, r *http.Request) {
	s.handleAdminSchedulerStateAPI(w, r, true)
}

func (s *Server) handleAdminSchedulerDisableAPI(w http.ResponseWriter, r *http.Request) {
	s.handleAdminSchedulerStateAPI(w, r, false)
}

func (s *Server) handleAdminSchedulerStateAPI(w http.ResponseWriter, r *http.Request, enabled bool) {
	principal, ok := s.apiPrincipalForRequest(r)
	if !ok || principal.Kind != "admin" {
		writeProfileAPIError(w, http.StatusUnauthorized, "A Server Admin token is required.")
		return
	}
	if s.scheduler == nil {
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The scheduler is unavailable.")
		return
	}
	id := chi.URLParam(r, "id")
	if err := s.scheduler.UpdateTask(id, "", &enabled); err != nil {
		writeSchedulerAPIError(w, err)
		return
	}
	s.auditRequest(r, "scheduler.task_enabled", principal.Username, map[string]interface{}{"task": id, "enabled": enabled})
	task, _ := s.scheduler.TaskStatus(id)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": task})
}

func writeSchedulerAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, scheduler.ErrTaskNotFound):
		writeProfileAPIError(w, http.StatusNotFound, "The scheduled task was not found.")
	case errors.Is(err, scheduler.ErrTaskAlreadyRunning):
		writeProfileAPIError(w, http.StatusConflict, "The scheduled task is already running.")
	case errors.Is(err, scheduler.ErrInvalidSchedule):
		writeProfileAPIError(w, http.StatusBadRequest, "The schedule is invalid.")
	default:
		writeProfileAPIError(w, http.StatusServiceUnavailable, "The scheduled task could not be updated.")
	}
}
