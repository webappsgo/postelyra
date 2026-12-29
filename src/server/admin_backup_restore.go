package server

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/backup"
)

func (s *Server) handleAdminBackupRestorePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, adminBackupMaxBody)
	if err := r.ParseForm(); err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "Restore request is invalid.")
		return
	}
	if !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
		return
	}
	archive := strings.TrimSpace(r.FormValue("backup_file"))
	password := r.FormValue("password")
	scheduledPassword := r.FormValue("scheduled_backup_password")
	if !validBackupID(archive) || r.FormValue("confirm") != "RESTORE" || len(password) > 1024 || strings.ContainsAny(password, "\r\n\x00") || len(scheduledPassword) > 1024 || strings.ContainsAny(scheduledPassword, "\r\n\x00") {
		s.writeFailure(w, r, http.StatusBadRequest, "Provide a valid backup, passwords when required, and type RESTORE.")
		return
	}
	if s.restoreCoordinator == nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The server restore lifecycle is unavailable.")
		return
	}
	filename, err := findBackupFilename(s.adminBackupDirectory(), archive)
	if err != nil {
		s.writeFailure(w, r, http.StatusNotFound, "The backup was not found.")
		return
	}
	matched, err := backup.PasswordMatchesArchive(filename, password)
	if err != nil || !matched {
		s.writeFailure(w, r, http.StatusBadRequest, "The backup password is missing or incorrect.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	manifest, err := backup.Verify(ctx, filename, password, s.adminRestoreLimits())
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "The backup failed verification.")
		return
	}
	if manifest.Encrypted && scheduledPassword == "" {
		s.writeFailure(w, r, http.StatusBadRequest, "Provide a new scheduled-backup password for future encrypted backups.")
		return
	}
	if !manifest.Encrypted && scheduledPassword != "" {
		s.writeFailure(w, r, http.StatusBadRequest, "An unencrypted restore does not accept a scheduled-backup password.")
		return
	}
	principal, _ := requestPrincipal(s, r)
	s.auditRequest(r, "backup.restore_requested", principal.Username, map[string]any{"filename": filepath.Base(filename), "interface": "web"})
	s.renderAdminPage(w, r, adminPageData{
		Title: "Restore Backup", Lead: "The verified backup is being applied and the server is restarting.",
		SectionTitle: "Restore accepted", StatusCode: http.StatusAccepted, Message: "Restore accepted. Requests will remain unavailable while the server replaces its data.",
		MetaRefresh: true, MetaRefreshURL: "/server/" + s.cfg.Server.AdminPath + "/backup",
		Fields: []pageField{{Label: "Archive", Value: filepath.Base(filename)}},
	})
	s.restoreCoordinator(filename, password, scheduledPassword, principal.Username)
}

func requestPrincipal(s *Server, r *http.Request) (Principal, bool) {
	if s.auth == nil {
		return Principal{}, false
	}
	return s.auth.Authenticate(r)
}
