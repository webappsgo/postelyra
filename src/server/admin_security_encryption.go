package server

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

func (s *Server) handleAdminEncryptionKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	version := s.cfg.Server.Security.EncryptionKeyVersion
	if version < 1 {
		version = 1
	}
	lastRotation := "never rotated"
	if rotatedAt, err := time.Parse(time.RFC3339Nano, s.cfg.Server.Security.EncryptionKeyRotatedAt); err == nil {
		lastRotation = s.formatUpdateTime(r, rotatedAt, "never rotated")
	}
	message := ""
	if r.URL.Query().Get("status") == "secret-rotated" {
		message = "The secret was rotated successfully."
	}
	s.renderAdminPage(w, r, adminPageData{
		Title:        "Encryption key",
		Lead:         "Review and rotate the server at-rest encryption key.",
		SectionTitle: "Encryption key status",
		Message:      message,
		Fields: []pageField{
			{Label: "Key version", Value: strconv.Itoa(version)},
			{Label: "Last rotation", Value: lastRotation},
		},
		Paragraphs: []string{"Rotation re-encrypts protected data and keeps the previous key for a 30-day recovery period."},
		Form:       &adminForm{Action: "/server/" + s.cfg.Server.AdminPath + "/security/secrets/encryption_key/rotate", Submit: "Rotate encryption key", Fields: secretRotationFields()},
	})
}

func secretRotationFields() []adminFormField {
	return []adminFormField{
		{Name: "password", Label: "Current admin password", Type: "password", Required: true},
		{Name: "confirm", Label: "Type ROTATE", Required: true},
		{Name: "reason", Label: "Reason", Required: true, Min: "10", Max: "500"},
	}
}

func (s *Server) handleAdminSecretRotation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusBadRequest, "The rotation request is invalid.")
		return
	}
	name := chi.URLParam(r, "name")
	if name != "installation_secret" && name != "encryption_key" {
		s.writeFailure(w, r, http.StatusNotFound, "Not found.")
		return
	}
	if r.FormValue("confirm") != "ROTATE" {
		s.writeFailure(w, r, http.StatusBadRequest, "Type ROTATE to confirm this operation.")
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if len([]rune(reason)) < 10 || len([]rune(reason)) > 500 {
		s.writeFailure(w, r, http.StatusBadRequest, "The reason must contain 10 to 500 characters.")
		return
	}
	principal, err := s.verifyAdminSensitivePassword(r.Context(), r, r.FormValue("password"))
	if err != nil {
		s.writeFailure(w, r, http.StatusUnauthorized, "Current admin password was not accepted.")
		return
	}
	actor := principal.Username
	if actor == "" {
		actor = "admin"
	}
	status := http.StatusConflict
	if err := s.RotateSecret(r.Context(), name, actor, reason, profileClientIP(r)); err != nil {
		s.writeFailure(w, r, status, "The secret could not be rotated safely: "+err.Error())
		return
	}
	page := "encryption"
	if name == "installation_secret" {
		page = "keypair"
	}
	root := "/server/" + s.cfg.Server.AdminPath + "/security/" + page
	http.Redirect(w, r, root+"?status=secret-rotated", http.StatusSeeOther)
}
