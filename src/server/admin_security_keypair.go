package server

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/auth"
)

const securityPrivateExportInterval = time.Hour

func (s *Server) handleSecurityKeypairAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		s.handleSecurityKeypairAction(w, r)
		return
	}
	if r.Method != http.MethodGet {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "This request method is not supported for the page.")
		return
	}
	metadata, metadataErr := s.loadSecurityKeyMetadata(r.Context())
	_, _, publicErr := s.securityKeypairPublic(r.Context())
	page := adminPageData{Title: securityPageText(r, "keypair_title"), Lead: securityPageText(r, "keypair_lead"), SectionTitle: securityPageText(r, "keypair"), ListEmpty: securityPageText(r, "no_keypair")}
	page.Paragraphs = []string{securityPageText(r, "no_keypair")}
	if metadataErr == nil && !metadata.Revoked && publicErr == nil {
		lastRotated := "Never"
		if metadata.LastRotatedAt != nil {
			lastRotated = s.formatPageTime(r, *metadata.LastRotatedAt, false)
		}
		revoked := securityPageText(r, "no")
		if metadata.Revoked {
			revoked = securityPageText(r, "yes")
		}
		page.Fields = []pageField{{Label: securityPageText(r, "fingerprint_label"), Value: metadata.Fingerprint}, {Label: securityPageText(r, "created"), Value: s.formatPageTime(r, metadata.CreatedAt, false)}, {Label: securityPageText(r, "expires_at"), Value: s.formatPageTime(r, metadata.ExpiresAt, false)}, {Label: securityPageText(r, "last_rotation"), Value: lastRotated}, {Label: securityPageText(r, "keyserver_publication"), Value: metadata.KeyserversPublish}, {Label: securityPageText(r, "revoked"), Value: revoked}}
		page.Cards = []pageCard{{ID: "public-key", Title: securityPageText(r, "public_key"), URL: "/.well-known/pgp-key.asc", Body: []string{securityPageText(r, "download_public_key")}}}
		page.Paragraphs = nil
	}
	page.Message = r.URL.Query().Get("status")
	root := "/server/" + s.cfg.Server.AdminPath + "/security/keypair"
	if errors.Is(metadataErr, sql.ErrNoRows) || metadata.Revoked {
		page.Form = &adminForm{Action: root + "/generate", Submit: securityPageText(r, "generate")}
	}
	page.SecondaryForm = &adminForm{Action: root + "/import", Submit: securityPageText(r, "import_private"), Enctype: "multipart/form-data", Fields: []adminFormField{{Name: "password", Label: securityPageText(r, "admin_password"), Type: "password", Required: true}, {Name: "confirm", Label: "Type IMPORT PGP KEY", Required: true}, {Name: "reason", Label: securityPageText(r, "reason"), Required: true, Min: "10", Max: "500"}, {Name: "private_key", Label: securityPageText(r, "private_key"), Type: "file", Required: true}, {Name: "key_passphrase", Label: securityPageText(r, "key_passphrase"), Type: "password"}, {Name: "allow_identity_mismatch", Label: securityPageText(r, "identity_mismatch"), Type: "checkbox"}}}
	page.TertiaryForm = &adminForm{Action: root + "/export", Submit: securityPageText(r, "export_private"), Fields: []adminFormField{{Name: "password", Label: securityPageText(r, "admin_password"), Type: "password", Required: true}, {Name: "confirm", Label: "Type EXPORT PGP KEY", Required: true}, {Name: "reason", Label: securityPageText(r, "reason"), Required: true, Min: "10", Max: "500"}}}
	page.AdditionalForms = []adminForm{
		{Heading: securityPageText(r, "republish"), Action: root + "/publish", Submit: securityPageText(r, "republish")},
		{Heading: securityPageText(r, "rotate"), Action: root + "/rotate", Submit: securityPageText(r, "rotate"), Fields: []adminFormField{{Name: "password", Label: securityPageText(r, "admin_password"), Type: "password", Required: true}, {Name: "confirm", Label: "Type ROTATE PGP KEY", Required: true}, {Name: "reason", Label: securityPageText(r, "reason"), Required: true, Min: "10", Max: "500"}}},
		{Heading: "Rotate installation secret", Action: "/server/" + s.cfg.Server.AdminPath + "/security/secrets/installation_secret/rotate", Submit: "Rotate installation secret", Fields: secretRotationFields()},
		{Heading: securityPageText(r, "delete"), Action: root + "/delete", Submit: securityPageText(r, "delete"), Fields: []adminFormField{{Name: "password", Label: securityPageText(r, "admin_password"), Type: "password", Required: true}, {Name: "confirm", Label: "Type DELETE PGP KEY", Required: true}, {Name: "reason", Label: securityPageText(r, "reason"), Required: true, Min: "10", Max: "500"}}},
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) verifyAdminSensitivePassword(ctx context.Context, r *http.Request, password string) (Principal, error) {
	principal, ok := s.auth.Authenticate(r)
	if !ok || s.verifyAdminPasswordForPrincipal(ctx, principal, password) != nil {
		return Principal{}, errors.New("admin confirmation failed")
	}
	return principal, nil
}

func (s *Server) verifyAdminPasswordForPrincipal(ctx context.Context, principal Principal, password string) error {
	if principal.Kind != "admin" || principal.ID < 1 || password == "" || s.db == nil || !s.db.HasUsersStore() {
		return errors.New("admin confirmation failed")
	}
	var encoded string
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT password FROM admins WHERE id=? AND enabled=1`), principal.ID).Scan(&encoded); err != nil {
		return errors.New("admin confirmation failed")
	}
	valid, err := auth.VerifyPassword(encoded, password)
	if err != nil || !valid {
		return errors.New("admin confirmation failed")
	}
	return nil
}

func (s *Server) handleSecurityKeypairAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, securityPageText(r, "method_not_allowed"))
		return
	}
	var parseErr error
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		parseErr = r.ParseMultipartForm(64 << 10)
	} else {
		parseErr = parseBoundedForm(w, r)
	}
	if parseErr != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusBadRequest, securityPageText(r, "bad_request"))
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	keypairRoot := "/server/" + s.cfg.Server.AdminPath + "/security/keypair"
	action := strings.TrimPrefix(r.URL.Path, keypairRoot+"/")
	if action != "generate" && action != "publish" && action != "rotate" && action != "import" && action != "delete" {
		s.writeFailure(w, r, http.StatusNotFound, securityPageText(r, "unknown_action"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	var err error
	var principal Principal
	reason := strings.TrimSpace(r.FormValue("reason"))
	if action == "rotate" || action == "import" || action == "delete" {
		principal, err = s.verifyAdminSensitivePassword(ctx, r, r.FormValue("password"))
		if err != nil {
			actor := "admin"
			if s.auth != nil {
				if authenticated, ok := s.auth.Authenticate(r); ok && authenticated.Username != "" {
					actor = authenticated.Username
				}
			}
			s.auditRequest(r, "security.keypair_action_refused", actor, map[string]interface{}{"action": action, "reason": reason, "outcome": "refused", "ip": profileClientIP(r)})
			s.writeFailure(w, r, http.StatusUnauthorized, securityPageText(r, "password_failed"))
			return
		}
		confirmations := map[string]string{"rotate": "ROTATE PGP KEY", "import": "IMPORT PGP KEY", "delete": "DELETE PGP KEY"}
		if r.FormValue("confirm") != confirmations[action] || len([]rune(reason)) < 10 || len([]rune(reason)) > 500 {
			s.auditRequest(r, "security.keypair_action_refused", principal.Username, map[string]interface{}{"action": action, "reason": reason, "outcome": "refused", "ip": profileClientIP(r)})
			s.writeFailure(w, r, http.StatusBadRequest, "Typed confirmation and a reason between 10 and 500 characters are required.")
			return
		}
	}
	message := securityPageText(r, "action_completed")
	switch action {
	case "generate":
		metadata, metadataErr := s.loadSecurityKeyMetadata(ctx)
		if metadataErr == nil && !metadata.Revoked {
			s.writeFailure(w, r, http.StatusConflict, "A keypair already exists; use the rotate action.")
			return
		}
		if metadataErr != nil && !errors.Is(metadataErr, sql.ErrNoRows) {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "Keypair metadata is unavailable.")
			return
		}
		_, err = s.generateSecurityKeypair(ctx)
		if err == nil {
			err = s.publishSecurityKeypair(ctx)
		}
	case "publish":
		err = s.republishSecurityKeypair(ctx)
	case "rotate":
		_, err = s.rotateSecurityKeypair(ctx)
		if err == nil {
			err = s.publishSecurityKeypair(ctx)
		}
	case "delete":
		err = s.deleteSecurityKeypair(ctx)
	case "import":
		message, err = s.importSecurityKeypairRequest(ctx, r)
	}
	if err != nil {
		s.auditRequest(r, "security.keypair_action_failed", principal.Username, map[string]interface{}{"action": action, "reason": reason, "outcome": "failed", "ip": profileClientIP(r)})
		failure := securityPageText(r, "action_failed")
		s.writeFailure(w, r, http.StatusBadRequest, failure)
		return
	}
	s.auditRequest(r, "security.keypair_"+action, principal.Username, map[string]interface{}{"reason": reason, "outcome": "accepted", "ip": profileClientIP(r)})
	http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/security/keypair?status="+urlQueryEscape(message), http.StatusSeeOther)
}

func (s *Server) importSecurityKeypairRequest(ctx context.Context, r *http.Request) (string, error) {
	if r.ContentLength > 1<<20 {
		return "", errors.New("private key upload exceeds one MiB")
	}
	file, _, err := r.FormFile("private_key")
	if err != nil {
		return "", errors.New("private key file is required")
	}
	defer func() { _ = file.Close() }()
	armored, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(armored) == 0 || len(armored) > 1<<20 {
		return "", errors.New("private key upload is invalid")
	}
	defer wipeBytes(armored)
	passphrase := []byte(r.FormValue("key_passphrase"))
	defer wipeBytes(passphrase)
	_, err = s.importSecurityKeypair(ctx, armored, passphrase, formBool(r, "allow_identity_mismatch"))
	if err != nil {
		return "", err
	}
	return securityPageText(r, "private_imported"), s.publishSecurityKeypair(ctx)
}

func (s *Server) handleSecurityPrivateKeyExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, securityPageText(r, "method_not_allowed"))
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusBadRequest, securityPageText(r, "bad_request"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	principal, err := s.verifyAdminSensitivePassword(ctx, r, r.FormValue("password"))
	if err != nil {
		actor := "admin"
		if s.auth != nil {
			if authenticated, ok := s.auth.Authenticate(r); ok && authenticated.Username != "" {
				actor = authenticated.Username
			}
		}
		s.auditRequest(r, "security.keypair_action_refused", actor, map[string]interface{}{"action": "export", "reason": strings.TrimSpace(r.FormValue("reason")), "outcome": "refused", "ip": profileClientIP(r)})
		s.writeFailure(w, r, http.StatusUnauthorized, securityPageText(r, "password_failed"))
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if r.FormValue("confirm") != "EXPORT PGP KEY" || len([]rune(reason)) < 10 || len([]rune(reason)) > 500 {
		s.auditRequest(r, "security.keypair_action_refused", principal.Username, map[string]interface{}{"action": "export", "reason": reason, "outcome": "refused", "ip": profileClientIP(r)})
		s.writeFailure(w, r, http.StatusBadRequest, "Type EXPORT PGP KEY and provide a reason between 10 and 500 characters.")
		return
	}
	private, metadata, err := s.exportSecurityPrivateKey(ctx)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, securityPageText(r, "export_unavailable"))
		return
	}
	if err := s.reserveSecurityPrivateExport(ctx, principal.ID, time.Now().UTC()); err != nil {
		wipeBytes(private)
		s.writeFailure(w, r, http.StatusTooManyRequests, securityPageText(r, "export_limited"))
		return
	}
	defer wipeBytes(private)
	s.auditRequest(r, "security.private_key_exported", principal.Username, map[string]interface{}{"ip": profileClientIP(r), "reason": reason, "fingerprint": metadata.Fingerprint})
	w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="pgp.priv.asc"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	writeResponse(w, private)
}

func (s *Server) reserveSecurityPrivateExport(ctx context.Context, adminID int64, now time.Time) error {
	var last int64
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT last_export_at FROM security_private_key_exports WHERE admin_id=?`), adminID).Scan(&last)
	if err == nil {
		if now.Unix()-last < int64(securityPrivateExportInterval/time.Second) {
			return errors.New("private key export is rate limited")
		}
		result, updateErr := usersExec(ctx, s.db, s.profileQuery(`UPDATE security_private_key_exports SET last_export_at=? WHERE admin_id=? AND last_export_at=?`), now.Unix(), adminID, last)
		if updateErr != nil {
			return updateErr
		}
		count, updateErr := result.RowsAffected()
		if updateErr != nil || count != 1 {
			return errors.New("private key export reservation changed")
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = usersExec(ctx, s.db, s.profileQuery(`INSERT INTO security_private_key_exports(admin_id,last_export_at) VALUES(?,?)`), adminID, now.Unix())
	return err
}
