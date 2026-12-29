package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/logger"
)

func profileTokenReauthenticationFields() []adminFormField {
	return []adminFormField{
		{Name: "current_password", Label: "Current password", Type: "password", Required: true},
		{Name: "totp_code", Label: "Authenticator code"},
		{Name: "second_factor_type", Type: "hidden"},
		{Name: "second_factor_proof", Type: "hidden"},
		{Name: "challenge_id", Type: "hidden"},
	}
}

func (s *Server) handleAdminProfileTokenPage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.adminSelfPrincipal(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		s.writeFailure(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin token storage is unavailable.")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	input := adminProfileTokenInput{
		CurrentPassword: r.FormValue("current_password"), TOTPCode: r.FormValue("totp_code"),
		ChallengeID: r.FormValue("challenge_id"), SecondFactorType: r.FormValue("second_factor_type"),
	}
	if input.SecondFactorType == "passkey" {
		input.SecondFactorProof = []byte(r.FormValue("second_factor_proof"))
	}
	if s.verifyAdminProfileTokenReauthentication(ctx, r, principal, input) != nil {
		s.recordAdminProfileTokenFailure(r, principal)
		s.auditRequest(r, "admin.profile_token_action_refused", principal.Username, map[string]interface{}{"action": profileTokenAction(r), "ip": profileClientIP(r)})
		s.renderProfileTokenActionResult(w, r, http.StatusUnauthorized, "The profile-token action could not be verified.", "")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/existing") {
		if err := s.adoptAdminProfileToken(ctx, principal, r.FormValue("existing_token")); err != nil {
			if !errors.Is(err, sql.ErrNoRows) {
				logger.Warn("failed to adopt an admin profile token")
				s.writeFailure(w, r, http.StatusServiceUnavailable, "The profile token could not be adopted.")
				return
			}
			s.recordAdminProfileTokenFailure(r, principal)
			s.auditRequest(r, "admin.profile_token_adoption_refused", principal.Username, map[string]interface{}{"ip": profileClientIP(r)})
			s.renderProfileTokenActionResult(w, r, http.StatusUnauthorized, "The token could not be verified or adopted.", "")
			return
		}
		s.auditRequest(r, "admin.profile_token_adopted", principal.Username, map[string]interface{}{"ip": profileClientIP(r)})
		http.Redirect(w, r, "/server/"+s.cfg.Server.AdminPath+"/"+url.PathEscape(principal.Username)+"/profile?saved=1", http.StatusSeeOther)
		return
	}
	token, _, err := s.issueAdminProfileToken(ctx, principal)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "The profile token could not be created or regenerated.")
		return
	}
	s.auditRequest(r, "admin.token_regenerated", principal.Username, map[string]interface{}{"name": "profile", "ip": profileClientIP(r), "source": "admin_profile"})
	if err := s.notifyAdminEmailTo(ctx, principal.ID, "token_regenerated", map[string]string{"recipient_username": principal.Username, "ip": profileClientIP(r)}); err != nil {
		logger.Warn("failed to send admin profile-token notification")
	}
	s.renderProfileTokenActionResult(w, r, http.StatusOK, "The profile token is shown once. Store it securely before leaving this page.", token)
}

func profileTokenAction(r *http.Request) string {
	if strings.HasSuffix(r.URL.Path, "/existing") {
		return "adopt"
	}
	return "create_or_regenerate"
}

func (s *Server) renderProfileTokenActionResult(w http.ResponseWriter, r *http.Request, status int, message, token string) {
	r.Header.Set("Accept", "text/html")
	page := adminPageData{
		Title: "Profile token", Lead: "Manage the dedicated API credential for this administrator.",
		SectionTitle: "Profile token", Message: message, StatusCode: status,
		AdminRoot: "/server/" + s.cfg.Server.AdminPath,
		Cards:     []pageCard{{ID: "profile-token-return", Title: "Admin profile", URL: "/server/" + s.cfg.Server.AdminPath + "/" + url.PathEscape(chi.URLParam(r, "admin_username")) + "/profile"}},
	}
	if token != "" {
		page.Fields = []pageField{{Label: "New profile token", Value: token}}
	}
	s.renderAdminPage(w, r, page)
}

func (s *Server) adoptAdminProfileToken(ctx context.Context, principal Principal, rawToken string) error {
	token := strings.TrimSpace(rawToken)
	if len(token) != 36 || !strings.HasPrefix(token, "adm_") {
		return sql.ErrNoRows
	}
	digest := sha256.Sum256([]byte(token))
	wanted := []byte(hex.EncodeToString(digest[:]))
	var matchedID int64
	var matchedName string
	now := time.Now().UTC().Unix()
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,name,scope,expires_at,token_hash FROM tokens WHERE owner_type='admin' AND owner_id=?`), []any{principal.ID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var id int64
			var name, scope, hash string
			var expires sql.NullInt64
			if err := rows.Scan(&id, &name, &scope, &expires, &hash); err != nil {
				return err
			}
			equal := subtle.ConstantTimeCompare(wanted, []byte(hash))
			active := scope != "agent" && (!expires.Valid || expires.Int64 > now)
			if equal == 1 && active {
				matchedID = id
				matchedName = name
			}
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	if matchedID == 0 {
		return sql.ErrNoRows
	}
	if matchedName == "profile" {
		return nil
	}
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile'`), principal.ID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE tokens SET name='profile' WHERE id=? AND owner_type='admin' AND owner_id=? AND token_hash=? AND scope<>'agent' AND (expires_at IS NULL OR expires_at>?)`), matchedID, principal.ID, string(wanted), now)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
}
