package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

type organizationEmailView struct {
	OrganizationName string
	Email            string
	PendingEmail     string
	OwnerEmail       string
	Verified         bool
	SMTPEnabled      bool
	Security         bool
	MemberJoined     bool
	MemberLeft       bool
	RoleChanged      bool
	TokenActivity    bool
	ActivitySummary  bool
	UsesOwnerEmail   bool
}

type organizationEmailResponse struct {
	Email        string `json:"email"`
	Verified     bool   `json:"verified"`
	PendingEmail string `json:"pending_email"`
}

type organizationEmailUpdateInput struct {
	Email json.RawMessage `json:"email"`
}

type organizationNotificationPreferences struct {
	UseOwnerEmail         bool `json:"use_owner_email"`
	NotifyNewMember       bool `json:"notify_new_member"`
	NotifyMemberLeave     bool `json:"notify_member_leave"`
	NotifyRoleChange      bool `json:"notify_role_change"`
	NotifyTokenActivity   bool `json:"notify_token_activity"`
	NotifyActivitySummary bool `json:"notify_activity_summary"`
}

type organizationNotificationPreferencesInput struct {
	UseOwnerEmail         *bool `json:"use_owner_email"`
	NotifyNewMember       *bool `json:"notify_new_member"`
	NotifyMemberLeave     *bool `json:"notify_member_leave"`
	NotifyRoleChange      *bool `json:"notify_role_change"`
	NotifyTokenActivity   *bool `json:"notify_token_activity"`
	NotifyActivitySummary *bool `json:"notify_activity_summary"`
}

func (s *Server) handleOrganizationEmailPage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusUnauthorized, "Organization email settings are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	settings, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	if settings.Role != "owner" && settings.Role != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "Only organization owners and admins can manage email settings.")
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
			return
		}
		if strings.TrimSpace(r.FormValue("email")) == "" && r.FormValue("remove") != "1" {
			s.writeFailure(w, r, http.StatusBadRequest, "Choose an organization email address or use Remove.")
			return
		}
		if err := s.saveOrganizationEmailSettings(ctx, r, principal, slug, r.FormValue("email")); err != nil {
			if errors.Is(err, errVerificationDeliveryUnavailable) {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "Email delivery is unavailable. The address is pending verification and will not be used until verified.")
				return
			}
			if errors.Is(err, ErrInvalidRequest) {
				s.writeFailure(w, r, http.StatusBadRequest, "Enter one valid email address.")
				return
			}
			s.writeFailure(w, r, http.StatusInternalServerError, "Organization email settings could not be saved.")
			return
		}
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	view, err := s.loadOrganizationEmail(ctx, settings.ID, settings.Name)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization email settings could not be loaded.")
		return
	}
	prefs, err := s.loadOrganizationNotificationPreferences(ctx, settings.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization email preferences could not be loaded.")
		return
	}
	view.MemberJoined = prefs.NotifyNewMember
	view.MemberLeft = prefs.NotifyMemberLeave
	view.RoleChanged = prefs.NotifyRoleChange
	view.TokenActivity = prefs.NotifyTokenActivity
	view.ActivitySummary = prefs.NotifyActivitySummary
	view.UsesOwnerEmail = prefs.UseOwnerEmail
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "organization_management.email."+key) }
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = translate("saved")
	}
	if r.URL.Query().Get("verified") == "1" {
		message = translate("verification_success")
	}
	s.renderPage(w, r, "about", pageData{Lang: lang, Title: translate("title"), Description: translate("description"), Lead: translate("address_help"), Parent: "/orgs/" + slug, ParentLabel: settings.Name, SectionTitle: translate("preferences"), Message: message, OrgEmail: &view, OrgEmailAction: r.URL.Path})
}

func (s *Server) handleOrganizationEmailVerificationPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "organization_management.email."+key) }
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.writeFailure(w, r, http.StatusMethodNotAllowed, translate("verification_method"))
		return
	}
	slug, token := chi.URLParam(r, "slug"), chi.URLParam(r, "token")
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	message := ""
	if r.Method == http.MethodGet {
		valid, err := s.organizationEmailVerificationPending(ctx, slug, token)
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, translate("verification_unavailable"))
			return
		}
		if !valid {
			s.writeFailure(w, r, http.StatusNotFound, "The requested page could not be found.")
			return
		}
		s.renderOrganizationEmailVerification(w, r, "", http.StatusOK, "")
		return
	}
	if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, translate("verification_csrf"))
		return
	}
	valid, err := s.organizationEmailVerificationPending(ctx, slug, token)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, translate("verification_unavailable"))
		return
	}
	if !valid {
		s.writeFailure(w, r, http.StatusNotFound, "The requested page could not be found.")
		return
	}
	if err := s.verifyOrganizationEmail(ctx, r, token); err != nil {
		if errors.Is(err, ErrResourceNotFound) {
			s.writeFailure(w, r, http.StatusNotFound, "The requested page could not be found.")
			return
		}
		s.writeFailure(w, r, http.StatusServiceUnavailable, translate("verification_unavailable"))
		return
	}
	message = translate("verification_success")
	s.renderOrganizationEmailVerification(w, r, "", http.StatusOK, message)
}

func (s *Server) renderOrganizationEmailVerification(w http.ResponseWriter, r *http.Request, lead string, status int, message string) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.renderPageStatus(w, r, "account-layout", pageData{
		ContentTemplate: "organization-email-verification-content",
		Title:           i18n.Translate(i18n.LangFromRequest(r), "organization_management.email.verify_title"),
		Description:     i18n.Translate(i18n.LangFromRequest(r), "organization_management.email.verify_description"),
		Lead:            lead,
		SectionTitle:    i18n.Translate(i18n.LangFromRequest(r), "organization_management.email.verify_title"),
		Message:         message,
		OrgEmailAction:  r.URL.Path,
	}, status)
}

func (s *Server) organizationEmailVerificationPending(ctx context.Context, slug, token string) (bool, error) {
	if s.db == nil || !s.db.HasUsersStore() || len(token) < 32 || len(token) > 128 {
		return false, nil
	}
	digest := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(digest[:])
	var count int
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM org_email_verifications v JOIN orgs o ON o.id=v.org_id JOIN org_email_settings e ON e.org_id=v.org_id WHERE o.slug=? AND v.token_hash=? AND v.verified_at IS NULL AND v.expires_at>? AND e.pending_email=v.email`), slug, tokenHash, time.Now().UTC().Unix()).Scan(&count)
	return count == 1, err
}

func (s *Server) handleOrganizationEmailPreferencesPage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusUnauthorized, "Organization email preferences are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	settings, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	if settings.Role != "owner" && settings.Role != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "Only organization owners and admins can manage email preferences.")
		return
	}
	if r.Method != http.MethodPost || parseBoundedForm(w, r) != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
		s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
		return
	}
	if _, ok := r.Form["notify_billing"]; ok {
		s.writeFailure(w, r, http.StatusBadRequest, "Organization email preferences are invalid.")
		return
	}
	prefs, err := parseOrganizationNotificationPreferencesForm(r)
	if err != nil {
		s.writeFailure(w, r, http.StatusBadRequest, "Organization email preferences are invalid.")
		return
	}
	if err := s.saveOrganizationNotificationPreferences(ctx, principal, settings.ID, slug, prefs); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "Organization email preferences could not be saved.")
		return
	}
	http.Redirect(w, r, "/orgs/"+url.PathEscape(slug)+"/email?saved=1", http.StatusSeeOther)
}

func (s *Server) handleOrganizationEmailPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	settings, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if settings.Role != "owner" && settings.Role != "admin" {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Only organization owners and admins can manage email preferences.", "")
		return
	}
	if r.Method == http.MethodGet {
		prefs, err := s.loadOrganizationNotificationPreferences(ctx, settings.ID)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization email preferences could not be loaded.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": prefs})
		return
	}
	var input organizationNotificationPreferencesInput
	if err := decodeStrictJSON(r, &input); err != nil || input.UseOwnerEmail == nil || input.NotifyNewMember == nil || input.NotifyMemberLeave == nil || input.NotifyRoleChange == nil || input.NotifyTokenActivity == nil || input.NotifyActivitySummary == nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "All six notification preference booleans are required.", "")
		return
	}
	prefs := organizationNotificationPreferences{UseOwnerEmail: *input.UseOwnerEmail, NotifyNewMember: *input.NotifyNewMember, NotifyMemberLeave: *input.NotifyMemberLeave, NotifyRoleChange: *input.NotifyRoleChange, NotifyTokenActivity: *input.NotifyTokenActivity, NotifyActivitySummary: *input.NotifyActivitySummary}
	if err := s.saveOrganizationNotificationPreferences(ctx, principal, settings.ID, slug, prefs); err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Organization email preferences could not be saved.", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": prefs})
}

func parseOrganizationNotificationPreferencesForm(r *http.Request) (organizationNotificationPreferences, error) {
	parse := func(field string) (bool, error) { return config.ParseBool(r.FormValue(field), false) }
	useOwnerEmail, err := parse("use_owner_email")
	if err != nil {
		return organizationNotificationPreferences{}, err
	}
	newMember, err := parse("notify_new_member")
	if err != nil {
		return organizationNotificationPreferences{}, err
	}
	memberLeave, err := parse("notify_member_leave")
	if err != nil {
		return organizationNotificationPreferences{}, err
	}
	roleChange, err := parse("notify_role_change")
	if err != nil {
		return organizationNotificationPreferences{}, err
	}
	tokenActivity, err := parse("notify_token_activity")
	if err != nil {
		return organizationNotificationPreferences{}, err
	}
	activitySummary, err := parse("notify_activity_summary")
	if err != nil {
		return organizationNotificationPreferences{}, err
	}
	return organizationNotificationPreferences{UseOwnerEmail: useOwnerEmail, NotifyNewMember: newMember, NotifyMemberLeave: memberLeave, NotifyRoleChange: roleChange, NotifyTokenActivity: tokenActivity, NotifyActivitySummary: activitySummary}, nil
}

func (s *Server) loadOrganizationNotificationPreferences(ctx context.Context, orgID int64) (organizationNotificationPreferences, error) {
	var prefs organizationNotificationPreferences
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT use_owner_email,notify_new_member,notify_member_leave,notify_role_change,notify_token_activity,notify_activity_summary FROM org_preferences WHERE org_id=?`), orgID).Scan(&prefs.UseOwnerEmail, &prefs.NotifyNewMember, &prefs.NotifyMemberLeave, &prefs.NotifyRoleChange, &prefs.NotifyTokenActivity, &prefs.NotifyActivitySummary)
	if errors.Is(err, sql.ErrNoRows) {
		return organizationNotificationPreferences{NotifyNewMember: true, NotifyMemberLeave: true, NotifyRoleChange: true, NotifyTokenActivity: true}, nil
	}
	return prefs, err
}

func (s *Server) saveOrganizationNotificationPreferences(ctx context.Context, principal Principal, orgID int64, slug string, prefs organizationNotificationPreferences) error {
	return s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		insert := `INSERT INTO org_preferences(org_id) VALUES(?) ON CONFLICT(org_id) DO NOTHING`
		if s.db.Driver() == "mysql" {
			insert = `INSERT INTO org_preferences(org_id) VALUES(?) ON DUPLICATE KEY UPDATE org_id=VALUES(org_id)`
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(insert), orgID); err != nil {
			return err
		}
		var previous organizationNotificationPreferences
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT use_owner_email,notify_new_member,notify_member_leave,notify_role_change,notify_token_activity,notify_activity_summary FROM org_preferences WHERE org_id=?`), orgID).Scan(&previous.UseOwnerEmail, &previous.NotifyNewMember, &previous.NotifyMemberLeave, &previous.NotifyRoleChange, &previous.NotifyTokenActivity, &previous.NotifyActivitySummary); err != nil {
			return err
		}
		changed := make([]string, 0, 6)
		if previous.UseOwnerEmail != prefs.UseOwnerEmail {
			changed = append(changed, "use_owner_email")
		}
		if previous.NotifyNewMember != prefs.NotifyNewMember {
			changed = append(changed, "notify_new_member")
		}
		if previous.NotifyMemberLeave != prefs.NotifyMemberLeave {
			changed = append(changed, "notify_member_leave")
		}
		if previous.NotifyRoleChange != prefs.NotifyRoleChange {
			changed = append(changed, "notify_role_change")
		}
		if previous.NotifyTokenActivity != prefs.NotifyTokenActivity {
			changed = append(changed, "notify_token_activity")
		}
		if previous.NotifyActivitySummary != prefs.NotifyActivitySummary {
			changed = append(changed, "notify_activity_summary")
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE org_preferences SET use_owner_email=?,notify_new_member=?,notify_member_leave=?,notify_role_change=?,notify_token_activity=?,notify_activity_summary=?,updated_at=? WHERE org_id=?`), prefs.UseOwnerEmail, prefs.NotifyNewMember, prefs.NotifyMemberLeave, prefs.NotifyRoleChange, prefs.NotifyTokenActivity, prefs.NotifyActivitySummary, time.Now().UTC().Unix(), orgID); err != nil {
			return err
		}
		return insertOrganizationAuditTx(ctx, tx, s.profileQuery, orgID, slug, "org.email_preferences_changed", principal, map[string]any{"target_type": "email_preferences", "target_id": "notifications", "changed": changed})
	})
}

func (s *Server) handleOrganizationEmailAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	slug := chi.URLParam(r, "slug")
	settings, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, slug)
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if settings.Role != "owner" && settings.Role != "admin" {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Only organization owners and admins can manage email settings.", "")
		return
	}
	if r.Method == http.MethodGet {
		view, err := s.loadOrganizationEmail(ctx, settings.ID, settings.Name)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization email settings could not be loaded.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": organizationEmailPayload(view)})
		return
	}
	var input organizationEmailUpdateInput
	if err := decodeStrictJSON(r, &input); err != nil || input.Email == nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "A valid organization notification email is required.", "")
		return
	}
	var email *string
	if string(input.Email) != "null" {
		var value string
		if err := json.Unmarshal(input.Email, &value); err != nil || strings.TrimSpace(value) == "" {
			writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Enter one valid email address.", "")
			return
		}
		email = &value
	}
	current, loadErr := s.loadOrganizationEmail(ctx, settings.ID, settings.Name)
	if loadErr != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization email settings could not be loaded.", "")
		return
	}
	if email != nil && strings.TrimSpace(*email) == current.Email && current.Verified {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": organizationEmailPayload(current)})
		return
	}
	newEmail := ""
	if email != nil {
		newEmail = *email
	}
	if err := s.saveOrganizationEmailSettings(ctx, r, principal, slug, newEmail); err != nil {
		switch {
		case errors.Is(err, ErrInvalidRequest):
			writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Enter one valid email address.", "")
		case errors.Is(err, errVerificationDeliveryUnavailable):
			writeBearerError(w, http.StatusServiceUnavailable, "EMAIL_DELIVERY_UNAVAILABLE", "Email delivery is unavailable; the address remains pending verification.", "")
		default:
			writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Organization email settings could not be saved.", "")
		}
		return
	}
	if email == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"email": nil}})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"status": "pending_verification"}})
}

func (s *Server) loadOrganizationEmail(ctx context.Context, orgID int64, orgName string) (organizationEmailView, error) {
	var view organizationEmailView
	var verified int
	view.OrganizationName = orgName
	view.SMTPEnabled = s.emailTransportAvailable()
	err := usersRow(ctx, s.db, s.profileQuery(`SELECT COALESCE(email,''),COALESCE(pending_email,''),email_verified FROM org_email_settings WHERE org_id=?`), orgID).Scan(&view.Email, &view.PendingEmail, &verified)
	if errors.Is(err, sql.ErrNoRows) {
		view.Email = ""
		view.PendingEmail = ""
		verified = 0
	} else if err != nil {
		return organizationEmailView{}, err
	}
	view.Verified = verified != 0
	view.Security = true
	prefs, err := s.loadOrganizationNotificationPreferences(ctx, orgID)
	if err != nil {
		return organizationEmailView{}, err
	}
	view.MemberJoined = prefs.NotifyNewMember
	view.MemberLeft = prefs.NotifyMemberLeave
	view.RoleChanged = prefs.NotifyRoleChange
	view.TokenActivity = prefs.NotifyTokenActivity
	view.ActivitySummary = prefs.NotifyActivitySummary
	view.UsesOwnerEmail = prefs.UseOwnerEmail
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COALESCE(u.email,'') FROM orgs o JOIN users u ON u.id=o.owner_id WHERE o.id=?`), orgID).Scan(&view.OwnerEmail); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return organizationEmailView{}, err
	}
	return view, nil
}

func (s *Server) saveOrganizationEmailSettings(ctx context.Context, r *http.Request, principal Principal, slug, rawEmail string) error {
	var orgID int64
	var orgName string
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT id,name FROM orgs WHERE slug=?`), slug).Scan(&orgID, &orgName); err != nil {
		return err
	}
	insertSettings := `INSERT INTO org_email_settings(org_id) VALUES(?) ON CONFLICT(org_id) DO NOTHING`
	if s.db.Driver() == "mysql" {
		insertSettings = `INSERT INTO org_email_settings(org_id) VALUES(?) ON DUPLICATE KEY UPDATE org_id=VALUES(org_id)`
	}
	if _, err := usersExec(ctx, s.db, s.profileQuery(insertSettings), orgID); err != nil {
		return err
	}
	var currentEmail, pendingEmail string
	var verified int
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT email,pending_email,email_verified FROM org_email_settings WHERE org_id=?`), orgID).Scan(&currentEmail, &pendingEmail, &verified); err != nil {
		return err
	}
	var err error
	email := strings.TrimSpace(rawEmail)
	if email != "" {
		email, err = normalizeOrgInviteEmail(email)
		if err != nil {
			return ErrInvalidRequest
		}
	}
	now := time.Now().UTC().Unix()
	if email == "" {
		err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE org_email_settings SET email='',pending_email='',email_verified=0,updated_at=? WHERE org_id=?`), now, orgID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM org_email_verifications WHERE org_id=? AND verified_at IS NULL`), orgID); err != nil {
				return err
			}
			return insertOrganizationAuditTx(ctx, tx, s.profileQuery, orgID, slug, "org.email_changed", principal, map[string]any{"target_type": "email", "target_id": "removed", "action": "removed"})
		})
		if err != nil {
			return err
		}
		s.dispatchOrganizationEmailNotification(ctx, orgID, "org.email_changed")
		return nil
	}
	if email == currentEmail && verified != 0 {
		err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE org_email_settings SET pending_email='',updated_at=? WHERE org_id=?`), now, orgID); err != nil {
				return err
			}
			return insertOrganizationAuditTx(ctx, tx, s.profileQuery, orgID, slug, "org.email_changed", principal, map[string]any{"target_type": "email", "target_id": "configured", "action": "set"})
		})
		if err != nil {
			return err
		}
		s.dispatchOrganizationEmailNotification(ctx, orgID, "org.email_changed")
		return nil
	}
	if !s.emailTransportAvailable() {
		return errVerificationDeliveryUnavailable
	}
	linkOrigin, err := url.Parse(s.BuildURL(r, "/"))
	if err != nil || linkOrigin.Hostname() == "" || linkOrigin.Scheme != "http" && linkOrigin.Scheme != "https" {
		return errVerificationDeliveryUnavailable
	}
	token, err := newOneTimeToken()
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(digest[:])
	expires := time.Now().UTC().Add(s.emailVerificationTTL()).Unix()
	emailHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(strings.ToLower(email))))
	err = s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM org_email_verifications WHERE org_id=? AND verified_at IS NULL`), orgID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`INSERT INTO org_email_verifications(token_hash,org_id,email,created_at,expires_at) VALUES(?,?,?,?,?)`), tokenHash, orgID, email, now, expires); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE org_email_settings SET pending_email=?,updated_at=? WHERE org_id=?`), email, now, orgID); err != nil {
			return err
		}
		return insertOrganizationAuditTx(ctx, tx, s.profileQuery, orgID, slug, "org.email_changed", principal, map[string]any{"target_type": "email", "target_id": emailHash, "email_hash": emailHash, "action": "set"})
	})
	if err != nil {
		return err
	}
	s.dispatchOrganizationEmailNotification(ctx, orgID, "org.email_changed")
	link := s.BuildURL(r, "/orgs/"+url.PathEscape(slug)+"/email/verify/"+url.PathEscape(token))
	values := map[string]string{"recipient_username": orgName, "verify_link": link, "expires": humanResetTTL(s.emailVerificationTTL()), "ip": profileClientIP(r)}
	if err := s.sendTemplatedEmailForRequest(ctx, r, s.cfg.Server.Notifications.Email, "email_verify", email, values); err != nil {
		return fmt.Errorf("%w: %v", errVerificationDeliveryUnavailable, err)
	}
	return nil
}

func (s *Server) verifyOrganizationEmail(ctx context.Context, request *http.Request, token string) error {
	if s.db == nil || !s.db.HasUsersStore() || len(token) < 32 || len(token) > 128 {
		return ErrResourceNotFound
	}
	digest := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(digest[:])
	var orgID, expires int64
	var storedHash, email, slug string
	var verified sql.NullInt64
	err := s.db.WriteUsers(ctx, func(tx *sql.Tx) error {
		query := s.profileQuery(`SELECT token_hash,org_id,email,expires_at,verified_at FROM org_email_verifications WHERE token_hash=?`)
		if s.db.Driver() == "mysql" || s.db.Driver() == "pgx" {
			query += " FOR UPDATE"
		}
		if err := tx.QueryRowContext(ctx, query, tokenHash).Scan(&storedHash, &orgID, &email, &expires, &verified); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrResourceNotFound
			}
			return err
		}
		if subtle.ConstantTimeCompare([]byte(storedHash), []byte(tokenHash)) != 1 || verified.Valid || expires <= time.Now().UTC().Unix() {
			return ErrResourceNotFound
		}
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT slug FROM orgs WHERE id=?`), orgID).Scan(&slug); err != nil {
			return ErrResourceNotFound
		}
		result, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE org_email_settings SET email=?,pending_email='',email_verified=1,updated_at=? WHERE org_id=? AND pending_email=?`), email, time.Now().UTC().Unix(), orgID, email)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrResourceNotFound
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`UPDATE org_email_verifications SET verified_at=? WHERE token_hash=? AND verified_at IS NULL AND expires_at>?`), time.Now().UTC().Unix(), tokenHash, time.Now().UTC().Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.profileQuery(`DELETE FROM org_email_verifications WHERE org_id=? AND verified_at IS NULL`), orgID); err != nil {
			return err
		}
		emailHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(strings.ToLower(email))))
		if err := insertOrganizationAuditTx(ctx, tx, s.profileQuery, orgID, slug, "org.email_changed", Principal{Kind: "system"}, map[string]any{"target_type": "email", "target_id": emailHash, "email_hash": emailHash, "action": "verified"}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.dispatchOrganizationEmailNotification(ctx, orgID, "org.email_changed")
	s.auditRequest(request, "org.email_changed", "", map[string]any{"org_id": orgID, "action": "verified"})
	return nil
}

func (s *Server) recordOrganizationAudit(ctx context.Context, orgID int64, slug, event string, actor Principal, details map[string]any) error {
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	_, err = usersExec(ctx, s.db, s.profileQuery(`INSERT INTO org_audit_events(org_id,org_slug,event_type,actor_type,actor_id,details,created_at) VALUES(?,?,?,?,?,?,?)`), orgID, slug, event, actor.Kind, actor.ID, string(encoded), time.Now().UTC().Unix())
	return err
}

func (s *Server) auditOrganizationMutation(ctx context.Context, orgID int64, event string, actor Principal, details map[string]any) {
	var slug string
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT slug FROM orgs WHERE id=?`), orgID).Scan(&slug); err != nil {
		logger.Warn("could not resolve organization for audit event")
		return
	}
	if err := s.recordOrganizationAudit(ctx, orgID, slug, event, actor, details); err != nil {
		logger.Warn("could not persist organization audit event")
		return
	}
	s.dispatchOrganizationEmailNotification(ctx, orgID, event)
}

func insertOrganizationAuditTx(ctx context.Context, tx *sql.Tx, bind func(string) string, orgID int64, slug, event string, actor Principal, details map[string]any) error {
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	actorID := any(actor.ID)
	if actor.ID < 1 {
		actorID = nil
	}
	targetType := ""
	targetID := ""
	if value, ok := details["target_type"].(string); ok {
		targetType = value
	}
	if value, ok := details["target_id"]; ok {
		targetID = fmt.Sprint(value)
	}
	_, err = tx.ExecContext(ctx, bind(`INSERT INTO org_audit_events(org_id,org_slug,event_type,actor_type,actor_id,target_type,target_id,details,created_at) VALUES(?,?,?,?,?,?,?,?,?)`), orgID, slug, event, actor.Kind, actorID, targetType, targetID, string(encoded), time.Now().UTC().Unix())
	return err
}

func organizationEmailPayload(view organizationEmailView) organizationEmailResponse {
	return organizationEmailResponse{Email: view.Email, Verified: view.Verified, PendingEmail: view.PendingEmail}
}
