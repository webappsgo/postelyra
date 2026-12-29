package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
)

type organizationToken struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	Prefix    string     `json:"prefix"`
	Last4     string     `json:"token_last4"`
	Scope     string     `json:"scope"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
	Status    string     `json:"status"`
}

type organizationTokenCreateRequest struct {
	Name      string     `json:"name"`
	Scope     string     `json:"scope"`
	ExpiresIn string     `json:"expires_in"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type organizationTokenCreated struct {
	organizationToken
	Token string `json:"token"`
}

var (
	errInvalidOrganizationTokenExpiration = errors.New("invalid organization token expiration")
	errOrganizationTokenLimit             = errors.New("organization token limit reached")
)

func (s *Server) handleOrganizationTokensPage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	orgText := func(key string) string { return i18n.Translate(lang, "organization_tokens."+key) }
	tokenText := func(key string) string { return i18n.Translate(lang, "user_tokens."+key) }
	principal, ok := s.currentUserPrincipal(r)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusUnauthorized, "Organization tokens are unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	settings, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, chi.URLParam(r, "slug"))
	if err != nil {
		organizationAPIErrorPage(s, w, r, err)
		return
	}
	if settings.Role != "owner" && settings.Role != "admin" {
		s.writeFailure(w, r, http.StatusForbidden, "Only organization owners and admins can manage tokens.")
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "A valid CSRF token is required.")
			return
		}
		input := organizationTokenCreateRequest{Name: r.FormValue("name"), Scope: r.FormValue("scope"), ExpiresIn: r.FormValue("expires_in")}
		if r.FormValue("operation") == "revoke" {
			id, parseErr := strconv.ParseInt(r.FormValue("token_id"), 10, 64)
			if parseErr != nil || id < 1 {
				s.writeFailure(w, r, http.StatusBadRequest, "Choose an organization token to revoke.")
				return
			}
			result, revokeErr := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM tokens WHERE id=? AND owner_type='org' AND owner_id=?`), id, settings.ID)
			if revokeErr != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "The organization token could not be revoked.")
				return
			}
			count, _ := result.RowsAffected()
			if count == 0 {
				s.writeFailure(w, r, http.StatusNotFound, "Organization token not found.")
				return
			}
			s.auditRequest(r, "org.token_revoked", principal.Username, map[string]any{"org_id": settings.ID, "token_id": id})
			s.auditOrganizationMutation(ctx, settings.ID, "org.token_revoked", principal, map[string]any{"target_type": "token", "target_id": id, "token_id": id})
			http.Redirect(w, r, r.URL.Path+"?revoked=1", http.StatusSeeOther)
			return
		}
		if input.ExpiresIn == "custom" {
			var value time.Time
			value, err = time.Parse(time.RFC3339, r.FormValue("expires_at"))
			if err != nil {
				s.writeFailure(w, r, http.StatusBadRequest, "A valid UTC expiration time is required.")
				return
			}
			input.ExpiresAt = &value
		}
		created, err := s.createOrganizationToken(ctx, r, settings.ID, principal, input)
		if err != nil {
			if errors.Is(err, errOrganizationTokenLimit) {
				s.writeFailure(w, r, http.StatusConflict, "The organization has reached its active token limit.")
				return
			}
			s.writeFailure(w, r, http.StatusBadRequest, "The organization token could not be created.")
			return
		}
		if !s.storeDeliveryView(w, r, "user", principal.ID, r.URL.Path, created.Token) {
			s.writeFailure(w, r, http.StatusServiceUnavailable, "The organization token could not be delivered. Revoke it and create another token.")
			return
		}
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	items, err := s.listOrganizationTokens(ctx, settings.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Organization tokens could not be loaded.")
		return
	}
	rows := make([][]string, 0, len(items))
	choices := make([]formOption, 0, len(items))
	for _, item := range items {
		expires := tokenText("never")
		if item.ExpiresAt != nil {
			expires = s.formatPageTime(r, *item.ExpiresAt, false)
		}
		rows = append(rows, []string{item.Name, maskedToken(item.Prefix, item.Last4), item.Scope, expires, s.formatPageTime(r, item.CreatedAt, false)})
		choices = append(choices, formOption{Value: strconv.FormatInt(item.ID, 10), Label: item.Name + " (" + maskedToken(item.Prefix, item.Last4) + ")"})
	}
	page := pageData{Lang: lang, Title: orgText("title"), Description: orgText("description"), Lead: orgText("lead"), Parent: "/orgs/" + settings.Slug, ParentLabel: settings.Name, SectionTitle: orgText("active"), Headers: []string{tokenText("name"), tokenText("token"), tokenText("scope"), tokenText("expires"), tokenText("created")}, Rows: rows, ListEmpty: orgText("empty"), Form: &adminForm{Action: r.URL.Path, Submit: tokenText("create"), Fields: []adminFormField{{Name: "name", Label: tokenText("name"), Required: true, Min: "1", Max: "100"}, {Name: "scope", Label: tokenText("scope"), Options: []formOption{{Value: "global", Label: tokenText("global"), Selected: true}, {Value: "read-write", Label: tokenText("read_write")}, {Value: "read", Label: tokenText("read")}, {Value: "mail:send", Label: tokenText("mail_send")}, {Value: "agent", Label: orgText("agent")}}}, {Name: "expires_in", Label: tokenText("expires"), Options: []formOption{{Value: "", Label: orgText("configured_default"), Selected: true}, {Value: "7d", Label: tokenText("days7")}, {Value: "1m", Label: tokenText("month1")}, {Value: "6m", Label: tokenText("months6")}, {Value: "1y", Label: tokenText("year1")}, {Value: "custom", Label: tokenText("custom")}}}, {Name: "expires_at", Label: orgText("custom_expiration"), Type: "text"}}}}
	if len(choices) > 0 {
		page.SecondaryForm = &adminForm{Action: r.URL.Path, Submit: tokenText("revoke"), SubmitName: "operation", SubmitValue: "revoke", Fields: []adminFormField{{Name: "token_id", Label: tokenText("token"), Options: choices}}}
	}
	if token, ok := s.consumeDeliveryView(w, r, "user", principal.ID, r.URL.Path); ok {
		page.Title = orgText("created_title")
		page.Lead = tokenText("copy_once")
		page.SectionTitle = orgText("created_section")
		page.OneTimeToken = token
		w.Header().Set("Cache-Control", "no-store")
	}
	s.renderPage(w, r, "preferences", page)
}

func (s *Server) handleOrganizationTokensAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	settings, err := NewSQLPanelStore(s.db).getOrganizationSettings(ctx, principal, chi.URLParam(r, "slug"))
	if err != nil {
		organizationAPIError(w, err)
		return
	}
	if principal.Kind != "user" || (settings.Role != "owner" && settings.Role != "admin") {
		writeBearerError(w, http.StatusForbidden, "FORBIDDEN", "Only organization owners and admins can manage tokens.", "")
		return
	}
	tokenID := chi.URLParam(r, "token_id")
	if r.Method == http.MethodGet && tokenID == "" {
		items, err := s.listOrganizationTokens(ctx, settings.ID)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization tokens could not be loaded.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"tokens": items}})
		return
	}
	if r.Method == http.MethodPost && tokenID == "" {
		var input organizationTokenCreateRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Organization token request is invalid.", "")
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			writeBearerError(w, http.StatusBadRequest, "INVALID_INPUT", "Organization token request is invalid.", "")
			return
		}
		created, err := s.createOrganizationToken(ctx, r, settings.ID, principal, input)
		if err != nil {
			status, code, message := http.StatusInternalServerError, "INTERNAL_ERROR", "Organization token could not be created."
			if errors.Is(err, sql.ErrNoRows) {
				status, code, message = http.StatusBadRequest, "INVALID_INPUT", "Organization token request is invalid."
			} else if errors.Is(err, errInvalidOrganizationTokenExpiration) {
				status, code, message = http.StatusUnprocessableEntity, "INVALID_EXPIRATION", "Organization token expiration is invalid."
			} else if errors.Is(err, errOrganizationTokenLimit) {
				status, code, message = http.StatusConflict, "TOKEN_LIMIT_REACHED", "Organization token limit reached."
			}
			writeBearerError(w, status, code, message, "")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": created})
		return
	}
	id, err := strconv.ParseInt(tokenID, 10, 64)
	if err != nil || id < 1 {
		writeBearerError(w, http.StatusBadRequest, "INVALID_TOKEN_ID", "Organization token ID is invalid.", "")
		return
	}
	if r.Method == http.MethodDelete {
		result, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM tokens WHERE id=? AND owner_type='org' AND owner_id=?`), id, settings.ID)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization token could not be revoked.", "")
			return
		}
		count, _ := result.RowsAffected()
		if count == 0 {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Organization token not found.", "")
			return
		}
		s.auditRequest(r, "org.token_revoked", principal.Username, map[string]any{"org_id": settings.ID, "token_id": id})
		s.auditOrganizationMutation(ctx, settings.ID, "org.token_revoked", principal, map[string]any{"target_type": "token", "target_id": id, "token_id": id})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"revoked": true}})
		return
	}
	if r.Method == http.MethodGet {
		var item organizationToken
		var expires sql.NullInt64
		var created int64
		err := usersRow(ctx, s.db, s.profileQuery(`SELECT id,name,token_prefix,token_last4,scope,created_at,expires_at FROM tokens WHERE id=? AND owner_type='org' AND owner_id=?`), id, settings.ID).Scan(&item.ID, &item.Name, &item.Prefix, &item.Last4, &item.Scope, &created, &expires)
		if err == sql.ErrNoRows {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "Organization token not found.", "")
			return
		}
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization token could not be loaded.", "")
			return
		}
		item.CreatedAt = time.Unix(created, 0).UTC()
		item.Status = "active"
		if expires.Valid {
			value := time.Unix(expires.Int64, 0).UTC()
			item.ExpiresAt = &value
			if !value.After(time.Now().UTC()) {
				item.Status = "expired"
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
		return
	}
	writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
}

func (s *Server) createOrganizationToken(ctx context.Context, request *http.Request, orgID int64, principal Principal, input organizationTokenCreateRequest) (organizationTokenCreated, error) {
	name := strings.TrimSpace(input.Name)
	if name == "" || len(name) > 100 || strings.ContainsAny(name, "\r\n\x00") || (input.Scope != "global" && input.Scope != "read-write" && input.Scope != "read" && input.Scope != "mail:send" && input.Scope != "agent") {
		return organizationTokenCreated{}, sql.ErrNoRows
	}
	now := time.Now().UTC()
	var expires any
	var expiresTime *time.Time
	maxExpiryDays := s.cfg.Server.Orgs.Tokens.MaxExpiryDays
	if maxExpiryDays < 1 {
		maxExpiryDays = 365
	}
	expirationDays := s.cfg.Server.Orgs.Tokens.ExpirationDays
	if expirationDays < 1 || expirationDays > maxExpiryDays {
		expirationDays = 90
		if expirationDays > maxExpiryDays {
			expirationDays = maxExpiryDays
		}
	}
	switch input.ExpiresIn {
	case "":
		if input.ExpiresAt != nil {
			return organizationTokenCreated{}, errInvalidOrganizationTokenExpiration
		}
		value := now.AddDate(0, 0, expirationDays)
		expiresTime, expires = &value, value.Unix()
	case "7d", "1m", "6m", "1y":
		if input.ExpiresAt != nil {
			return organizationTokenCreated{}, errInvalidOrganizationTokenExpiration
		}
		var value time.Time
		switch input.ExpiresIn {
		case "7d":
			value = now.Add(7 * 24 * time.Hour)
		case "1m":
			value = now.AddDate(0, 1, 0)
		case "6m":
			value = now.AddDate(0, 6, 0)
		case "1y":
			value = now.AddDate(1, 0, 0)
		}
		if value.After(now.AddDate(0, 0, maxExpiryDays)) {
			return organizationTokenCreated{}, errInvalidOrganizationTokenExpiration
		}
		expiresTime, expires = &value, value.Unix()
	case "custom":
		if input.ExpiresAt == nil {
			return organizationTokenCreated{}, errInvalidOrganizationTokenExpiration
		}
		_, offset := input.ExpiresAt.Zone()
		if !input.ExpiresAt.After(now) || input.ExpiresAt.After(now.AddDate(0, 0, maxExpiryDays)) || offset != 0 {
			return organizationTokenCreated{}, errInvalidOrganizationTokenExpiration
		}
		value := input.ExpiresAt.UTC()
		expiresTime, expires = &value, value.Unix()
	default:
		return organizationTokenCreated{}, errInvalidOrganizationTokenExpiration
	}
	var token string
	var id int64
	err := s.db.WriteUsersWithOptions(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT COUNT(*) FROM tokens WHERE owner_type='org' AND owner_id=? AND (expires_at IS NULL OR expires_at>?)`), orgID, now.Unix()).Scan(&count); err != nil {
			return err
		}
		limit := s.cfg.Server.Users.Tokens.MaxPerUser
		if limit < 1 {
			limit = 5
		}
		if count >= limit {
			return errOrganizationTokenLimit
		}
		generated, err := newAdminToken()
		if err != nil {
			return err
		}
		token = "org_" + strings.TrimPrefix(generated, "adm_")
		digest := sha256.Sum256([]byte(token))
		result, err := tx.ExecContext(ctx, s.profileQuery(`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,expires_at,created_at) VALUES('org',?,?,?,?,?,?,?,?)`), orgID, name, hex.EncodeToString(digest[:]), token[:8], token[len(token)-4:], input.Scope, expires, now.Unix())
		if err != nil {
			return err
		}
		id, err = result.LastInsertId()
		return err
	})
	if err != nil {
		return organizationTokenCreated{}, err
	}
	s.auditRequest(request, "org.token_created", principal.Username, map[string]any{"org_id": orgID, "token_id": id, "name": name, "scope": input.Scope, "target_type": "token", "target_id": id})
	s.auditOrganizationMutation(ctx, orgID, "org.token_created", principal, map[string]any{"target_type": "token", "target_id": id, "token_id": id, "token_prefix": token[:8], "name": name, "scope": input.Scope})
	return organizationTokenCreated{organizationToken: organizationToken{ID: id, Name: name, Prefix: token[:8], Scope: input.Scope, CreatedAt: now, ExpiresAt: expiresTime, Status: "active"}, Token: token}, nil
}

func (s *Server) listOrganizationTokens(ctx context.Context, orgID int64) ([]organizationToken, error) {
	items := make([]organizationToken, 0)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,name,token_prefix,token_last4,scope,created_at,expires_at FROM tokens WHERE owner_type='org' AND owner_id=? ORDER BY created_at DESC,id DESC`), []any{orgID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item organizationToken
			var created int64
			var expires sql.NullInt64
			if err := rows.Scan(&item.ID, &item.Name, &item.Prefix, &item.Last4, &item.Scope, &created, &expires); err != nil {
				return err
			}
			item.CreatedAt = time.Unix(created, 0).UTC()
			item.Status = "active"
			if expires.Valid {
				value := time.Unix(expires.Int64, 0).UTC()
				item.ExpiresAt = &value
				if !value.After(time.Now().UTC()) {
					item.Status = "expired"
				}
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}
