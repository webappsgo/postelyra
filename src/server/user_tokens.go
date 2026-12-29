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
	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

type userTokenRecord struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"token_prefix"`
	Last4      string     `json:"token_last4"`
	Scope      string     `json:"scope"`
	ExpiresAt  *time.Time `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

type userTokenCreateRequest struct {
	Name      string `json:"name"`
	Scope     string `json:"scope"`
	ExpiresIn string `json:"expires_in"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

var errInvalidUserTokenExpiration = errors.New("invalid user token expiration")

type userTokenListData struct {
	Tokens []userTokenRecord `json:"tokens"`
}

type userTokenCreatedData struct {
	Token string `json:"token"`
}

type userTokenRevokedData struct {
	Revoked bool `json:"revoked"`
}

type userTokenRotatedData struct {
	ID    int64  `json:"id"`
	Token string `json:"token"`
}

func userTokenMessage(r *http.Request, key string) string {
	return i18n.Translate(i18n.LangFromRequest(r), "user_tokens."+key)
}

func (s *Server) userTokensEnabled() bool {
	if !bool(s.cfg.Server.Users.Enabled) {
		return false
	}
	setting := s.cfg.Server.Users.Tokens.Enabled
	return setting == nil || bool(*setting)
}

func (s *Server) handleUserTokensPage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok || !s.userTokensEnabled() {
		s.writeFailure(w, r, http.StatusNotFound, userTokenMessage(r, "list_unavailable"))
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, userTokenMessage(r, "storage_unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	message := ""
	oneTimeToken := ""
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/delete") {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, userTokenMessage(r, "csrf_error"))
			return
		}
		id, err := strconv.ParseInt(chi.URLParam(r, "token_id"), 10, 64)
		if err != nil || id < 1 {
			s.writeFailure(w, r, http.StatusNotFound, userTokenMessage(r, "not_found"))
			return
		}
		result, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM tokens WHERE id=? AND owner_type='user' AND owner_id=?`), id, principal.ID)
		if err != nil {
			s.writeFailure(w, r, http.StatusServiceUnavailable, userTokenMessage(r, "revoke_error"))
			return
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			s.writeFailure(w, r, http.StatusNotFound, userTokenMessage(r, "not_found"))
			return
		}
		s.notifyUserTokenEvent(ctx, principal.ID, "api_token_revoked")
		http.Redirect(w, r, "/users/tokens?revoked=1", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, userTokenMessage(r, "csrf_error"))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/rotate") {
			id, err := strconv.ParseInt(chi.URLParam(r, "token_id"), 10, 64)
			if err != nil || id < 1 {
				s.writeFailure(w, r, http.StatusNotFound, userTokenMessage(r, "not_found"))
				return
			}
			token, err := s.rotateUserToken(ctx, r, principal.ID, id)
			if err != nil {
				if err == sql.ErrNoRows {
					s.writeFailure(w, r, http.StatusNotFound, userTokenMessage(r, "not_found"))
				} else {
					s.writeFailure(w, r, http.StatusServiceUnavailable, userTokenMessage(r, "token_unavailable"))
				}
				return
			}
			oneTimeToken = token
			s.notifyUserTokenEvent(ctx, principal.ID, "api_token_rotated")
			if strings.Contains(r.Header.Get("Accept"), "application/json") {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"one_time_token": token}})
				return
			}
		} else if r.FormValue("operation") == "revoke" {
			id, err := strconv.ParseInt(r.FormValue("token_id"), 10, 64)
			if err != nil || id < 1 {
				s.writeFailure(w, r, http.StatusBadRequest, userTokenMessage(r, "choose_token"))
				return
			}
			result, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM tokens WHERE id=? AND owner_type='user' AND owner_id=?`), id, principal.ID)
			if err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, userTokenMessage(r, "revoke_error"))
				return
			}
			count, err := result.RowsAffected()
			if err != nil || count == 0 {
				s.writeFailure(w, r, http.StatusNotFound, userTokenMessage(r, "not_found"))
				return
			}
			s.notifyUserTokenEvent(ctx, principal.ID, "api_token_revoked")
			http.Redirect(w, r, r.URL.Path+"?revoked=1", http.StatusSeeOther)
			return
		} else {
			name, scope := r.FormValue("name"), r.FormValue("scope")
			token, err := s.createUserToken(ctx, r, principal.ID, name, scope, r.FormValue("expires_in"), r.FormValue("expires_at"), true)
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, errInvalidUserTokenExpiration) {
					status = http.StatusUnprocessableEntity
				}
				s.writeFailure(w, r, status, userTokenMessage(r, "create_error"))
				return
			}
			s.notifyUserTokenEvent(ctx, principal.ID, "api_token_created")
			if strings.Contains(r.Header.Get("Accept"), "application/json") {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"one_time_token": token}})
				return
			}
			oneTimeToken = token
		}
	}
	items, err := s.listUserTokens(ctx, principal.ID)
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, userTokenMessage(r, "list_unavailable"))
		return
	}
	rows := make([][]string, 0, len(items))
	pageRows := make([]userTokenPageRow, 0, len(items))
	for _, item := range items {
		expires := userTokenMessage(r, "never")
		if item.ExpiresAt != nil {
			expires = s.formatPageTime(r, *item.ExpiresAt, false)
		}
		last := userTokenMessage(r, "never")
		if item.LastUsedAt != nil {
			last = s.formatPageTime(r, *item.LastUsedAt, false)
		}
		scopeLabel := item.Scope
		if item.Scope == "read-write" {
			scopeLabel = userTokenMessage(r, "read_write")
		}
		if item.Scope == "global" || item.Scope == "read" {
			scopeLabel = userTokenMessage(r, item.Scope)
		}
		if item.Scope == "mail:send" {
			scopeLabel = userTokenMessage(r, "mail_send")
		}
		rows = append(rows, []string{item.Name, maskedToken(item.Prefix, item.Last4), scopeLabel, expires, last})
		pageRows = append(pageRows, userTokenPageRow{ID: item.ID, Name: item.Name, Token: maskedToken(item.Prefix, item.Last4), Scope: scopeLabel, Created: s.formatPageTime(r, item.CreatedAt, false), Expiry: expires, Last: last})
	}
	translate := func(key string) string { return userTokenMessage(r, key) }
	page := pageData{
		Title: translate("title"), Lead: translate("lead"), SectionTitle: translate("section"),
		Rows: rows, UserTokenRows: pageRows, ListEmpty: translate("empty"), Message: message,
		ContentTemplate: "user-tokens-content",
		Parent:          "/users", ParentLabel: translate("mailbox"),
		Form: &adminForm{Action: "/users/tokens", Submit: translate("create"), Fields: []adminFormField{
			{Name: "name", Label: translate("name"), Required: true},
			{Name: "scope", Label: translate("scope"), Options: []formOption{
				{Value: "global", Label: translate("global"), Selected: true},
				{Value: "read-write", Label: translate("read_write")},
				{Value: "read", Label: translate("read")},
			}},
			{Name: "expires_in", Label: translate("expires"), Options: []formOption{
				{Value: "never", Label: translate("never"), Selected: true},
				{Value: "7d", Label: translate("days7")}, {Value: "1m", Label: translate("month1")},
				{Value: "6m", Label: translate("months6")}, {Value: "1y", Label: translate("year1")},
				{Value: "custom", Label: translate("custom")},
			}},
			{Name: "expires_at", Label: translate("custom_date"), Type: "date"},
		}},
	}
	if r.URL.Query().Get("revoked") == "1" {
		page.Message = translate("revoked")
	}
	if oneTimeToken != "" {
		page.Lead = translate("copy_once")
		page.SectionTitle = translate("new_token")
		page.OneTimeToken = oneTimeToken
		w.Header().Set("Cache-Control", "no-store")
	} else if token, ok := s.consumeDeliveryView(w, r, "user", principal.ID, r.URL.Path); ok {
		page.Lead = translate("copy_once")
		page.SectionTitle = translate("new_token")
		page.OneTimeToken = token
		w.Header().Set("Cache-Control", "no-store")
	}
	s.renderPage(w, r, "preferences", page)
}

func (s *Server) handleUserTokensAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "user" || principal.ID < 1 {
		writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", userTokenMessage(r, "api_user_required"), `Bearer error="insufficient_scope"`)
		return
	}
	if !s.userTokensEnabled() {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", userTokenMessage(r, "api_disabled"), "")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", userTokenMessage(r, "storage_unavailable"), "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	idText := chi.URLParam(r, "token_id")
	if idText == "" && (r.Method == http.MethodGet || r.Method == http.MethodPost) {
		if r.Method == http.MethodGet && idText == "" {
			items, err := s.listUserTokens(ctx, principal.ID)
			if err != nil {
				writeBearerError(w, 503, "UNAVAILABLE", userTokenMessage(r, "list_unavailable"), "")
				return
			}
			writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"tokens": items}})
			return
		}
		var input userTokenCreateRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil {
			writeBearerError(w, 400, "INVALID_REQUEST", userTokenMessage(r, "create_error"), "")
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			writeBearerError(w, 400, "INVALID_REQUEST", userTokenMessage(r, "create_error"), "")
			return
		}
		token, err := s.createUserToken(ctx, r, principal.ID, input.Name, input.Scope, input.ExpiresIn, input.ExpiresAt, false)
		if err != nil {
			status, code := http.StatusBadRequest, "INVALID_TOKEN"
			if errors.Is(err, errInvalidUserTokenExpiration) {
				status, code = http.StatusUnprocessableEntity, "VALIDATION_FAILED"
			}
			writeBearerError(w, status, code, userTokenMessage(r, "create_error"), "")
			return
		}
		s.notifyUserTokenEvent(ctx, principal.ID, "api_token_created")
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"token": token}})
		return
	}
	id, err := strconv.ParseInt(idText, 10, 64)
	if err != nil || id < 1 {
		writeBearerError(w, 400, "INVALID_TOKEN_ID", userTokenMessage(r, "token_id_invalid"), "")
		return
	}
	if r.Method == http.MethodGet {
		item, err := s.getUserToken(ctx, principal.ID, id)
		if err == sql.ErrNoRows {
			writeBearerError(w, 404, "NOT_FOUND", userTokenMessage(r, "not_found"), "")
			return
		}
		if err != nil {
			writeBearerError(w, 503, "UNAVAILABLE", userTokenMessage(r, "token_unavailable"), "")
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "data": item})
		return
	}
	if r.Method == http.MethodPost {
		token, err := s.rotateUserToken(ctx, r, principal.ID, id)
		if err == sql.ErrNoRows {
			writeBearerError(w, 404, "NOT_FOUND", userTokenMessage(r, "not_found"), "")
			return
		}
		if err != nil {
			writeBearerError(w, 503, "UNAVAILABLE", userTokenMessage(r, "token_unavailable"), "")
			return
		}
		s.notifyUserTokenEvent(ctx, principal.ID, "api_token_rotated")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": userTokenRotatedData{ID: id, Token: token}})
		return
	}
	if r.Method == http.MethodDelete {
		result, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM tokens WHERE id=? AND owner_type='user' AND owner_id=?`), id, principal.ID)
		if err != nil {
			writeBearerError(w, 503, "UNAVAILABLE", userTokenMessage(r, "revoke_error"), "")
			return
		}
		count, _ := result.RowsAffected()
		if count == 0 {
			writeBearerError(w, 404, "NOT_FOUND", userTokenMessage(r, "not_found"), "")
			return
		}
		s.notifyUserTokenEvent(ctx, principal.ID, "api_token_revoked")
		writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]bool{"revoked": true}})
		return
	}
	writeBearerError(w, 405, "METHOD_NOT_ALLOWED", userTokenMessage(r, "method_not_allowed"), "")
}

func (s *Server) notifyUserTokenEvent(ctx context.Context, userID int64, event string) {
	titles := map[string]string{"api_token_created": "API token created", "api_token_revoked": "API token revoked", "api_token_rotated": "API token rotated"}
	messages := map[string]string{
		"api_token_created": "An API token for your account was created.",
		"api_token_revoked": "An API token for your account was revoked.",
		"api_token_rotated": "An API token for your account was rotated.",
	}
	if err := s.createUserNotification(ctx, userID, event, "security", titles[event], messages[event], "/users/tokens"); err != nil {
		logger.Warn("user API-token notification could not be stored")
	}
}

func (s *Server) rotateUserToken(ctx context.Context, request *http.Request, userID, tokenID int64) (string, error) {
	generated, err := newAdminToken()
	if err != nil {
		return "", err
	}
	token := "usr_" + strings.TrimPrefix(generated, "adm_")
	digest := sha256.Sum256([]byte(token))
	result, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE tokens SET token_hash=?,token_prefix=?,token_last4=?,last_used_at=NULL,created_at=? WHERE id=? AND owner_type='user' AND owner_id=?`), hex.EncodeToString(digest[:]), token[:8], token[len(token)-4:], time.Now().UTC().Unix(), tokenID, userID)
	if err != nil {
		return "", err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if count != 1 {
		return "", sql.ErrNoRows
	}
	s.auditRequest(request, "token.rotated", strconv.FormatInt(userID, 10), map[string]any{"token_id": tokenID, "target_type": "token"})
	return token, nil
}

func (s *Server) createUserToken(ctx context.Context, request *http.Request, userID int64, name, scope, expiresIn, expiresAt string, allowDate bool) (string, error) {
	name = strings.TrimSpace(name)
	if len(name) < 1 || len(name) > 100 || strings.ContainsAny(name, "\r\n\x00") {
		return "", sql.ErrNoRows
	}
	if scope != "global" && scope != "read-write" && scope != "read" {
		return "", sql.ErrNoRows
	}
	now := time.Now().UTC()
	maxExpiry, err := config.ParseTokenPolicyDuration(s.cfg.Server.Security.Tokens.MaxExpiry)
	if err != nil || maxExpiry <= 0 {
		maxExpiry = 365 * 24 * time.Hour
	}
	var expiry *time.Time
	if expiresIn == "" {
		defaultDuration := time.Duration(s.cfg.Server.Users.Tokens.ExpirationDays) * 24 * time.Hour
		if defaultDuration == 0 {
			defaultValue := s.cfg.Server.Security.Tokens.DefaultExpiry
			if defaultValue == "" {
				defaultValue = "0"
			}
			defaultDuration, err = config.ParseTokenPolicyDuration(defaultValue)
			if err != nil {
				defaultDuration = 0
			}
		}
		if defaultDuration > 0 {
			value := now.Add(defaultDuration)
			expiry = &value
		}
		if expiry != nil && expiry.After(now.Add(maxExpiry)) {
			return "", errInvalidUserTokenExpiration
		}
	}
	switch expiresIn {
	case "":
		if expiresAt != "" {
			return "", errInvalidUserTokenExpiration
		}
	case "never", "0":
		if expiresAt != "" {
			return "", errInvalidUserTokenExpiration
		}
	case "7d", "1m", "6m", "1y":
		if expiresAt != "" {
			return "", errInvalidUserTokenExpiration
		}
		var duration time.Duration
		switch expiresIn {
		case "7d":
			duration = 7 * 24 * time.Hour
		case "1m":
			duration = 30 * 24 * time.Hour
		case "6m":
			duration = 180 * 24 * time.Hour
		case "1y":
			duration = 365 * 24 * time.Hour
		}
		value := now.Add(duration)
		expiry = &value
	case "custom":
		var value time.Time
		if parsed, parseErr := time.Parse(time.RFC3339, expiresAt); parseErr == nil {
			_, offset := parsed.Zone()
			if offset != 0 {
				return "", errInvalidUserTokenExpiration
			}
			value = parsed.UTC()
		} else if allowDate {
			date, dateErr := time.Parse("2006-01-02", expiresAt)
			if dateErr != nil {
				return "", errInvalidUserTokenExpiration
			}
			value = date.UTC().Add(24*time.Hour - time.Second)
		} else {
			return "", errInvalidUserTokenExpiration
		}
		if !value.After(now) {
			return "", errInvalidUserTokenExpiration
		}
		expiry = &value
	default:
		return "", errInvalidUserTokenExpiration
	}
	if expiry != nil && expiry.After(now.Add(maxExpiry)) {
		return "", errInvalidUserTokenExpiration
	}
	var expires any
	if expiry != nil {
		expires = expiry.Unix()
	}
	var token string
	err = s.db.WriteUsersWithOptions(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, s.profileQuery(`SELECT COUNT(*) FROM tokens WHERE owner_type='user' AND owner_id=? AND (expires_at IS NULL OR expires_at>?)`), userID, time.Now().UTC().Unix()).Scan(&count); err != nil {
			return err
		}
		limit := s.cfg.Server.Users.Tokens.MaxPerUser
		if limit < 1 {
			limit = 5
		}
		if count >= limit {
			return sql.ErrNoRows
		}
		generated, err := newAdminToken()
		if err != nil {
			return err
		}
		token = "usr_" + strings.TrimPrefix(generated, "adm_")
		digest := sha256.Sum256([]byte(token))
		_, err = tx.ExecContext(ctx, s.profileQuery(`INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,expires_at,created_at) VALUES('user',?,?,?,?,?,?,?,?)`), userID, name, hex.EncodeToString(digest[:]), token[:8], token[len(token)-4:], scope, expires, time.Now().UTC().Unix())
		return err
	})
	if err != nil {
		return "", err
	}
	s.auditRequest(request, "user.token_created", strconv.FormatInt(userID, 10), map[string]any{"name": name, "scope": scope, "target_type": "token"})
	return token, nil
}

func (s *Server) listUserTokens(ctx context.Context, userID int64) ([]userTokenRecord, error) {
	items := []userTokenRecord{}
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,name,token_prefix,token_last4,scope,expires_at,last_used_at,created_at FROM tokens WHERE owner_type='user' AND owner_id=? ORDER BY created_at DESC,id DESC`), []any{userID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item userTokenRecord
			var expires, last sql.NullInt64
			var created int64
			if err := rows.Scan(&item.ID, &item.Name, &item.Prefix, &item.Last4, &item.Scope, &expires, &last, &created); err != nil {
				return err
			}
			item.CreatedAt = time.Unix(created, 0).UTC()
			if expires.Valid {
				v := time.Unix(expires.Int64, 0).UTC()
				item.ExpiresAt = &v
			}
			if last.Valid {
				v := time.Unix(last.Int64, 0).UTC()
				item.LastUsedAt = &v
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (s *Server) getUserToken(ctx context.Context, userID, id int64) (userTokenRecord, error) {
	items, err := s.listUserTokens(ctx, userID)
	if err != nil {
		return userTokenRecord{}, err
	}
	for _, item := range items {
		if item.ID == id {
			return item, nil
		}
	}
	return userTokenRecord{}, sql.ErrNoRows
}
