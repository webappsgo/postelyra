package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/logger"
)

func (s *Server) handleAdminTokensPage(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return
	}
	principal, ok := s.auth.Authenticate(r)
	if !ok || principal.Kind != "admin" || principal.ID < 1 {
		s.writeFailure(w, r, http.StatusForbidden, "This page is unavailable.")
		return
	}
	if s.db == nil || !s.db.HasUsersStore() {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin token storage is unavailable.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	lang := i18n.LangFromRequest(r)
	translate := func(key string) string { return i18n.Translate(lang, "admin_tokens."+key) }
	message := ""
	fields := []pageField{}
	if r.Method == http.MethodPost {
		if err := parseBoundedForm(w, r); err != nil || !s.validCSRF(r, r.FormValue("csrf_token")) {
			s.writeFailure(w, r, http.StatusForbidden, "The form expired or could not be read. Reload the page and try again.")
			return
		}
		tokenID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
		if err != nil || tokenID < 1 {
			s.writeFailure(w, r, http.StatusBadRequest, "Choose a valid API token.")
			return
		}
		var ownerID int64
		if err := usersRow(ctx, s.db, s.profileQuery(`SELECT owner_id FROM tokens WHERE id=? AND owner_type='admin'`), tokenID).Scan(&ownerID); err != nil {
			if err == sql.ErrNoRows {
				s.writeFailure(w, r, http.StatusNotFound, "The API token could not be found.")
			} else {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin token status is unavailable.")
			}
			return
		}
		if ownerID != principal.ID {
			s.writeFailure(w, r, http.StatusNotFound, "The API token could not be found.")
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/revoke"):
			result, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM tokens WHERE id=? AND owner_type='admin' AND owner_id=?`), tokenID, principal.ID)
			if err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "The API token could not be revoked.")
				return
			}
			count, err := result.RowsAffected()
			if err != nil || count != 1 {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "The API token could not be revoked.")
				return
			}
			s.auditRequest(r, "admin.token_revoked", principal.Username, map[string]interface{}{"token_id": tokenID, "ip": profileClientIP(r)})
			message = translate("revoked")
		case strings.HasSuffix(r.URL.Path, "/rotate"):
			token, err := newAdminToken()
			if err != nil {
				s.writeFailure(w, r, http.StatusInternalServerError, "An API token could not be generated.")
				return
			}
			digest := sha256.Sum256([]byte(token))
			result, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE tokens SET token_hash=?,token_prefix=?,token_last4=?,last_used_at=NULL,created_at=? WHERE id=? AND owner_type='admin' AND owner_id=?`), hex.EncodeToString(digest[:]), token[:8], token[len(token)-4:], time.Now().UTC().Unix(), tokenID, principal.ID)
			if err != nil {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "The API token could not be rotated.")
				return
			}
			count, err := result.RowsAffected()
			if err != nil || count != 1 {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "The API token could not be rotated.")
				return
			}
			s.auditRequest(r, "admin.token_regenerated", principal.Username, map[string]interface{}{"token_id": tokenID, "ip": profileClientIP(r), "source": "admin_page"})
			if err := s.notifyAdminEmailTo(ctx, principal.ID, "token_regenerated", map[string]string{"recipient_username": principal.Username, "ip": profileClientIP(r)}); err != nil {
				logger.Warn("failed to send admin token-regeneration notification")
			}
			pagePath := "/server/" + s.cfg.Server.AdminPath + "/security/tokens"
			if !s.storeDeliveryView(w, r, "admin", principal.ID, pagePath, token) {
				s.writeFailure(w, r, http.StatusServiceUnavailable, "The token was rotated but could not be delivered. Rotate it again after signing in.")
				return
			}
			http.Redirect(w, r, pagePath, http.StatusSeeOther)
			return
		default:
			s.writeFailure(w, r, http.StatusBadRequest, "Choose whether to rotate or revoke the API token.")
			return
		}
	}

	tokens := make([]adminSecurityToken, 0)
	err := usersRows(ctx, s.db, s.profileQuery(`SELECT id,owner_type,owner_id,name,token_prefix,token_last4,scope,expires_at,last_used_at,created_at FROM tokens WHERE owner_type='admin' AND owner_id=? ORDER BY created_at DESC,id DESC`), []any{principal.ID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item adminSecurityToken
			var expiresAt, lastUsedAt sql.NullInt64
			if err := rows.Scan(&item.ID, &item.OwnerType, &item.OwnerID, &item.Name, &item.Prefix, &item.Last4, &item.Scope, &expiresAt, &lastUsedAt, &item.CreatedAt); err != nil {
				return err
			}
			if expiresAt.Valid {
				item.ExpiresAt = &expiresAt.Int64
			}
			if lastUsedAt.Valid {
				item.LastUsedAt = &lastUsedAt.Int64
			}
			tokens = append(tokens, item)
		}
		return rows.Err()
	})
	if err != nil {
		s.writeFailure(w, r, http.StatusServiceUnavailable, "Admin token status is unavailable.")
		return
	}
	cards := make([]pageCard, 0, len(tokens))
	forms := make([]adminForm, 0, len(tokens)*2)
	for _, token := range tokens {
		cards = append(cards, pageCard{ID: "admin-token-" + strconv.FormatInt(token.ID, 10), Title: token.Name, Fields: []pageField{
			{Label: translate("active"), Value: maskedToken(token.Prefix, token.Last4)},
			{Label: translate("created"), Value: s.formatPageTime(r, time.Unix(token.CreatedAt, 0), false)},
		}})
		base := "/server/" + s.cfg.Server.AdminPath + "/security/tokens/" + strconv.FormatInt(token.ID, 10)
		forms = append(forms,
			adminForm{Action: base + "/revoke", Submit: translate("revoke"), Heading: token.Name + " · " + translate("revoke")},
			adminForm{Action: base + "/rotate", Submit: translate("rotate"), Heading: token.Name + " · " + translate("rotate")},
		)
	}
	if len(tokens) == 0 {
		fields = append(fields, pageField{Label: translate("active"), Value: translate("none")})
	}
	data := adminPageData{
		Title: translate("title"), Lead: translate("lead"), SectionTitle: translate("section"),
		Fields: fields, Message: message, Cards: cards, AdditionalForms: forms,
	}
	pagePath := "/server/" + s.cfg.Server.AdminPath + "/security/tokens"
	if token, ok := s.consumeDeliveryView(w, r, "admin", principal.ID, pagePath); ok {
		data.Fields = append(data.Fields, pageField{Label: translate("new_once"), Value: token})
		data.Message = translate("rotated")
		w.Header().Set("Cache-Control", "no-store")
	}
	s.renderAdminPage(w, r, data)
}
