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
)

type adminSecurityToken struct {
	ID         int64  `json:"id"`
	OwnerType  string `json:"owner_type"`
	OwnerID    int64  `json:"owner_id"`
	Name       string `json:"name"`
	Prefix     string `json:"prefix"`
	Last4      string `json:"token_last4"`
	Scope      string `json:"scope"`
	ExpiresAt  *int64 `json:"expires_at,omitempty"`
	LastUsedAt *int64 `json:"last_used_at,omitempty"`
	CreatedAt  int64  `json:"created_at"`
}

func (s *Server) handleAdminSecurityTokensAPI(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Token storage is unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	switch r.Method {
	case http.MethodGet:
		s.listAdminSecurityTokensAPI(w, r, ctx)
	case http.MethodDelete:
		s.deleteAdminSecurityTokenAPI(w, r, ctx)
	case http.MethodPost:
		s.rotateAdminSecurityTokenAPI(w, r, ctx)
	default:
		writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", "")
	}
}

func (s *Server) listAdminSecurityTokensAPI(w http.ResponseWriter, r *http.Request, ctx context.Context) {
	page, limit, ok := parseSecurityTokenPage(w, r)
	if !ok {
		return
	}
	var total int
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT COUNT(*) FROM tokens`)).Scan(&total); err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Token records could not be loaded.", "")
		return
	}
	items := make([]adminSecurityToken, 0, min(limit, total))
	query := s.profileQuery(`SELECT id,owner_type,owner_id,name,token_prefix,token_last4,scope,expires_at,last_used_at,created_at FROM tokens ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?`)
	err := usersRows(ctx, s.db, query, []any{limit, (page - 1) * limit}, func(rows *sql.Rows) error {
		for rows.Next() {
			var item adminSecurityToken
			var expiresAt, lastUsedAt sql.NullInt64
			if err := rows.Scan(&item.ID, &item.OwnerType, &item.OwnerID, &item.Name, &item.Prefix, &item.Last4, &item.Scope, &expiresAt, &lastUsedAt, &item.CreatedAt); err != nil {
				return err
			}
			item.Prefix = maskedToken(item.Prefix, item.Last4)
			if expiresAt.Valid {
				item.ExpiresAt = &expiresAt.Int64
			}
			if lastUsedAt.Valid {
				item.LastUsedAt = &lastUsedAt.Int64
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Token records could not be loaded.", "")
		return
	}
	pages := 0
	if total > 0 {
		pages = (total + limit - 1) / limit
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "data": items,
		"pagination": map[string]int{"page": page, "limit": limit, "total": total, "pages": pages},
	})
}

func (s *Server) deleteAdminSecurityTokenAPI(w http.ResponseWriter, r *http.Request, ctx context.Context) {
	id, ok := securityTokenID(w, r)
	if !ok {
		return
	}
	result, err := usersExec(ctx, s.db, s.profileQuery(`DELETE FROM tokens WHERE id=?`), id)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The API token could not be revoked.", "")
		return
	}
	count, err := result.RowsAffected()
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The API token could not be revoked.", "")
		return
	}
	if count != 1 {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The API token was not found.", "")
		return
	}
	principal, _ := s.apiPrincipalForRequest(r)
	s.auditRequest(r, "admin.security_token_revoked", principal.Username, map[string]interface{}{"token_id": id})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"revoked": true, "id": id}})
}

func (s *Server) rotateAdminSecurityTokenAPI(w http.ResponseWriter, r *http.Request, ctx context.Context) {
	id, ok := securityTokenID(w, r)
	if !ok {
		return
	}
	var ownerType, name, scope, oldHash string
	var ownerID int64
	if err := usersRow(ctx, s.db, s.profileQuery(`SELECT owner_type,owner_id,name,scope,token_hash FROM tokens WHERE id=?`), id).Scan(&ownerType, &ownerID, &name, &scope, &oldHash); err != nil {
		if err == sql.ErrNoRows {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The API token was not found.", "")
		} else {
			writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The API token could not be loaded.", "")
		}
		return
	}
	prefix, ok := securityTokenPrefix(ownerType)
	if !ok {
		writeBearerError(w, http.StatusConflict, "CONFLICT", "This API token type cannot be rotated.", "")
		return
	}
	token, err := newAdminToken()
	if err != nil {
		writeBearerError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "A replacement API token could not be generated.", "")
		return
	}
	token = prefix + strings.TrimPrefix(token, "adm_")
	digest := sha256.Sum256([]byte(token))
	result, err := usersExec(ctx, s.db, s.profileQuery(`UPDATE tokens SET token_hash=?,token_prefix=?,token_last4=?,created_at=?,last_used_at=NULL WHERE id=? AND token_hash=?`), hex.EncodeToString(digest[:]), token[:8], token[len(token)-4:], time.Now().UTC().Unix(), id, oldHash)
	if err != nil {
		writeBearerError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The API token could not be rotated.", "")
		return
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		writeBearerError(w, http.StatusConflict, "CONFLICT", "The API token changed before it could be rotated.", "")
		return
	}
	principal, _ := s.apiPrincipalForRequest(r)
	s.auditRequest(r, "admin.security_token_rotated", principal.Username, map[string]interface{}{"token_id": id, "owner_type": ownerType, "owner_id": ownerID})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": id, "name": name, "owner_type": ownerType, "owner_id": ownerID, "scope": scope, "token": token}})
}

func securityTokenPrefix(ownerType string) (string, bool) {
	prefix, ok := map[string]string{"admin": "adm_", "user": "usr_", "org": "org_", "owner": "own_"}[ownerType]
	return prefix, ok
}

func maskedToken(prefix, last4 string) string {
	if last4 == "" {
		return prefix + "…"
	}
	return prefix + strings.Repeat("•", 24) + last4
}

func securityTokenID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	value := strings.TrimSpace(chi.URLParam(r, "id"))
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id < 1 {
		writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid token ID is required.", "")
		return 0, false
	}
	return id, true
}

func parseSecurityTokenPage(w http.ResponseWriter, r *http.Request) (int, int, bool) {
	page, limit := 1, 250
	var err error
	if raw := r.URL.Query().Get("page"); raw != "" {
		page, err = strconv.Atoi(raw)
		if err != nil || page < 1 || page > 1_000_000 {
			writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Page must be a positive number no greater than 1000000.", "")
			return 0, 0, false
		}
	}
	if raw := r.URL.Query().Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 250 {
			writeBearerError(w, http.StatusBadRequest, "BAD_REQUEST", "Limit must be between 1 and 250.", "")
			return 0, 0, false
		}
	}
	return page, limit, true
}
