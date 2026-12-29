package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/config"
)

type privacyAliasAPIInput struct {
	Label         string `json:"label"`
	RelayDomainID int64  `json:"relay_domain_id,omitempty"`
	Enabled       *bool  `json:"enabled,omitempty"`
}

type privacyAliasAPIView struct {
	ID              int64  `json:"id"`
	Address         string `json:"address"`
	Label           string `json:"label"`
	Enabled         bool   `json:"enabled"`
	TrackersRemoved bool   `json:"trackers_removed"`
}

type mailEventWebhookAPIInput struct {
	URL          string   `json:"url"`
	EventTypes   []string `json:"event_types"`
	Enabled      *bool    `json:"enabled,omitempty"`
	RotateSecret bool     `json:"rotate_secret,omitempty"`
}

type mailEventWebhookAPIView struct {
	ID         int64     `json:"id"`
	URL        string    `json:"url"`
	EventTypes []string  `json:"event_types"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func (s *Server) handlePrivacyAliasAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "user" || principal.ID < 1 || s.db == nil || !s.db.HasUsersStore() || s.store == nil {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Privacy alias storage is unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	id := int64(0)
	if raw := chi.URLParam(r, "id"); raw != "" {
		parsed, err := parsePositiveID(raw)
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_ALIAS_ID", "The privacy alias ID is invalid.", "")
			return
		}
		id = parsed
	}
	if r.Method == http.MethodGet {
		if id > 0 {
			var item privacyAliasAPIView
			err := usersRow(ctx, s.db, s.db.Bind(`SELECT id,address,label,enabled,trackers_removed FROM privacy_aliases WHERE id=? AND owner_user_id=?`), id, principal.ID).Scan(&item.ID, &item.Address, &item.Label, &item.Enabled, &item.TrackersRemoved)
			if err != nil {
				writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The privacy alias was not found.", "")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
			return
		}
		items := make([]privacyAliasAPIView, 0)
		err := usersRows(ctx, s.db, s.db.Bind(`SELECT id,address,label,enabled,trackers_removed FROM privacy_aliases WHERE owner_user_id=? ORDER BY created_at DESC,id DESC`), []any{principal.ID}, func(rows *sql.Rows) error {
			for rows.Next() {
				var item privacyAliasAPIView
				if err := rows.Scan(&item.ID, &item.Address, &item.Label, &item.Enabled, &item.TrackersRemoved); err != nil {
					return err
				}
				items = append(items, item)
			}
			return rows.Err()
		})
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Privacy aliases could not be loaded.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items})
		return
	}
	if r.Method == http.MethodPost && id == 0 {
		var input privacyAliasAPIInput
		if !decodeMailFeatureJSON(w, r, &input) || len(strings.TrimSpace(input.Label)) == 0 || len(input.Label) > 120 || input.RelayDomainID < 1 {
			writeBearerError(w, http.StatusBadRequest, "INVALID_ALIAS", "Provide a label of at most 120 characters and a verified relay domain ID.", "")
			return
		}
		mailUser, err := s.store.GetOwnMailUser(ctx, principal)
		if err != nil {
			writeBearerError(w, http.StatusForbidden, "MAILBOX_REQUIRED", "A mailbox must be linked to this account before creating a privacy alias.", "")
			return
		}
		var mailboxID, orgID int64
		if err := usersRow(ctx, s.db, s.db.Bind(`SELECT m.id,m.org_id FROM mail_mailboxes m JOIN mail_domains d ON d.id=m.domain_id WHERE m.enabled=1 AND lower(m.local_part || '@' || d.domain)=lower(?) LIMIT 1`), mailUser.Email).Scan(&mailboxID, &orgID); err != nil {
			writeBearerError(w, http.StatusForbidden, "MAILBOX_REQUIRED", "An active mailbox must be linked to this account.", "")
			return
		}
		var domain string
		if err := usersRow(ctx, s.db, s.db.Bind(`SELECT domain FROM privacy_relay_domains WHERE id=? AND verified=1 AND enabled=1`), input.RelayDomainID).Scan(&domain); err != nil {
			writeBearerError(w, http.StatusBadRequest, "RELAY_DOMAIN_UNAVAILABLE", "The relay domain is not verified and enabled.", "")
			return
		}
		var address string
		var inserted bool
		for attempt := 0; attempt < 5; attempt++ {
			var random [16]byte
			if _, err := rand.Read(random[:]); err != nil {
				break
			}
			address = "p" + hex.EncodeToString(random[:]) + "@" + domain
			_, err := usersExec(ctx, s.db, s.db.Bind(`INSERT INTO privacy_aliases(owner_user_id,org_id,mailbox_id,relay_domain_id,address,label,trackers_removed,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,1,1,?,?)`), principal.ID, orgID, mailboxID, input.RelayDomainID, address, strings.TrimSpace(input.Label), time.Now().Unix(), time.Now().Unix())
			if err == nil {
				inserted = true
				break
			}
			if !databaseConflict(err) {
				break
			}
		}
		if !inserted {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "A unique privacy alias could not be created.", "")
			return
		}
		var item privacyAliasAPIView
		if err := usersRow(ctx, s.db, s.db.Bind(`SELECT id,address,label,enabled,trackers_removed FROM privacy_aliases WHERE address=? AND owner_user_id=?`), address, principal.ID).Scan(&item.ID, &item.Address, &item.Label, &item.Enabled, &item.TrackersRemoved); err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The privacy alias was created but could not be loaded.", "")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": item})
		return
	}
	if id < 1 {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Use the collection route to create an alias and an item route to update it.", "")
		return
	}
	if r.Method == http.MethodPatch {
		var input privacyAliasAPIInput
		if !decodeMailFeatureJSON(w, r, &input) || (input.Label != "" && len(strings.TrimSpace(input.Label)) > 120) {
			writeBearerError(w, http.StatusBadRequest, "INVALID_ALIAS", "The privacy alias update is invalid.", "")
			return
		}
		var exists int
		if err := usersRow(ctx, s.db, s.db.Bind(`SELECT 1 FROM privacy_aliases WHERE id=? AND owner_user_id=?`), id, principal.ID).Scan(&exists); err != nil {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The privacy alias was not found.", "")
			return
		}
		var label *string
		if input.Label != "" {
			value := strings.TrimSpace(input.Label)
			label = &value
		}
		if label == nil && input.Enabled == nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_ALIAS", "Provide a label or enabled state to update the privacy alias.", "")
			return
		}
		if err := s.db.UpdatePrivacyAlias(ctx, id, principal.ID, label, input.Enabled, time.Now().UTC()); errors.Is(err, sql.ErrNoRows) {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The privacy alias was not found.", "")
			return
		} else if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The privacy alias could not be updated.", "")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == http.MethodDelete {
		if err := s.db.DeletePrivacyAlias(ctx, id, principal.ID); errors.Is(err, sql.ErrNoRows) {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The privacy alias was not found.", "")
			return
		} else if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The privacy alias could not be deleted.", "")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
}

func (s *Server) requireOrganizationAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.auth == nil {
			writeBearerError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.", `Bearer realm="postelyra"`)
			return
		}
		principal, ok := s.apiPrincipalForRequest(r)
		if !ok {
			s.rejectInvalidBearer(w, r)
			return
		}
		if principal.Kind != "org" || principal.OrgID < 1 || principal.ID < 1 {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "An organization token is required.", `Bearer error="insufficient_scope"`)
			return
		}
		if principal.Scope != "global" && principal.Scope != "read-write" && principal.Scope != "read" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token cannot manage organization webhooks.", `Bearer error="insufficient_scope"`)
			return
		}
		if r.Method != http.MethodGet && principal.Scope == "read" {
			writeBearerError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "This token allows read-only webhook access.", `Bearer error="insufficient_scope"`)
			return
		}
		ctx := context.WithValue(r.Context(), apiPrincipalContextKey{}, principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) handleMailEventWebhookAPI(w http.ResponseWriter, r *http.Request) {
	principal, ok := r.Context().Value(apiPrincipalContextKey{}).(Principal)
	if !ok || principal.Kind != "org" || s.db == nil || !s.db.HasUsersStore() {
		writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Organization webhook storage is unavailable.", "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := s.store.GetOrganization(ctx, principal, chi.URLParam(r, "slug"))
	if err != nil || org.ID != principal.OrgID {
		writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The organization was not found.", "")
		return
	}
	id := int64(0)
	if raw := chi.URLParam(r, "id"); raw != "" {
		id, err = parsePositiveID(raw)
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_WEBHOOK_ID", "The webhook ID is invalid.", "")
			return
		}
	}
	if r.Method == http.MethodGet {
		if id > 0 {
			item, e := s.loadMailEventWebhook(ctx, org.ID, id)
			if e != nil {
				writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The webhook was not found.", "")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
			return
		}
		items := make([]mailEventWebhookAPIView, 0)
		err = usersRows(ctx, s.db, s.db.Bind(`SELECT id,url,event_types,enabled,created_at,updated_at FROM mail_event_webhooks WHERE org_id=? ORDER BY id`), []any{org.ID}, func(rows *sql.Rows) error {
			for rows.Next() {
				item, e := scanMailEventWebhook(rows)
				if e != nil {
					return e
				}
				items = append(items, item)
			}
			return rows.Err()
		})
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The organization webhooks could not be loaded.", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items})
		return
	}
	if r.Method == http.MethodPost && id == 0 {
		var input mailEventWebhookAPIInput
		if !decodeMailFeatureJSON(w, r, &input) {
			return
		}
		endpoint, events, valid := validateMailEventWebhookInput(input)
		if !valid {
			writeBearerError(w, http.StatusBadRequest, "INVALID_WEBHOOK", "Provide an HTTPS webhook URL and valid delivery event types.", "")
			return
		}
		secret, err := newWebhookSecret()
		if err != nil {
			writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "A webhook signing secret could not be generated.", "")
			return
		}
		encrypted, err := s.encryptMailWebhookSecret(secret)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Webhook secret encryption is unavailable.", "")
			return
		}
		now := time.Now().Unix()
		encodedEvents, _ := json.Marshal(events)
		_, err = usersExec(ctx, s.db, s.db.Bind(`INSERT INTO mail_event_webhooks(org_id,url,event_types,signing_secret,enabled,created_at,updated_at) VALUES(?,?,?,?,1,?,?)`), org.ID, endpoint, string(encodedEvents), encrypted, now, now)
		if err != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The webhook could not be created.", "")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"url": endpoint, "event_types": events, "signing_secret": secret}})
		return
	}
	if id < 1 {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "Use the collection route to create a webhook and an item route to update it.", "")
		return
	}
	if r.Method == http.MethodPatch {
		var input mailEventWebhookAPIInput
		if !decodeMailFeatureJSON(w, r, &input) {
			return
		}
		if input.RotateSecret {
			secret, e := newWebhookSecret()
			if e != nil {
				writeBearerError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "A webhook signing secret could not be generated.", "")
				return
			}
			encrypted, e := s.encryptMailWebhookSecret(secret)
			if e != nil {
				writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Webhook secret encryption is unavailable.", "")
				return
			}
			result, e := usersExec(ctx, s.db, s.db.Bind(`UPDATE mail_event_webhooks SET signing_secret=?,updated_at=? WHERE id=? AND org_id=?`), encrypted, time.Now().Unix(), id, org.ID)
			if e != nil {
				writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The webhook could not be rotated.", "")
				return
			}
			count, _ := result.RowsAffected()
			if count == 0 {
				writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The webhook was not found.", "")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"signing_secret": secret}})
			return
		}
		endpoint, events, valid := validateMailEventWebhookInput(input)
		if !valid || input.Enabled == nil {
			writeBearerError(w, http.StatusBadRequest, "INVALID_WEBHOOK", "Provide an HTTPS URL, event types, and enabled status.", "")
			return
		}
		encodedEvents, _ := json.Marshal(events)
		result, e := usersExec(ctx, s.db, s.db.Bind(`UPDATE mail_event_webhooks SET url=?,event_types=?,enabled=?,updated_at=? WHERE id=? AND org_id=?`), endpoint, string(encodedEvents), *input.Enabled, time.Now().Unix(), id, org.ID)
		if e != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The webhook could not be updated.", "")
			return
		}
		count, _ := result.RowsAffected()
		if count == 0 {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The webhook was not found.", "")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == http.MethodDelete {
		result, e := usersExec(ctx, s.db, s.db.Bind(`DELETE FROM mail_event_webhooks WHERE id=? AND org_id=?`), id, org.ID)
		if e != nil {
			writeBearerError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The webhook could not be deleted.", "")
			return
		}
		count, _ := result.RowsAffected()
		if count == 0 {
			writeBearerError(w, http.StatusNotFound, "NOT_FOUND", "The webhook was not found.", "")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeBearerError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported.", "")
}

func (s *Server) loadMailEventWebhook(ctx context.Context, orgID, id int64) (mailEventWebhookAPIView, error) {
	var item mailEventWebhookAPIView
	var types string
	var created, updated int64
	err := usersRow(ctx, s.db, s.db.Bind(`SELECT id,url,event_types,enabled,created_at,updated_at FROM mail_event_webhooks WHERE id=? AND org_id=?`), id, orgID).Scan(&item.ID, &item.URL, &types, &item.Enabled, &created, &updated)
	if err == nil {
		err = json.Unmarshal([]byte(types), &item.EventTypes)
	}
	item.CreatedAt = time.Unix(created, 0).UTC()
	item.UpdatedAt = time.Unix(updated, 0).UTC()
	return item, err
}
func scanMailEventWebhook(rows *sql.Rows) (mailEventWebhookAPIView, error) {
	var item mailEventWebhookAPIView
	var types string
	var created, updated int64
	if err := rows.Scan(&item.ID, &item.URL, &types, &item.Enabled, &created, &updated); err != nil {
		return item, err
	}
	if err := json.Unmarshal([]byte(types), &item.EventTypes); err != nil {
		return item, err
	}
	item.CreatedAt = time.Unix(created, 0).UTC()
	item.UpdatedAt = time.Unix(updated, 0).UTC()
	return item, nil
}

var supportedMailWebhookEvents = map[string]bool{"accepted": true, "delivered": true, "deferred": true, "bounced": true, "rejected": true, "complaint": true}

func validateMailEventWebhookInput(input mailEventWebhookAPIInput) (string, []string, bool) {
	raw := strings.TrimSpace(input.URL)
	parsed, err := url.ParseRequestURI(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || len(raw) > 2048 || len(input.EventTypes) == 0 || len(input.EventTypes) > 6 {
		return "", nil, false
	}
	seen := map[string]bool{}
	events := make([]string, 0, len(input.EventTypes))
	for _, event := range input.EventTypes {
		event = strings.TrimSpace(event)
		if !supportedMailWebhookEvents[event] || seen[event] {
			return "", nil, false
		}
		seen[event] = true
		events = append(events, event)
	}
	return raw, events, true
}

func (s *Server) encryptMailWebhookSecret(secret string) (string, error) {
	if s.cfg == nil || strings.TrimSpace(s.cfg.Server.Security.EncryptionKey) == "" {
		return "", errors.New("encryption key is unavailable")
	}
	return config.EncryptSecret(s.cfg.Server.Security.EncryptionKey, secret)
}

func decodeMailFeatureJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The request body is invalid or too large.", "")
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeBearerError(w, http.StatusBadRequest, "INVALID_REQUEST", "The request body contains trailing data.", "")
		return false
	}
	return true
}
